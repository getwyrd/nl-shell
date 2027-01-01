"""The secret filter of ADR-0030 §2 and §3: mask credentials in captured output, and say
whether a text still holds one.

The state block (``nl_shell.state_block``, #11) scrubs captured output with it and checks
every text it sends to the model. The session log (``nl_shell.session_log``, #18) checks
every text of a record with it before writing.

Three operations, all pure functions over the values they are given:

``seeds_from_env(env) -> SeedSet``
    Collect the seed set from the session's spawn environment (a mapping of name to
    value): the values of entries whose names match the named-credential rule. The caller
    keeps the ``SeedSet`` and passes it back; when it expires is the caller's business
    (ADR-0030 §2, last paragraph). ``SeedSet()`` is the empty set. ``repr()`` and ``str()``
    of a seed set show only how many payloads it holds, and it cannot be pickled or copied.

``scrub(spans, *, truncated, context, seeds) -> Scrubbed | Failure``
    ``spans`` is one capture as a sequence of ``bytes``: two streams, or the retained spans
    around a capture gap. ``truncated`` says that the head of the first span was cut (the
    1 MiB capture kept only its tail). ``context`` is a ``Context``: the session home, the
    turn cwd, and the target's sensitive ``paths`` and ``names`` (``sensitive.toml``,
    ADR-0025). On success the result is ``Scrubbed``: ``texts`` holds one scrubbed string
    per span, in order, and ``seeds`` is the seed set with the payloads found in this
    capture added. Every span is normalized first (terminal controls removed, CR and
    backspace applied), payloads are collected from all spans before any span is rendered,
    and no match joins text across two spans. On any doubt the result is ``Failure``, which
    carries a reason code and no text; the seed set passed in is then unchanged.

``check(text, kind, *, context, seeds) -> Verdict``
    ``text`` is one decoded string and ``kind`` says where it comes from:

    - ``"command"``: text that bash reads or the user typed (``input.text``, ``final``, a
      proposal's command). A value that is exactly ``$NAME`` or ``${NAME}`` is not a
      payload, and a redirection is never the value of an option.
    - ``"derived"``: text that came out of ``scrub``. The home-path rule and the help-row
      exception apply, and the filter's own marker is not a payload.
    - ``"other"``: any other string (an explanation, a gate reason, a cwd, a key).

    The answer is ``Verdict.CLEAN``, ``Verdict.COVERED`` (a span the matchers cover is
    present) or ``Verdict.FAILURE``. Only ``CLEAN`` allows the text to be stored or sent.
    The text is checked as given and again in its normalized view, so a terminal control
    cannot hide a match.

The rules are those of ADR-0030 §2. Where this file decides a detail the ADR leaves to the
implementation, the comment at that place says so. Two properties hold for every input:

- No text leaves partly scanned. A call returns the whole result or a failure; an
  unexpected error inside the filter is a failure too.
- The work is linear in the input. No regular expression is used: every scan moves
  forward, a matched value is consumed once, and copies of known payloads are found in one
  Aho-Corasick pass over each text. Input above 1 MiB, or more than 128 distinct payloads,
  is a failure.
"""

from __future__ import annotations

import codecs
from array import array
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum

__all__ = [
    "KINDS",
    "MARKER",
    "Context",
    "Failure",
    "Scrubbed",
    "SeedSet",
    "Verdict",
    "check",
    "scrub",
    "seeds_from_env",
]

MARKER = "[REDACTED]"
KINDS = ("command", "derived", "other")

# ADR-0030 §2: bounded input, at most 128 distinct payloads for one state, and a payload
# shorter than 8 UTF-8 bytes is never looked up as a bare copy.
MAX_INPUT_BYTES = 1 << 20
MAX_PAYLOADS = 128
MIN_LITERAL_BYTES = 8


class Verdict(Enum):
    """What ``check`` answers. Only ``CLEAN`` allows the text to be stored or sent."""

    CLEAN = "clean"
    COVERED = "covered"
    FAILURE = "failure"


class Failure:
    """The filter could not establish its result. Holds a reason code, never any text."""

    __slots__ = ("reason",)

    def __init__(self, reason: str) -> None:
        self.reason = reason

    def __repr__(self) -> str:
        return f"Failure({self.reason!r})"


@dataclass(frozen=True)
class Context:
    """Where the text comes from: the session home, the turn cwd (both absolute), and the
    target's sensitive path prefixes and file-name patterns (``sensitive.toml``)."""

    home: str
    cwd: str
    sensitive_paths: Sequence[str] = ()
    sensitive_names: Sequence[str] = ()


class SeedSet:
    """The credential payloads known for one state. It is kept in memory only: its text
    forms show a count, and pickling or copying it is refused."""

    __slots__ = ("_payloads", "_valid", "_automaton")

    def __init__(self) -> None:
        self._payloads: frozenset[str] = frozenset()
        self._valid = True
        self._automaton: _Automaton | None = None

    def __len__(self) -> int:
        return len(self._payloads)

    def __repr__(self) -> str:
        return f"SeedSet({len(self._payloads)} payloads)"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return repr(self)

    def __reduce__(self):
        raise TypeError("a SeedSet is kept in memory only")


@dataclass(frozen=True)
class Scrubbed:
    """The scrubbed text of each span, in order, and the updated seed set."""

    texts: tuple[str, ...]
    seeds: SeedSet


def seeds_from_env(env: Mapping[str, str]) -> SeedSet:
    """The seed set of a spawn environment: the values of entries whose names match the
    named-credential rule. If ``env`` cannot be read, the set is marked unusable and every
    ``scrub`` or ``check`` that gets it fails."""
    try:
        payloads = set()
        for name, value in env.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise TypeError("environment entries are strings")
            if _env_name_is_credential(name) and _is_payload(value, _classify(name, False)):
                payloads.add(value)
        return _seed_set(payloads)
    except Exception:
        return _seed_set((), valid=False)


def scrub(spans: Sequence[bytes], *, truncated: bool, context: Context,
          seeds: SeedSet) -> Scrubbed | Failure:
    """Scrub one capture. See the module docstring."""
    try:
        return _scrub(spans, truncated, context, seeds)
    except _Stop as stop:
        return Failure(stop.reason)
    except Exception:
        return Failure("internal")


def check(text: str, kind: str, *, context: Context, seeds: SeedSet) -> Verdict:
    """Say whether ``text`` is clean. See the module docstring."""
    try:
        return _check(text, kind, context, seeds)
    except Exception:
        return Verdict.FAILURE


# --- shared pieces ----------------------------------------------------------------------


class _Stop(Exception):
    """Ends a call with a failure. ``reason`` is one of a fixed set of codes."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class _Mode:
    """Which rules apply to a text."""

    help_rows: bool  # the help-row exception (captured output only)
    home_rule: bool  # mask paths under the session home (captured output only)
    shell_text: bool  # #273 item 4: variable references and redirections
    stand_in: str = ""  # in derived text, the one character that replaces each marker


_SCRUB_MODE = _Mode(help_rows=True, home_rule=True, shell_text=False)


@dataclass(frozen=True)
class _Places:
    """A validated ``Context``: normalized paths, ``~`` in the prefixes resolved."""

    home: str
    cwd: str
    prefixes: tuple[str, ...]
    names: tuple[str, ...]
    cwd_below_home: bool


class _Found:
    """What the matchers found in one text: spans to mask, and credential payloads."""

    __slots__ = ("spans", "payloads")

    def __init__(self) -> None:
        self.spans: list[tuple[int, int]] = []
        self.payloads: set[str] = set()

    def mask(self, start: int, end: int) -> None:
        if end > start:
            self.spans.append((start, end))


def _seed_set(payloads, valid: bool = True) -> SeedSet:
    seeds = SeedSet()
    seeds._payloads = frozenset(p for p in payloads if p and p != MARKER)
    seeds._valid = valid
    return seeds


def _usable(seeds: SeedSet) -> bool:
    """The seed set is intact and within the budgets of ADR-0030 §2."""
    if not isinstance(seeds, SeedSet) or not seeds._valid:
        return False
    if len(seeds._payloads) > MAX_PAYLOADS:
        return False
    return sum(len(p.encode("utf-8")) for p in seeds._payloads) <= MAX_INPUT_BYTES


def _automaton(seeds: SeedSet) -> _Automaton:
    if seeds._automaton is None:
        seeds._automaton = _Automaton(
            p for p in seeds._payloads if len(p.encode("utf-8")) >= MIN_LITERAL_BYTES)
    return seeds._automaton


def _places(context: Context) -> _Places:
    if not isinstance(context, Context):
        raise _Stop("context")
    home, cwd = context.home, context.cwd
    for path in (home, cwd):
        if not isinstance(path, str) or not path.startswith("/") or "\n" in path:
            raise _Stop("context")
    home = _join(_segments(home))
    cwd = _join(_segments(cwd))
    prefixes = []
    for prefix in context.sensitive_paths:
        if not isinstance(prefix, str):
            raise _Stop("context")
        if prefix == "~" or prefix.startswith("~/"):
            prefix = home + prefix[1:]
        if not prefix.startswith("/"):
            raise _Stop("context")
        prefixes.append(_join(_segments(prefix)))
    names = []
    for pattern in context.sensitive_names:
        # Only `*` and `?` are wildcards here. A pattern this matcher would read
        # differently from a shell glob is refused, not guessed at.
        if not isinstance(pattern, str) or not pattern or "/" in pattern or "[" in pattern:
            raise _Stop("context")
        names.append(pattern)
    return _Places(home, cwd, tuple(prefixes), tuple(names),
                   cwd != home and _under(cwd, home))


# --- scrub ------------------------------------------------------------------------------


def _scrub(spans, truncated, context, seeds) -> Scrubbed:
    if isinstance(spans, (bytes, bytearray, memoryview, str)) or not isinstance(truncated, bool):
        raise _Stop("input")
    spans = list(spans)
    for span in spans:
        if not isinstance(span, (bytes, bytearray)):
            raise _Stop("input")
    if sum(len(span) for span in spans) > MAX_INPUT_BYTES:
        raise _Stop("size")
    places = _places(context)
    if not _usable(seeds):
        raise _Stop("budget")

    texts: list[str] = []
    heads: list[bool] = []  # the span starts with a masked, cut head line
    finds: list[_Found] = []
    payloads = set(seeds._payloads)
    for index, span in enumerate(spans):
        data = bytes(span)
        head = truncated and index == 0
        in_key = False
        if head:
            data, cut_line = _after_cut_head(data)
            in_key, named = _read_head(cut_line, places)
            payloads.update(named)
        text = _normalize(_decode(data))
        found = _match(text, _SCRUB_MODE, places, in_key)
        payloads.update(found.payloads)
        texts.append(text)
        heads.append(head)
        finds.append(found)

    # All spans are searched for all payloads, so the seed set is complete before any
    # span is rendered (ADR-0030 §2, literal copies).
    updated = _seed_set(payloads)
    if not _usable(updated):
        raise _Stop("budget")
    automaton = _automaton(updated)
    rendered = []
    for text, head, found in zip(texts, heads, finds):
        found.spans.extend(automaton.spans(text))
        rendered.append(_render(text, found.spans, head))
    return Scrubbed(tuple(rendered), updated)


def _decode(data: bytes) -> str:
    """Strict UTF-8. An incomplete character at the very end of a span is dropped (the
    capture stopped inside it); any other invalid byte is a failure."""
    try:
        return codecs.getincrementaldecoder("utf-8")("strict").decode(data, False)
    except UnicodeDecodeError:
        raise _Stop("encoding") from None


_HEAD_BYTES = (b"\n", b"\x07", b"\x1b", b"\xc2")  # line feed, BEL, ESC, the lead byte of a C1
_STRING_OPENER_BYTES = frozenset(b"]PX^_")  # after ESC: OSC, DCS, SOS, PM, APC
_C1_STRING_OPENER_BYTES = frozenset(b"\x90\x98\x9d\x9e\x9f")
_OPENS, _CLOSES, _OTHER_ESCAPE, _OTHER_C1, _LINE_FEED = range(5)


def _head_controls(data: bytes):
    """The line feeds, escape sequences and C1 controls of ``data``, in order, as
    ``(position, kind)``; the kind says whether the control opens or closes a control
    string. One pass: each of the four bytes is searched for again only after the scan
    has passed its last place."""
    size = len(data)
    places = [data.find(byte) for byte in _HEAD_BYTES]
    at = 0
    while True:
        first = -1
        for index, byte in enumerate(_HEAD_BYTES):
            if 0 <= places[index] < at:
                places[index] = data.find(byte, at)
            if places[index] >= 0 and (first < 0 or places[index] < places[first]):
                first = index
        if first < 0:
            return
        position = places[first]
        at = position + 1
        byte = data[position]
        if byte == 0x0A:
            yield position, _LINE_FEED
        elif byte == 0x07:
            yield position, _CLOSES
        elif position + 1 < size and data[position + 1] != 0x0A:
            following = data[position + 1]
            if byte == 0x1B:
                at = position + 2
                if following == 0x5C:  # ESC \
                    yield position, _CLOSES
                elif following in _STRING_OPENER_BYTES:
                    yield position, _OPENS
                else:
                    yield position, _OTHER_ESCAPE
            elif following == 0x9C:
                at = position + 2
                yield position, _CLOSES
            elif following in _C1_STRING_OPENER_BYTES:
                at = position + 2
                yield position, _OPENS
            elif 0x80 <= following <= 0x9F:
                at = position + 2
                yield position, _OTHER_C1


def _after_cut_head(data: bytes) -> tuple[bytes, bytes]:
    """Split off the cut head line of a truncated capture: everything before the first
    line feed that is not inside a control string (ADR-0030 §3). Returns the rest, which
    starts at that line feed or is empty when the whole span is head, and the head.

    A control string can hold line feeds, so the head is followed through them. If the
    first control in the span closes a string (ST, or BEL as xterm ends an OSC), the cut
    fell inside one and the head starts inside it. A string that the head line opens
    belongs to the head up to its end. As in ``_normalize``, any ESC ends a string and
    may open the next one."""
    in_string = False
    for _, kind in _head_controls(data):
        if kind != _LINE_FEED:
            in_string = kind == _CLOSES
            break
    cut = -1
    for position, kind in _head_controls(data):
        if kind == _LINE_FEED:
            if not in_string:
                cut = position
                break
        elif kind != _OTHER_C1:  # inside a string only ST, BEL and ESC end it
            in_string = kind == _OPENS
    if cut < 0:
        return b"", data
    return data[cut:], data[:cut]


def _read_head(head: bytes, places: _Places) -> tuple[bool, set[str]]:
    """What the cut head line still says although none of it is shown: whether it leaves
    a private-key block open, so that what follows is the body of a key, and the
    credential payloads it names, so that their copies further on are masked (ADR-0030
    §2, literal copies). The line is read as the terminal would show it. Where it cannot
    be read that way (it may start inside a character or a control sequence) it is read
    as it stands, and it never makes the call fail."""
    text = head.decode("utf-8", "replace")
    try:
        text = _normalize(text)
    except _Stop:
        pass
    in_key = _match_private_keys(text, _Found())
    try:
        payloads = _match(text, _SCRUB_MODE, places).payloads
    except _Stop:
        payloads = set()
    return in_key, payloads


def _first_c1(data: bytes) -> int:
    """Where the first C1 control (U+0080 to U+009F, as UTF-8) starts, or -1."""
    at = data.find(b"\xc2")
    while at >= 0:
        if at + 1 < len(data) and 0x80 <= data[at + 1] <= 0x9F:
            return at
        at = data.find(b"\xc2", at + 1)
    return -1


def _render(text: str, spans: list[tuple[int, int]], head: bool) -> str:
    """``text`` with the union of ``spans`` replaced by the marker, once per contiguous
    span. ``head`` adds the marker for a cut head line in front; a span that starts at the
    beginning of the text is contiguous with it."""
    out = []
    at = 0
    merged = _merge(spans)
    if head and not (merged and merged[0][0] == 0):
        out.append(MARKER)
    for start, end in merged:
        out.append(text[at:start])
        out.append(MARKER)
        at = end
    out.append(text[at:])
    return "".join(out)


def _merge(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return merged


# --- check ------------------------------------------------------------------------------

_MODES = {
    "command": _Mode(help_rows=False, home_rule=False, shell_text=True),
    "derived": _Mode(help_rows=True, home_rule=True, shell_text=False),
    "other": _Mode(help_rows=False, home_rule=False, shell_text=False),
}

# Unicode noncharacters: one of them stands for the marker while derived text is matched.
_STAND_INS = tuple(chr(code) for code in range(0xFDD0, 0xFDF0))


def _check(text, kind, context, seeds) -> Verdict:
    if not isinstance(text, str) or kind not in _MODES:
        return Verdict.FAILURE
    if len(text.encode("utf-8")) > MAX_INPUT_BYTES:  # also refuses a lone surrogate
        return Verdict.FAILURE
    places = _places(context)
    if not _usable(seeds):
        return Verdict.FAILURE
    views = [text]
    normalized = _normalize(text)
    if normalized != text:
        views.append(normalized)
    mode = _MODES[kind]
    if kind == "derived":
        # ADR-0030 §4: in derived context the filter's marker is an opaque boundary, not
        # a payload. Each marker becomes one character that occurs nowhere else.
        stand_in = next((c for c in _STAND_INS if not any(c in view for view in views)
                         and not any(c in p for p in seeds._payloads)), None)
        if stand_in is None:
            return Verdict.FAILURE
        views = [view.replace(MARKER, stand_in) for view in views]
        mode = _Mode(mode.help_rows, mode.home_rule, mode.shell_text, stand_in)
    automaton = _automaton(seeds)
    for view in views:
        found = _match(view, mode, places)
        if found.spans or automaton.spans(view):
            return Verdict.COVERED
    return Verdict.CLEAN


# --- normalization (ADR-0030 §3) --------------------------------------------------------

_GROUND, _ESCAPE, _ESCAPE_MORE, _CSI, _STRING, _STRING_ESCAPE = range(6)
_STRING_OPENERS = "]PX^_"  # after ESC: OSC, DCS, SOS, PM, APC
_C1_STRING_OPENERS = "\x90\x98\x9d\x9e\x9f"


def _is_plain(text: str) -> bool:
    return text.replace("\t", "").isprintable()


def _normalize(text: str) -> str:
    """The visible text: control sequences and control strings removed with their payload,
    BEL removed, CR and backspace applied, LF and TAB kept. A control sequence still open
    at the end is removed through the end. Any other C0 or C1 control, and DEL, is a
    failure: how a terminal would render it cannot be told safely."""
    if _is_plain(text.replace("\n", "")):
        return text
    out: list[str] = []
    cells: list[str] = []  # the visible line being built
    column = 0
    state = _GROUND
    pieces = text.split("\n")
    last = len(pieces) - 1
    for index, piece in enumerate(pieces):
        if state == _GROUND and not cells and _is_plain(piece):
            out.append(piece)
        else:
            position = 0
            size = len(piece)
            while position < size:
                char = piece[position]
                position += 1
                if state == _GROUND:
                    if char == "\t" or (char >= " " and not "\x7f" <= char <= "\x9f"):
                        if column == len(cells):
                            cells.append(char)
                        else:
                            cells[column] = char
                        column += 1
                    elif char == "\r":
                        column = 0
                    elif char == "\x08":
                        column = max(0, column - 1)
                    elif char == "\x1b":
                        state = _ESCAPE
                    elif char == "\x9b":
                        state = _CSI
                    elif char in _C1_STRING_OPENERS:
                        state = _STRING
                    elif char not in "\x07\x9c":  # BEL, or a terminator with no string
                        raise _Stop("control")
                elif state == _STRING:
                    if char in "\x07\x9c":
                        state = _GROUND
                    elif char == "\x1b":
                        state = _STRING_ESCAPE
                elif char == "\x1b":
                    state = _ESCAPE  # ESC restarts a sequence wherever it stands
                elif state == _STRING_ESCAPE:
                    if char == "\\":
                        state = _GROUND
                    else:  # the string was cut short; this character follows a plain ESC
                        state = _ESCAPE
                        position -= 1
                elif state == _ESCAPE:
                    if char == "[":
                        state = _CSI
                    elif char in _STRING_OPENERS:
                        state = _STRING
                    elif " " <= char <= "/":
                        state = _ESCAPE_MORE
                    elif "0" <= char <= "~":
                        state = _GROUND
                    else:
                        raise _Stop("control")
                elif state == _ESCAPE_MORE:
                    if "0" <= char <= "~":
                        state = _GROUND
                    elif not " " <= char <= "/":
                        raise _Stop("control")
                else:  # _CSI: parameter and intermediate bytes, then one final byte
                    if "@" <= char <= "~":
                        state = _GROUND
                    elif not " " <= char <= "?":
                        raise _Stop("control")
            if state in (_STRING, _STRING_ESCAPE) and index != last:
                continue  # the line feed is part of the control string
            if state not in (_GROUND, _STRING, _STRING_ESCAPE) and index != last:
                raise _Stop("control")  # a line feed inside a control sequence
            out.append("".join(cells))
            cells = []
            column = 0
        if index != last:
            out.append("\n")
    return "".join(out)


# --- the matchers -----------------------------------------------------------------------


def _match(text: str, mode: _Mode, places: _Places, in_key: bool = False) -> _Found:
    """Run every matcher except the literal copies over one normalized text. ``in_key``
    says that the text starts inside a private-key block (its begin was in a cut head)."""
    found = _Found()
    _match_private_keys(text, found, in_key)
    # A single-quoted argument of a command can run over several lines.
    quoted = _SingleQuoted(text) if mode.shell_text and "\n" in text else None
    start = 0
    size = len(text)
    while start <= size:
        end = text.find("\n", start)
        if end < 0:
            end = size
        if end > start:
            _match_line(text[start:end], start, mode, places, found, quoted)
        start = end + 1
    return found


def _match_line(line: str, base: int, mode: _Mode, places: _Places, found: _Found,
                quoted: _SingleQuoted | None = None) -> None:
    local = _Found()
    urls = _match_urls(line, mode, local)
    file_values = _match_named(line, mode, urls, local, base, quoted)
    _match_paths(line, mode, places, urls, file_values, local)
    for start, end in local.spans:
        found.mask(base + start, base + end)
    found.payloads.update(local.payloads)


# --- private keys ---

_KEY_WORDS = "PRIVATE KEY"
_LABEL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ")
_LABEL_REACH = 64  # how far before "PRIVATE KEY" the BEGIN or END may stand


def _match_private_keys(text: str, found: _Found, in_key: bool = False) -> bool:
    """Mask from a ``BEGIN … PRIVATE KEY`` delimiter through the next ``END … PRIVATE KEY``
    delimiter, or through the end of the text when no end follows. An end delimiter with
    no begin before it means the text starts inside a key block (a cut capture, ``tail`` of
    a key file): everything before it is masked too. With ``in_key`` the text is known to
    start inside a block. Returns whether a block is still open at the end."""
    open_at = 0 if in_key else -1
    at = text.find(_KEY_WORDS)
    while at >= 0:
        after = at + len(_KEY_WORDS)
        label = text[max(0, at - _LABEL_REACH):at]
        begin = label.rfind("-BEGIN ")
        end = label.rfind("-END ")
        word = max(begin, end)
        if word >= 0:
            rest = label[word + (7 if begin > end else 5):]
            if all(char in _LABEL_CHARS for char in rest):
                if begin > end:
                    if open_at < 0:
                        open_at = at - len(label) + word
                        while open_at > 0 and text[open_at - 1] == "-":
                            open_at -= 1
                else:
                    if text.startswith(" BLOCK", after):
                        after += 6
                    while after < len(text) and text[after] == "-":
                        after += 1
                    found.mask(max(open_at, 0), after)
                    open_at = -1
        at = text.find(_KEY_WORDS, after)
    if open_at >= 0:
        found.mask(open_at, len(text))
    return open_at >= 0


# --- URL userinfo ---

_SPACE = frozenset(" \t\r\x0b\x0c")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_DIGITS = frozenset("0123456789")


# Where the path of a URL ends inside its token: the query or fragment, or punctuation
# that joins the URL to other text.
_URL_PATH_STOPS = frozenset("?#,;\"'`()[]{}<>|")
# Where the authority of a URL ends: at its path, query or fragment, and at a character
# that no URL holds unescaped (RFC 3986), such as the quote that closes a JSON string.
# Without the second group the next key of a compact JSON object counted as host text.
_AUTHORITY_STOPS = frozenset("/?#\"<>\\^`{|}")


@dataclass(frozen=True)
class _Url:
    start: int  # the first character of the scheme
    authority: int  # the first character after "://"
    guarded: int  # the end of the user name or host, which is no `KEY:` of a value
    path_end: int  # the end of the URL's own path
    is_local: bool  # a `file:` URL or one with no host: its path is a local path


def _match_urls(line: str, mode: _Mode, found: _Found) -> list[_Url]:
    """Mask the password of ``scheme://user:password@host`` (ADR-0030 §2, URL userinfo).
    Returns the URLs of the line, for the other matchers."""
    urls: list[_Url] = []
    size = len(line)
    token_end = -1  # of the token the last URL stood in
    last_at = -1  # the last "@" of that token
    path_from = path_end = -1  # the last path scan: it started and stopped here
    search = 0
    while True:
        marker = line.find("://", search)
        if marker < 0:
            return urls
        search = marker + 3
        start = marker
        while start > 0 and line[start - 1] in _SCHEME_CHARS:
            start -= 1
        if start == marker:
            continue
        authority = marker + 3
        if authority > token_end:
            token_end = authority
            while token_end < size and line[token_end] not in _SPACE:
                token_end += 1
            last_at = line.rfind("@", authority, token_end)
        authority_end = authority
        while authority_end < token_end and line[authority_end] not in _AUTHORITY_STOPS:
            authority_end += 1
        guarded = authority_end
        colon = line.find(":", authority, authority_end)
        separator = -1
        if colon > authority:  # a colon after a nonempty user name
            inner_at = line.rfind("@", authority, authority_end)
            if inner_at >= 0:
                separator = inner_at
            elif last_at >= authority_end and line[authority] != "[":
                # No "@" before the first slash, but one later in the token. This is
                # userinfo only if what follows the colon is not a port; the password
                # then holds a reserved character (#273 item 5).
                port = line[colon + 1:authority_end]
                if not (len(port) <= 5 and all(char in _DIGITS for char in port)):
                    first_at = line.find("@", authority_end, token_end)
                    slash = line.find("/", first_at, token_end)
                    separator = last_at if slash < 0 else line.rfind("@", first_at, slash)
        if separator > colon + 1:
            password = line[colon + 1:separator]
            if not _is_marker_only(password, mode):
                found.mask(colon + 1, separator)
                found.payloads.add(password)
            guarded = separator + 1
            search = max(search, guarded)
        if not path_from <= guarded <= path_end:
            path_from = path_end = guarded
            while path_end < token_end and line[path_end] not in _URL_PATH_STOPS:
                path_end += 1
        urls.append(_Url(start, authority, guarded, path_end,
                         authority_end == authority or line[start:marker].lower() == "file"))


def _is_marker_only(value: str, mode: _Mode) -> bool:
    """In derived text: the value is nothing but the filter's own marker."""
    return bool(mode.stand_in) and value != "" and value.strip(mode.stand_in) == ""


# --- named credentials, named values and headers ---

_NAME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.")
_NAME_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
_CREDENTIAL_WORDS = ("password", "passwd", "passphrase", "token", "secret", "credential",
                     "apikey", "accesskey", "privatekey")
_HEADER_NAMES = frozenset(("authorization", "proxyauthorization", "cookie", "setcookie"))
_QUOTES = "\"'"
_BLANK = " \t"
# Where an unquoted value ends, besides whitespace: shell and JSON structure.
_VALUE_STOPS = frozenset("|;&)}]`")
_HELP_TYPES = ("string", "int", "bool")
_DURATION_UNITS = ("ms", "s", "m", "h", "d")


@dataclass(frozen=True)
class _Name:
    normalized: str  # lower case, without `_`, `-` and `.`
    components: tuple[str, ...]  # lower case
    is_header: bool
    is_credential: bool


def _classify(name: str, is_option: bool) -> _Name:
    """Apply the named-credential rule to a complete name (ADR-0030 §2)."""
    lower = name.lower()
    normalized = lower.replace("_", "").replace("-", "").replace(".", "")
    components = _components(name)
    is_header = normalized in _HEADER_NAMES
    matches = (any(word in normalized for word in _CREDENTIAL_WORDS)
               or "pass" in components)
    final = components[-1] if components else ""
    # A name that ends in a `file` component holds a path, not the credential (#273
    # item 7). `--no-*` and `-stdin` are option spellings that take no credential value.
    excluded = final == "file" or (
        is_option and (final == "stdin" or (components and components[0] == "no")))
    return _Name(normalized, components, is_header,
                 is_header or (matches and not excluded))


def _components(name: str) -> tuple[str, ...]:
    """The components of a name: separated by `_`, `-` or `.`, or starting at a lower-case
    to upper-case boundary (``passwordFile``)."""
    parts = []
    start = 0
    for index, char in enumerate(name):
        if char in "_-.":
            parts.append(name[start:index])
            start = index + 1
        elif index > start and char.isupper() and name[index - 1].islower():
            parts.append(name[start:index])
            start = index
    parts.append(name[start:])
    return tuple(part.lower() for part in parts if part)


def _env_name_is_credential(name: str) -> bool:
    return bool(name) and _classify(name, False).is_credential


def _is_payload(value: str, name: _Name) -> bool:
    """Named credentials do not match an empty value, digits only, or a duration. Header
    names get no such exception."""
    if value == "":
        return False
    if name.is_header:
        return True
    if value.isascii() and value.isdigit():
        return False
    for unit in _DURATION_UNITS:
        number = value[:-len(unit)]
        if value.endswith(unit) and number and number.isascii() and number.isdigit():
            return False
    return True


class _Quotes:
    """Finds closing quotes in one line. Searches move forward through the line, and an
    answer is kept and reused, so all searches together read the line once."""

    def __init__(self, line: str, base: int = 0, text: _SingleQuoted | None = None) -> None:
        self._line = line
        self._known: dict[str, tuple[int, int]] = {}  # quote -> (asked from, answer)
        self._single: _SingleQuoted | None = None  # by the line alone; built when asked
        self._base = base  # where the line starts in the text
        self._text = text  # by the whole text, when it has more than one line

    def closing(self, quote: str, start: int) -> int:
        """The first ``quote`` at or after ``start`` that no backslash escapes, or -1."""
        asked, answer = self._known.get(quote, (-1, -2))
        if 0 <= asked <= start and (answer == -1 or start <= answer):
            return answer
        line = self._line
        at = line.find(quote, start)
        while at >= 0:
            slashes = at
            while slashes > 0 and line[slashes - 1] == "\\":
                slashes -= 1
            if (at - slashes) % 2 == 0:
                break
            at = line.find(quote, at + 1)
        self._known[quote] = (start, at)
        return at

    def single_quoted(self, position: int) -> bool:
        """Whether bash reads ``position`` of the line inside single quotes, where it
        expands nothing: by the quoting of the line alone, or by that of the whole text
        (a quoted argument can run over several lines)."""
        if self._single is None:
            self._single = _SingleQuoted(self._line)
        if self._single.holds(position):
            return True
        return self._text is not None and self._text.holds(self._base + position)


_WORD_BREAKS = frozenset(" \t\n;|&()<>")  # after one of these a `#` starts a comment


class _SingleQuoted:
    """The parts of a text that bash reads inside single quotes. The text is read once,
    as bash quotes, without expansions: outside quotes a backslash takes the next
    character and `#` at the start of a word starts a comment that runs to the end of
    its line; single quotes run to the next one, and in `$'…'` to the next one that no
    backslash escapes; double quotes run to their unescaped end and hold single quotes
    as text, except inside a command substitution `$(…)`, which is read as outside
    quotes up to its closing parenthesis. A quote that nothing closes (an apostrophe in
    a sentence) quotes nothing. Backquotes and here-documents are not read."""

    __slots__ = ("_regions",)

    def __init__(self, text: str) -> None:
        regions: list[tuple[int, int]] = []
        if "'" in text:
            size = len(text)
            open_: list[str] = []  # the double quotes and parentheses that are open
            at = 0
            word_start = True
            while at < size:
                char = text[at]
                if char == "\\":
                    at += 2
                    word_start = False
                elif open_ and open_[-1] == '"':
                    if char == '"':
                        open_.pop()
                    elif char == "$" and text.startswith("(", at + 1):
                        open_.append("(")
                        at += 1
                        word_start = True
                    at += 1
                elif char == "'":
                    close = text.find("'", at + 1)
                    if at > 0 and text[at - 1] == "$":
                        while close >= 0 and _escaped(text, close):
                            close = text.find("'", close + 1)
                    if close < 0:
                        break
                    regions.append((at, close))
                    at = close + 1
                    word_start = False
                elif char == "#" and word_start:
                    at = text.find("\n", at)
                    if at < 0:
                        break
                else:
                    if char == '"' or char == "(":
                        open_.append(char)
                    elif char == ")" and open_:
                        open_.pop()
                    word_start = char in _WORD_BREAKS
                    at += 1
        self._regions = regions

    def holds(self, position: int) -> bool:
        regions = self._regions
        low, high = 0, len(regions)
        while low < high:  # the last region that opens before ``position``
            middle = (low + high) // 2
            if regions[middle][0] < position:
                low = middle + 1
            else:
                high = middle
        return low > 0 and position < regions[low - 1][1]


def _escaped(text: str, at: int) -> bool:
    """Whether an odd number of backslashes stands before ``text[at]``."""
    slashes = at
    while slashes > 0 and text[slashes - 1] == "\\":
        slashes -= 1
    return (at - slashes) % 2 == 1


def _help_row(line: str) -> tuple[int, int]:
    """If the line is an option-signature row of a help text, such as
    ``  -p, --password string   Password``, return where its long option starts and where
    its type word ends; otherwise ``(-1, -1)``. The short alias is optional (#273 item 3);
    the type word is one of a closed set, so the exception can only spare that one word."""
    size = len(line)
    at = 0
    while at < size and line[at] in _BLANK:
        at += 1
    if line.startswith("-", at) and not line.startswith("--", at):
        if not line.startswith(",", at + 2):
            return -1, -1
        at += 3
        if not line.startswith(" ", at):
            return -1, -1
        while at < size and line[at] == " ":
            at += 1
    if not line.startswith("--", at):
        return -1, -1
    option = at
    at += 2
    name_start = at
    while at < size and line[at] in _NAME_CHARS:
        at += 1
    if at == name_start or not line.startswith(" ", at):
        return -1, -1
    while at < size and line[at] == " ":
        at += 1
    for word in _HELP_TYPES:
        if line.startswith(word, at):
            end = at + len(word)
            if (line.startswith("  ", end) or line.startswith("\t", end)
                    or line[end:].strip(_BLANK) == ""):
                return option, end
    return -1, -1


def _match_named(line: str, mode: _Mode, urls: list[_Url], found: _Found, base: int = 0,
                 quoted: _SingleQuoted | None = None) -> list[tuple[int, int]]:
    """Mask the values of named credentials and of the four header names. Returns the
    values of ``--file`` and ``--…-file`` options, which the path matcher reads as file
    operands. ``base`` and ``quoted`` place the line in its text, for single quotes that
    run over lines."""
    file_values: list[tuple[int, int]] = []
    file_word = [0, 0]  # where the last file option's value ends; options read inside it
    size = len(line)
    help_option, help_end = _help_row(line) if mode.help_rows else (-1, -1)
    quotes = _Quotes(line, base, quoted)
    url_index = 0
    at = 0
    while at < size:
        if line[at] not in _NAME_CHARS:
            at += 1
            continue
        end = at + 1
        while end < size and line[end] in _NAME_CHARS:
            end += 1
        while url_index < len(urls) and urls[url_index].guarded <= at:
            url_index += 1
        in_authority = url_index < len(urls) and urls[url_index].authority <= at
        if at == help_option:
            at = help_end
        else:
            at = _named_at(line, at, end, mode, in_authority, quotes, found, file_values,
                           file_word)
    return file_values


# How many file options are read inside the value of another one (`--file=--key-file=x`).
# Each is read to the end of its word, so without a limit a word of n such options takes
# n * n steps (ADR-0030 §2 asks for linear time).
_NESTED_FILE_OPTIONS = 4


def _named_at(line: str, start: int, end: int, mode: _Mode, in_authority: bool,
              quotes: _Quotes, found: _Found, file_values: list[tuple[int, int]],
              file_word: list[int]) -> int:
    """Handle the run of name characters ``line[start:end]``; return where to go on.
    ``in_authority`` says that the run is the user name or host of a URL, where a colon
    introduces the password or the port and not a value. ``file_word`` is kept between
    the calls for one line: where the value of the last file option ends, and how many
    file options have been read inside it."""
    size = len(line)
    name_start = start
    while name_start < end and line[name_start] not in _NAME_START:
        name_start += 1
    if name_start == end:
        return end
    lead = line[start:name_start]
    is_option = lead != "" and lead.strip("-") == ""

    # What follows the name: a closing key quote, then `=`, `:` or, for an option, the
    # next word.
    at = end
    key_quoted = False
    if start > 0 and line[start - 1] in _QUOTES:
        quote = line[start - 1]
        if line.startswith(quote, at):
            key_quoted = True
            at += 1
        elif line.startswith("\\" + quote, at) and start >= 2 and line[start - 2] == "\\":
            key_quoted = True  # a key inside an escaped JSON text: \"key\"
            at += 2
    after_name = at
    while at < size and line[at] in _BLANK:
        at += 1
    form = ""
    value = at
    if line.startswith("=", at):
        form = "assign"
        value = at + 1
    elif at + 1 < size and line[at] in ":+?" and line[at + 1] == "=":
        form = "assign"
        value = at + 2
    elif line.startswith(":", at):
        if not in_authority and not line.startswith("//", at + 1):  # no URL scheme either
            form = "colon"
            value = at + 1
    elif is_option:
        if key_quoted and line.startswith(",", at):  # a JSON argument list
            at += 1
            while at < size and line[at] in _BLANK:
                at += 1
        if at > after_name:
            form = "separate"
            value = at
    if not form:
        return end
    if form == "assign":
        while line.startswith("=", value):  # `==`
            value += 1
        if line.startswith(">", value):  # `=>`
            value += 1
    if form != "separate":
        while value < size and line[value] in _BLANK:
            value += 1

    # A name that directly follows an opening quote stands inside a quoted argument, as
    # in `-e "KEY=value"` or `-H 'Authorization: value'`. Its unquoted value cannot run
    # past the quote that closes the argument.
    limit = size
    if not key_quoted and start > 0 and line[start - 1] in _QUOTES:
        close = quotes.closing(line[start - 1], value)
        if close >= 0:
            limit = close
    # In text that bash reads, a value inside single quotes is a literal: `$NAME` there
    # is text and no reference (ADR-0030 §2).
    literal = mode.shell_text and quotes.single_quoted(value)

    name = _classify(line[name_start:end], is_option)
    if not name.is_credential:
        if is_option and name.components and name.components[-1] == "file" and form != "colon":
            if value >= file_word[0]:
                file_word[1] = 0
            elif file_word[1] == _NESTED_FILE_OPTIONS:
                return end  # the outer values were judged; this one is part of their word
            else:
                file_word[1] += 1
            word = _value(line, value, limit, mode, False, form, quotes)
            if word.pieces:
                file_values.append(word.pieces[0])
            file_word[0] = max(file_word[0], word.end)
        return end

    if name.is_header and form == "colon" and not _opens_quote(line, value, limit):
        # A header value runs to the end of the line, or to the quote that closes the
        # argument it stands in (#273 items 1 and 2).
        stop = limit
        while stop > value and line[stop - 1] in _SPACE:
            stop -= 1
        if stop > value and line[stop - 1] == "]" and start > 0 and line[start - 1] == "[":
            stop -= 1  # curl's bracketed HTTP/2 trace: keep the wrapper
        word = _Value(((value, stop),), line[value:stop], limit, ())
    else:
        word = _value(line, value, limit, mode, key_quoted, form, quotes, literal)
    if word.pieces and _is_payload(word.payload, name) \
            and not _is_marker_only(word.payload, mode):
        for piece in word.pieces:
            found.mask(*piece)
        found.payloads.add(word.payload)
        found.payloads.update(word.more)
        if name.is_header:
            found.payloads.update(_header_payloads(name.normalized, word.payload))
    return max(end, word.end)


def _opens_quote(line: str, at: int, limit: int) -> bool:
    return at < limit and (line[at] in _QUOTES
                           or (line[at] == "\\" and line[at + 1:at + 2] in ('"', "'")))


@dataclass(frozen=True)
class _Value:
    pieces: tuple[tuple[int, int], ...]  # the spans to mask
    payload: str  # the value without its quotes
    end: int  # where scanning goes on
    more: tuple[str, ...]  # further payloads to seed (the strings of a list)


def _value(line: str, at: int, limit: int, mode: _Mode, json_key: bool, form: str,
           quotes: _Quotes, literal: bool = False) -> _Value:
    """Read the value that starts at ``at`` (ADR-0030 §2, named values): the contents of
    quoted parts, and unquoted text up to whitespace or a structural delimiter. Unquoted
    text also ends at ``limit``, the quote that closes the argument the value stands in.
    A quoted part is read to its own closing quote, wherever that is. ``literal`` says
    that the value stands inside single quotes, where ``$NAME`` is text and no reference."""
    size = len(line)
    if at >= limit:
        return _Value((), "", at, ())
    if form == "separate":
        # Never the payload of an option: a word that starts with `-` after removing its
        # quote, and in shell text a redirection.
        first = at + 1 if line[at] in _QUOTES else at
        if line.startswith("\\", at) and line[at + 1:at + 2] in ('"', "'"):
            first = at + 2
        if line.startswith("-", first):
            return _Value((), "", at, ())
        if mode.shell_text and _is_redirection(line, at, limit):
            return _Value((), "", at, ())
    if mode.shell_text and not literal:  # in `'NAME=$X'` the value is the text `$X`
        reference_end = _reference_end(line, at, limit)
        if reference_end >= 0:
            return _Value((), "", reference_end, ())  # `$NAME` is not the secret itself
    if line[at] in "[{" and not line.startswith(MARKER, at):
        return _bracketed(line, at, limit, quotes)

    pieces: list[tuple[int, int]] = []
    parts: list[str] = []
    after_quote = False
    while at < limit:
        char = line[at]
        if char in _QUOTES or (char == "\\" and line[at + 1:at + 2] in ('"', "'")):
            if char == "\\":  # an escaped quote opens; the same escaped quote closes
                start = at + 2
                close = line.find(line[at:at + 2], start)
                width = 2
            else:
                start = at + 1
                close = quotes.closing(char, start)
                width = 1
            if close < 0:  # no closing quote: the rest of the line may all be the value
                pieces.append((start, size))
                parts.append(line[start:])
                at = size
                break
            pieces.append((start, close))
            parts.append(line[start:close])
            at = close + width
            if at > limit:
                limit = size  # the quoted part ran past the enclosing argument
            after_quote = True
            continue
        if char in _SPACE or char in _VALUE_STOPS:
            break
        if char == "," and (json_key or after_quote):
            break
        if mode.shell_text and char in "<>":
            break
        start = at
        while at < limit:
            char = line[at]
            if char in _SPACE or char in _VALUE_STOPS or char in _QUOTES:
                break
            if char == "," and json_key:
                break
            if mode.shell_text and char in "<>":
                break
            if char == "$" and line.startswith("{", at + 1):
                close = line.find("}", at + 2, limit)
                at = limit if close < 0 else close + 1
            elif char == "[" and line.startswith(MARKER, at):
                at += len(MARKER)
            elif char == "\\" and at + 1 < limit:
                at += 2
            else:
                at += 1
        pieces.append((start, at))
        parts.append(line[start:at])
        after_quote = False
    return _Value(tuple(piece for piece in pieces if piece[1] > piece[0]),
                  "".join(parts), at, ())


def _bracketed(line: str, at: int, limit: int, quotes: _Quotes) -> _Value:
    """A value that opens with `[` or `{` is a list or an object written on one line. Its
    contents are one payload, through the matching bracket or, when none closes it, through
    the end of the line. The strings of a list are payloads too, and so is, at any depth,
    the string that follows a quoted key with a credential name, or each string of the
    list that follows such a key: the contents are masked as one, and these are what a
    later copy would show."""
    is_list = line[at] == "["
    depth = 0
    strings = []
    position = at
    close = -1
    key: _Name | None = None  # the credential-named key whose value comes next
    key_list = -1  # the depth of the list that is the value of such a key
    while position < limit:
        char = line[position]
        if char in _QUOTES:
            end = quotes.closing(char, position + 1)
            if end < 0 or end >= limit:
                break
            text = line[position + 1:end]
            position = end + 1
            after = position
            while after < limit and line[after] in _BLANK:
                after += 1
            if line.startswith(":", after):  # a key
                name = _classify(text, False)
                key = name if name.is_credential else None
                position = after + 1
            else:
                if key is not None:
                    if _is_payload(text, key):
                        strings.append(text)
                        if key.is_header:
                            strings.extend(_header_payloads(key.normalized, text))
                    if depth != key_list:
                        key = None
                elif is_list and depth == 1:
                    strings.append(text)
            continue
        if char in "[{":
            depth += 1
            if char == "[" and key is not None and key_list < 0:
                key_list = depth
            else:
                key = None
                key_list = -1
        elif char in "]}":
            if depth == key_list:
                key = None
                key_list = -1
            depth -= 1
            if depth == 0:
                close = position
                break
        elif char == "," and depth != key_list:
            key = None
        position += 1
    end = limit if close < 0 else close
    payload = line[at + 1:end]
    if payload.strip(_BLANK) == "":
        return _Value((), "", end, ())
    return _Value(((at + 1, end),), payload, end, tuple(strings))


def _reference_end(line: str, at: int, limit: int) -> int:
    """If the value at ``at`` is exactly one parameter expansion, ``$NAME`` or ``${NAME}``,
    bare or in double quotes, return where it ends; otherwise -1 (#273 item 4)."""
    position = at
    quoted = line.startswith('"', position)
    if quoted:
        position += 1
    if not line.startswith("$", position):
        return -1
    position += 1
    braced = line.startswith("{", position)
    if braced:
        position += 1
    name_start = position
    while position < limit and (line[position] in _NAME_START
                                or (position > name_start and line[position] in _DIGITS)):
        position += 1
    if position == name_start:
        return -1
    if braced:
        if not line.startswith("}", position):
            return -1
        position += 1
    if quoted:
        if not line.startswith('"', position) or position >= limit:
            return -1
        position += 1
    if position < limit and line[position] not in _SPACE \
            and line[position] not in _VALUE_STOPS and line[position] not in "<>":
        return -1
    return position


def _is_redirection(line: str, at: int, limit: int) -> bool:
    """The word at ``at`` starts with a redirection operator: `<` or `>`, also after a
    file-descriptor number, or `&>`."""
    while at < limit and line[at] in _DIGITS:
        at += 1
    return at < limit and (line[at] in "<>" or line.startswith("&>", at))


def _header_payloads(normalized_name: str, value: str) -> list[str]:
    """Besides the whole header value: the auth argument after the scheme, and cookie
    values after `=` (ADR-0030 §2, headers). In a ``Set-Cookie`` only the first pair is a
    cookie; the rest are attributes such as ``Path=/``."""
    value = value.strip(_BLANK)
    payloads = []
    if normalized_name in ("authorization", "proxyauthorization"):
        # The scheme ends at the first blank, a space or a tab; the argument is what
        # follows the blanks. One pass over the value.
        scheme_end = 0
        while scheme_end < len(value) and value[scheme_end] not in _BLANK:
            scheme_end += 1
        argument = value[scheme_end:].strip(_BLANK)
        if argument:
            payloads.append(argument)
    else:
        pairs = value.split(";")
        if normalized_name == "setcookie":
            pairs = pairs[:1]
        for pair in pairs:
            key, equals, cookie = pair.partition("=")
            cookie = cookie.strip(_BLANK)
            if len(cookie) >= 2 and cookie[0] == cookie[-1] == '"':
                cookie = cookie[1:-1]
            if equals and cookie:
                payloads.append(cookie)
    return payloads


# --- paths ---

# Where a path word starts and ends: whitespace, quotes, brackets, and the punctuation
# that separates a path from what surrounds it (`file:line:`, `KEY=path`, lists).
_PATH_BREAKS = frozenset(" \t\r\x0b\x0c\"'`()[]{}<>|&;,:=")
_READERS = ("cat", "head", "tail", "less", "more")
# Where an unquoted shell word ends, besides whitespace.
_OPERAND_STOPS = frozenset("|;&)<>")
# Inside double quotes a backslash escapes only these; before anything else it stays.
_ESCAPED_IN_DOUBLE = ('"', "\\", "$", "`")
_LOGIN_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")


def _match_paths(line: str, mode: _Mode, places: _Places, urls: list[_Url],
                 file_values: list[tuple[int, int]], found: _Found) -> None:
    if "/" in line or "~" in line:
        _match_written_paths(line, mode, places, urls, found)
    if any(reader in line for reader in _READERS):
        _match_reader_operands(line, mode, places, found)
    for start, end in file_values:
        _match_bare_operand(line, start, end, mode, places, found)


def _match_written_paths(line: str, mode: _Mode, places: _Places, urls: list[_Url],
                         found: _Found) -> None:
    """Paths written with a slash or `~`, wherever they stand."""
    size = len(line)
    unclosed = set()  # quote characters with no further occurrence on the line
    url_index = 0
    at = 0
    while at < size:
        if line[at] in _PATH_BREAKS:
            at += 1
            continue
        start = at
        end = -1
        if start > 0 and line[start - 1] in "\"'`" and line[start - 1] not in unclosed \
                and _opens_path(line, start):
            # A quoted path runs to its closing quote and may hold spaces.
            end = line.find(line[start - 1], start)
            if end < 0:
                unclosed.add(line[start - 1])
        if end >= 0:
            at = end + 1
        else:
            end = start
            while end < size and line[end] not in _PATH_BREAKS:
                end += 1
            at = end
        word = line[start:end]
        while url_index < len(urls) and urls[url_index].path_end <= start:
            url_index += 1
        if url_index < len(urls) and urls[url_index].start <= start \
                and not urls[url_index].is_local:
            continue  # the host and path of a URL are not local paths
        if mode.stand_in and word.startswith(mode.stand_in):
            continue  # what follows a marker is the kept part of a masked path
        if word.startswith("/"):
            _judge(word, start, word, True, mode, places, found)
        elif word == "~" or word.startswith("~/"):
            _judge(word, start, places.home + word[1:], True, mode, places, found)
        elif word.startswith("~") and word[1] in _LOGIN_START:
            # `~name` is another account's home, which this filter cannot resolve.
            found.mask(start, end)
        elif "/" in word:
            _judge(word, start, places.cwd + "/" + word, False, mode, places, found)


def _opens_path(line: str, at: int) -> bool:
    return (line.startswith(("/", "~/", "./", "../"), at)
            or (line.startswith("~", at) and line[at + 1:at + 2] == line[at - 1]))


def _judge(word: str, start: int, full: str, home_form: bool, mode: _Mode,
           places: _Places, found: _Found) -> None:
    """Mask the path ``word`` if it is sensitive or, in captured output, under the session
    home. ``full`` is the absolute path it stands for; ``home_form`` says that it was
    written absolute or with `~`."""
    parts = _segments(full)
    resolved = _join(parts)
    final = parts[-1] if parts else ""
    if any(_under(resolved, prefix) for prefix in places.prefixes) \
            or any(_glob(pattern, final) for pattern in places.names):
        found.mask(start, start + len(word))
        return
    # The home rule reads the written forms `~`, `~/…` and absolute paths. A relative
    # path shows no part of the home directory's own path.
    if mode.home_rule and home_form and _under(resolved, places.home):
        found.mask(start, start + _home_mask_length(word, resolved, places))


def _home_mask_length(word: str, resolved: str, places: _Places) -> int:
    """How much of a home path to mask. When the cwd is strictly below the home and the
    path is at or below the cwd, only the cwd prefix is masked and the location after it
    is kept (#273 item 6): the cwd is sent as its own item, so masking it hides nothing.
    Every other home path is masked whole."""
    if places.cwd_below_home and _under(resolved, places.cwd):
        below_home = places.cwd if places.home == "/" else places.cwd[len(places.home):]
        for spelled in (places.cwd, "~" + below_home):
            if word.startswith(spelled + "/") \
                    and ".." not in word[len(spelled) + 1:].split("/"):
                return len(spelled)
    return len(word)


def _match_reader_operands(line: str, mode: _Mode, places: _Places, found: _Found) -> None:
    """A bare file name is checked only as a clear file operand. One such position is a
    word after the command word ``cat``, ``head``, ``tail``, ``less`` or ``more`` that
    does not start with `-`.

    The line is read as whitespace-separated words, and a word is divided where bash ends
    a command inside it (``_command_parts``): in ``cat .env|wc`` the operand is ``.env``,
    and in ``echo ok;cat x.pem`` and ``$(cat x.pem)`` the command word is ``cat``. A part
    that holds a quote or a backslash is also read as bash reads it, so that
    ``"private key.pem"`` is one operand (``_match_quoted_operand``), and a `|`, `;`, `&`
    or `)` inside it does not end the operands. The words inside such an operand are
    still checked one by one: quoting only ever adds a match here."""
    reading = False
    search = 0
    operand_end = 0  # the end of the last operand that was read with its quotes
    quoted_end = 0  # up to here the words are inside an operand whose quotes are closed
    for word in line.split():
        start = line.find(word, search)
        search = start + len(word)
        for part, part_end, ends_command in _command_parts(line, start, search, quoted_end):
            if part_end > part:
                text = line[part:part_end]
                if not reading:
                    reading = text.rsplit("/", 1)[-1] in _READERS
                else:
                    if part >= operand_end and ('"' in text or "'" in text or "\\" in text):
                        operand_end, quoted_end = _match_quoted_operand(
                            line, part, mode, places, found)
                    _match_bare_operand(line, part, part_end, mode, places, found)
            if ends_command:
                reading = False


# Where bash ends a command inside a word, so that the next part is a command word: the
# control operators, the parentheses of a subshell or a command substitution, and a
# backquote.
_COMMAND_ENDS = frozenset("|;&()`")


def _command_parts(line: str, start: int, end: int, quoted_end: int):
    """Divide the word ``line[start:end]`` at the unquoted characters that end a command.
    Yields ``(part start, part end, a command ends after it)``; a part can be empty.
    Nothing before ``quoted_end`` is divided: that text is inside a quoted operand. An
    `&` of a redirection (``2>&1``, ``&>file``) ends no command. A quote that does not
    close inside the word opens an operand of several words, and the rest of the word is
    one part. One pass over the word."""
    part = start
    at = max(start, min(quoted_end, end))
    while at < end:
        char = line[at]
        if char == "\\":
            at += 2
        elif char in _QUOTES:
            close = at + 1
            while close < end and line[close] != char:
                close += 2 if char == '"' and line[close] == "\\" else 1
            if close >= end:
                break
            at = close + 1
        elif char in _COMMAND_ENDS and not (
                char == "&" and (line[at - 1:at] in ("<", ">") and at > part
                                 or line.startswith(">", at + 1))):
            yield part, at, True
            at += 1
            part = at
        else:
            at += 1
    yield part, end, False


def _match_quoted_operand(line: str, start: int, mode: _Mode, places: _Places,
                          found: _Found) -> tuple[int, int]:
    """Check the shell word that starts at ``start`` as one file operand. The word is read
    as bash reads it, without expansions: single quotes hold their text as it is, double
    quotes hold it with `\\` before `"`, `\\`, `$` or a backtick removed, and outside
    quotes a backslash keeps the next character, also a space. The word ends at unquoted
    whitespace or at one of `|;&)<>`.

    The ADR does not say what a quote that nothing closes on the line means. Here the
    operand then runs through the text of the line, as an unclosed quoted value does, so
    the match is the wider one. Nothing else changes for the rest of that line: the
    caller checks each of its words on its own and ends the operands where it did before.

    Returns where the next such word may start, and up to where the caller's words are
    inside this one. One pass over the word; the next call starts at or after the first
    position, so all calls for a line read it once."""
    size = len(line)
    while start < size and line[start] in "<>":
        start += 1
    parts: list[str] = []  # the word without its quotes and escapes
    at = piece = start
    closed = -1  # where the quote that opens the word closes
    open_quote = -1  # the quote that nothing closes
    while at < size:
        char = line[at]
        if char.isspace() or char in _OPERAND_STOPS:
            break
        if char == "\\":
            parts.append(line[piece:at])
            piece = at + 1  # the escaped character is kept
            at = min(at + 2, size)
        elif char in _QUOTES:
            parts.append(line[piece:at])
            opened = at
            piece = at = at + 1
            while at < size and line[at] != char:
                if char == '"' and line[at] == "\\" \
                        and line[at + 1:at + 2] in _ESCAPED_IN_DOUBLE:
                    parts.append(line[piece:at])
                    piece = at + 1
                    at += 1
                at += 1
            if at >= size:
                open_quote = opened
                break
            parts.append(line[piece:at])
            if opened == start:
                closed = at
            at += 1
            piece = at
        else:
            at += 1
    end = at
    if open_quote >= 0:
        end = max(piece, len(line.rstrip()))
    parts.append(line[piece:end])
    if _is_sensitive_name("".join(parts), mode, places):
        if open_quote == start:
            found.mask(start + 1, end)
        elif open_quote == end - 1:
            found.mask(start, open_quote)  # the last word of a text quoted from earlier on
        elif open_quote < 0 and closed == end - 1:
            found.mask(start + 1, closed)  # the word is one quoted text: keep its quotes
        else:
            found.mask(start, end)
    return (size, start) if open_quote >= 0 else (at, at)


def _match_bare_operand(line: str, start: int, end: int, mode: _Mode, places: _Places,
                        found: _Found) -> None:
    """Check a file operand written without a slash against the sensitive names, and
    against the sensitive prefixes as a file in the cwd."""
    while start < end and line[start] in "<>":
        start += 1
    if end - start >= 2 and line[start] in _QUOTES and line[end - 1] == line[start]:
        start += 1
        end -= 1
    if _is_sensitive_name(line[start:end], mode, places):
        # The first or last word of a quoted operand: the quote itself stays.
        if line[start] in _QUOTES:
            start += 1
        if end > start and line[end - 1] in _QUOTES:
            end -= 1
        found.mask(start, end)


def _is_sensitive_name(word: str, mode: _Mode, places: _Places) -> bool:
    """``word``, a file operand without its quotes, matches a sensitive name, or is a
    file in the cwd under a sensitive prefix."""
    if not word or word.startswith(("-", "~")) or "/" in word:
        return False  # options are no operands; written paths are matched where they stand
    if mode.stand_in and mode.stand_in in word:
        return False
    parts = _segments(places.cwd + "/" + word)
    return (any(_under(_join(parts), prefix) for prefix in places.prefixes)
            or any(_glob(pattern, word) for pattern in places.names))


def _segments(path: str) -> list[str]:
    """The components of an absolute path with `.`, `..` and empty ones collapsed. Purely
    lexical: no disk read and no shell expansion."""
    parts: list[str] = []
    for part in path.split("/"):
        if part == "..":
            if parts:
                parts.pop()
        elif part and part != ".":
            parts.append(part)
    return parts


def _join(parts: list[str]) -> str:
    return "/" + "/".join(parts)


def _under(path: str, prefix: str) -> bool:
    """``path`` is ``prefix`` or below it, by whole components."""
    return path == prefix or prefix == "/" or path.startswith(prefix + "/")


def _glob(pattern: str, name: str) -> bool:
    """Shell-style match with `*` and `?` only, case-sensitive, without backtracking
    beyond the last `*`."""
    at = 0
    in_pattern = 0
    star = -1
    star_at = 0
    while at < len(name):
        if in_pattern < len(pattern) and pattern[in_pattern] == "*":
            star = in_pattern
            star_at = at
            in_pattern += 1
        elif in_pattern < len(pattern) and pattern[in_pattern] in ("?", name[at]):
            in_pattern += 1
            at += 1
        elif star >= 0:
            in_pattern = star + 1
            star_at += 1
            at = star_at
        else:
            return False
    return pattern[in_pattern:].strip("*") == ""


# --- literal copies ---------------------------------------------------------------------

_NO_CHILD = 0x7FFFFFFF
_KEY = 0x110000  # one more than the largest code point


class _Automaton:
    """Aho-Corasick over the searchable payloads: one pass over a text finds every copy of
    every payload (ADR-0030 §2, literal copies).

    A node's first child, when it was created right after the node, is the next node:
    ``_first[node]`` holds its character. So a long payload is a run of nodes that costs
    one array slot each. Any other child is in the ``_other`` dictionary, at most one
    entry for each payload."""

    __slots__ = ("_first", "_other", "_fail", "_longest", "_starts")

    def __init__(self, payloads) -> None:
        first = array("l", [_NO_CHILD])
        own = array("l", [0])  # the length of the payload that ends at a node
        other: dict[int, int] = {}
        for payload in payloads:
            node = 0
            index = 0
            size = len(payload)
            while index < size:
                code = ord(payload[index])
                if first[node] == code:
                    node += 1
                else:
                    child = other.get(node * _KEY + code)
                    if child is None:
                        break
                    node = child
                index += 1
            if index < size:
                new = len(first)
                code = ord(payload[index])
                if first[node] == _NO_CHILD and new == node + 1:
                    first[node] = code
                else:
                    other[node * _KEY + code] = new
                first.extend(array("l", [ord(char) for char in payload[index + 1:]]))
                first.append(_NO_CHILD)
                own.extend(array("l", bytes(own.itemsize * (size - index))))
                node = len(first) - 1
            own[node] = size

        nodes = len(first)
        fail = array("l", bytes(first.itemsize * nodes))
        branches: dict[int, list[tuple[int, int]]] = {}
        for key, child in other.items():
            branches.setdefault(key // _KEY, []).append((key % _KEY, child))

        def children(node: int):
            if first[node] != _NO_CHILD:
                yield first[node], node + 1
            yield from branches.get(node, ())

        queue = deque(child for _, child in children(0))
        while queue:
            node = queue.popleft()
            for code, child in children(node):
                state = fail[node]
                while True:
                    if first[state] == code:
                        target = state + 1
                        break
                    target = other.get(state * _KEY + code, -1)
                    if target >= 0:
                        break
                    if state == 0:
                        target = 0
                        break
                    state = fail[state]
                fail[child] = target
                if not own[child]:
                    own[child] = own[target]
                queue.append(child)
        self._first = first
        self._other = other
        self._fail = fail
        self._longest = own
        self._starts = frozenset(chr(code) for code, _ in children(0))

    def spans(self, text: str) -> list[tuple[int, int]]:
        """The spans of ``text`` that copies of the payloads cover."""
        starts = self._starts
        if not starts:
            return []
        first, fail, longest = self._first, self._fail, self._longest
        other = self._other.get
        found: list[tuple[int, int]] = []
        node = 0
        for index, char in enumerate(text):
            if node == 0 and char not in starts:
                continue
            code = ord(char)
            while True:
                if first[node] == code:
                    node += 1
                    break
                target = other(node * _KEY + code, -1)
                if target >= 0:
                    node = target
                    break
                if node == 0:
                    break
                node = fail[node]
            length = longest[node]
            if length:
                if found and found[-1][1] >= index + 1 - length >= found[-1][0]:
                    found[-1] = (found[-1][0], index + 1)
                else:
                    found.append((index + 1 - length, index + 1))
        return found
