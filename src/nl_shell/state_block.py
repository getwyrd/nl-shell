"""The state block of one model request (#11): what the command model learns about the
session, each item with its taint label (ADR-0016), after the secret filter (ADR-0030).

``build`` returns the items of one request and ``render`` the text that goes into the
prompt's ``{state}`` slot. ``for_prompt`` is the last step before the prompt: it keeps the
items whose label may go into a model request and returns them with their rendered text.
All three are pure functions over the values they are given, so a test or the
prompt-regression run (#264, ``tests/prompt_cases.py``) gets the same block as the REPL.
The REPL (``nl_shell.repl``) only collects the values and calls them.

The items, in order, and their labels:

    item                            label
    Working directory: <cwd>        trusted if every path component matches
                                    [A-Za-z0-9._@+-]+, else untrusted
    Last command: <text>            trusted if the user typed it; untrusted if the model
                                    proposed it, also after an edit
    Last command exit status: <n>   trusted (it comes from the control channel)
    Last command output:\\n<text>    untrusted, always
    Environment: LANG=<value>       trusted; only a value the host inventory holds
    Environment: TERM=<value>       trusted; only a value the host inventory holds
    Earlier request: <request>      local-reference (ADR-0016 point 4); one item for each
    Command that ran: <command>     retrieved history example, both lines in one item

What keeps text out:

- Every text passes ``secret_filter.check`` before it becomes an item: the cwd as kind
  ``other``, the command as ``command``, the output and each environment value as
  ``derived``. Only ``CLEAN`` passes. Without a usable context (an absolute cwd and home,
  and the target's sensitive locations) nothing can be checked, so nothing passes.
- Captured output is scrubbed first (``keep_output``, which calls ``secret_filter.scrub``),
  then cut to ``OUTPUT_CAP_BYTES``. A filter failure keeps no part of it.
- The last command and its output are checked with two working directories: the one the
  command was submitted in and the one of the request. After ``cat .ssh/config; cd /tmp``
  the request is made in ``/tmp``, and only the first says that the file is private. A
  directory the command only passed through (``cd ~; cat .ssh/config; cd /tmp``, typed
  in ``/tmp``) is not known here, so a relative path below it is not resolved.
- Output the gate labelled ``secret`` (ADR-0025) is not scrubbed, not searched for seeds
  and not kept. Any label other than None counts as ``secret``.
- Background output (spec ``pty-protocol/v1`` §6.6) is never read here.
- ``LANG`` and ``TERM`` are the only environment entries (ADR-0030 §1). One that is not in
  the inventory, or not clean, is left out with its name and without a placeholder.
- A history example (#79) is a pair of texts that ``nl_shell.history`` took from the
  session log; this module reads no file. Its request, its command and the item's whole
  text each pass ``check`` as kind ``command``, with the context and the seed set of the
  current request. One that is not clean, or not of the fixed shape, is left out without a
  placeholder. At most ``HISTORY_EXAMPLES`` items are made, of at most
  ``HISTORY_BUDGET_BYTES`` together; they come last, so they are the first thing a size
  rule for the whole block would drop. No such rule exists today.

A withheld cwd, command or output leaves a fixed placeholder, labelled trusted: the text
is nl-shell's own. The placeholders and the exit-status line are the only item texts that
do not pass ``check``: they are constants, and the status is an integer.

``kind`` names an item for the session log (spec ``session-log/v2`` §2.6), and
``Output.filter_failed`` says that the filter did not clear an output: the log then keeps
no text of the turn the command ran in.

The last part of the file reads the facts the REPL cannot get from the session object:
the working directory of the session's bash (``/proc/<pid>/cwd``), the host's locale and
terminfo names, and the target's sensitive locations. None of them runs the user's shell.
"""

from __future__ import annotations

import json
import os
import select
import subprocess
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import NamedTuple

from nl_shell import secret_filter, targets
from nl_shell.gate import sensitive
from nl_shell.reader import StateItem

__all__ = [
    "BACKGROUND_WITHHELD",
    "CLEAN_LABELS",
    "COMMAND_WITHHELD",
    "CWD_WITHHELD",
    "ENV_NAMES",
    "HISTORY_BUDGET_BYTES",
    "HISTORY_COMMAND",
    "HISTORY_EXAMPLES",
    "HISTORY_EXAMPLE_BYTES",
    "HISTORY_PREFIX",
    "OUTPUT_CAP_BYTES",
    "OUTPUT_CUT",
    "OUTPUT_SECRET",
    "OUTPUT_UNCLEARED",
    "HistoryExample",
    "PROMPT_LABELS",
    "Inventory",
    "LastCommand",
    "Output",
    "Selection",
    "admit_env",
    "build",
    "cap_output",
    "context_for",
    "cwd_label",
    "env_candidates",
    "for_prompt",
    "history_item",
    "history_text",
    "host_inventory",
    "host_locales",
    "host_terminals",
    "keep_output",
    "kind",
    "normalize_locale",
    "read_cwd",
    "render",
    "sensitive_locations",
]

TRUSTED = "trusted"
LOCAL_REFERENCE = "local-reference"
UNTRUSTED = "untrusted"
SECRET = "secret"

# The labels an item may carry into a model request (ADR-0016). CLEAN_LABELS are the ones
# that say no attacker wrote the text; the clean-room retry of a privileged proposal keeps
# only those. Any other label (``secret``, a label nobody defined, none at all) keeps its
# item out of every request.
CLEAN_LABELS = frozenset({TRUSTED, "local-reference"})
PROMPT_LABELS = CLEAN_LABELS | {UNTRUSTED}

# The per-output cap of ADR-0030 §3, in bytes of scrubbed UTF-8 text. The ADR asks for a
# token cap; nl-shell has no tokenizer, and bytes are what it can count for any model. At
# three to four bytes per token for command output this is about 1,000 to 1,400 tokens,
# and never more than 4,096. `keep_output` takes the value as a parameter, so a caller
# that knows its model's window can pass another.
OUTPUT_CAP_BYTES = 4096

CWD_PREFIX = "Working directory: "
COMMAND_PREFIX = "Last command: "
STATUS_PREFIX = "Last command exit status: "
OUTPUT_PREFIX = "Last command output:\n"
ENV_PREFIX = "Environment: "
# One retrieved history example (#79) is one item of two parts: the request on the first
# line, then the command, which runs to the end of the item and may have several lines.
# The request never holds a line break (`history_text`), so the first LF of the item is the
# one before the command and the two parts cannot be confused.
HISTORY_PREFIX = "Earlier request: "
HISTORY_COMMAND = "\nCommand that ran: "

# The bounds of the history examples in one request, in bytes of UTF-8 item text.
# - Three examples: as many as the first target's prompts file gives as fixed examples
#   (`prompts/prompts.yaml` in the target folder), so the user's own never outnumber them.
# - 512 bytes for one example: a typed request and a command line are far shorter; what
#   is longer is a pasted script, which is no pattern for a one-command proposal. A longer
#   example is left out, never cut: a cut command is another command.
# - 1024 bytes together: a quarter of the per-output cap above. The examples are an aid,
#   and the prompt of a small model has to keep room for the output of the last command.
HISTORY_EXAMPLES = 3
HISTORY_EXAMPLE_BYTES = 512
HISTORY_BUDGET_BYTES = 1024

# The fixed placeholders. Each stands for something that exists and was withheld.
CWD_WITHHELD = "[Working directory withheld: the secret filter did not clear it]"
COMMAND_WITHHELD = "[Last command withheld: the secret filter did not clear it]"
OUTPUT_SECRET = "[Last command output withheld: it is labelled secret and stays on screen]"
OUTPUT_UNCLEARED = "[Last command output withheld: the secret filter did not clear it]"
OUTPUT_CUT = "[Last command output cut: only its last lines follow]"
BACKGROUND_WITHHELD = "[Background output withheld: it never enters the state block]"

# ADR-0030 §1: exactly these names, and a value of this shape that the inventory holds.
ENV_NAMES = ("LANG", "TERM")
ENV_VALUE_MAX = 64

_LOWER = "abcdefghijklmnopqrstuvwxyz"
_DIGITS = "0123456789"
_ALNUM = frozenset(_LOWER + _LOWER.upper() + _DIGITS)
_ENV_CHARS = _ALNUM | frozenset("_.+@-")
_CWD_CHARS = _ALNUM | frozenset("._@+-")
_MARKER = secret_filter.MARKER.encode("ascii")


# --- values -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Output:
    """What the state block may hold of one command's output. ``withheld`` is ``""``,
    ``"secret"`` or ``"uncleared"``; when it is set there is no text."""

    text: str = ""  # scrubbed and cut to the cap; "" when the command printed nothing
    cut: bool = False  # the cap removed earlier output
    withheld: str = ""

    @property
    def filter_failed(self) -> bool:
        """The secret filter did not clear this output: the scrub failed, or it could not
        be run. The session log then writes only the omitted record for the turn the
        command ran in (spec ``session-log/v2`` §4.3)."""
        return self.withheld == "uncleared"


@dataclass(frozen=True)
class LastCommand:
    """The last command that ran, as the control channel reported it."""

    command: str
    typed: bool  # True: the user typed it. False: the model proposed it, edited or not.
    status: int
    output: Output = Output()
    # The session's cwd when the command was submitted. A relative path in the command
    # names a file below this directory, not below the one the command left the session
    # in. None: not known, and then neither the command nor its output is shown.
    ran_in: str | None = None


@dataclass(frozen=True)
class HistoryExample:
    """One retrieved example (#79): what the user asked in an earlier turn and the command
    that ran for it. ``nl_shell.history`` makes them from the session log."""

    request: str  # the request as it was sent to the model then, on one line
    command: str  # the exact text that was submitted to the session


@dataclass(frozen=True)
class Inventory:
    """The names the host holds. None: that inventory could not be read."""

    locales: frozenset[str] | None = None
    terminals: frozenset[str] | None = None


class Selection(NamedTuple):
    """The state of one model request: the items that go into it, in order, and the text
    of the ``{state}`` slot made from exactly those items."""

    items: tuple[StateItem, ...]
    text: str


# --- labels and admission ---------------------------------------------------------------


def cwd_label(cwd: str) -> str:
    """ADR-0016 point 1: ``trusted`` if every path component matches ``[A-Za-z0-9._@+-]+``,
    else ``untrusted``. A directory name is chosen by whoever made the directory."""
    if not isinstance(cwd, str) or not cwd.startswith("/"):
        return UNTRUSTED
    if cwd == "/":
        return TRUSTED
    for component in cwd[1:].split("/"):
        if not component or not all(char in _CWD_CHARS for char in component):
            return UNTRUSTED
    return TRUSTED


def _value_shape(value: object) -> bool:
    """ADR-0030 §1: nonempty ASCII, at most 64 bytes, ``[A-Za-z0-9][A-Za-z0-9_.+@-]*``."""
    return (
        isinstance(value, str)
        and 0 < len(value) <= ENV_VALUE_MAX
        and value[0] in _ALNUM
        and all(char in _ENV_CHARS for char in value)
    )


def env_candidates(env: Mapping[str, str] | None) -> tuple[tuple[str, str], ...]:
    """The allowed names that ``env`` holds with a value of the allowed shape."""
    if not isinstance(env, Mapping):
        return ()
    return tuple((name, env[name]) for name in ENV_NAMES if _value_shape(env.get(name)))


def normalize_locale(name: str) -> str:
    """A locale name with its codeset as glibc compares it: lower case, letters and digits
    only. The codeset stands between the first dot and the modifier (``@euro``); the
    other parts are left as they are. ``en_US.UTF-8`` and ``en_US.utf8`` give the same."""
    base, at, modifier = name.partition("@")
    head, dot, codeset = base.partition(".")
    codeset = "".join(char for char in codeset.lower() if char in _ALNUM)
    return head + dot + codeset + at + modifier


def admit_env(env: Mapping[str, str] | None, inventory: object) -> tuple[tuple[str, str], ...]:
    """The ``(name, value)`` pairs of ADR-0030 §1 that the host inventory holds, with the
    value spelled as in ``env``. ``TERM`` must be a terminfo name exactly. ``LANG`` must be
    a locale name once both sides are normalized. An inventory that is missing admits
    nothing. The caller still passes each value through ``secret_filter.check``."""
    admitted = []
    for name, value in env_candidates(env):
        try:
            if name == "TERM":
                names = getattr(inventory, "terminals", None)
                held = names is not None and value in names
            else:
                names = getattr(inventory, "locales", None)
                held = names is not None and normalize_locale(value) in {
                    normalize_locale(entry) for entry in names if isinstance(entry, str)
                }
        except Exception:  # an inventory that cannot answer admits nothing
            held = False
        if held:
            admitted.append((name, value))
    return tuple(admitted)


# --- captured output --------------------------------------------------------------------


def cap_output(text: str, cap: int = OUTPUT_CAP_BYTES) -> tuple[str, bool]:
    """Cut scrubbed ``text`` to at most ``cap`` UTF-8 bytes, from the head, so the end of
    the output survives. Returns the text and whether anything was cut.

    The cut falls on a line boundary: the result is the longest run of whole last lines
    that fits. If the last line alone is longer than the cap, the cut falls inside that
    line, between two characters and never inside a ``[REDACTED]`` marker (a marker the
    cut would split is dropped whole)."""
    data = text.encode("utf-8")
    if len(data) <= cap:
        return text, False
    if cap <= 0:
        return "", True
    start = len(data) - cap
    if data[start - 1] != 0x0A:
        newline = data.find(b"\n", start)
        if newline != -1 and newline + 1 < len(data):
            start = newline + 1
        else:
            while start < len(data) and data[start] & 0xC0 == 0x80:
                start += 1
            for begin in range(max(0, start - len(_MARKER) + 1), start):
                if data.startswith(_MARKER, begin):
                    start = begin + len(_MARKER)
                    break
    return data[start:].decode("utf-8"), True


def keep_output(
    output: bytes,
    *,
    truncated: bool,
    output_label: str | None,
    context: secret_filter.Context | None,
    started: secret_filter.Context | None,
    seeds: secret_filter.SeedSet,
    cap: int = OUTPUT_CAP_BYTES,
) -> tuple[Output, secret_filter.SeedSet]:
    """What may be kept of one command's captured ``output``, and the seed set afterwards.

    ``truncated`` is ``CommandResult.output_truncated``. ``output_label`` is the gate's
    ``Result.output_label`` for the command that ran: None for ordinary output, and
    anything else withholds the output unread (ADR-0025). Ordinary output goes through
    ``secret_filter.scrub`` and then ``cap_output``.

    ``started`` is the filter context with the cwd the command was submitted in, and
    ``context`` the one with the cwd it left the session in. A command that changes
    directory prints relative paths of either, so the output is scrubbed under both: what
    one of them masks stays masked. If the filter fails, or one of the two contexts is
    missing, nothing is kept and the seed set stays as it was."""
    if output_label is not None:
        return Output(withheld=SECRET), seeds
    try:
        if not isinstance(output, (bytes, bytearray)):
            return Output(withheld="uncleared"), seeds
        if not output:
            return Output(), seeds
        if context is None or started is None:
            return Output(withheld="uncleared"), seeds
        span, found = bytes(output), seeds
        for each in (started,) if started == context else (started, context):
            result = secret_filter.scrub(
                [span], truncated=truncated, context=each, seeds=found
            )
            if not isinstance(result, secret_filter.Scrubbed) or len(result.texts) != 1:
                return Output(withheld="uncleared"), seeds
            found = result.seeds
            span = result.texts[0].encode("utf-8")
        text, cut = cap_output(result.texts[0], cap)
        return Output(text=text, cut=cut), found
    except Exception:
        return Output(withheld="uncleared"), seeds


# --- history examples -------------------------------------------------------------------


def history_text(example: object) -> str | None:
    """The item text of one history example, or None when it is not of the fixed shape.

    The shape: a request that is not empty and is one printable line (no line break, tab
    or other control character, so the item's first LF is the one before the command), a
    command that is not blank, and at most ``HISTORY_EXAMPLE_BYTES`` bytes in all. Nothing
    is cut or rewritten to make an example fit."""
    request = getattr(example, "request", None)
    command = getattr(example, "command", None)
    if not isinstance(request, str) or not isinstance(command, str):
        return None
    if not request.strip() or not request.isprintable() or not command.strip():
        return None
    text = HISTORY_PREFIX + request + HISTORY_COMMAND + command
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError:  # a lone surrogate
        return None
    return text if size <= HISTORY_EXAMPLE_BYTES else None


def history_item(
    example: object, *, context: secret_filter.Context | None, seeds: secret_filter.SeedSet
) -> StateItem | None:
    """The state item of one history example, labelled ``local-reference``, or None.

    The request, the command and the whole item text are each asked of
    ``secret_filter.check`` as kind ``command``, with ``context`` and ``seeds`` of the
    request that is being built: the seed set and the sensitive locations may differ from
    those of the turn that wrote the record. The request and the command are the kinds the
    log writer checked them with; the whole text is checked the way the writer will check
    the item when it logs this request (spec ``session-log/v2`` §4.2). Only ``CLEAN`` for
    all three passes; without a context nothing does."""
    text = history_text(example)
    if text is None or context is None:
        return None
    try:
        for part in (example.request, example.command, text):  # type: ignore[attr-defined]
            verdict = secret_filter.check(part, "command", context=context, seeds=seeds)
            if verdict is not secret_filter.Verdict.CLEAN:
                return None
    except Exception:  # a filter that cannot answer clears nothing
        return None
    return StateItem(LOCAL_REFERENCE, text)


# --- the block --------------------------------------------------------------------------


def context_for(
    cwd: object, home: object, locations: tuple[Sequence[str], Sequence[str]] | None
) -> secret_filter.Context | None:
    """The filter context of one request, or None when a part is missing: ``cwd`` and
    ``home`` must be absolute paths and ``locations`` the target's sensitive ``(paths,
    names)``. Without a context no text can be checked, so none enters the block."""
    if locations is None:
        return None
    for path in (cwd, home):
        if not isinstance(path, str) or not path.startswith("/"):
            return None
    paths, names = locations
    return secret_filter.Context(
        home=home, cwd=cwd, sensitive_paths=tuple(paths), sensitive_names=tuple(names)
    )


def build(
    *,
    cwd: str | None,
    last: LastCommand | None,
    env: Mapping[str, str] | None,
    inventory: object,
    background_waiting: bool,
    context: secret_filter.Context | None,
    seeds: secret_filter.SeedSet,
    history: Sequence[object] = (),
    on_failure: Callable[[], None] | None = None,
) -> tuple[StateItem, ...]:
    """The state items of one request, labelled (see the module docstring).

    ``cwd`` is the session's working directory, or None when it is not known. ``last`` is
    the last command that ran, with its output as ``keep_output`` returned it. Its text
    and its output are checked twice, with the cwd of this request and with the cwd the
    command was submitted in (``last.ran_in``), and shown only if clean under both. ``env`` is
    the environment the session's bash was started with. ``inventory`` has ``locales`` and
    ``terminals``. ``background_waiting`` says that background output is buffered; it
    only adds the placeholder. ``context`` and ``seeds`` are what ``secret_filter.check``
    needs; with ``context`` None every text is withheld. ``history`` holds the retrieved
    examples (``HistoryExample``), most relevant first; this function reads no file, so a
    caller that builds training input passes its own.

    ``on_failure`` is called when a text could not be checked: the filter failed for it, or
    there was nothing to check it with. A text the filter found covered is not a failure.
    Both leave the same placeholder, but the session log must tell them apart: after a
    failure the turn gets the omitted record (spec ``session-log/v2`` §4.3)."""

    def failed() -> None:
        if on_failure is not None:
            on_failure()

    def clean(text: object, kind: str, *, ran: bool = False) -> bool:
        if context is None or not isinstance(text, str):
            failed()
            return False
        contexts = [context]
        if ran:  # a text of the last command: also under the cwd it was submitted in
            ran_in = last.ran_in if last is not None else None
            if not isinstance(ran_in, str) or not ran_in.startswith("/"):
                failed()
                return False
            if ran_in != context.cwd:
                contexts.append(replace(context, cwd=ran_in))
        passed = True
        for each in contexts:
            verdict = secret_filter.check(text, kind, context=each, seeds=seeds)
            if verdict is secret_filter.Verdict.CLEAN:
                continue
            passed = False
            if verdict is not secret_filter.Verdict.COVERED:
                failed()
        return passed

    items: list[StateItem] = []
    if cwd is not None:
        if clean(cwd, "other"):
            items.append(StateItem(cwd_label(cwd), CWD_PREFIX + cwd))
        else:
            items.append(StateItem(TRUSTED, CWD_WITHHELD))
    if last is not None:
        if clean(last.command, "command", ran=True):
            label = TRUSTED if last.typed is True else UNTRUSTED
            items.append(StateItem(label, COMMAND_PREFIX + last.command))
        else:
            items.append(StateItem(TRUSTED, COMMAND_WITHHELD))
        items.append(StateItem(TRUSTED, f"{STATUS_PREFIX}{int(last.status)}"))
        output = last.output
        if output.withheld == SECRET:
            items.append(StateItem(TRUSTED, OUTPUT_SECRET))
        elif output.withheld or (
            output.text and not clean(output.text, "derived", ran=True)
        ):
            items.append(StateItem(TRUSTED, OUTPUT_UNCLEARED))
        elif output.text:
            if output.cut:
                items.append(StateItem(TRUSTED, OUTPUT_CUT))
            items.append(StateItem(UNTRUSTED, OUTPUT_PREFIX + output.text))
    if background_waiting:
        items.append(StateItem(TRUSTED, BACKGROUND_WITHHELD))
    for name, value in admit_env(env, inventory):
        if clean(value, "derived"):
            items.append(StateItem(TRUSTED, f"{ENV_PREFIX}{name}={value}"))
    examples, left = 0, HISTORY_BUDGET_BYTES
    for example in history if isinstance(history, (tuple, list)) else ():
        if examples == HISTORY_EXAMPLES:
            break
        item = history_item(example, context=context, seeds=seeds)
        if item is None:
            continue
        size = len(item.text.encode("utf-8"))
        if size <= left and item not in items:
            items.append(item)
            examples, left = examples + 1, left - size
    return tuple(items)


# The fixed text each item starts with, or is, and the item's kind in a session-log record
# (spec `session-log/v2` §2.6). A placeholder has the kind of the item it stands for.
_KIND_BY_PREFIX = (
    (CWD_PREFIX, "cwd"),
    (COMMAND_PREFIX, "command"),
    (STATUS_PREFIX, "exit"),
    (OUTPUT_PREFIX, "output"),
    (ENV_PREFIX, "env"),
    (HISTORY_PREFIX, "history"),
)
_KIND_OF_PLACEHOLDER = {
    CWD_WITHHELD: "cwd",
    COMMAND_WITHHELD: "command",
    OUTPUT_SECRET: "output",
    OUTPUT_UNCLEARED: "output",
    OUTPUT_CUT: "output",
    BACKGROUND_WITHHELD: "output",
}


def kind(text: object) -> str | None:
    """The session-log kind of an item text that ``build`` made: ``cwd``, ``command``,
    ``exit``, ``output``, ``env`` or ``history``. None for any other text: the log cannot
    say what such an item is, so its record is not written in full."""
    if not isinstance(text, str):
        return None
    if text in _KIND_OF_PLACEHOLDER:
        return _KIND_OF_PLACEHOLDER[text]
    for prefix, name in _KIND_BY_PREFIX:
        if text.startswith(prefix):
            return name
    return None


def render(items: Sequence[StateItem]) -> str:
    """The text of the prompt's ``{state}`` slot: ``""`` for no items, else one JSON array
    of ``{"label", "text"}`` objects on one line. JSON escapes quotes, backslashes, control
    characters and everything outside ASCII, so no item text can end its own string and
    pass for another item or another label."""
    if not items:
        return ""
    return json.dumps([{"label": item.label, "text": item.text} for item in items])


def for_prompt(
    items: Iterable[StateItem], labels: frozenset[str] = PROMPT_LABELS
) -> Selection:
    """The items of ``items`` whose label is in ``labels``, in order, and their rendered
    text. This is the one place that decides what of a state block a model request holds:
    the REPL and the prompt regression tests (#264) both call it, so a test sends what
    the REPL sends. The REPL also takes the positions of the untrusted items it discloses,
    and the input of the clean-room retry (``labels=CLEAN_LABELS``), from the returned
    items. A label outside ``labels`` drops its item; so does a label that is not a string."""
    kept = tuple(
        item for item in items if isinstance(item.label, str) and item.label in labels
    )
    return Selection(kept, render(kept))


# --- reading the facts ------------------------------------------------------------------

# Where the target systems keep the terminfo database. User databases (`~/.terminfo`) and
# the `TERMINFO` and `TERMINFO_DIRS` variables are not read (ADR-0030 §1).
TERMINFO_DIRS = ("/etc/terminfo", "/lib/terminfo", "/usr/share/terminfo")
# ADR-0030 §1: the locale inventory is what `locale -a` reports, run by its full path with
# a fixed environment, not through the session's bash.
LOCALE_ARGV = ("/usr/bin/locale", "-a")
LOCALE_ENV = {"LC_ALL": "C"}
LOCALE_TIMEOUT_S = 2.0
# Bounds for both inventories: bytes read from `locale -a`, and names kept.
INVENTORY_BYTES = 1 << 20
INVENTORY_NAMES = 65536
# Directory entries the terminfo traversal may visit, all directories together and the
# names it rejects included: the full ncurses database has about 3,000, so this is five
# times that, and a directory filled with other files cannot hold up the first request.
TERMINFO_ENTRIES = 16384
# Seconds the traversal may take: the time the locale listing gets, for a slow disk.
TERMINFO_TIMEOUT_S = 2.0


def read_cwd(pid: object, proc_root: str = "/proc") -> str | None:
    """The working directory of process ``pid``, as the kernel reports it in
    ``<proc_root>/<pid>/cwd``. None when it cannot be read. The session's bash is not
    asked: ``pwd`` and ``$PWD`` are whatever the shell state makes them."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    try:
        return os.readlink(os.path.join(proc_root, str(pid), "cwd"))
    except (OSError, ValueError, TypeError):
        return None


def sensitive_locations(target_id: object) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """The sensitive ``(paths, names)`` of the target (``sensitive.toml``, ADR-0025), or
    None when there is no target or its file cannot be used."""
    if not isinstance(target_id, str) or not targets.is_plain_id(target_id):
        return None
    try:
        found = sensitive.load(targets.load(target_id))
    except (targets.TargetError, OSError, ValueError):
        return None
    if found is None:
        return None
    return found.paths, found.names


def host_terminals(
    dirs: Sequence[str] = TERMINFO_DIRS,
    *,
    limit: int = TERMINFO_ENTRIES,
    timeout: float = TERMINFO_TIMEOUT_S,
    clock: Callable[[], float] = time.monotonic,
) -> frozenset[str] | None:
    """The terminal names in the system terminfo directories: the entries of
    ``<dir>/<first character>/``. None when no directory can be read, when the traversal
    visits more than ``limit`` directory entries in all (rejected names count too) or when
    it is not done ``timeout`` seconds after it began, by ``clock``. A traversal that is
    stopped gives no names at all: a part of the inventory would admit one ``TERM`` and
    drop another by the order of the directory."""
    deadline = clock() + timeout
    visited = 0

    def spent() -> bool:
        nonlocal visited
        visited += 1
        return visited > limit or clock() >= deadline

    names: set[str] = set()
    readable = False
    for root in dirs:
        try:
            with os.scandir(root) as sections:
                for section in sections:
                    if spent():
                        return None
                    if not section.is_dir():
                        continue
                    with os.scandir(section.path) as entries:
                        for entry in entries:
                            if spent():
                                return None
                            name = entry.name
                            if name[:1] == section.name and _value_shape(name) and entry.is_file():
                                names.add(name)
                                if len(names) > INVENTORY_NAMES:
                                    return None
            readable = True
        except OSError:
            continue
    # The last directory may have answered late: the deadline holds for the result too.
    if not readable or clock() >= deadline:
        return None
    return frozenset(names)


def host_locales(
    argv: Sequence[str] = LOCALE_ARGV,
    *,
    timeout: float = LOCALE_TIMEOUT_S,
    limit: int = INVENTORY_BYTES,
) -> frozenset[str] | None:
    """The locale names ``locale -a`` reports. None when the program cannot be run, exits
    with an error, takes longer than ``timeout`` seconds or prints more than ``limit``
    bytes. A name that is not of the allowed value shape is skipped: no admitted ``LANG``
    could equal it."""
    try:
        process = subprocess.Popen(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=dict(LOCALE_ENV),
            cwd="/",
        )
    except (OSError, ValueError):
        return None
    deadline = time.monotonic() + timeout
    data = bytearray()
    complete = False
    try:
        assert process.stdout is not None
        fd = process.stdout.fileno()
        while len(data) <= limit:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                break
            chunk = os.read(fd, 65536)
            if not chunk:
                left = max(0.0, deadline - time.monotonic())
                complete = process.wait(timeout=left) == 0
                break
            data += chunk
    except (OSError, ValueError, subprocess.TimeoutExpired):
        complete = False
    finally:
        if process.poll() is None:
            process.kill()
        if process.stdout is not None:
            process.stdout.close()
        process.wait()
    if not complete or len(data) > limit:
        return None
    names = set()
    for line in bytes(data).split(b"\n"):
        try:
            name = line.decode("ascii")
        except UnicodeDecodeError:
            continue
        if _value_shape(name):
            names.add(name)
            if len(names) > INVENTORY_NAMES:
                return None
    return frozenset(names)


def host_inventory() -> Inventory:
    """Both inventories of this host, read once by the caller and kept for the session."""
    return Inventory(locales=host_locales(), terminals=host_terminals())
