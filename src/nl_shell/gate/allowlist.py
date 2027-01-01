"""The read-only allowlist (spec ``policy-gate/v1`` §6) and the §2 rules that read it.

``load`` reads ``allowlist.toml`` from the folder of the target the caller selected. Anything
wrong with that file gives the empty policy, so it can only take candidacy away. That includes
a file that another user could change (``ownership``, §6.5).

``assess`` compares one simple command with its entry. The argv is read by the command layer's
own option grammar (``rules.read_shape``), so both steps see the same options and operands. A
command that fits, and that no earlier rule raised, goes on to §7 (``live``) as ``read-only``.

An entry may say that its first operands are text for the command and not files (the pattern of
``grep``, the sets of ``tr``). ``shape`` splits the operands accordingly, for the terminal rule
here and for the checks of ``sensitive``, so both read the same words as files.
"""

from __future__ import annotations

import posixpath
import tomllib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from types import MappingProxyType
from typing import NamedTuple

from nl_shell import targets
from nl_shell.gate import ownership, parse, rules
from nl_shell.gate.parse import Invocation, Word
from nl_shell.gate.rules import NOT_ALLOWLISTED, Verdict

ALLOWLIST_FILE = "allowlist.toml"
MAX_BYTES = 1 << 18
READS_TERMINAL = "reads the terminal"
STDIN_OPERAND = "explicit stdin operand at the terminal"
STDIN_UNPROVEN = "stdin is not proven to be other than the terminal"
HERE_INPUT = "here-input to non-allowlisted command"
# Operands that name the command's own stdin, not a file.
STDIN_NAMES = frozenset(("-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"))

_FIELDS = frozenset(
    ("flags", "options", "subcommands", "max_operands", "stdin", "text_operands", "text_options")
)
_UNMATCHED = Verdict("mutating", (NOT_ALLOWLISTED,))


@dataclass(frozen=True)
class Entry:
    """One reviewed command shape. ``options`` maps each option to its arity in the command
    layer's grammar."""

    options: Mapping[str, str]
    subcommands: frozenset[str] | None
    max_operands: int | None
    stdin: bool
    # How many leading operands are text for the command (a pattern, a set, a filter), not files.
    text_operands: int = 0
    # The options that bring that text in place of the operands (`grep -e PATTERN`, `-f FILE`).
    # With one of them every operand is a file.
    text_options: frozenset[str] = frozenset()


Allowlist = Mapping[str, Entry]
EMPTY: Allowlist = MappingProxyType({})


def _names(entry: dict, key: str) -> list[str]:
    names = entry.get(key, [])
    if (
        not isinstance(names, list)
        or not all(isinstance(name, str) and name for name in names)
        or len(set(names)) != len(names)
    ):
        raise ValueError(f"invalid {key}")
    return names


def _entry(entry: object) -> Entry:
    if not isinstance(entry, dict) or not entry.keys() <= _FIELDS:
        raise ValueError("invalid entry")
    options = {}
    for key, arity in (("flags", "flags"), ("options", "required")):
        for name in _names(entry, key):
            if name in options or name in ("-", "--") or name[0] != "-" or "=" in name:
                raise ValueError("invalid option")
            options[name] = arity
    limit = entry.get("max_operands")
    if limit is not None and (type(limit) is not int or limit < 0):
        raise ValueError("invalid max_operands")
    if "stdin" in entry and entry["stdin"] is not True:
        raise ValueError("invalid stdin")
    subcommands = frozenset(_names(entry, "subcommands")) if "subcommands" in entry else None
    texts = entry.get("text_operands", 0)
    if "text_operands" in entry:
        # Only a content reader has file operands to tell the text from, and the first operand
        # cannot be a subcommand as well. The count cannot exceed the operands that are allowed.
        if type(texts) is not int or texts < 1 or "stdin" not in entry or subcommands is not None:
            raise ValueError("invalid text_operands")
        if limit is not None and texts > limit:
            raise ValueError("invalid text_operands")
    text_options = frozenset(_names(entry, "text_options"))
    if "text_options" in entry and not texts:
        raise ValueError("invalid text_options")
    if any(options.get(name) != "required" for name in text_options):
        raise ValueError("invalid text_options")
    return Entry(
        MappingProxyType(options), subcommands, limit, "stdin" in entry, texts, text_options
    )


@lru_cache(maxsize=8)
def _decode(contents: bytes) -> Allowlist:
    doc = tomllib.loads(contents.decode("utf-8"))
    if not all(name and "/" not in name for name in doc):
        raise ValueError("an entry names a command word")
    return MappingProxyType({name: _entry(entry) for name, entry in doc.items()})


def read_file(
    target: targets.Target | None, name: str, report: ownership.Report | None = None
) -> bytes | None:
    """The bytes of the file ``name`` in the folder of the selected target. None when the file is
    missing, unreadable, too large or outside that folder, when the folder cannot be trusted
    to be the target's, and when another user could change the file (§6.5). Only the last adds
    a reason to ``report``."""
    # A relative folder would make the working directory choose the policy.
    if target is None or not target.folder.is_absolute():
        return None
    try:
        folder = target.folder.resolve(strict=True)
        path = (folder / name).resolve(strict=True)
        # The folder may have become a link since then: to another target, or out of the root.
        if folder != target.folder.parent.resolve(strict=True) / target.id:
            return None
        if not path.is_relative_to(folder) or not path.is_file():
            return None
        contents = ownership.read(target.folder / name, path, report, MAX_BYTES)
        return contents if contents is not None and len(contents) <= MAX_BYTES else None
    except (OSError, ValueError, RuntimeError):
        return None


def load(target: targets.Target | None, report: ownership.Report | None = None) -> Allowlist:
    """The allowlist of the selected target, or ``EMPTY`` when it has none that can be used. Only
    ``allowlist.toml`` is read: ``targets.load`` validated the rest when the target was selected."""
    contents = read_file(target, ALLOWLIST_FILE, report)
    if contents is None:
        return EMPTY
    try:
        return _decode(contents)
    except (ValueError, RuntimeError):
        return EMPTY


def _entry_for(invocation: Invocation, policy: rules.Policy, allowed: Allowlist):
    """The entry name and entry for a literal command word, or for the exact system path of one."""
    word = invocation.command_word
    if invocation.kind != "command" or word is None or not word.literal:
        return None
    name = word.text
    if "/" in name:
        if rules.system_command_path(name, policy.system_dirs) != name:
            return None
        name = posixpath.basename(name)
    return (name, allowed[name]) if name in allowed else None


def _file_operands(entry: Entry, opts: list, operands: list[Word]) -> list[Word]:
    """The operands that name files: all of them, but for the leading text operands of the entry.
    With an option of ``text_options`` the text is not among the operands, and every one is a
    file."""
    if any(opt in entry.text_options for opt, _ in opts):
        return operands
    return operands[entry.text_operands :]


class Shape(NamedTuple):
    """One command read by the grammar of its entry."""

    entry: Entry
    # Each option with its value, or None for a flag.
    options: list
    operands: list[Word]
    # The operands that name files (``_file_operands``), and the ones before them, which are
    # text for the command. Only a full match proves that the program reads them so: with an
    # option that is not listed, or an argument that the parser hides, another word may be the
    # text.
    files: list[Word]
    texts: list[Word]


def shape(invocation: Invocation, policy: rules.Policy, allowed: Allowlist) -> Shape | None:
    """The entry of a command and its argv as ``assess`` reads it, fitting or not. None for a
    command without an entry."""
    found = _entry_for(invocation, policy, allowed)
    if found is None:
        return None
    entry = found[1]
    opts, operands, _ = rules.read_shape(invocation, policy, entry.options)
    files = _file_operands(entry, opts, operands)
    return Shape(entry, opts, operands, files, operands[: len(operands) - len(files)])


def _shape_faults(entry: Entry, operands: list[Word]) -> list[str]:
    """What the operands alone hold against the entry."""
    if entry.subcommands is not None:
        if not operands:
            return ["operand count is 0, a subcommand is needed"]
        if operands[0].text not in entry.subcommands:
            return [f"subcommand {operands[0].text} is not listed"]
    if entry.max_operands is not None and len(operands) > entry.max_operands:
        return [f"operand count is {len(operands)}, at most {entry.max_operands} allowed"]
    return []


def names_stdin(word: Word) -> bool:
    """Whether the operand names the command's own stdin (``STDIN_NAMES``), not a file."""
    text = word.text
    if text.startswith("/"):
        text = posixpath.normpath("/" + text.lstrip("/"))
    return word.literal and text in STDIN_NAMES


def _may_be_values(words: Sequence[Word], open_at: Iterable[int]) -> set[int]:
    """The arguments (by ``id``) that may be no operand but the value of an option: each one after
    a place in ``open_at``, unless a literal ``--name=value`` stands there."""

    def brings_value(word: Word) -> bool:
        return word.literal and word.text.startswith("--") and "=" in word.text

    return {
        id(words[n + 1]) for n in open_at if n + 1 < len(words) and not brings_value(words[n])
    }


def _stdin_fault(
    invocation: Invocation, operands: list[Word], values: set[int], fed: bool, guessed: bool
) -> str | None:
    """Why this ``stdin`` entry may wait for the keyboard (§2): it has no file operand, or one of
    them names its stdin, also beside a file. ``operands``: its file operands
    (``_file_operands``). ``values``: the operands that may be something else
    (``_may_be_values``). ``guessed``: operands were left out as text although the argv does not
    fit the entry, so one of them may be a file after all."""
    named = [w for w in operands if names_stdin(w)]
    beside_file = len(named) < len(operands)
    if beside_file and not named:
        return None
    kind = rules.stdin_kind(invocation)
    if kind == "terminal" and not fed:
        if not beside_file:
            return f"possibly {READS_TERMINAL}" if guessed else READS_TERMINAL
        for word in named:
            if id(word) not in values:
                return f"{STDIN_OPERAND}: {word.text}"
        return f"possible {STDIN_OPERAND}: {named[0].text}"
    if kind != "feed" and parse.may_keep_stdin(invocation):
        return STDIN_UNPROVEN
    return None


def _is_here_input(redirect: parse.Redirect | parse.JudgedRedirect) -> bool:
    # `<<`, `<<-` or `<<<`. The parser can also split a `<<` that it does not place into two `<`.
    return redirect.operator.startswith("<<") or redirect.heredoc_operator


def loose_here_input(layer: parse.ShellLayer) -> str | None:
    """Which commands the here-documents and here-strings that stand on no simple command may feed.
    ``"unknown"``: the ones whose stdin the walk does not know. It gives that stdin to a command in
    a group with here-input, unless a pipe or the command's own redirects settle another one.
    ``"all"``: every one, because the walk follows no descriptor but 0, and because it cannot place
    an operator in text the grammar did not read (``foo 2>&1 <<<x``). None: there are none."""
    here = [r for r in parse.on_groups(layer) if _is_here_input(r)]
    if any(r.kind == "loose" or r.descriptor not in (None, "0") for r in here):
        return "all"
    return "unknown" if here else None


def _takes_here_input(invocation: Invocation, loose: str | None) -> bool:
    """Whether a here-document or here-string may feed this command (§2): one of its own, or one
    that stands on no simple command (``loose_here_input``)."""
    if any(map(_is_here_input, invocation.redirects)) or loose == "all":
        return True
    return (
        loose == "unknown"
        and rules.stdin_kind(invocation) == "unknown"
        and parse.may_keep_stdin(invocation)
    )


def assess(
    invocation: Invocation,
    verdict: Verdict,
    policy: rules.Policy,
    allowed: Allowlist,
    *,
    clear: bool,
    names_kept: bool,
    shown: Callable[[], bool],
    fed: bool,
    loose: str | None,
) -> Verdict:
    """§6 for one simple command, given the ``verdict`` of the command layer, which it never
    lowers unless that verdict is only the default for an unmatched command.

    ``clear``: no earlier rule raised the command. ``names_kept``: its name finds the program the
    target reviewed, as far as the input shows. ``shown``: its published words leave out no
    argument. ``fed``: the shell that runs it may have a feed as its stdin. ``loose``: the
    ``loose_here_input`` of the line."""
    faults, stdin_fault = [], None
    found = _entry_for(invocation, policy, allowed)
    if found is not None:
        name, entry = found
        words = invocation.words[1:]
        opts, operands, unfit = rules.read_shape(invocation, policy, entry.options)
        unread = [n for n, word in enumerate(words) if not word.literal]
        if unread:
            faults.append(f"argument is not a literal: {words[unread[0]].source}")
        else:
            faults = [*unfit.values()] or _shape_faults(entry, operands)
        if entry.stdin:
            values = _may_be_values(words, [*unfit, *unread])
            files = _file_operands(entry, opts, operands)
            guessed = bool(unfit or unread) and len(files) < len(operands)
            stdin_fault = _stdin_fault(invocation, files, values, fed, guessed)
        if not faults and rules.starts_command(policy, name, opts, operands):
            faults.append("it can start another command")
        if not names_kept:
            faults.append("the input may change which program this name finds")
        elif not shown():
            faults.append("the input may hold an argument the parser does not show")
        faults = [f"{name}: {fault}" for fault in faults]
    fits = found is not None and not faults

    reasons = [*faults, *([stdin_fault] if stdin_fault else [])]
    # Only a full match is exempt. Input that was classed as a script is code, not data.
    if not fits and not verdict.stdin_classed and _takes_here_input(invocation, loose):
        reasons.append(HERE_INPUT)
    if fits and verdict == _UNMATCHED:
        if stdin_fault or not clear:
            return Verdict("mutating", tuple(reasons))
        return Verdict("read-only")
    return Verdict(verdict.cls, (*verdict.reasons, *reasons), verdict.rejected)
