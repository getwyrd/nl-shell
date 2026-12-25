"""The policy gate's shell layer (spec ``policy-gate/v1`` §1 steps 2-4, issue #196).

The parse and walk (Rules 1, 2, 3 and 5) are bashwalker's (``bashwalker.core``): it
turns a command into proven facts, one ``Invocation`` per simple command, for the
command layer (``nl_shell.gate.rules``). This module adds the gate's own policy on top:

- Rule 4 (``judge_redirect``): a redirect is accepted only in the listed safe forms. A
  target that is relative to the cwd or to ``~`` is accepted only when it cannot name a
  descriptor of 3 or more and nothing in the input can change the cwd or ``HOME``
  (``_unplaced_targets``); the session's own cwd is the live layer's to check (§8.1).
- A walk bashwalker refuses (``ParseRefused``) is a ``GateFailure`` (decision C).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from itertools import cycle

from bashwalker.core import (
    HANDLERS,
    MAX_INPUT_BYTES,
    Assignment,
    Invocation,
    Limits,
    ParseRefused,
    Redirect,
    Stdin,
    Word,
    lex_word,
    make_word,
    parse_source,
    untrusted_features,
    walk,
)
from bashwalker.core import CODE_LATER, SHELL_RUNNERS, command_head

__all__ = [
    "CLASSES",
    "HANDLERS",
    "MAX_INPUT_BYTES",
    "RANK",
    "Assignment",
    "GateFailure",
    "Invocation",
    "JudgedRedirect",
    "ShellLayer",
    "Stdin",
    "Word",
    "has_device_socket",
    "judge_redirect",
    "lex_word",
    "make_word",
    "parse_source",
    "shell_layer",
    "untrusted_features",
]

CLASSES = ("read-only", "mutating", "session-altering", "destructive", "privileged")
RANK = {
    "read-only": 0,
    "mutating": 1,
    "session-altering": 1,
    "destructive": 2,
    "privileged": 3,
}

_OUTPUT_FILE_OPERATORS = (">", ">>", ">|", "&>", "&>>")
_CLOSE_OPERATORS = (">&-", "<&-")
_DEV_NAMES = ("/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr")
_DEV_SOCKETS = ("/dev/tcp/", "/dev/udp/")
_SYSTEM_TREES = ("/dev", "/proc", "/sys")
_LOW_FD = ("0", "1", "2")


class GateFailure(Exception):
    """The shell layer could not class the command (decision C). The message is fixed
    text: it never quotes the input."""


# --- Rule 4: redirects ---------------------------------------------------------------


def _normal_path(path: str) -> tuple[str, bool]:
    """``path`` with repeated slashes and ``.`` components removed; and whether it has a
    ``..`` component."""
    parts = path.split("/")
    dotdot = ".." in parts
    kept = [p for p in parts if p not in ("", ".")]
    if path.startswith("/"):
        return "/" + "/".join(kept), dotdot
    return "/".join(kept), dotdot


def has_device_socket(text: str) -> bool:
    collapsed = re.sub(r"/+", "/", text)
    return any(name in collapsed for name in _DEV_SOCKETS)


def judge_redirect(
    descriptor: str | None, operator: str, target: Word | None
) -> tuple[bool, str, bool, bool]:
    """Rule 4. Returns ``(accepted, why, exempt, device_socket)``.

    Accepted only when the descriptor is absent or a literal 0-2 and the target is a
    dup/move/close of 0-2, ``/dev/null``/``stdin``/``stdout``/``stderr``,
    ``/dev/tcp/…``/``/dev/udp/…``, or a literal file (an optional leading ``~``) that is
    not under ``/dev``, ``/proc`` or ``/sys`` and has no ``..`` component.
    """
    if descriptor is not None and descriptor not in _LOW_FD:
        return False, "descriptor other than 0, 1 or 2", False, False
    if operator in _CLOSE_OPERATORS:
        if target is not None:
            return False, "close with a target", False, False
        return True, "", False, False
    if target is None:
        return False, "no target", False, False
    _, causes = lex_word(target.source)
    text = target.text
    if operator in (">&", "<&"):
        if not causes and re.fullmatch(r"[012]-?|-", text):
            exempt = (descriptor, operator, text) in (
                ("2", ">&", "1"),
                ("1", ">&", "2"),
                (None, ">&", "2"),
            )
            return True, "", exempt, False
        if not causes and re.fullmatch(r"[0-9]+-?", text):
            return False, "duplicates a descriptor other than 0, 1 or 2", False, False
        if operator == "<&" or descriptor is not None:
            return False, "duplicates something other than 0, 1 or 2", False, False
        # `>&file` sends stdout and stderr to a file: judged as a file target below.
    if causes - {"leading-tilde"}:
        return False, "target is not a literal path", False, False
    path, dotdot = _normal_path(text)
    if dotdot:
        return False, "target has a '..' component", False, False
    if ("leading-tilde" in causes or not text.startswith("/")) and _may_be_descriptor(path):
        return False, "target may be descriptor 3 or higher (relative to the cwd or ~)", False, False
    if "leading-tilde" not in causes and text.startswith("/"):
        if path in _DEV_NAMES:
            exempt = path == "/dev/null" and operator in _OUTPUT_FILE_OPERATORS
            return True, "", exempt, False
        if any(path.startswith(name) for name in _DEV_SOCKETS):
            return True, "", False, True
        if any(path == tree or path.startswith(tree + "/") for tree in _SYSTEM_TREES):
            return False, "target is under /dev, /proc or /sys", False, False
    return True, "", False, False


def _may_be_descriptor(path: str) -> bool:
    """Whether a relative (or ``~``) target can name a descriptor of 3 or more: its last
    component is a number of 3 or more, alone (``3``, with the cwd at ``/dev/fd``) or in
    an ``fd`` directory (``fd/3``, ``self/fd/3``, ``dev/fd/3``)."""
    parts = [p for p in path.lstrip("~").split("/") if p]
    if not parts or not parts[-1].isdigit() or int(parts[-1]) < 3:
        return False
    return len(parts) == 1 or parts[-2] == "fd"


@dataclass(frozen=True)
class JudgedRedirect:
    """One bashwalker ``Redirect`` with the gate's Rule 4 verdict. Every fact of the
    redirect (``kind``, ``display``, ``output``, …) reads through to ``fact``."""

    fact: Redirect
    accepted: bool
    why: str  # why it was rejected ("" when accepted)
    exempt: bool  # one of the §2 exempt forms
    device_socket: bool  # /dev/tcp or /dev/udp
    relative: bool = False  # an accepted file target placed by the cwd or by `~`

    def __getattr__(self, name: str):
        return getattr(self.fact, name)


def judge(record: Redirect) -> JudgedRedirect:
    """Rule 4 for one redirect the walk recorded."""
    target = record.target
    socket = target is not None and has_device_socket(target.text)
    if record.kind == "file_redirect":
        if not record.readable:
            why = "target the parser could not read"
            return JudgedRedirect(record, False, why, False, socket)
        accepted, why, exempt, judged_socket = judge_redirect(
            record.descriptor, record.operator, target
        )
        return JudgedRedirect(
            record, accepted, why, exempt, judged_socket or socket, record.relative and accepted
        )
    if record.kind in ("heredoc_redirect", "herestring_redirect"):
        if record.descriptor is not None and record.descriptor not in _LOW_FD:
            return JudgedRedirect(record, False, "descriptor other than 0, 1 or 2", False, socket)
        return JudgedRedirect(record, True, "", False, socket)
    if record.in_test:
        why = "'<' or '>' inside [ ], which bash reads as a redirection"
        return JudgedRedirect(record, False, why, False, False)
    return JudgedRedirect(record, True, "", False, False)  # loose, in an untrusted tree


@dataclass
class ShellLayer:
    """Everything the walk proved about one command, with the gate's redirect verdicts."""

    untrusted: tuple[str, ...]
    invocations: list[Invocation] = field(default_factory=list)
    assignments: list[Assignment] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)
    redirects: list[JudgedRedirect] = field(default_factory=list)
    process_substitutions: int = 0
    words: list[Word] = field(default_factory=list)
    # The input can move the cwd or ``HOME`` where the gate cannot place it (or the
    # shell that runs it inherited such a move); a nested ``-c`` operand inherits this.
    moves_cwd: bool = False


@dataclass
class WalkBudget:
    remaining: int = Limits().max_work


def shell_layer(
    source: str, budget: WalkBudget | None = None, *, cwd_unplaced: bool = False
) -> ShellLayer:
    """Parse and walk ``source``. Raises ``GateFailure`` for decision C. ``cwd_unplaced``
    says the shell running ``source`` starts in a cwd the gate cannot place."""
    if budget is None:
        budget = WalkBudget()
    try:
        walked = walk(source, limits=Limits(max_work=budget.remaining))
    except ParseRefused as exc:
        raise GateFailure(str(exc)) from None
    budget.remaining -= walked.work
    verdicts = {id(r): judge(r) for r in walked.redirects}
    layer = ShellLayer(
        untrusted=walked.untrusted,
        invocations=walked.invocations,
        assignments=walked.assignments,
        functions=walked.functions,
        redirects=[verdicts[id(r)] for r in walked.redirects],
        process_substitutions=walked.process_substitutions,
        words=walked.words,
    )
    _unplaced_targets(layer, cwd_unplaced)
    return layer


# The characters that end a bash word.
_METACHARACTERS = " \t\n;&|()<>"
# What may stand between two simple commands of a plain list. A `#` inside a word is no comment.
_BETWEEN = re.compile(r"(?:[ \t\n;&|]|(?<![^ \t\n;&|])#[^\n]*)*")
# A redirect that is provably one operator and one bash word. The target is made of plain
# characters, '...' and "..." in which bash expands and escapes nothing. After `<&` and `>&`
# bash takes a leading `-` alone: `<&-x` closes fd 0 and passes the argument `x`.
_PLAIN_TARGET = r"(?:[A-Za-z0-9_@%+=:,./-]|'[^']*'|\"[^\"$`\\]*\")+"
_PLAIN_REDIRECT = re.compile(
    rf"(?:&>>?|[0-9]*(?:<<<|<<|<>|<|>>|>\||>))[ \t]*{_PLAIN_TARGET}"
    rf"|[0-9]*[<>]&[ \t]*(?:-|(?!-){_PLAIN_TARGET})"
)


def _one_argument_text(word: Word) -> bool:
    """Whether bash ends this published word only where the walk does: nothing outside quotes
    in it is a blank or an operator. That leaves out an unquoted ``$(...)`` too."""
    return word.literal or bool(word.parts) and not any(
        part.quoting == "unquoted" and not part.literal and c in _METACHARACTERS
        for part in word.parts
        for c in part.source
    )


def text_end(source: str, start: int, invocation: Invocation) -> int | None:
    """Where the text of ``invocation`` ends, trailing blanks included, if it is at ``start``
    and is only the published words and redirects with spaces and tabs between them.

    The grammar skips more than that. In ``a \\  b`` bash passes the argument " ", and the
    walk publishes ``a b`` in a tree it trusts. It also takes text in: after a ``$`` or an
    escaped blank, the next argument can be published as part of a redirect (``<<<$ b``) or
    of a word (``$\\  b``). So each of them must itself be proven to be one bash word."""
    words = [w.source for w in invocation.words]
    redirects = [r.display for r in invocation.redirects]
    if not all(map(_one_argument_text, invocation.words)):
        return None
    if not all(map(_PLAIN_REDIRECT.fullmatch, redirects)):
        return None
    end = start
    while True:
        while source[end : end + 1] in (" ", "\t"):
            end += 1
        if not words and not redirects:
            return end
        for pieces in (redirects, words):
            if pieces and pieces[0] and source.startswith(pieces[0], end):
                end += len(pieces.pop(0))
                break
        else:
            return None
        if source[end : end + 1] not in _METACHARACTERS:  # "" at the end of the input is in it
            return None


def published_in_full(source: str, layer: ShellLayer) -> list[bool]:
    """For each invocation, whether bash passes exactly its published words (``text_end``).

    Read from the start of ``source``, so a comment, a string or a here-doc body that repeats
    a command never vouches for it. That places only a plain list of simple commands: False
    for a command in a substitution or a compound command, and for every command after the
    first text that is not a published command (a lone assignment, a here-doc body)."""
    found = []
    at = _BETWEEN.match(source).end()
    for invocation in layer.invocations:
        end = text_end(source, at, invocation)
        # The commands of a substitution come before the one that holds it: try the next.
        found.append(end is not None and source[end : end + 1] in ("", ";", "&", "|", "\n", "#"))
        if found[-1]:
            at = _BETWEEN.match(source, end).end()
            if any(r.kind == "heredoc_redirect" for r in invocation.redirects):
                at = len(source)
    return found


# Assignments that move where a relative or `~` redirect target lands.
_PLACE_NAMES = ("HOME", "PWD", "OLDPWD")
_CWD_CHANGERS = ("cd", "pushd")


def _placed(word: Word | None) -> bool:
    """A literal directory that keeps relative targets out of ``/dev``, ``/proc`` and
    ``/sys``: no ``..`` component, not ``-`` or ``+N``/``-N`` (the dir stack), and, when
    absolute, not under those trees."""
    if word is None or not word.literal or word.text[:1] in ("-", "+"):
        return False
    path, dotdot = _normal_path(word.text)
    if dotdot:
        return False
    return not any(path == tree or path.startswith(tree + "/") for tree in _SYSTEM_TREES)


def _cd_placed(invocation: Invocation, head: Word) -> bool:
    """``cd``/``pushd`` with no operand (``$HOME``) or one operand ``_placed`` accepts,
    after the options bash takes (``-L``, ``-P``, ``-e``, ``-@``)."""
    words = list(invocation.words)
    operands = words[words.index(head) + 1 :]
    while operands and operands[0].literal and re.fullmatch(r"-[LPe@]+", operands[0].text):
        operands.pop(0)
    if operands and operands[0].literal and operands[0].text == "--":
        operands.pop(0)
    return not operands or (len(operands) == 1 and _placed(operands[0]))


# Builtins that write or export a variable an operand names, with no `=` for the walker to
# publish as an assignment, and their option letters that take a value. The value is data
# (`read -p LD_x`), except for the letters that name the destination.
_NAME_WRITERS = {
    "export": "", "declare": "", "typeset": "", "read": "adinNptu", "printf": "v", "wait": "p",
}
_DESTINATION_OPTIONS = {"read": "a", "printf": "v", "wait": "p"}
# Options with which these only display, act on functions or take the export mark away.
# `export -p NAME` is not among them: bash still exports NAME.
_NOT_A_WRITE = {"export": "fn", "declare": "fFp", "typeset": "fFp"}
# One conversion of a printf format. Besides its letter, a `*` width or precision takes an
# argument. A lone `(` is a time format this pattern does not read.
_CONVERSION = re.compile(
    r"%(?:%|[-+ #0']*+(\*|\d*+)(?:\.(\*|-?\d*+))?+[hjlLtz]*+(\([^()]*\)T|[a-zA-Z(]))"
)


def _counted(operands: list[Word]) -> list[Word]:
    """The arguments ``printf`` writes a ``%n`` count to, given its format and arguments.
    Bash reuses the format until no argument is left. Every argument counts when an unread
    format, argument or time format hides which one ``%n`` takes."""
    if not operands:
        return []
    fmt, *arguments = operands
    if not fmt.literal:
        return arguments
    takes = []
    for width, precision, conversion in _CONVERSION.findall(fmt.text):
        takes += [part for part in (width, precision) if part == "*"]
        takes += [conversion] if conversion else []  # `%%` takes none
    if "n" not in takes:
        return []
    if "(" in takes or not all(w.literal for w in arguments):
        return arguments
    return [w for w, taker in zip(arguments, cycle(takes)) if taker == "n"]


def _written_names(invocation: Invocation) -> list[str]:
    """The literal operands that name a variable this command writes or exports. An operand
    the walker cannot read already makes the tree untrusted; an option value does not."""
    head = command_head(invocation)
    if head is None or not head.literal:
        return []
    words = list(invocation.words)
    operands = words[words.index(head) + 1 :]
    if head.text == "getopts":
        if operands and operands[0].text == "--":
            operands.pop(0)
        return [w.text for w in operands[1:2]]  # after the option string
    if head.text not in _NAME_WRITERS:
        return []
    names = []
    while operands and operands[0].literal and re.match(r"-.", operands[0].text, re.S):
        option = operands.pop(0).text
        if option == "--":
            break
        for end, letter in enumerate(option[1:], start=2):
            if letter in _NOT_A_WRITE.get(head.text, ""):
                return []
            if letter not in _NAME_WRITERS[head.text]:
                continue
            value = option[end:]
            if not value and operands:
                if not operands[0].literal:
                    # `read -p $p -p NAME x`: an empty $p makes NAME a destination.
                    return names + [w.text for w in operands if w.literal]
                value = operands.pop(0).text
            if letter in _DESTINATION_OPTIONS[head.text]:
                names = [value]  # bash writes only the last one given
            break
    if head.text == "printf":
        operands = _counted(operands)
    elif names or head.text == "wait":
        operands = []  # `read -a ARRAY` ignores further names; `wait` takes job ids
    return names + [w.text for w in operands if w.literal]


def any_named(names: list[str], patterns: frozenset[str]) -> bool:
    """Whether one of ``patterns`` names one of these variables (a trailing ``*`` matches
    any suffix)."""
    exact = {p for p in patterns if not p.endswith("*")}
    prefixes = tuple(p[:-1] for p in patterns if p.endswith("*"))
    return any(name in exact or name.startswith(prefixes) for name in names)


def writes_variable(layer: ShellLayer, patterns: frozenset[str]) -> bool:
    """Whether the input itself writes or exports a variable one of ``patterns`` names,
    anywhere in source order. Values, scope and export status are not tracked."""
    names = [a.name for a in layer.assignments]
    for invocation in layer.invocations:
        names += _written_names(invocation)
    return any_named(names, patterns)


# The variables that decide which file bash runs for a bare command name.
_LOOKUP_NAMES = ("PATH", "EXECIGNORE")


def may_change_path(layer: ShellLayer) -> bool:
    """Whether the input could change which program a bare command name finds. Bash has many
    ways to write a variable (``read``, ``mapfile``, ``wait -p``, ``compgen -V``, ``unset``,
    ``{PATH}>f``), so any mention of the name counts, also as data. A write whose target the
    walker cannot read, a nameref, an alias, ``hash -p``, ``eval``, ``source`` and
    ``enable`` already make the tree untrusted."""
    texts = [w.text for w in layer.words]
    texts += [a.name for a in layer.assignments]
    texts += [r.descriptor or "" for r in layer.redirects]
    return any(name in text for text in texts for name in _LOOKUP_NAMES)


def _unplaced_targets(layer: ShellLayer, inherited: bool = False) -> None:
    """Rule 4: reject accepted relative and ``~`` targets when the input itself can move
    the cwd or ``HOME`` somewhere the gate cannot place (``cd "$d" && echo x >f``,
    ``HOME=/dev; echo x >~/sda``): in source order or on a later loop pass, it cannot
    prove where they land. ``cd /tmp`` and ``HOME=/home/u`` keep them out of ``/dev``,
    ``/proc`` and ``/sys``; where the session's own cwd is, is the live layer's check.
    ``inherited`` carries an outer shell's unplaced move into a nested ``-c`` operand."""
    moves = inherited or bool(layer.functions) or any(
        not a.name
        or a.name == "CDPATH"
        or (a.name in _PLACE_NAMES and not _placed(a.value))
        for a in layer.assignments
    )
    for invocation in layer.invocations:
        head = command_head(invocation)
        if head is None:
            continue
        if not head.literal or head.text in ("popd", *SHELL_RUNNERS, *CODE_LATER):
            moves = True
        elif head.text in _CWD_CHANGERS and not _cd_placed(invocation, head):
            moves = True
    layer.moves_cwd = moves
    if not moves or not any(r.relative for r in layer.redirects):
        return
    why = "target relative to a cwd or ~ the command moves where the gate cannot place it"
    layer.redirects = [
        replace(r, accepted=False, why=why, relative=False) if r.relative else r
        for r in layer.redirects
    ]
