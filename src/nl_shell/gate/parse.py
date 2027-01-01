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
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from itertools import count, cycle
from typing import NamedTuple

from bashwalker.core import (
    DECLARATION_BUILTINS,
    HANDLERS,
    MAX_INPUT_BYTES,
    NAMEREF_BUILTINS,
    Assignment,
    Invocation,
    Limits,
    ParseRefused,
    Redirect,
    Stdin,
    Word,
    lex_word,
    make_word,
    may_rewire_stdin,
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
_STREAMS = {"stdin": "0", "stdout": "1", "stderr": "2"}
_READ_REDIRECTS = ("file_redirect", "heredoc_redirect", "herestring_redirect")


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


def names_a_file(target: Word | None) -> bool:
    """Whether a literal input target names something other than the stdin of the shell. The
    system trees hold names for it: ``/dev/stdin``, ``/dev/fd/0``, and after ``2<&0`` also
    ``/dev/stderr``. A relative target can be one of them too (``stderr`` with the cwd at
    ``/dev``, ``dev/stdin``, ``fd/2``)."""
    if target is None or not target.literal or not target.text:
        return False
    path, dotdot = _normal_path(target.text)
    if dotdot:
        return False
    if not target.text.startswith("/"):
        *folders, name = path.split("/")
        folder = "fd" if name in _LOW_FD else "dev"
        names = (*_LOW_FD, *_STREAMS)
        return name not in names or bool(folders) and folders[-1] != folder
    return path == "/dev/null" or not any(
        path == tree or path.startswith(tree + "/") for tree in _SYSTEM_TREES
    )


def named_descriptor(redirect: Redirect) -> str | None:
    """The descriptor that a redirect copies or opens by name: ``2`` for ``<&2``, ``<&2-`` and
    ``</dev/stderr``. None when its target shows none."""
    target = redirect.target
    if target is None or not target.literal:
        return None
    if redirect.operator in ("<&", ">&"):
        return target.text.removesuffix("-")
    if names_a_file(target):
        return None
    name = _normal_path(target.text)[0].rpartition("/")[2]
    return _STREAMS.get(name, name)


def may_keep_stdin(invocation: Invocation) -> bool:
    """Whether a command may read the stdin its shell started with. False only when its own
    redirects, read in order, leave descriptor 0 closed or on a literal file path. ``<&0`` keeps
    what was there before it, and any other copy proves nothing."""
    return redirects_may_keep_stdin(invocation.redirects)


def redirects_may_keep_stdin(redirects: Iterable[Redirect]) -> bool:
    """``may_keep_stdin`` for the redirects of one command or of one group."""
    kept = True
    for redirect in redirects:
        operator, target = redirect.operator, redirect.target
        if (redirect.descriptor or ("0" if operator.startswith("<") else "1")) != "0":
            continue
        if operator in _CLOSE_OPERATORS:
            kept = target is not None
        elif operator in ("<&", ">&"):
            source = target.text if target is not None and target.literal else ""
            if source != "0":
                kept = source != "-"
        else:
            kept = redirect.kind != "file_redirect" or not names_a_file(target)
    return kept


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
    # The same, apart from the code that `trap` and `alias` store, which is judged by itself.
    cwd_unplaced: bool = False


@dataclass
class WalkBudget:
    remaining: int = Limits().max_work


def shell_layer(
    source: str,
    budget: WalkBudget | None = None,
    *,
    cwd_unplaced: bool = False,
    max_input_bytes: int = MAX_INPUT_BYTES,
) -> ShellLayer:
    """Parse and walk ``source``. Raises ``GateFailure`` for decision C. ``cwd_unplaced``
    says the shell running ``source`` starts in a cwd the gate cannot place."""
    if budget is None:
        budget = WalkBudget()
    try:
        walked = walk(
            source, limits=Limits(max_input_bytes=max_input_bytes, max_work=budget.remaining)
        )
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


_WORD_NODES = ("word", "string", "raw_string", "concatenation")


class _Place(NamedTuple):
    """Where the source holds a redirect: its descriptor, the end of its operator, and the end of
    its target or of a here-doc's delimiter."""

    start: int
    after_operator: int
    end: int


def _place(source: bytes, redirect: Redirect) -> _Place | None:
    """The walk shows a here-doc without the blanks in ``<< E`` and a here-string without its
    descriptor, and it gives the start of some redirects (``0<&0``) after the descriptor."""
    descriptor = (redirect.descriptor or "").encode("utf-8", "surrogatepass")
    operator = redirect.operator.encode()
    shown = redirect.display.encode("utf-8", "surrogatepass").removeprefix(descriptor)
    target = shown.removeprefix(operator).lstrip(b" \t")
    for start in (redirect.start, redirect.start - len(descriptor)):
        if start < 0 or not source.startswith(descriptor + operator, start):
            continue
        after_operator = at = start + len(descriptor + operator)
        while source[at : at + 1] in (b" ", b"\t"):
            at += 1
        if source.startswith(target, at):
            return _Place(start, after_operator, at + len(target))
    return None


def _of_groups(
    source: bytes, redirects: list[tuple[_Place, Redirect]]
) -> list[list[tuple[_Place, Redirect]]]:
    """The redirects that belong to no command, as one list for each group they stand on. The walk
    does not say which stand together. Only blanks part them, and a group in the target of one
    can have redirects of its own."""
    groups: list[list[tuple[_Place, Redirect]]] = []
    around: list[list[tuple[_Place, Redirect]]] = []  # the groups that may still go on
    for place, redirect in sorted(redirects, key=lambda placed: placed[0]):
        while around and source[around[-1][-1][0].end : place.start].strip(b" \t"):
            around.pop()
        if not around or around[-1][-1][0].end > place.start:
            groups.append(group := [])
            around.append(group)
        around[-1].append((place, redirect))
    return groups


def _nodes(source: bytes) -> Iterator:
    """Every node of bashwalker's parse of ``source``."""
    nodes = [parse_source(source).root_node]
    while nodes:
        yield (node := nodes.pop())
        nodes += node.children


# Variables whose value bash runs, names a file it runs, or expands for a prompt.
CODE_VARIABLES = ("BASH_ENV", "ENV", "PROMPT_COMMAND", "PS0", "PS1", "PS2", "PS3", "PS4")
_CODE_ELEMENT = rf"(?<![A-Za-z0-9_])(?:{'|'.join(CODE_VARIABLES)})\["
_ELEMENT_IN_SOURCE = re.compile(_CODE_ELEMENT.encode())
_ELEMENT_OPERAND = re.compile(rf"{_CODE_ELEMENT}.*\]\+?=", re.S)
# A line continuation: bash takes it out before it reads the words.
_CONTINUATION = re.compile(r"(?<!\\)((?:\\\\)*)\\\n")
# What stands before the value in a declaration operand that is read from its text, as the walk
# reads it after quote removal.
DECLARED_NAME = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?(\+?)=")


def appended_names(source: str, layer: ShellLayer) -> set[str]:
    """The variables that ``source`` writes with ``+=``. The walk publishes that like ``=``, so the
    operator comes from the parse. A line continuation can split an assignment there, so the text
    without them is parsed too. Only the text of ``export 'NAME+=x'`` shows its operator."""
    names = set()
    for assignment in layer.assignments:
        if assignment.value is not None and assignment.value.parts is None:
            operand = DECLARED_NAME.match(make_word(assignment.value.source).text)
            if operand and operand[1]:
                names.add(assignment.name)
    for text in {source, _CONTINUATION.sub(r"\1", source)}:
        for node in _nodes(text.encode("utf-8", "surrogatepass")):
            if node.type == "variable_assignment" and any(c.type == "+=" for c in node.children):
                name = node.child_by_field_name("name") or node
                name = name.child_by_field_name("name") or name  # of `NAME[1]`
                names.add(name.text.decode("utf-8", "surrogatepass"))
    return names


def may_fill_array(invocation: Invocation) -> bool:
    """Whether this declaration can read the text of a value, ``'(a b)'``, as an array. ``export``
    and ``readonly`` do that only with ``-a`` or ``-A``, the others also for a variable that is
    an array already."""
    name, operands = _operands(invocation)
    return name not in ("export", "readonly") or any(
        word.text.startswith("-") and re.search("[aA]", word.text)
        if word.literal
        else not re.match("[A-Za-z_]", word.source)
        for word in operands
    )


def writes_unread_element(source: str, layer: ShellLayer) -> bool:
    """Whether ``source`` assigns to an element of one of ``CODE_VARIABLES`` although the walk
    publishes no assignment: its subscript holds another one (``NAME[a[1]]=x``). Bash accepts that,
    but it is a syntax error to the grammar, and in quotes (``declare 'NAME[a[1]]=x'``) just a word."""
    for name, operands in map(_operands, layer.invocations):
        if name in DECLARATION_BUILTINS and any(
            w.literal and _ELEMENT_OPERAND.match(w.text) and not DECLARED_NAME.match(w.text)
            for w in operands
        ):
            return True
    if "syntax error" not in layer.untrusted:
        return False
    text = _CONTINUATION.sub(r"\1", source).encode("utf-8", "surrogatepass")
    return any(node.is_error and _ELEMENT_IN_SOURCE.search(node.text) for node in _nodes(text))


def _is_pipe(node) -> bool:
    """Whether this is one of the forms in which bashwalker gives a command a pipe as its stdin. A
    `|` in a comment, a string, a here-doc body, a case pattern or `||` is none."""
    return node.type == "pipeline" or (
        node.type == "process_substitution" and node.children[0].type == ">("
    )


# An option word of bash's `exec`. `-a` takes its NAME from the same word or from the next one.
_EXEC_OPTION = re.compile(r"-(?:[cl]+|[cl]*a(?P<name>.*))", re.S)


# What can give no argument, or several, inside double quotes: `$@`, `${@…}`, and `${!x…}`, which can
# stand for `@` or `a[@]`. `$!`, `${!}` and the text in `${x:-a@b!}` always give one.
_MANY_ARGUMENTS = re.compile(r"\$(?:@|\{@|\{!(?!\}))")


def _is_one_argument(word: Word | None) -> bool:
    """Whether bash passes exactly one argument for this word, also when it holds expansions. An
    unquoted one can vanish or split. So can ``"${a[@]}"``: the walker does not follow a subscript
    and shows it as unquoted. Not seen: a nameref to such an array."""
    return word is not None and (
        word.literal
        or bool(word.parts)
        and all(
            p.literal
            or p.quoting == "ansi-c"
            or p.quoting == "double"
            and not _MANY_ARGUMENTS.search(p.source)
            for p in word.parts
        )
    )


def _exec_of_command(invocation: Invocation) -> bool:
    """Whether this is an ``exec`` whose redirects may not stay on the shell: it starts a command,
    which gets them, or bash rejects its options and drops them (``exec -a </f``). False for a
    lone ``exec``, also with options, but only if every word after it is proven to be one."""
    head = command_head(invocation)
    if head is None or not head.literal or head.text != "exec":
        return False
    rest = iter(invocation.words[invocation.words.index(head) + 1 :])
    for word in rest:
        if word.literal and word.text == "--":
            return next(rest, None) is not None
        option = _EXEC_OPTION.fullmatch(word.text) if word.literal else None
        if option is None or option["name"] == "" and not _is_one_argument(next(rest, None)):
            return True
    return False


def on_groups(layer: ShellLayer) -> list[JudgedRedirect]:
    """The redirects that stand on no simple command but on a loop, a group or a function body, and
    those of text the grammar could not read. The walk does not say which commands they hold for."""
    owned = {id(r) for i in layer.invocations for r in i.redirects}
    return [r for r in layer.redirects if id(r.fact) not in owned]


def _off_stdin(source: bytes, layer: ShellLayer) -> list[tuple[int, int, bytes]] | None:
    """The changes to ``source`` that put on descriptor 1 every redirect that proves no other stdin
    (``redirects_may_keep_stdin``) for its command or its group: which bytes to replace, and by
    what. None if a redirect is not where the walk says."""
    places = {
        id(r.fact): _place(source, r.fact) for r in layer.redirects if r.kind in _READ_REDIRECTS
    }
    if None in places.values():
        return None
    # A command without a word gets no stdin, and the grammar cannot read some of its redirects on
    # another descriptor (`x=1 0<&0`). A stdin that the walk knows needs no other answer.
    of_commands = [
        [(places[id(r)], r) for r in i.redirects]
        for i in layer.invocations
        if i.words and i.stdin.kind == "unknown"
    ]
    of_groups = _of_groups(
        source,
        [(places[id(r.fact)], r.fact) for r in on_groups(layer) if id(r.fact) in places],
    )
    changes = []
    for redirects in (*of_commands, *of_groups):
        if not redirects_may_keep_stdin(r for _, r in redirects):
            continue
        for place, redirect in redirects:
            operator = "<"
            if redirect.operator in _CLOSE_OPERATORS:
                operator = "<&-"
            elif redirect.kind == "heredoc_redirect":
                operator = redirect.operator
            changes.append((place.start, place.after_operator, f" 1{operator}".encode()))
    return changes


def piped_without_unproven(source: str, layer: ShellLayer, budget: WalkBudget) -> list[bool]:
    """For each invocation whose stdin ``layer`` does not know, whether a pipe of ``source`` is its
    stdin when the redirects that prove no other one (``may_keep_stdin``) are left out of account,
    its own and those of the groups around it. The walk reports only a final stdin, so
    ``a | b </dev/stdin`` and ``b </dev/stdin`` look alike in it.

    bashwalker says so in a second walk, which spends ``budget``. In it these redirects are on
    descriptor 1 (`` 1<TARGET``). That keeps every command and substitution in its place, so the
    Nth command is the same one in both walks. True for all if they do not match: then nothing
    shows that an unproven stdin is not the pipe.

    An ``exec`` with a redirect leaves the walk no stdin for any command. Unless it is a lone
    ``exec`` (``_exec_of_command``), its redirects do not stay on the shell. So the second walk
    reads another name there: the word as it is spelled (``e\\xec``), with a mark before it. False
    for all when something can change the stdin of the shell (a lone ``exec``, ``eval``): §5 does
    not refuse those with or without a redirect."""
    nothing = [False] * len(layer.invocations)
    unproven = [True] * len(layer.invocations)
    rewiring = [i for i in layer.invocations if may_rewire_stdin(i)]
    if layer.untrusted or not all(map(_exec_of_command, rewiring)):
        return nothing
    data = source.encode("utf-8", "surrogatepass")
    nodes = list(_nodes(data))
    if not any(map(_is_pipe, nodes)):
        return nothing
    changes = _off_stdin(data, layer)
    if changes is None:
        return unproven
    if not changes and not rewiring:
        return nothing
    mark = next(m for n in count() if (m := f"M{n}_") not in source)
    names = tuple(command_head(i).source.encode("utf-8", "surrogatepass") for i in rewiring)
    words = {n.start_byte for n in nodes if n.type in _WORD_NODES}
    changes += [(at, at, mark.encode()) for at in words if data.startswith(names, at)]

    pieces, done = [], 0
    for start, end, written in sorted(changes):
        pieces += data[done:start], written
        done = end
    changed = b"".join([*pieces, data[done:]])
    # The change adds to the length. ``source`` itself met the size cap.
    again = shell_layer(
        changed.decode("utf-8", "surrogatepass"), budget, max_input_bytes=len(changed)
    )

    def commands(walked: ShellLayer) -> list:
        # A word that is not literal can hold a redirect that moved.
        return [
            (i.kind, [w.literal and w.text.replace(mark, "") for w in i.words])
            for i in walked.invocations
        ]

    if (
        again.untrusted
        or commands(again) != commands(layer)
        or any(map(may_rewire_stdin, again.invocations))
    ):
        return unproven
    return [i.stdin.kind == "pipe" for i in again.invocations]


# The characters that end a bash word.
_METACHARACTERS = " \t\n;&|()<>"
# What may stand between two simple commands of a plain list. A `#` inside a word is no comment.
_BETWEEN = re.compile(r"(?:[ \t\n;&|]|(?<![^ \t\n;&|])#[^\n]*)*")
_LIST_END = re.compile(r"\Z|[;|\n#]|&(?!>)")  # `&>` is a redirect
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
        found.append(end is not None and _LIST_END.match(source, end) is not None)
        if found[-1]:
            at = _BETWEEN.match(source, end).end()
            if any(r.kind == "heredoc_redirect" for r in invocation.redirects):
                at = len(source)
    return found


# Where bash starts to read a simple command: at the start of the input or after an unescaped
# separator, with only reserved words before it.
_COMMAND_START = re.compile(
    r"(?:\A|(?<!\\)(?:\\\\)*[;&|(\n])[ \t]*+"
    r"(?:(?:if|then|elif|else|while|until|do|!|\{)(?=[ \t<>&])[ \t]*+)*+"
)
_COMMAND_END = re.compile(r"\Z|[;|)\n#]|&(?!>)")


def _one_word(word: Word) -> bool:
    """Whether the source of ``word`` is one bash word: any blank or operator in it is quoted
    or escaped. That leaves out an unquoted ``$(...)`` too."""
    return bool(word.parts) and not any(
        c in _METACHARACTERS
        for part in word.parts
        if part.quoting == "unquoted"
        for c in re.sub(r"(?s)\\.", "", part.source)
    )


def _one_redirect(redirect: JudgedRedirect) -> str | None:
    """The redirect as written. None if it is not one operator and one bash word: then it may
    hold an argument of its command."""
    descriptor = redirect.descriptor or ""
    # The walk shows a here-string without its descriptor.
    written = descriptor + redirect.display.removeprefix(descriptor)
    target = written.removeprefix(descriptor + redirect.operator).lstrip(" \t")
    if redirect.operator in _CLOSE_OPERATORS:
        return written
    if redirect.operator in (">&", "<&") and target.startswith("-"):
        return written if target == "-" else None  # `<& -x` is a close and the argument `x`
    return written if _one_word(make_word(target)) else None


# What the grammar skips between two words although bash does not: an escaped blank, which is an
# argument, and any blank that is part of a word to bash. It also drops a `-` that blanks divide
# from a redirect with a descriptor (`cat f - 2>/dev/null`), without an error: to bash that `-`
# is an argument.
_SKIPPED = re.compile(r"\\\s|[^\S \t\n]|-[ \t]+[0-9]+[<>]")


def shows_every_argument(source: str, invocation: Invocation) -> bool:
    """Whether the published words of a command leave out no argument that bash passes, wherever
    the command stands in ``source``: the grammar skipped nothing there, and no redirect holds
    one. An argument taken into a word leaves that word not literal."""
    return skips_nothing(source) and redirects_hold_no_argument(invocation)


def skips_nothing(source: str) -> bool:
    """The part of ``shows_every_argument`` that is the same for every command of ``source``."""
    return not _SKIPPED.search(source)


def redirects_hold_no_argument(invocation: Invocation) -> bool:
    """The part of ``shows_every_argument`` that is about one command."""
    return all(map(_one_redirect, invocation.redirects))


def _own_words(invocation: Invocation) -> tuple[str, ...] | None:
    """The assignments and words of a command as written. None if one is not one bash word."""
    values = [a.value for a in invocation.assignments if a.value]
    if not all(map(_one_word, [*values, *invocation.words])):
        return None
    assigned = (f"{a.name}={a.value.source if a.value else ''}" for a in invocation.assignments)
    return *assigned, *(w.source for w in invocation.words)


_AT_METACHARACTERS = re.compile(f"([{re.escape(_METACHARACTERS)}])")
_RUN = re.compile(f"[^{re.escape(_METACHARACTERS)}]*")
_BLANKS = re.compile(r"[ \t]*")


def _plant(tree: dict, text: str) -> dict:
    """Add ``text`` to ``tree``, which branches by the run of characters up to the next
    metacharacter, then by that metacharacter, and so on. Where a text ends, the key None holds
    the tree of what may follow it. Returns that tree."""
    for piece in _AT_METACHARACTERS.split(text):
        tree = tree.setdefault(piece, {})
    return tree.setdefault(None, {})


def _find(
    source: str, at: int, tree: dict, spend: Callable[[int], None]
) -> tuple[int, dict] | None:
    """The text of ``tree`` that ``source`` holds at ``at``, up to a metacharacter or the end of
    the input: where it ends, and the tree of what may follow it. This spends one step for each
    run it reads, however many texts ``tree`` holds. Each text is one bash word or redirect, so
    none goes on after another ends."""
    while tree:
        spend(1)
        run = _RUN.match(source, at)[0]
        at += len(run)
        tree = tree.get(run, {})
        if None in tree:
            return at, tree[None]
        tree = tree.get(source[at : at + 1])
        at += 1
    return None


def _places(
    source: str,
    layer: ShellLayer,
    commands: list[tuple[str, ...]],
    spend: Callable[[int], None],
) -> dict[int, tuple[str, ...]]:
    """Each place where ``source`` holds one of ``commands`` whole, by where its last word
    starts: from where bash starts to read a command to where it ends, with nothing but blanks
    and redirects around its words. Which command the walk gives a redirect to does not matter."""
    redirects, first_words = {}, {}
    for redirect in filter(None, map(_one_redirect, layer.redirects)):
        _plant(redirects, redirect)
    for words in commands:
        tree = first_words
        for word in words:
            tree = _plant(tree, word)
        tree[None] = words  # nothing follows the last word

    def after_gap(at: int) -> int:
        at = _BLANKS.match(source, at).end()
        while redirect := _find(source, at, redirects, spend):
            at = _BLANKS.match(source, redirect[0]).end()
        return at

    places = {}
    for match in _COMMAND_START.finditer(source):
        tree, last, at = first_words, None, after_gap(match.end())
        while word := _find(source, at, tree, spend):
            last, (end, tree) = at, word
            at = after_gap(end)
        if None in tree and _COMMAND_END.match(source, at):
            places[last] = tree[None]
    return places


def placed_in_source(
    source: str,
    layer: ShellLayer,
    wanted: list[int],
    budget: WalkBudget,
    spend: Callable[[int], None],
) -> list[int]:
    """Which of the ``wanted`` invocations (by index) bash passes exactly their published words,
    wherever they stand (``x=1; cmd``, ``( cmd )``). Weaker than ``published_in_full``, which
    also reads all text before a command: it serves only to add to a verdict.

    The walk can drop an argument, and it publishes no positions. So a command counts only where
    ``source`` holds it whole (``_places``). The same text can also be data (a string, a comment,
    a here-doc body) or belong to another command. So the source is walked once more, which
    spends ``budget``, with a mark on the last word at each such place: the command that carries
    the mark is the one that stands there. The search for the places calls ``spend``."""
    texts = {n: words for n in wanted if (words := _own_words(layer.invocations[n]))}
    places = _places(source, layer, list(dict.fromkeys(texts.values())), spend)
    # A mark in the line that ends a here-doc would change where it ends, so a place whose text
    # a delimiter holds gets a walk of its own.
    delimiters = "\n".join(r.display for r in layer.redirects if r.kind == "heredoc_redirect")
    together, alone = [], []
    for at, words in places.items():
        (alone if words[-1] in delimiters else together).append(at)
    placed = []
    for walked in filter(None, [together, *([at] for at in alone)]):
        pieces, done, carries = [], 0, {}
        for at in sorted(walked):
            *before, last = places[at]
            carries[(*before, f"M{at}_{last}")] = places[at]
            pieces += source[done:at], f"M{at}_"
            done = at
        marked = "".join([*pieces, source[done:]])
        # The marks add to the length. ``source`` itself met the size cap.
        size = len(marked.encode("utf-8", "surrogatepass"))
        shown = shell_layer(marked, budget, max_input_bytes=size)
        if shown.untrusted or len(shown.invocations) != len(layer.invocations):
            continue
        placed += [
            n
            for n, words in texts.items()
            if carries.get(_own_words(shown.invocations[n])) == words
        ]
    return placed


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


def _counted(operands: list[Word], *, in_place: bool = False) -> list[Word]:
    """The arguments ``printf`` writes a ``%n`` count to, given its format and arguments.
    Bash reuses the format until no argument is left. Every argument counts when an unread
    format, argument or time format hides which one ``%n`` takes. ``in_place``: only those from
    the first such word on, and one that is one argument for sure (``"$x"``) hides nothing."""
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
    if not in_place and ("(" in takes or not all(w.literal for w in arguments)):
        return arguments
    found = []
    for at, (word, taker) in enumerate(zip(arguments, cycle(takes))):
        if taker == "(" or not _is_one_argument(word):
            return found + arguments[at:]
        found += [word] if taker == "n" else []
    return found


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


# --- Variables that a builtin writes by name (§3, §5) ----------------------------------
#
# These rules only raise or reject. The loader-variable floor above also ends the reading of a
# script, so it keeps its own, shorter list: an array and `readonly` export nothing.

_VALUE_LETTERS = {
    **_NAME_WRITERS,
    "mapfile": "dnOsuCc", "readarray": "dnOsuCc", "compgen": "oAGWPSXFCV",
}
_DESTINATION_LETTERS = {**_DESTINATION_OPTIONS, "compgen": "V"}
# Options with which a declaration builtin only displays, acts on functions or takes the export
# mark away. `+p` displays as `-p` does, but `declare +f NAME` declares the variable.
_DISPLAYS = {"export": {"-f", "-n"}, "readonly": {"-f"}}
_DISPLAYS |= dict.fromkeys(NAMEREF_BUILTINS, {"-f", "-F", "-p", "+p"})
# A variable, or an element of one (`read 'a[0]'` writes `a`).
_VARIABLE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(?:\[.*\])?", re.S)
# A variable that an arithmetic expression assigns or steps: `x=1`, `x+=1`, `x++`, `--x`. A `]`
# stands for its subscript (`_arithmetic_writes`). Bash gives a `++` to the variable before it, so
# `x+++y` only reads `y`. The `ff` of `16#ff---y` is no variable, and bash steps `y` there. So the
# first alternative takes a name only at the start or behind an operator or a blank.
_ARITHMETIC_WRITE = re.compile(
    r"(?<![^\s(,?:=!~<>|&^*/%+-])([A-Za-z_][A-Za-z0-9_]*)\]?\s*(?:\+\+|--)"
    r"|(?:\+\+|--)\s*([A-Za-z_][A-Za-z0-9_]*)"
    r"|(?<![A-Za-z0-9_${])([A-Za-z_][A-Za-z0-9_]*)"
    r"(?=\]?\s*(?:\+\+|--|(?:<<|>>|[-+*/%&^|])?=(?!=)))"
)


class _Argv(NamedTuple):
    """What ``command_head`` reads of an ``Invocation``."""

    words: list[Word]
    time_reserved: bool = False


def _declared(name: str, operands: list[Word]) -> tuple[set[str], list[Word]]:
    """The options of a declaration builtin, one letter each with its sign, and the words after
    them. Bash looks at every option, in any order."""
    signs = ("-", "+") if name in NAMEREF_BUILTINS else ("-",)
    options: set[str] = set()
    for at, word in enumerate(operands):
        if word.text == "--":
            return options, operands[at + 1 :]
        if not word.literal or len(word.text) < 2 or word.text[0] not in signs:
            return options, operands[at:]
        options |= {word.text[0] + letter for letter in word.text[1:]}
    return options, []


def _anywhere(name: str, operands: list[Word]) -> list[Word]:
    """Every word that may name a variable when the place of the words is not known, also one
    joined to an option (``-aNAME``)."""
    found = list(operands)
    if letters := _DESTINATION_LETTERS.get(name):
        joined = (re.fullmatch(rf"-[A-Za-z]*?[{letters}](.+)", w.text, re.S) for w in operands)
        found += [Word(m[1], True, m[1]) for m in joined if m]
    return found


def _written_words(name: str, operands: list[Word]) -> list[Word]:
    """The operands and option values that name a variable the builtin ``name`` writes or exports.
    Where an unread word hides which one that is, every word after it counts. An option value that
    is one argument for sure (``"$x"``) hides nothing, and after `--` no word is an option."""
    if name in DECLARATION_BUILTINS:
        options, named = _declared(name, operands)
        return [] if options & _DISPLAYS[name] else named
    if name == "getopts":
        ended = bool(operands) and operands[0].text == "--"
        operands = operands[ended:]
        # An unread option string can be `--` itself, and then the name comes one word later.
        last = 2 if ended or all(w.literal for w in operands[:1]) else 3
        sure = all(map(_is_one_argument, operands[:last]))
        return operands[1:last] if sure else operands[1:]
    if name not in _VALUE_LETTERS:
        return []
    operands, names, ended = list(operands), [], False
    while operands and operands[0].literal and re.match(r"-.", operands[0].text, re.S):
        option = operands.pop(0).text
        if ended := option == "--":
            break
        for end, letter in enumerate(option[1:], start=2):
            if letter not in _VALUE_LETTERS[name]:
                continue
            value = Word(option[end:], True, option[end:])
            if not value.text and operands:
                if not _is_one_argument(operands[0]):
                    # `read -p $p -p NAME x`: an empty $p makes NAME a destination.
                    return names + _anywhere(name, operands)
                value = operands.pop(0)
            if letter in _DESTINATION_LETTERS.get(name, ""):
                names = [value]  # bash writes only the last one given
            break
    if not ended and operands and not operands[0].literal:
        return names + _anywhere(name, operands)  # `wait $o NAME`: $o may be `-p`
    if name == "printf":
        return names + _counted(operands, in_place=True)
    if name in ("mapfile", "readarray"):
        # The first argument is the array, and an unread word may be none.
        first = next((n for n, w in enumerate(operands, 1) if _is_one_argument(w)), None)
        return operands[:first]
    if names or name in ("wait", "compgen"):
        return names  # `read -a ARRAY` ignores further names; `wait` takes job ids
    return operands


def _references(name: str, operands: list[Word]) -> list[tuple[str, str]]:
    """The namerefs this command makes, each with the target it gives (``declare -n r=NAME``)."""
    if name not in NAMEREF_BUILTINS:
        return []
    options, named = _declared(name, operands)
    if "-n" not in options or options & _DISPLAYS[name]:
        return []
    pairs = (w.text.partition("=") for w in named)
    return [(reference.removesuffix("+"), target) for reference, _, target in pairs]


def _operands(command: Invocation | _Argv) -> tuple[str, list[Word]]:
    """The command name, behind ``command`` and ``builtin``, and the words after it. The name is
    ``""`` when it cannot be read."""
    head = command_head(command)
    if head is None or not head.literal:
        return "", []
    words = list(command.words)
    return head.text, words[words.index(head) + 1 :]


def _arithmetic_writes(expression: str) -> list[str]:
    """The variables that an arithmetic expression assigns or steps (``x=1``, ``x[y[0]]+=1``,
    ``--x``). A subscript is an expression of its own. The variable of one without an end counts,
    because a quoted or unread bracket can hide the write."""
    levels, outer, level = [], [], ""
    for part in re.split(r"([][])", expression):
        if part == "[":
            outer.append(level)
            level = ""
        elif part == "]" and outer:
            levels.append(level)
            level = outer.pop() + "]"
        else:
            level += part
    levels += [level, *(unclosed + "++" for unclosed in outer)]
    return [m[m.lastindex] for text in levels for m in _ARITHMETIC_WRITE.finditer(text)]


def _names_written(command: Invocation | _Argv) -> list[str]:
    """The variables this one command writes or exports by a word, or makes a nameref to. A name
    counts as far as its text shows, whatever quotes it has (``$'NAME'``)."""
    name, operands = _operands(command)
    if name == "let":
        return [written for w in operands for written in _arithmetic_writes(w.text)]
    texts = [w.text for w in _written_words(name, operands)]
    texts += [target for _, target in _references(name, operands)]
    return [m[1] for m in map(_VARIABLE.fullmatch, texts) if m]


def forwarded_writes(argv: list[Word]) -> list[str]:
    """``builtin_writes`` for a command that the walker saw only as the arguments of a shell."""
    return _names_written(_Argv(argv))


def builtin_writes(layer: ShellLayer) -> list[str]:
    """The variables that a builtin writes or exports through an operand or an option value, which
    the walker publishes only as words, and the target of a nameref. Not tracked: scope, order and
    whether bash accepts the other options."""
    names, references = [], set()
    for invocation in layer.invocations:
        names += _names_written(invocation)
        references |= {reference for reference, _ in _references(*_operands(invocation))}
    for assignment in layer.assignments:  # `declare -n r; r=NAME`
        if assignment.name in references and assignment.value is not None:
            target = _VARIABLE.fullmatch(assignment.value.text)
            names += [target[1]] if target else []
    return names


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
    stores = False
    for invocation in layer.invocations:
        head = command_head(invocation)
        if head is None:
            continue
        if not head.literal or head.text in ("popd", *SHELL_RUNNERS):
            moves = True
        elif head.text in CODE_LATER:
            stores = True
        elif head.text in _CWD_CHANGERS and not _cd_placed(invocation, head):
            moves = True
    layer.cwd_unplaced = moves
    layer.moves_cwd = moves = moves or stores
    if not moves or not any(r.relative for r in layer.redirects):
        return
    why = "target relative to a cwd or ~ the command moves where the gate cannot place it"
    layer.redirects = [
        replace(r, accepted=False, why=why, relative=False) if r.relative else r
        for r in layer.redirects
    ]
