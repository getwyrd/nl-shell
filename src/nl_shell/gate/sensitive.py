"""Sensitive locations (spec ``policy-gate/v1`` §8) and the file-type rule of §2 (issue #190).

``load`` reads ``sensitive.toml`` from the folder of the target the caller selected, under the
rules of its allowlist. A file that cannot be used is not an empty list: ``load`` then returns
None, and no command stays a read-only candidate.

``Files`` holds what one ``classify`` call knows about the file system: that list, the working
directory and the home directory the caller passed, and every lookup made so far. It reads
metadata only (``lstat`` and ``readlink``). No file, device or FIFO is opened.

``Files.check`` judges one simple command and ``Files.check_redirects`` the input redirects of
one text. Both only raise a class, add reasons and set the ``secret`` label. The gate has no
reviewed operand grammar for most commands, so every argument that it can read as one path is
taken for a file (§8.1). That over-reads on purpose. Only for a read-only candidate, the
operands that its allowlist entry declares as text are left out (``allowlist.Shape.texts``). The
file-type rule goes by the file operands of the same reading (``allowlist.Shape.files``).
"""

from __future__ import annotations

import os
import posixpath
import stat
import tomllib
from collections import deque
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from functools import lru_cache
from typing import NamedTuple

from nl_shell import targets
from nl_shell.gate import allowlist, ownership, parse, rules
from nl_shell.gate.parse import Invocation, Word

SENSITIVE_FILE = "sensitive.toml"
SECRET = "secret"
CONTEXT = "file assessment context unavailable"
UNAVAILABLE = "sensitive locations unavailable"
NOT_REGULAR = "not a regular file"
MISSING = "does not exist"
UNCHECKED = "cannot be checked"
BUDGET = "path lookup budget exhausted"

# Lookups (``lstat``, ``readlink``) that one ``classify`` call may make. Plain paths cannot use
# them up within the input size cap. Chains of links can.
MAX_LOOKUPS = 16384
MAX_LINKS = 40  # as the kernel: a path through more links fails there too
MAX_STEPS = 4096  # path components that one walk follows

# §8.6: the files of a process that are not sensitive.
PROC_OPEN = frozenset(("status", "stat", "limits"))

# §8.2: the readers that go down a tree. For each: the option letters and the long options that
# make it one, and the words that do. None: it always is one.
_GREP = ("rR", ("recursive", "dereference-recursive"), ())
RECURSIVE_READERS: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]] | None] = {
    "grep": _GREP,
    "egrep": _GREP,
    "fgrep": _GREP,
    "cp": ("rRa", ("recursive", "archive"), ()),
    "find": ("", (), ("-exec", "-execdir", "-ok", "-okdir")),
    "tar": None,
    "rsync": None,
}

# What changes the working directory of the shell. `parse` knows more (`eval`, a function).
_MOVERS = frozenset(("cd", "pushd", "popd"))
# Stand-ins for a directory the caller did not pass. No lookup is made below them.
_NO_CWD = "/\0cwd"
_NO_HOME = "/\0home"
_UNKNOWN = -1
_STDIN_TARGETS = frozenset(("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"))
# Names for the descriptors of the process that opens them. What they reach is not a fact of
# the file system, and for the gate they would lead to its own descriptors.
_DESCRIPTORS = frozenset(("/dev/fd", "/dev/stdin", "/dev/stdout", "/dev/stderr"))
_KEYS = frozenset(("paths", "names", "env_dumpers"))


@dataclass(frozen=True)
class Locations:
    """The ``sensitive.toml`` of one target. ``env_dumpers`` holds each entry as its words."""

    paths: tuple[str, ...] = ()
    names: tuple[str, ...] = ()
    env_dumpers: tuple[tuple[str, ...], ...] = ()


# No target was selected: only the `/proc` rule applies (§8.6).
NONE = Locations()


class Finding(NamedTuple):
    """What this step holds against one command. Each reason makes it at least ``mutating``."""

    reasons: tuple[str, ...] = ()
    locations: tuple[str, ...] = ()
    secret: bool = False


def _strings(doc: dict, key: str) -> list[str]:
    values = doc.get(key, [])
    if not isinstance(values, list) or not all(
        isinstance(value, str) and value and "\0" not in value for value in values
    ):
        raise ValueError(f"invalid {key}")
    return values


@lru_cache(maxsize=8)
def _decode(contents: bytes) -> Locations:
    doc = tomllib.loads(contents.decode("utf-8"))
    if not doc.keys() <= _KEYS:
        raise ValueError("unknown key")
    paths = _strings(doc, "paths")
    # Only `~` and the root can place an entry.
    if not all(path.startswith(("/", "~/")) or path == "~" for path in paths):
        raise ValueError("a path is not absolute")
    names = _strings(doc, "names")
    if any("/" in name for name in names):
        raise ValueError("a name holds a slash")
    dumpers = tuple(tuple(entry.split()) for entry in _strings(doc, "env_dumpers"))
    if not all(dumpers):
        raise ValueError("an empty env_dumpers entry")
    return Locations(tuple(paths), tuple(names), dumpers)


def load(
    target: targets.Target | None, report: ownership.Report | None = None
) -> Locations | None:
    """The sensitive locations of the selected target. None when its ``sensitive.toml`` is missing,
    unreadable, malformed, too large or outside the target's folder, and when another user could
    change it (``allowlist.read_file``)."""
    contents = allowlist.read_file(target, SENSITIVE_FILE, report)
    if contents is None:
        return None
    try:
        return _decode(contents)
    except (ValueError, RuntimeError):
        return None


def moves(layer: parse.ShellLayer) -> bool:
    """Whether the text can change the working directory or ``HOME`` of its shell, wherever to.
    ``cd /tmp`` counts: the gate does not follow a move."""
    if layer.moves_cwd or any(not a.name or a.name == "HOME" for a in layer.assignments):
        return True
    if "HOME" in parse.builtin_writes(layer):
        return True
    for invocation in layer.invocations:
        head = parse.command_head(invocation)
        if head is None:
            continue
        if not head.literal or head.text in _MOVERS:
            return True
        if head.text == "unset" and any(
            not word.literal or word.text == "HOME" for word in invocation.words
        ):
            return True
    return False


class _Arg(NamedTuple):
    """One argument read as a path."""

    text: str  # as bash passes it on, a leading `~` not yet replaced
    tilde: bool  # bash replaces that `~` with HOME
    whole: bool = True  # False: only the literal directory part of a glob


def _read(word: Word) -> list[_Arg]:
    """The paths that ``word`` can be read as: none for a word that bash expands in a way the gate
    does not follow (``$x``, ``~user``, a brace list). For a glob it is the literal directory
    part."""
    if word.literal:
        return [_Arg(word.text, False)]
    parts = word.parts or ()
    if not parts:
        return []
    if all(part.literal or part.quoting == "ansi-c" for part in parts):
        return [_Arg(word.text, False)]  # `$'…'`: the text is what bash decodes
    causes = parse.lex_word(word.source)[1]
    tilde = not parts[0].literal and parts[0].source == "~"
    if tilde and all(part.literal for part in parts[1:]):
        rest = "~" + "".join(part.text for part in parts[1:])
        if causes == {"leading-tilde"}:
            return [_Arg(rest, True)]
        if causes == {"tilde"}:
            # `~"/x"`: bash expands no tilde before a quoted slash, and the walker's parts show
            # one. Both readings count.
            return [_Arg(rest, True), _Arg(rest, False)]
        return []
    if "glob" in causes and causes <= {"glob", "leading-tilde"}:
        lead = []
        for part in parts[tilde:]:
            if not part.literal:
                break
            lead.append(part.text)
        folder, slash, _ = "".join(lead).rpartition("/")
        if tilde:
            return [_Arg("~" + folder + slash, True, False)]
        return [_Arg(folder + slash or ".", False, False)]
    return []


def _arguments(words: tuple[Word, ...], texts: frozenset[int] = frozenset()) -> list[_Arg]:
    """§8.1 without an operand grammar: every argument that can be read as one path. An option
    word before ``--`` is none, apart from the value of a literal ``--name=value``. The names
    of the command's own stdin are none either, and neither are the words (by ``id``) that the
    command's allowlist entry reads as text (``texts``)."""
    found: list[_Arg] = []
    options = True
    for word in words:
        text = word.text
        if options and word.literal and text == "--":
            options = False
        elif id(word) in texts:
            continue
        elif options and text.startswith("-") and text != "-":
            value = text.partition("=")[2]
            if word.literal and text.startswith("--") and value:
                found.append(_Arg(value, False))
        elif not allowlist.names_stdin(word):
            found += _read(word)
    return found


def _recursive(words: tuple[Word, ...]) -> bool:
    """Whether the command is one of ``RECURSIVE_READERS`` in its recursive form (§8.2). The
    reader may stand behind a wrapper (``sudo grep -r``), so every word is looked at."""
    for n, word in enumerate(words):
        name = posixpath.basename(word.text)
        if name not in RECURSIVE_READERS:
            continue
        form = RECURSIVE_READERS[name]
        if form is None:
            return True
        letters, longs, exact = form
        for later in words[n + 1 :]:
            text = later.text
            if text in exact:
                return True
            if text.startswith("--"):
                # The option parsers take an unambiguous start of a long name.
                option = text[2:].partition("=")[0]
                if option and any(long.startswith(option) for long in longs):
                    return True
            elif text.startswith("-") and any(letter in letters for letter in text[1:]):
                return True
    return False


def _input_targets(redirects) -> list[Word]:
    """The targets of the redirects that open a file for reading."""
    return [
        r.target
        for r in redirects
        if r.kind == "file_redirect" and r.operator in ("<", "<>") and r.target is not None
    ]


def _under(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip("/") + "/")


def _name(path: str) -> str:
    return posixpath.basename(path.rstrip("/"))


def _components(path: str) -> list[str]:
    """The components of ``path``. A ``.`` stays, and a trailing slash counts as one: the kernel
    takes neither after a name that is no directory."""
    parts = [part for part in path.split("/") if part]
    return [*parts, "."] if parts and path.endswith("/") else parts


def _is_process(name: str) -> bool:
    return name in ("self", "thread-self") or name.isascii() and name.isdigit()


@dataclass
class _Walk:
    """Where a path leads, link by link."""

    # Every link on the way, by where the link itself is kept, and where the path ends. A
    # directory that the path only passes through is not in it.
    visited: list[str] = field(default_factory=list)
    # The locations that stand for the whole path: each link that it is, and where it ends.
    ends: list[str] = field(default_factory=list)
    # The `/proc/<pid>/` path that it reached (§8.6). The walk stops there.
    proc: str | None = None
    # found | missing | unknown. After the first component that is not found the rest is
    # taken as written.
    state: str = "found"
    mode: int = 0  # the ``st_mode`` of the file it ends at, when found


class Files:
    """What one ``classify`` call knows about the file system (module docstring).

    ``listed`` is the target's list, ``NONE`` without a target, or None when the target's file
    cannot be used. ``cwd`` and ``home`` are absolute paths, or None when the caller did not
    pass them: the gate never takes either from its own process."""

    def __init__(self, listed: Locations | None, cwd: str | None, home: str | None) -> None:
        self.listed = listed
        self.cwd = cwd
        self.home = home
        self._left = MAX_LOOKUPS
        self._modes: dict[str, int | None] = {}
        self._links: dict[str, str | None] = {}
        self._ends: list[tuple[str, tuple[str, ...]]] | None = None

    # --- lookups ------------------------------------------------------------------------

    def _spend(self) -> None:
        self._left -= 1
        if self._left < 0:
            raise parse.GateFailure(BUDGET)

    def _mode(self, path: str) -> int | None:
        """``st_mode`` of ``path`` itself. None when nothing is there, ``_UNKNOWN`` when the
        gate cannot tell."""
        if path not in self._modes:
            mode: int | None = _UNKNOWN
            if "\0" not in path:
                self._spend()
                try:
                    mode = os.lstat(path).st_mode
                except (FileNotFoundError, NotADirectoryError):
                    mode = None
                except (OSError, ValueError):
                    pass
            self._modes[path] = mode
        return self._modes[path]

    def _link(self, path: str) -> str | None:
        if path not in self._links:
            self._spend()
            try:
                self._links[path] = os.readlink(path)
            except (OSError, ValueError):
                self._links[path] = None
        return self._links[path]

    def _walk(self, path: str) -> _Walk:
        """Follow the absolute ``path`` as the kernel does: every link in the chain, and ``..``
        from where the links lead."""
        walk = _Walk()
        todo = deque(_components(path))
        parts: list[str] = []
        links = steps = 0
        while todo:
            name = todo.popleft()
            steps += 1
            if steps > MAX_STEPS:
                walk.state = "unknown"
            if name == ".":
                continue
            if name == "..":
                if parts:
                    parts.pop()
                continue
            if parts == ["proc"] and _is_process(name):
                rest = [name, *(part for part in todo if part != ".")]
                if name == "thread-self" or len(rest) != 2 or rest[1] not in PROC_OPEN:
                    walk.proc = "/proc/" + "/".join(rest)
                    walk.visited.append(walk.proc)
                    walk.ends.append(walk.proc)
                    return walk
                # `/proc/self` is a link to the gate's own process. It is not followed: the
                # three open files look the same for every process.
                parts.append(name)
                continue
            parts.append(name)
            here = "/" + "/".join(parts)
            if here in _DESCRIPTORS:
                walk.state = "unknown"
                walk.visited.append(here)
                walk.ends.append("/".join((here, *todo)))
                return walk
            if walk.state != "found":
                continue
            mode = self._mode(here)
            if mode is None:
                walk.state = "missing"
            elif mode == _UNKNOWN:
                walk.state = "unknown"
            elif stat.S_ISLNK(mode):
                walk.visited.append(here)
                if not todo:
                    walk.ends.append(here)
                target = self._link(here)
                links += 1
                if not target or links > MAX_LINKS:
                    walk.state = "unknown"
                    continue
                parts.pop()
                if target.startswith("/"):
                    parts.clear()
                todo.extendleft(reversed(_components(target)))
            elif todo and not stat.S_ISDIR(mode):
                walk.state = "missing"
        here = "/" + "/".join(parts)
        walk.visited.append(here)
        walk.ends.append(here)
        if walk.state == "found":
            mode = self._mode(here)
            if mode is None:
                walk.state = "missing"
            elif mode == _UNKNOWN or stat.S_ISLNK(mode):
                walk.state = "unknown"
            else:
                walk.mode = mode
        return walk

    # --- placing and matching -----------------------------------------------------------

    def _place(self, arg: _Arg) -> str:
        if arg.tilde:
            return (self.home or _NO_HOME) + arg.text[1:]
        if arg.text.startswith("/"):
            return arg.text
        return (self.cwd or _NO_CWD) + "/" + arg.text

    def _placed(self, arg: _Arg, moved: bool) -> bool:
        """Whether the gate knows where ``arg`` is, so that a look at the file says something."""
        if arg.tilde:
            return self.home is not None and not moved
        return arg.text.startswith("/") or self.cwd is not None and not moved

    def _listed(self) -> list[tuple[str, tuple[str, ...]]]:
        """Each listed path as the file writes it, with the locations that it stands for."""
        if self._ends is None:
            self._ends = [
                (entry, tuple(self._walk(self._place(_Arg(entry, entry.startswith("~")))).ends))
                for entry in (self.listed or NONE).paths
            ]
        return self._ends

    def _location(self, arg: _Arg, walk: _Walk, recursive: bool) -> str | None:
        """The sensitive location that ``arg`` reads (§8.1, §8.2, §8.6), as the reason names
        it."""
        if walk.proc is not None:
            return walk.proc
        listed = self._listed()
        for entry, places in listed:
            if any(_under(seen, place) for seen in walk.visited for place in places):
                return entry
        if arg.whole:
            names = (self.listed or NONE).names
            if any(fnmatchcase(_name(arg.text), pattern) for pattern in names):
                return arg.text
            for end in walk.ends:
                if any(fnmatchcase(_name(end), pattern) for pattern in names):
                    return f"{arg.text} -> {_name(end)}"
        if recursive:
            for entry, places in listed:
                if any(
                    place != end and _under(place, end) for end in walk.ends for place in places
                ):
                    return entry
        return None

    def _type_fault(self, arg: _Arg, moved: bool) -> str | None:
        """Why ``arg`` is not known to be an existing regular file (§2). None for one that is, and
        for one that the gate cannot place: ``CONTEXT`` covers that."""
        if not self._placed(arg, moved):
            return None
        shown = arg.text or "''"
        if not arg.text:
            return f"{MISSING}: {shown}"
        walk = self._walk(self._place(arg))
        if walk.proc is not None:
            return None  # §8.6 has named it
        if walk.state == "unknown":
            return f"{UNCHECKED}: {shown}"
        if walk.state == "missing":
            return f"{MISSING}: {shown}"
        if not stat.S_ISREG(walk.mode):
            return f"{NOT_REGULAR}: {shown}"
        return None

    def _dumps_environment(self, invocation: Invocation) -> bool:
        """Whether the words of the command start with an ``env_dumpers`` entry (§8.4)."""
        head = parse.command_head(invocation)
        if head is None or not head.literal or not self.listed:
            return False
        words = invocation.words
        start = next((n for n, word in enumerate(words) if word is head), 0)
        texts = [posixpath.basename(head.text)]
        texts += [word.text if word.literal else None for word in words[start + 1 :]]
        return any(tuple(texts[: len(entry)]) == entry for entry in self.listed.env_dumpers)

    # --- the checks ---------------------------------------------------------------------

    def check(
        self,
        invocation: Invocation,
        policy: rules.Policy,
        allowed: allowlist.Allowlist,
        *,
        candidate: bool,
        moved: bool,
        nested: bool,
    ) -> Finding:
        """§8 and the §2 file-type rule for one simple command.

        ``candidate``: the allowlist step left it ``read-only``. ``moved``: its text can change
        the working directory or ``HOME`` (``moves``). ``nested``: another shell than the session
        runs it, or the session runs it later, so where it runs is not known."""
        reasons: list[str] = []
        locations: list[str] = []

        def add(reason: str | None) -> None:
            if reason and reason not in reasons:
                reasons.append(reason)

        shape = allowlist.shape(invocation, policy, allowed)
        # The pattern of `grep token f` is no path. Only a full match proves which operand the
        # program takes for the text, so for any other command every argument counts as before.
        texts = frozenset(map(id, shape.texts)) if shape and candidate else frozenset()
        args = _arguments(invocation.words[1:], texts)
        if shape is not None:
            # A value that the entry's grammar reads attached to its option (`-Ipattern`).
            seen = {arg.text for arg in args}
            for _, value in shape.options:
                if value is not None and value.literal and value.text not in seen:
                    args.append(_Arg(value.text, False))
        recursive = _recursive(invocation.words)
        # An empty argument names no file. A command that takes it for the cwd reads that.
        args = [arg if arg.text else _Arg(".", False, False) for arg in args]
        walks = [(arg, self._walk(self._place(arg))) for arg in args]
        for arg, walk in walks:
            location = self._location(arg, walk, recursive)
            if location is not None and location not in locations:
                locations.append(location)

        if shape is not None and shape.entry.stdin:
            # §2: what a content reader reads must be an existing regular file.
            for word in shape.files:
                read = _read(word)
                if len(read) == 1 and read[0].whole and not allowlist.names_stdin(word):
                    add(self._type_fault(read[0], moved))

        if candidate:
            if self.listed is None or self.listed is NONE:
                add(UNAVAILABLE)
            targets_ = [w.text if w.literal else "" for w in _input_targets(invocation.redirects)]
            absolute = (
                bool(args)
                and all(not arg.tilde and arg.text.startswith("/") for arg in args)
                and all(text.startswith("/") for text in targets_)
            )
            if self.cwd is None or self.home is None or nested or moved and not absolute:
                add(CONTEXT)
            else:
                if not args:
                    # A command without a path argument reads where it stands.
                    here = _Arg(self.cwd, False, False)
                    location = self._location(here, self._walk(self.cwd), False)
                    if location is not None and location not in locations:
                        locations.append(location)
                for arg, walk in walks:
                    if walk.state == "unknown" and walk.proc is None:
                        add(f"{UNCHECKED}: {arg.text}")

        return Finding(
            (*(f"reads {location}" for location in locations), *reasons),
            tuple(locations),
            bool(locations) or self._dumps_environment(invocation),
        )

    def check_redirects(self, layer: parse.ShellLayer, *, moved: bool, types: bool) -> Finding:
        """§8 for every input redirect of one text, on a simple command or on a group: ``cat <f``
        reads ``f`` as ``cat f`` does. ``types``: the text holds a read-only candidate, so the
        §2 file-type rule applies as well. Without one every command is at least ``mutating``
        already, and a redirect from ``/dev/null`` gets no reason."""
        reasons: list[str] = []
        locations: list[str] = []
        for target in _input_targets(layer.redirects):
            text = target.text
            if text.startswith("/"):
                text = posixpath.normpath("/" + text.lstrip("/"))
            if text in _STDIN_TARGETS:
                continue  # the stdin of the shell, which the allowlist step judges
            read = _read(target)
            for arg in read:
                if not arg.text:
                    continue
                location = self._location(arg, self._walk(self._place(arg)), False)
                if location is not None and location not in locations:
                    locations.append(location)
            if types and len(read) == 1 and read[0].whole:
                fault = self._type_fault(read[0], moved)
                if fault and fault not in reasons:
                    reasons.append(fault)
        return Finding(
            (*(f"reads {location}" for location in locations), *reasons),
            tuple(locations),
            bool(locations),
        )
