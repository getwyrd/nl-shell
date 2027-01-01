"""Reviewed per-target command semantics, applied solely to bashwalker's published facts."""

from __future__ import annotations

import posixpath
import re
import tomllib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from functools import cache, lru_cache
from glob import escape
from itertools import pairwise, takewhile
from typing import NamedTuple

from bashwalker.core import DECLARATION_BUILTINS

from nl_shell import targets
from nl_shell.gate import braces, ownership, uutils_env
from nl_shell.gate.parse import (
    CODE_VARIABLES,
    DECLARED_NAME,
    RANK,
    GateFailure,
    Invocation,
    ShellLayer,
    Word,
    any_named,
    appended_names,
    forwarded_writes,
    lex_word,
    make_word,
    may_fill_array,
    may_keep_stdin,
    named_descriptor,
    names_a_file,
    redirects_may_keep_stdin,
    text_end,
    writes_unread_element,
)

NOT_ALLOWLISTED = "not allowlisted"
OPAQUE = "runs code the gate cannot read"
FEED = "forbidden stdin feed"
UNREADABLE = "unreadable command word"
INDETERMINATE = "indeterminate inner command"
OPENS_SHELL = "opens a shell"
MODES = {
    "operands",
    "argv",
    "text",
    "interpreter",
    "shell",
    "find",
    "assignments",
    "keywords",
    "signal",
    "refspec",
    "subcommands",
    "replace-argv",
    "stored",
    "declare",
}
CODE_EFFECTS = {"text", "file-code", "stored", "split", "shell-program"}
EFFECTS = {
    "recursive",
    "recursive-removal",
    "destructive",
    "forbid-stdin",
    "forbid-prompt",
    "forbid-askpass",
    "shell",
    "stdin-file",
    "stdin-tty",
    "replace",
    "query",
    "query-names",
    "signal",
    "kill",
    "target-all",
    "assignment",
    "child-variable",
    "environment-file",
    "names",
    "stdin-script",  # the shell reads its script from stdin, whatever its operands are
} | CODE_EFFECTS
# Reviewed split-string implementations a target row can select.
SPLIT_GRAMMARS = {"uutils": uutils_env.expand}
ARITIES = ("flags", "required", "optional", "maybe_next", "union", "two")
# What an option of a shell opener does.
OPENER_EFFECTS = {
    "query",  # the program starts nothing, whatever else it gets
    "no-script",  # a mode that reads no script; the last mode counts
    "stdin-script",  # a mode that reads one
    "script-file",  # its value names the script; the last one counts
    "text",  # its value is text for the shell
    "starts-operands",  # the operands are a command
    "moves-cwd",  # the shell starts in another directory
}
# How a builtin gives the code that it stores for later.
STORE_FORMS = {
    "handler",  # the first operand, before the signals
    "definitions",  # each operand is NAME=CODE
    "command",  # the value of an option
    "key",  # the value of an option, behind a quoted key sequence
}


class Stored(NamedTuple):
    """Code that a command or an assignment leaves for bash to run later (§4.1, *Stored code*)."""

    # All of the code, when the gate can read it.
    text: str | None = None
    # Else the literal words before the expansion that it ends in, if it has that form.
    prefix: tuple[str, ...] = ()
    # Bash may run other code than ``text``: the floor applies.
    opaque: bool = True
    # The code may run with a feed as its stdin.
    fed: bool = False


class Script(NamedTuple):
    """Text that a shell of the command runs and that the gate does not assess in full. The gate
    reads it only for the code that it stores (§4.1, *Stored code*)."""

    # None stands for the here-feed of the command, until ``classify`` fills it in.
    text: str | None
    # The shell that runs it may have a feed as its stdin.
    fed: bool = False


@dataclass(frozen=True)
class Verdict:
    cls: str
    reasons: tuple[str, ...] = ()
    rejected: bool = False
    # The command's here-input is a script, and these rules classed that script.
    stdin_classed: bool = False
    # The text of the command's own feed, when a shell that it opens takes that for its script
    # (§4.1).
    script: str | None = None
    # That shell may start in another working directory or root.
    moves_cwd: bool = False
    # The code that the command stores for later.
    stored: tuple[Stored, ...] = ()
    # The scripts of the shells that the command starts, which are read only for such code.
    scripts: tuple[Script, ...] = ()


@dataclass(frozen=True)
class Rule:
    mode: str
    floor: str
    reason: str
    options: dict[str, str]
    effects: dict[str, str]
    subs: dict[str, Rule]
    reserved: Rule | None
    attrs: dict


class Opener(NamedTuple):
    """A program that opens a shell, or queues shell text, when it gets no command of its own.
    These facts only add to the verdict that the program has without them."""

    grammar: Rule
    # The first word is an operand, unless it starts with `-`.
    leading: bool
    # The operands before the command. Options may follow them.
    skip: int
    # Whether the operands after that are a command, and whether it is a shell that starts.
    command: bool
    shell: bool
    # The operands are a user, after an optional `-`, and then arguments of the shell.
    login: bool
    moves_cwd: bool
    # The words after which all others are arguments of a shell. That is `/bin/bash`, unless the
    # value of this option before them names another program.
    shell_after: frozenset[str]
    shell_option: str


class Storer(NamedTuple):
    """A builtin that stores code for later. These facts only add to the verdict of its row."""

    grammar: Rule
    form: str
    # The code runs while the builtin does, so with its stdin.
    now: bool


class FeedFacts(NamedTuple):
    """The target's commands that do not hand the feed of their shell to what they name."""

    data: frozenset[str]
    data_without_options: frozenset[str]
    data_without_long_options: frozenset[str]
    starts_next_word: frozenset[str]


class Policy(NamedTuple):
    rows: dict[str, Rule]
    dynamic: Rule
    forbidden_names: frozenset[str]
    system_dirs: frozenset[str]
    system_dir_links: dict[str, str]
    loader_variables: frozenset[str]
    feed_facts: FeedFacts
    openers: dict[str, Opener]
    storers: dict[str, Storer]


def system_command_path(path: str, system_dirs: frozenset[str]) -> str | None:
    """Return the lexical spelling when the absolute path has a reviewed parent."""
    if path.startswith("/"):
        normalized = posixpath.normpath("/" + path.lstrip("/"))
        if posixpath.dirname(normalized) in system_dirs:
            return normalized
    return None


def resolve_links(path: str, links: Mapping[str, str]) -> str:
    """The absolute ``path`` as the kernel walks it, when ``links`` (link to resolved directory)
    are all the symlinks there are: it follows a link before it applies the ``..`` behind it."""
    deepest = max((link.count("/") for link in links), default=0)
    parts: list[str] = []
    for part in path.split("/"):
        if part == "..":
            del parts[-1:]
        elif part not in {"", "."}:
            parts.append(part)
            # A long path is not joined again for each of its components.
            target = links.get("/" + "/".join(parts)) if len(parts) <= deepest else None
            if target is not None:
                parts = target.strip("/").split("/")
    return "/" + "/".join(parts)


def command_path_reason(name: str, system_dirs: frozenset[str]) -> str | None:
    """§2: why a literal command word written as a path is at least ``mutating``."""
    if "/" not in name:
        return None
    if system_command_path(name, system_dirs) is None:
        return f"command word is a path outside the system directories: {name}"
    if name.endswith("/") or {".", ".."}.intersection(name.split("/")):
        return f"command path has a trailing slash or dot component: {name}"
    return None


def _strings(xs):
    if not isinstance(xs, list) or not all(isinstance(s, str) and s for s in xs):
        raise ValueError("expected an array of names")
    return xs


def _rule(data, system_dirs, parent_options=None):
    fields = {
        "mode",
        "floor",
        "reason",
        "effects",
        "sub",
        "grammar",
        "no_command",
        "terminal",
        "feed",
        "assignments",
        "clean_environment",
        "split_grammar",
        "split_unproven",
        "literal_command",
        "literal_stdin",
        "forwards",
        "partial_evidence",
        "skip",
        "permute",
        "operand_role",
        "reserved",
        "inherit_options",
        "when",
        "glob",
        "actions",
        "exec_actions",
        "plus_actions",
        "null_stdin_actions",
        "replaces_stdin",
        "passes_stdin",
        "names_unproven",
        "postfix",
    }
    if data.keys() - fields - set(ARITIES):
        raise ValueError("unknown command-policy field")
    mode = data["mode"]
    floor = data.get("floor", "mutating")
    if mode not in MODES or floor not in RANK or floor == "read-only":
        raise ValueError("invalid command semantics")
    if data.get("operand_role") not in {None, "stored-code", "names", "writes"}:
        raise ValueError("invalid operand role")
    for key in ("terminal", "no_command"):
        if key in data or mode in {"argv", "replace-argv", "shell", "interpreter"}:
            if data.get(key) not in {"floor", "shell", "code", "unknown-command"}:
                raise ValueError(f"invalid or missing {key}")
    options = {}
    if "inherit_options" in data:
        if data["inherit_options"] is not True or parent_options is None:
            raise ValueError("invalid option inheritance")
        options.update(parent_options)
    for arity in ARITIES:
        for opt in _strings(data.get(arity, [])):
            if (mode != "keywords" and not opt.startswith("-")) or opt in options or opt == "--":
                raise ValueError("invalid or duplicate option")
            options[opt] = arity
    effects = data.get("effects", {})
    if not isinstance(effects, dict) or set(effects) - options.keys():
        raise ValueError("effect has no option grammar")
    if set(effects.values()) - EFFECTS:
        raise ValueError("unknown option effect")
    if "stdin-script" in effects.values() and mode != "shell":
        raise ValueError("only a shell reads its script from stdin")
    grammar = data.get("grammar")
    if (
        data.get("operand_role") == "stored-code"
        or mode in {"text", "interpreter", "shell", "stored"}
        or CODE_EFFECTS.intersection(effects.values())
    ):
        if not isinstance(grammar, str) or not grammar:
            raise ValueError("code needs a grammar")
    for key in ("feed", "assignments", "permute", "glob"):
        if key in data and not isinstance(data[key], bool):
            raise ValueError(f"invalid {key}")
    for key, expected_mode in (("clean_environment", "argv"), ("literal_command", "shell")):
        if key in data:
            prefix = _strings(data[key])
            if mode != expected_mode or not prefix or not prefix[0].startswith("/"):
                raise ValueError(f"invalid {key} prefix")
    if "forwards" in data and (
        data["forwards"] is not True or mode != "shell" or effects.get("-c") != "text"
    ):
        raise ValueError("invalid command forwarding")
    if "partial_evidence" in data and (
        data["partial_evidence"] is not True
        or mode != "shell"
        or grammar != "bash"
        or effects.get("-c") != "text"
    ):
        raise ValueError("invalid partial evidence policy")
    if "split_grammar" in data or "split_unproven" in data:
        if (
            mode != "argv"
            or data.get("split_grammar") not in SPLIT_GRAMMARS
            or "split" not in effects.values()
            or not set(_strings(data.get("split_unproven", []))) <= options.keys()
        ):
            raise ValueError("invalid split-string policy")
    for key in ("replaces_stdin", "names_unproven"):
        if key in data and (data[key] is not True or mode not in {"argv", "replace-argv"}):
            raise ValueError(f"invalid {key}")
    if "passes_stdin" in data and (
        "replaces_stdin" not in data
        or not {p.partition(" ")[0] for p in _strings(data["passes_stdin"])} <= options.keys()
    ):
        raise ValueError("invalid stdin options")
    if "null_stdin_actions" in data and mode != "find":
        raise ValueError("stdin actions need a find grammar")
    for key in ("actions", "exec_actions", "plus_actions", "when", "postfix"):
        _strings(data.get(key, []))
    if "literal_stdin" in data:
        spec = data["literal_stdin"]
        if mode != "shell" or grammar != "bash" or not isinstance(spec, dict):
            raise ValueError("invalid literal stdin policy")
        if set(spec) != {"argv", "positional", "builtins", "declarations", "wrapper", "leaf"}:
            raise ValueError("invalid literal stdin fields")
        for key in ("argv", "positional", "builtins", "wrapper"):
            if not _strings(spec[key]):
                raise ValueError("empty literal stdin rule")
        if not isinstance(spec["declarations"], dict):
            raise ValueError("invalid literal stdin declarations")
        for names in spec["declarations"].values():
            _strings(names)
        for path in (spec["argv"][0], spec["wrapper"][0], spec["leaf"]):
            if not isinstance(path, str) or system_command_path(path, system_dirs) != path:
                raise ValueError("literal stdin executable needs an exact reviewed system path")
    if type(data.get("skip", 0)) is not int or data.get("skip", 0) < 0:
        raise ValueError("invalid operand count")
    if mode == "find":
        for key in ("actions", "exec_actions", "plus_actions"):
            if not set(_strings(data[key])) <= options.keys():
                raise ValueError("undeclared find action")
        if not set(data["plus_actions"]) <= set(data["exec_actions"]):
            raise ValueError("invalid find command terminator")
        if not set(_strings(data.get("null_stdin_actions", []))) <= set(data["exec_actions"]):
            raise ValueError("undeclared find stdin action")
    if mode == "refspec" and not _strings(data["postfix"]):
        raise ValueError("missing refspec grammar")
    if "signal" in effects.values() and not _strings(data["when"]):
        raise ValueError("missing signal names")
    if mode == "subcommands" and not data.get("sub"):
        raise ValueError("missing subcommands")
    reason = data.get("reason", NOT_ALLOWLISTED)
    if not isinstance(reason, str) or not reason:
        raise ValueError("invalid reason")
    return Rule(
        mode,
        floor,
        reason,
        options,
        effects,
        {k: _rule(v, system_dirs, options) for k, v in data.get("sub", {}).items()},
        _rule(data["reserved"], system_dirs) if "reserved" in data else None,
        data,
    )


def _opener(entry, system_dirs):
    entry = dict(entry)
    own = {"command": True, "shell": True, "leading": False, "login": False, "moves_cwd": False}
    flags = {key: entry.pop(key, default) for key, default in own.items()}
    if not all(isinstance(value, bool) for value in flags.values()):
        raise ValueError("invalid shell opener")
    skip = entry.pop("skip", 0)
    if type(skip) is not int or skip < 0:
        raise ValueError("invalid operand count")
    shell_after = frozenset(_strings(entry.pop("shell_after", [])))
    shell_option = entry.pop("shell_option", "")
    effects = entry.pop("effects", {})
    if entry.keys() - {"permute", "flags", "required", "optional"}:
        raise ValueError("unknown shell opener field")
    grammar = _rule({**entry, "mode": "operands"}, system_dirs)
    if (
        not isinstance(effects, dict)
        or effects.keys() - grammar.options.keys()
        or set(effects.values()) - OPENER_EFFECTS
        or entry.get("permute") and (flags["command"] or skip)
        or flags["login"] and (flags["command"] or skip)
        or shell_after and (grammar.options or skip)
        or not isinstance(shell_option, str)
        or bool(shell_option) != bool(shell_after)
        or shell_option and not re.fullmatch(r"--[a-z][a-z-]*", shell_option)
    ):
        raise ValueError("invalid shell opener")
    return Opener(
        replace(grammar, effects=effects),
        skip=skip,
        shell_after=shell_after,
        shell_option=shell_option,
        **flags,
    )


def _storer(entry, system_dirs):
    entry = dict(entry)
    form, now = entry.pop("form"), entry.pop("now", False)
    effects = entry.pop("effects", {})
    if entry.keys() - {"flags", "required"}:
        raise ValueError("unknown stored code field")
    grammar = _rule({**entry, "mode": "operands"}, system_dirs)
    if (
        form not in STORE_FORMS
        or not isinstance(now, bool)
        or not isinstance(effects, dict)
        or any(
            {"code": "required", "query": "flags"}.get(effect, "") != grammar.options.get(opt)
            for opt, effect in effects.items()
        )
        or (form in {"command", "key"}) != ("code" in effects.values())
        or not all(re.fullmatch("-[A-Za-z]", opt) for opt in grammar.options)
    ):
        raise ValueError("invalid stored code")
    return Storer(replace(grammar, effects=effects), form, now)


def _system_dir_links(links, directories):
    """The links the target ships, each with the directory it resolves to in the end."""
    if not isinstance(links, dict) or not all(isinstance(t, str) for t in links.values()):
        raise ValueError("expected a table of system directory links")
    for link, target in links.items():
        if link == target or any(
            path == "/" or "\0" in path or posixpath.normpath("/" + path.lstrip("/")) != path
            for path in (link, target)
        ):
            raise ValueError("expected normalized absolute system directory links")
        # A target behind another link is not resolved, and a link behind one is never met.
        parent, name = posixpath.split(link)
        if resolve_links(target, links) != target or (
            posixpath.join(resolve_links(parent, links), name) != link
        ):
            raise ValueError("expected resolved system directory links")
        if not any(f"{path}/".startswith(f"{target}/") for path in directories):
            raise ValueError("a link leads to no system directory")
    return links


@lru_cache(maxsize=8)
def _decode(contents):
    doc = tomllib.loads(contents.decode())
    fields = {
        "version",
        "command",
        "dynamic",
        "forbidden_names",
        "system_dirs",
        "system_dir_links",
        "loader_variables",
        "inherited_feed",
        "opens_shell",
        "stores_code",
    }
    if set(doc) != fields or doc["version"] != 1:
        raise ValueError("invalid command-policy schema")
    directories = frozenset(_strings(doc["system_dirs"]))
    if not directories or any(
        path == "/" or "\0" in path or posixpath.normpath("/" + path.lstrip("/")) != path
        for path in directories
    ):
        raise ValueError("expected normalized absolute system directories")
    links = _system_dir_links(doc["system_dir_links"], directories)
    loader_variables = frozenset(_strings(doc["loader_variables"]))
    if not loader_variables or not all(
        re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\*?", name) for name in loader_variables
    ):
        raise ValueError("expected loader variable names")
    rows = {}
    for entry in doc["command"]:
        entry = dict(entry)
        names = _strings(entry.pop("names"))
        if not names or rows.keys() & set(names) or len(set(names)) != len(names):
            raise ValueError("duplicate or empty command")
        rule = _rule(entry, directories)
        rows.update(dict.fromkeys(names, rule))
    dynamic = rows[doc["dynamic"]]
    if not dynamic.attrs.get("feed") or dynamic.floor != "privileged":
        raise ValueError("missing dynamic elevation semantics")
    if set(doc["inherited_feed"]) != set(FeedFacts._fields):
        raise ValueError("invalid inherited feed facts")
    facts = FeedFacts(**{k: frozenset(_strings(v)) for k, v in doc["inherited_feed"].items()})
    if rows.keys() & facts.starts_next_word:
        raise ValueError("a row already says how this command starts another")
    openers = {}
    for entry in doc["opens_shell"]:
        entry = dict(entry)
        names = _strings(entry.pop("names"))
        if not names or openers.keys() & set(names) or len(set(names)) != len(names):
            raise ValueError("duplicate or empty shell opener")
        openers.update(dict.fromkeys(names, _opener(entry, directories)))
    storers = {}
    for entry in doc["stores_code"]:
        entry = dict(entry)
        names = _strings(entry.pop("names"))
        if not names or storers.keys() & set(names) or len(set(names)) != len(names):
            raise ValueError("duplicate or empty stored code")
        storers.update(dict.fromkeys(names, _storer(entry, directories)))
    return Policy(
        rows,
        dynamic,
        frozenset(_strings(doc["forbidden_names"])),
        directories,
        links,
        loader_variables,
        facts,
        openers,
        storers,
    )


def load(target_id: str | None, report: ownership.Report | None = None) -> Policy:
    """The command policy of the target. A ``commands.toml`` that another user could change
    (spec §6.5) counts as a missing one, and ``report`` gets the reason."""
    root = targets.TARGETS_ROOT.resolve()
    if not isinstance(target_id, str) or not targets.is_plain_id(target_id):
        raise GateFailure("invalid or missing target")
    try:
        target = targets.load(target_id, root)
        folder = target.folder.resolve(strict=True)
        path = (folder / "commands.toml").resolve(strict=True)
        if folder.parent != root or folder.name != target_id or not path.is_relative_to(folder):
            raise ValueError("command policy outside selected target")
        # The walk starts at the path as it is named, not at the resolved one: a link on
        # the way to the targets, and the folder that holds it, count too (§6.5).
        way = targets.TARGETS_ROOT / target_id / "commands.toml"
        contents = ownership.read(way, path, report)
        if contents is None:
            raise ValueError("another user could change the command policy")
        return _decode(contents)
    except (targets.TargetError, OSError, ValueError, RuntimeError, TypeError, KeyError) as exc:
        raise GateFailure("invalid or missing command policy") from exc


def _literal(word):
    return word.text if word.literal else None


def _verbatim(word):
    """The one argument bash passes for a literal word, or for a bare `{}`, which the walker
    leaves unresolved as a brace expression but bash never expands."""
    return "{}" if word.source == "{}" else _literal(word)


def _unchanged(word):
    """Whether bash passes this word on as one argument, quotes removed. That includes braces it
    does not expand (`{}`, `-I{}`): an expansion needs a `,` or `..` in them."""
    _, causes = lex_word(word.source)
    return not causes or causes == {"brace"} and not re.search(r",|\.\.", word.source)


def _fixed(word):
    """Whether bash passes this word on as the one argument it shows."""
    return word.literal or _unchanged(word)


class _Listed(Word):
    """A word that bash makes of a brace list, and then goes on to expand."""


def _listed(source, filled):
    """``filled``: `find` or `xargs` puts text of its own into this word."""
    word = Word("", False, source) if filled else make_word(source)
    return word if word.literal else _Listed(word.text, False, source, word.parts)


def _text_known(word):
    return word.literal or bool(word.parts) and all(
        p.literal or p.quoting == "ansi-c" for p in word.parts
    )


def _may_be(word, names):
    """Whether bash can make one of ``names`` of this word, when an expansion can give any text."""
    if _text_known(word):
        return word.text in names
    shape = "".join(escape(p.text) if p.literal else "*" for p in word.parts or ())
    return any(fnmatchcase(name, shape or "*") for name in names)


def _prefix(word):
    if word.literal:
        return word.text
    return "".join(p.text for p in _leading_parts(word))


def _leading_parts(word):
    for part in word.parts or ():
        if not part.literal:
            break
        yield part


def _tilde(word):
    parts = word.parts or ()
    return len(parts) >= 1 and parts[0].source == "~" and all(p.literal for p in parts[1:])


def _signal(text):
    return (text.lstrip("0") or "0") if text.isascii() and text.isdecimal() else text.upper()


# `kill` is the builtin of bash or the program `/usr/bin/kill`. The gate does not know which one
# runs, and they read numbers differently. So it keeps apart which of them reads a word as a
# match: a signal that only one reads does not go with a target that only the other reads.
# "plain" stands for any other `kill`: it reads `9` or `KILL` after every signal option, and the
# target `-1`. So a command with both is raised even in a form that these two refuse (`-nKILL`).
_KILLS = frozenset({"builtin", "program", "plain"})
_BLANKS = " \t\n\v\f\r"


def _number(text):
    """The number that C's `strtol` reads when it takes all of ``text``, or None. Blanks, a
    sign and zeros may come before the digits. The number has to fit 64 bits."""
    match = re.fullmatch(rf"[{_BLANKS}]*([+-]?)0*([0-9]{{1,19}})", text)
    if match is None:
        return None
    number = int(match[1] + match[2])
    return number if -(2**63) <= number < 2**63 else None


@dataclass(frozen=True)
class _Attached(Word):
    """An option value that is in the same word as the option. ``whole`` is that word."""

    whole: str = ""


def _signal_readers(opt, word, wanted):
    """Which `kill` can read the value ``word`` of ``opt`` as one of the signals ``wanted``. Only
    the builtin allows blanks after a number, and only the program `SIG` before one. Only the
    builtin has `-n`, and only the program has `--signal`. In one word with the option, the
    builtin takes only a letter after `-s` and only a digit after `-n`."""
    readers = set(_KILLS)
    if isinstance(word, _Attached):
        if not re.match("-s[A-Za-z]|-n[0-9]", word.whole):
            readers.discard("builtin")
        if not word.whole.startswith(opt):
            readers.discard("program")  # `-ls9` is `-l` with `s9`: it only lists
    if word.literal and _signal(word.text) not in wanted:
        readers.discard("plain")
        bare = word.text[3:] if word.text[:3].lower() == "sig" else word.text
        if str(_number(word.text.rstrip(_BLANKS))) not in wanted:
            readers.discard("builtin")
        if str(_number(bare)) not in wanted:
            readers.discard("program")
    return readers - {"-n": {"program"}, "--signal": {"builtin"}}.get(opt, set())


def _every_process_readers(text):
    """Which `kill` reads the target ``text`` as -1. Only the builtin allows blanks after the
    number, and only the program cuts it to its low 32 bits."""
    readers = {"plain"} if text == "-1" else set()
    if _number(text.rstrip(_BLANKS)) == -1:
        readers.add("builtin")
    number = _number(text)
    if number is not None and number & 0xFFFFFFFF == 0xFFFFFFFF:
        readers.add("program")
    return readers


def _shell_named(opener, words):
    """The command word that a program with ``shell_after`` starts, given the ``words`` before
    that one. The last option counts. A value that is not literal gives a word that is not."""
    shell = Word("/bin/bash", True, "/bin/bash")
    for word in words:
        if word.literal:
            name, given, value = word.text.partition("=")
            if given and name == opener.shell_option:
                shell = Word(value, True, value)
        elif _shortens(word, [opener.shell_option]):
            shell = word
    return shell


class _Filled(Word):
    """An argument whose value ``find`` or ``xargs`` supplies: unknown, but exactly one."""


def _replaced(words, marker, filled=Word):
    # `{}$v` or `{}{a,b}` is several arguments before the program ever fills it.
    return [
        (Word if _verbatim(w) is None else filled)("", False, w.source) if marker in w.text else w
        for w in words
    ]


# Expansions that give one field in double quotes in any session. A named variable is not
# among them: bash expands `"$v"` to several fields, or none, when v is a nameref to `a[@]`.
_SCALAR = re.compile(r'"?\$[0-9#?$!*-]"?')
# An expansion result that neither field splitting nor globbing changes.
_ONE_WORD = re.compile(r"[A-Za-z0-9_@%+=:,./-]+")
# One ordinary scalar expansion, and command text that ends in one as its own word.
_NAME = "[A-Za-z_][A-Za-z0-9_]*"
_ORDINARY_SCALAR = rf"\$(?:{_NAME}|[0-9#?$!-]|\{{(?:{_NAME}|[0-9]+|[#?$!-])\}})"
_SCALAR_WORD = re.compile(rf'("?){_ORDINARY_SCALAR}\1')
_ENDS_IN_SCALAR = re.compile(rf'[ \t]("?){_ORDINARY_SCALAR}\1[ \t]*\Z')
# Rows whose operands are themselves code: decision B′ adds nothing from them.
_CODE_MODES = {"text", "interpreter", "shell", "stored"}
_FORWARDING_WORDS = ('"$@"', '"$0"', "$0")
# One expansion in the text of a word, or the plain form of it. More complicated ones do not match.
_PARAMETER = rf"\$(?:{_NAME}|[0-9*@#?$!-])"
_EXPANSION = re.compile(rf"{_PARAMETER}|\$(?:\{{[^{{}}]*\}}|\([^()]*\))|`[^`]*`")


@lru_cache(maxsize=8)
def _beside_expansion(names):
    """Finds one of ``names`` that fills all of a word between its ends and its expansions."""
    before = rf"(?:\A|[\s`)}}\]]|{_PARAMETER})"
    return re.compile(rf"{before}({'|'.join(map(re.escape, names))})(?=\Z|[\s`$)}}])")


def _shown_beside(word, names):
    """Where ``word`` shows one of ``names`` in or beside an expansion. Bash can split the word
    there (`-true$z-exec`), so that the name is a word of its own. The parts of the word do not
    show this: the walker makes one part of `$z-exec$w`."""
    if _text_known(word) or not re.search("[$`]", word.text):
        return []
    return [m.span(1) for m in _beside_expansion(tuple(names)).finditer(word.text)]


def _literal_prefix(word):
    """The words before the expansion in command text ``"WORDS… $x"``, when each of them is one
    to the Bash that reads the text too. None for any other word."""
    parts = word.parts or ()
    if (
        len(parts) != 2
        or any(p.quoting != "double" for p in parts)
        or not parts[0].literal
        or parts[1].literal
        or not _SCALAR_WORD.fullmatch(parts[1].source.removesuffix('"'))
        or parts[0].text[-1:] not in (" ", "\t")
    ):
        return None
    prefix = re.split("[ \t]+", parts[0].text.strip(" \t"))
    return prefix if all(map(_ONE_WORD.fullmatch, prefix)) else None


def _behind(word, pattern, *, anywhere=False):
    """What follows ``pattern`` in this word, as a word. The match has to be in its literal text:
    at the start, or with ``anywhere`` in any part of it. None if there is none."""
    if _text_known(word):
        match = pattern.search(word.text)
        text = word.text[match.end() :] if match else ""
        return Word(text, word.literal, text, word.parts) if match else None
    parts = word.parts or ()
    for n, part in enumerate(parts if anywhere else parts[:1]):
        match = part.literal and pattern.search(part.text)
        if match:
            text = part.text[match.end() :]
            rest = (*([replace(part, text=text)] if text else []), *parts[n + 1 :])
            shown = "".join(p.source if p.text is None else p.text for p in rest)
            return Word(shown, all(p.literal for p in rest), shown, rest)
    return None


_EQUALS = re.compile("=")
# The key sequence of `bind -x`, up to the command. Blanks can stand for the colon.
_KEY = re.compile(r'\A\s*"(?:\\.|[^"\\])*"\s*:?\s*', re.S)
_QUOTED = re.compile(r'"((?:\\.|[^"\\])*)"\s*', re.S)


def _stored(word, *, opaque=False, fed=False):
    """The code that ``word`` holds. A path below `~` reads as it does for a command."""
    if word.literal or _text_known(word) or _tilde(word):
        return Stored(word.text, (), opaque or not (word.literal or _tilde(word)), fed)
    return Stored(None, tuple(_literal_prefix(word) or ()), True, fed)


def _key_code(word, fed):
    """The code in the value of `bind -x`. Bash also takes it in double quotes of its own."""
    value = _behind(word, _KEY)
    if value is None:
        return Stored(fed=fed)
    quoted = _QUOTED.fullmatch(value.text) if _text_known(value) else None
    if quoted:
        text = re.sub(r"(?s)\\(.)", r"\1", quoted[1])
        return Stored(text, fed=fed)
    return _stored(value, opaque=True, fed=fed)


# Of the variables that hold code, those that name a file with it. The value of `PROMPT_COMMAND` is
# code, and the others are prompts.
_CODE_FILE_NAMES = frozenset({"BASH_ENV", "ENV"})
# An environment entry that bash imports as a function, when its value starts like one.
_FUNCTION_ENTRY = re.compile(r"BASH_FUNC_(.+)%%", re.S)
_FUNCTION_START = "() {"
_RESERVED = frozenset(
    "case coproc do done elif else esac fi for function if in select then time until while".split()
)
# Bash first decodes the escapes of a prompt, then expands the result as if in double quotes. `\044`
# gives `$`, `\\` a backslash and `\$` a quoted `$`. Any other escape gives text that depends on
# the session, or none: `$\[(id)` can become `$(id)`. _UNSHOWN stands for that text. A backslash
# before it can also undo the quoting of a `$` that follows (`\\\[\$(id)`).
_PROMPT_ESCAPE = re.compile(r"\\(?:([0-7]{3})|(.))", re.S)
_UNSHOWN = "\0"
_QUOTED_IN_PROMPT = re.compile(r"\\[$`\"\\]")
# The expanded text runs code through a substitution, a subscript, arithmetic or `${x@P}`. These
# plain expansions hold none of that. After a `$`, one letter is enough to show a name: the class
# next to it takes the rest. So a text matches in one way only, and the search stays linear.
_PLAIN_EXPANSION = re.compile(rf"\$\{{{_NAME}(?::?[-+?](?:[^`$\\{{}}]|\$[A-Za-z_])*)?\}}")
_PROMPT_CODE = re.compile(rf"`|\$[({{\[]|[$\\]{_UNSHOWN}")
# An array takes these words as they are: they hold no quotes, expansions or patterns.
_PLAIN_ARRAY = re.compile(r"\([\w\s.,:@%+/-]*\)")


def _prompt_runs_code(text):
    """Whether bash may run code when it shows this prompt."""

    def decoded(escape):
        if escape[1]:
            return chr(int(escape[1], 8) & 0xFF)
        return {"\\": "\\", "$": "\\$"}.get(escape[2], _UNSHOWN)

    text = _QUOTED_IN_PROMPT.sub(" ", _PROMPT_ESCAPE.sub(decoded, text))
    return bool(_PROMPT_CODE.search(_PLAIN_EXPANSION.sub(" ", text)))


def stored_in_variable(
    name: str, value: Word, *, fed: bool = False, arrays: bool = False, appended: bool = False
) -> Stored | None:
    """The code that the variable or environment entry ``name`` holds for bash, if any.
    ``arrays``: by a declaration that can read the text `(…)` as an array. ``appended``: by `+=`,
    so this is only the end of the code."""
    function = _FUNCTION_ENTRY.fullmatch(name)
    if function:
        known = value.text if _text_known(value) else ""
        if not known.startswith(_FUNCTION_START):
            return Stored(fed=fed)
        # The name that the reasons show. The reading does not depend on it.
        plain = re.fullmatch(_NAME, function[1]) and function[1] not in _RESERVED
        return Stored(f"{function[1] if plain else 'f'} {known}", fed=fed)
    if name not in CODE_VARIABLES or value.literal and not value.text:
        return None
    if name in _CODE_FILE_NAMES:
        return Stored(fed=fed)
    if not value.literal and value.source.startswith("("):
        return Stored(fed=fed)  # an array, which the walker publishes without its quotes
    # An array takes a level of quotes away. Text behind the `)`, also a blank, makes it no array.
    array = arrays and value.text.startswith("(") and value.text.endswith(")")
    if name != "PROMPT_COMMAND":
        # What `+=` adds can complete a `$` that the prompt ends in.
        harmless = (
            _text_known(value)
            and not appended
            and (not array or _PLAIN_ARRAY.fullmatch(value.text))
            and not _prompt_runs_code(value.text)
        )
        return None if harmless else Stored(fed=fed)
    code = _stored(value, opaque=appended or array, fed=fed)
    if appended and code.text is not None:
        code = code._replace(text=code.text.lstrip("; \t\n&|"))
    return code


def stored_in_assignments(
    source: str, layer: ShellLayer, fed: bool
) -> tuple[list[Stored], dict[int, Stored]]:
    """The code that the assignments of ``source`` store in the shell, and by ``id`` of the
    assignment the code that a prefix assignment puts into the environment of its command."""
    found, prefixes = [], {}
    if writes_unread_element(source, layer):
        found.append(Stored(fed=fed))
    written = [a for a in layer.assignments if a.name in CODE_VARIABLES]
    if not written:
        return found, prefixes
    appended = appended_names(source, layer)
    scalars = {id(a) for i in layer.invocations if not may_fill_array(i) for a in i.assignments}
    for assignment in written:
        name, value = assignment.name, assignment.value
        if value is None:
            # A loop, or `${NAME:=…}`, whose value the walk does not publish. Else it is empty.
            unread = assignment.role in {"loop", "default"}
            value = Word("", not unread, "")
        elif value.parts is None:
            # `export "NAME=$x"`: the walk gives the value as text and the operand as source.
            value = _behind(make_word(value.source), DECLARED_NAME) or value
        arrays = assignment.role == "declaration" and id(assignment) not in scalars
        # If the line appends to the variable anywhere, the floor holds for the line anyway.
        code = stored_in_variable(name, value, fed=fed, arrays=arrays, appended=name in appended)
        if code is not None and assignment.role == "prefix":
            prefixes[id(assignment)] = code
        elif code is not None:
            found.append(code)
    return found, prefixes


# What a level of quoting puts between the letters of a name: `tr""ap`, `tr$''ap`, or a line that
# goes on.
_QUOTING = re.compile("['\"$\\\\\n]")
# An escape that `$'…'` turns into any character, or into such a line end.
_SPELLS_ANY = re.compile(r"\\[0-7xuUn]")


def may_store_code(text: str, storers: Iterable[str]) -> bool:
    """Whether a walk of ``text`` can find stored code that the gate reads: the name of a builtin
    that stores code, `PROMPT_COMMAND` or an exported function. The other variables give only the
    floor. The name can stand in a script inside the text, which has a level of quoting more, so
    all quoting is taken out first. An escape of `$'…'` can spell any name."""
    if _SPELLS_ANY.search(text):
        return True
    bare = _QUOTING.sub("", text)
    return any(name in bare for name in (*storers, "PROMPT_COMMAND", "BASH_FUNC_"))


def _option_shown(word):
    """This word as an option, when it surely is one although its end is not literal:
    ``--user="$u"`` or ``-t"$p"``. No option is named `?`, so a name that is not complete stays
    unlisted."""
    text = _prefix(word)
    if word.literal or not text.startswith("-"):
        return word
    return Word(f"{text}?", True, f"{text}?")


def _shortens(word, options):
    """Whether this may be one of these long options cut short, which getopt accepts."""
    name = _prefix(word).partition("=")[0]
    return len(name) > 2 and any(option.startswith(name) for option in options)


def _reads_no_script(given):
    """Whether these options, as pairs of an effect and a value, keep a shell opener from
    starting anything or from reading a script. The last mode counts."""
    effects = [effect for effect, _ in given]
    modes = [effect for effect in effects if effect in {"no-script", "stdin-script"}]
    return "query" in effects or modes[-1:] == ["no-script"]


def _login_arguments(opener, effects, operands):
    """Whether the operands hold arguments of the shell after the user that it is for."""
    if not opener.login or "starts-operands" in effects or not operands:
        return False
    return len(operands) > (2 if operands[0].text == "-" else 1)


def _one_field(word):
    """Whether the shell passes exactly one argument for this word."""
    return (
        word.literal
        or isinstance(word, _Filled)
        or bool(word.parts)
        and all(
            p.literal or p.quoting == "double" and _SCALAR.fullmatch(p.source) for p in word.parts
        )
    )


def _one_argument(word):
    """Whether the shell passes one argument for this word, whatever that holds: ``"$pid"``, or a
    path below ``~``. Unlike ``_one_field`` this takes every named variable for an ordinary one,
    not for a nameref to ``a[@]`` (§4.1, *Opened shells*, open gaps)."""
    return (
        word.literal
        or isinstance(word, _Filled)
        or _tilde(word)
        or bool(word.parts)
        and all(
            p.literal or p.quoting == "double" and not re.search(r"@|\$\{!", p.source)
            for p in word.parts
        )
    )


def _as_argument(word):
    """This word for a reading that takes it for the one thing that it looks like: an option if it
    starts as one, else an operand or a value."""
    if word.literal or _prefix(word).startswith("-"):
        return _option_shown(word)
    return Word("?", True, "?")


def _forwarded_argv(text, layer, slots):
    """The argv a reviewed forwarding script runs, given its walk and the words that become
    ``$0``, ``$1`` and so on. None when the script, or a slot up to the one that names the
    command, is not proven."""
    if (
        layer.untrusted
        or len(layer.invocations) != 1
        or layer.assignments
        or layer.functions
        or layer.redirects
        or layer.process_substitutions
    ):
        return None
    head, *rest = layer.invocations[0].words
    if (
        head.source not in _FORWARDING_WORDS
        or text_end(text, 0, layer.invocations[0]) != len(text)
    ):
        return None
    if head.source == '"$@"':
        if rest or not slots or not _one_field(slots[0]):
            return None
        argv = slots[1:]
    else:
        if not all(w.literal for w in rest):
            return None
        argv = [*slots[:1], *rest]
    if not slots or not argv or not argv[0].literal or not argv[0].text:
        return None
    if head.source == "$0" and not _ONE_WORD.fullmatch(argv[0].text):
        return None
    return argv


class _Input(NamedTuple):
    """The stdin of a program the gate assesses. ``kind`` is what the walk of its own text shows:
    ``terminal``, ``unknown``, or ``feed`` for a pipe or here-feed of its own. ``undecided`` is an
    unknown stdin that no redirect of the command proves to be another one. It is a feed when one
    reaches the command without its unproven redirects (``feed_kept``). The rest says whether it may
    be the feed its shell started with (§4.1, inherited feeds). Only §5 asks for that and for
    ``undecided``, so learning about these feeds takes no other finding away."""

    kind: str
    # Nothing so far proves that it is not that feed.
    inherited: bool = False
    # What can still prove it for a program named further on: the row of a wrapper that gives
    # its command another stdin, or a command to which such a name is only data. Both trust a
    # program by its name, so they end where a name may be data or find another program.
    by_wrapper: bool = False
    by_data_name: bool = False

    def replaced(self):
        return self._replace(inherited=False)

    def unproven(self):
        return self._replace(by_wrapper=False, by_data_name=False)


def _stdin(inv):
    # The walker supplies the final stdin and local redirects in source order.
    # Replay descriptor copies solely to retain an established here-feed when the
    # final stdin is unknown (e.g. a here-document with expanding contents).
    if inv.stdin.kind in {"literal", "pipe"}:
        return "feed"
    descriptors = {}
    for redir in inv.redirects:
        op = redir.operator
        fd = redir.descriptor or ("0" if op.startswith("<") else "1")
        if redir.kind in {"heredoc_redirect", "herestring_redirect"}:
            descriptors[fd] = "feed"
        elif op in {">&", "<&"} and redir.target and redir.target.literal:
            src = redir.target.text
            descriptors[fd] = descriptors.get(src.rstrip("-"), "unknown")
            if src.endswith("-"):
                descriptors[src[:-1]] = "unknown"
        else:
            descriptors[fd] = "unknown"
    return descriptors.get("0", inv.stdin.kind)


def _keeps_here_feed(inv):
    """Whether a here-feed of this command stays on descriptor 0 behind redirects that prove no
    other stdin, or gets there from descriptor 1 or 2 (``2<<E </dev/stderr``)."""
    fed = set()
    for redir in inv.redirects:
        fd = redir.descriptor or ("0" if redir.operator.startswith("<") else "1")
        stays = fd == "0" and fd in fed and redirects_may_keep_stdin([redir])
        if (
            stays
            or redir.kind in {"heredoc_redirect", "herestring_redirect"}
            or named_descriptor(redir) in fed
        ):
            fed.add(fd)
        else:
            fed.discard(fd)
    return "0" in fed


def _literal_stdin(inv):
    """Keep the walker's final bytes only for a sequence of reviewed fd 0 feeds."""
    if inv.stdin.kind != "literal" or not inv.redirects:
        return None
    for r in inv.redirects:
        if r.descriptor not in (None, "0") or r.feed is None or r.feed.kind != "literal":
            return None
        if r.kind == "herestring_redirect" and r.operator == "<<<":
            continue
        # bashwalker also reports literal bytes for some *unquoted* delimiters.
        # Its trusted << record's display includes the original delimiter spelling.
        if r.kind != "heredoc_redirect" or not r.display.startswith(("<<'", '<<"')):
            return None
    return inv.stdin.value if inv.stdin == inv.redirects[-1].feed else None


def _shown_script(inv):
    """The text a shell reads that gets the here-feed of this command, as far as the walk shows
    it. It serves only to add to a floor, so unlike above no redirect has to be ruled out."""
    if inv.stdin.kind == "literal":
        return inv.stdin.value
    feeds = [r.feed for r in inv.redirects if r.feed is not None]
    if feeds and feeds[-1].kind == "literal" and _keeps_here_feed(inv):
        return feeds[-1].value
    return None


def preserves_script_stdin(source, layer, spec):
    """Prove that every statement leaves the remaining script available to Bash."""
    # Match the entire source to the walker's literal argv. A list of invocation
    # facts alone can omit control syntax, redirects, assignments or expansions.
    statements = [s.strip(" \t") for s in re.split("[;\n]", source) if s.strip(" \t")]
    if layer.untrusted or len(layer.invocations) != len(statements):
        return False
    for statement, inv in zip(statements, layer.invocations):
        argv = [_literal(w) for w in inv.words]
        if not argv or argv != re.split("[ \t]+", statement):
            return False
        if len(argv) == 1 and argv[0] in spec["builtins"]:
            continue
        names = spec["declarations"].get(argv[0])
        if names and len(argv) > 1 and all(
            "=" in arg and arg.partition("=")[0] in names for arg in argv[1:]
        ):
            continue
        # Only a standalone chain of reviewed absolute executables. In particular,
        # clearing the environment does not establish Bash's or a child's search path.
        prefix = spec["wrapper"]
        repeats = (len(argv) - 1) // len(prefix)
        if statement != source.strip(" \t\n") or argv != prefix * repeats + [spec["leaf"]]:
            return False
    return True


@dataclass
class CommandBudget:
    remaining: int = 32768
    # What the brace lists read so far make, so that each is read and paid for once. None for a
    # word without a list, False for a list that is not followed.
    lists: dict[tuple[str, bool], tuple[Word, ...] | None | bool] = field(default_factory=dict)

    def spend(self, count):
        self.remaining -= count
        if self.remaining < 0:
            raise GateFailure("command work budget exhausted")

    def list_words(self, word):
        """The words bash makes of ``word`` by brace expansion, or None when it holds no list."""
        if word.literal or isinstance(word, _Listed):
            return None
        filled = word.parts is None
        key = word.source, filled
        if key not in self.lists:
            try:
                made = braces.expand(word.source, self.spend)
                self.lists[key] = made and tuple(_listed(source, filled) for source in made)
            except braces.Unfollowed:
                self.lists[key] = False
        if self.lists[key] is False:
            raise braces.Unfollowed
        return self.lists[key]

    def with_list_words(self, words):
        """``words`` as bash passes them on after brace expansion. A list that is not followed, or
        with which there would be too many words, stays one word."""
        made, left = [], braces.MAX_WORDS
        for word in words:
            try:
                new = self.list_words(word)
            except braces.Unfollowed:
                new = None
            if new is None or len(new) > left:
                made.append(word)
            else:
                made += new
                left -= len(new)
        return made


@dataclass(frozen=True)
class Launch:
    """What the input establishes about a shell it starts. Absent when the input is
    untrusted or defines a function."""

    # Assess a proven script, with the stdin policy when it came from fd 0, and whether the
    # shell that runs it may have a feed as its stdin.
    assess_text: Callable[[str, dict | None, bool], None]
    # Walk a script under the shared walker allowance.
    read_text: Callable[[str], ShellLayer]
    # The input may change what the loader puts into the shell, or which file a bare name
    # finds, in this shell and in every program that inherits its `PATH`.
    loader_written: bool
    path_changed: bool


@dataclass
class _Links:
    """The directory links of the target, shared by all trials of one reading."""

    targets: Mapping[str, str]
    followed: bool = False
    # A path names a system command only through one of them.
    met: bool = False


def _lookup(rows, name):
    base = posixpath.basename(name)
    return rows.get(base) or next(
        (r for n, r in rows.items() if n.endswith("*") and base.startswith(n[:-1])), None
    )


@dataclass
class _Assessment:
    rows: dict
    dynamic: Rule
    forbidden_names: frozenset
    system_dirs: frozenset[str]
    links: _Links
    proposal: bool
    budget: CommandBudget
    loader_variables: frozenset[str]
    feed_facts: FeedFacts
    openers: dict[str, Opener]
    storers: dict[str, Storer]
    launch: Launch | None
    stdin_script: str | None
    nested: bool
    path_changed: bool
    # The published words are all bash passes. If not, no position in the argv is known, so
    # nothing below follows a forwarding script or takes a bare `{} +` for the end of an action.
    in_full: bool
    # The published words leave out no argument, wherever the command stands.
    shown: bool = True
    # Whether a feed reaches the command behind redirects that prove no other stdin. The answer
    # can take a walk, so only the refusal of a feed asks for it.
    feed_kept: Callable[[], bool] = lambda: False
    # Take a `{} +` for the end of a find action, however it is spelled and wherever it stands.
    plus_ends: bool = False
    forwarded: bool = False
    # The argv comes from a split string, which holds only while its command words are proven.
    decoded: bool = False
    # The shell that runs this command may have a feed as its stdin.
    shell_fed: bool = False
    # Decision B′ is assessing text behind the unreadable-code floor. Code inside that text
    # stays opaque: its words contribute nothing.
    partial: bool = False
    # Only what a completed option or assignment establishes by itself counts.
    settled_only: bool = False
    # The `--` words (by ``id``) that need not end the options: a row's grammar reads, or may
    # read, them as an option's value, or `xargs` replaces them by input.
    not_markers: set[int] = field(default_factory=set)
    # A shell runs in this command, one runs its feed as a script, and the working directory of
    # a shell in it may be another one.
    shell_seen: bool = False
    reads_feed: bool = False
    moves_cwd: bool = False
    # A program that may open a shell starts in this command: a shell opener, or one that takes
    # text for a shell.
    opener_seen: bool = False
    # The arguments of the commands without a row. One of these may be a wrapper.
    unplaced: list[Word] = field(default_factory=list)
    # Something elevates or is rejected, and not only because a command word is not readable.
    refusal_seen: bool = False
    cls: str = "mutating"
    reasons: list[str] = field(default_factory=list)
    rejected: bool = False
    stdin_classed: bool = False
    # The code that the command stores, in order. All trials share it: it only raises.
    stored: dict[Stored, None] = field(default_factory=dict)
    # The scripts of the shells that the command starts. All trials share them too.
    scripts: dict[Script, None] = field(default_factory=dict)

    def add(self, cls, reason, reject=False):
        if not self.settled_only:
            self.settle(cls, reason, reject)

    def settle(self, cls, reason, reject=False):
        if RANK[cls] > RANK[self.cls] or (cls == "session-altering" and RANK[self.cls] == 1):
            self.cls = cls
        if reason not in self.reasons:
            self.reasons.append(reason)
        self.rejected |= reject
        if (reject or cls == "privileged") and reason not in {UNREADABLE, INDETERMINATE}:
            self.refusal_seen = True

    def lookup(self, name):
        return _lookup(self.rows, name)

    def system_name(self, word):
        """The system command that a whole word names, if it can name one. This only raises, so
        unlike ``established`` it may follow the directory links of the target."""
        if not _text_known(word):
            return None
        if "/" not in word.text:
            return word.text
        path = system_command_path(word.text, self.system_dirs)
        if path is None and word.text.startswith("/"):
            resolved = resolve_links(word.text, self.links.targets)
            path = system_command_path(resolved, self.system_dirs)
            if path is not None:
                self.links.met = True
                return path if self.links.followed else None
        return path

    def with_links(self, assess):
        """Run ``assess``, a reading of one command. When that meets a path that names a system
        command only through a directory link, read the command once more with such paths
        recognized, and add what this shows. A recognized name can hide what follows it, so the
        second reading alone could lose a finding of the first. Both spend the one command
        allowance and use the brace lists read so far."""
        launch = self.launch
        if launch is not None:
            # Both readings meet the same texts. The first walks them and assesses the nested ones.
            walk, layers = launch.read_text, {}

            def read_text(text):
                layers[text] = walk(text)
                return layers[text]

            self.launch = replace(launch, read_text=read_text)
            launch = replace(
                launch,
                assess_text=lambda *_: None,
                read_text=lambda text: layers[text] if text in layers else walk(text),
            )
        second = replace(
            self,
            links=_Links(self.links.targets, followed=True),
            launch=launch,
            reasons=[],
            not_markers=set(),
            unplaced=[],
        )
        assess(self)
        if not self.links.met:
            return
        assess(second)
        for reason in second.reasons:
            self.settle(second.cls, reason, second.rejected)
        self.reads_feed |= second.reads_feed
        self.moves_cwd |= second.moves_cwd

    def named(self, word):
        """The row of the system command a whole word names, if it does."""
        name = self.system_name(word)
        return name and self.lookup(name)

    def conservative(self, words, stdin, elevated):
        """Only whole, identifiable system names can contribute an independent raise. Such a name
        may be data, so it proves nothing about the stdin of what follows."""
        self.budget.spend(len(words))
        stdin = stdin.unproven()
        rows = list(map(self.named, words))
        if stdin.inherited and any(row and row.attrs.get("feed") for row in rows):
            # Whatever the words before it are, this one may be the command that starts.
            self.add("privileged", FEED, True)
        for i, row in enumerate(rows):
            if not row:
                continue
            if (
                row.floor in {"privileged", "destructive"}
                or row.subs
                or row.mode == "find"
                or row.attrs.get("glob")
                or bool({"recursive", "recursive-removal"} & set(row.effects.values()))
                or elevated
                and row.mode in {"shell", "text", "interpreter"}
            ):
                self.evaluate(row, words[i + 1 :], stdin, elevated, uncertain=True)
                # Respect proved argv and text boundaries in recognized command positions.
                # A possible find action can raise the floor without claiming the remaining argv.
                if row.mode in {"argv", "replace-argv", "text", "interpreter", "shell"}:
                    return
            elif self.partial and row.mode in _CODE_MODES:
                return

    def unknown(self, words, stdin):
        seen = self.refusal_seen
        self.add("privileged", UNREADABLE, self.proposal)
        self.evaluate(self.dynamic, words, stdin, True, uncertain=True, dynamic=True)
        self.refusal_seen = seen  # all of this rests on the unreadable word

    def established(self, name):
        """Whether the input leaves a literal name on its reviewed program: a system path as
        written, or a bare name whose lookup the input does not change (§7 checks the rest)."""
        if "/" in name:
            return system_command_path(name, self.system_dirs) == name
        return not self.path_changed

    def follows(self, word):
        """Whether this is the proven name of a program that can run a forwarding script."""
        if not word.literal or not self.established(word.text):
            return False
        row = self.lookup(word.text)
        return row is not None and bool({"forwards", "clean_environment"} & row.attrs.keys())

    def feed_only(self, assess, plus_ends=False):
        """Add only the §5 refusal that ``assess`` finds for the feed of the shell."""
        if FEED in self.reasons:
            return
        trial = replace(
            self,
            cls="mutating",
            reasons=[],
            rejected=False,
            partial=False,
            settled_only=False,
            not_markers=set(),
            plus_ends=self.plus_ends or plus_ends,
        )
        assess(trial)
        if FEED in trial.reasons:
            self.settle("privileged", FEED, True)

    def read_lists(self, words, own, read, shows=None):
        """Bash makes the words of a brace list before it starts a program, so a list can hide an
        action or a command from a reading that takes it for one word. When a list in the first
        ``own`` words ``shows`` one, the feed is also judged by ``read``, a reading of the words
        bash makes of all ``words``. Until then the later lists are not read."""
        if FEED in self.reasons:
            return
        try:
            listed = [new for word in words[:own] for new in self.budget.list_words(word) or ()]
            if len(listed) > braces.MAX_WORDS:
                raise braces.Unfollowed
        except braces.Unfollowed:
            self.settle("privileged", FEED, True)
            return
        self.budget.spend(len(listed))
        if any(map(shows or self.may_start, listed)):
            made = self.budget.with_list_words(words)
            self.feed_only(lambda trial: read(trial, made))

    def may_start(self, word):
        """Whether this word names a command of the target, or one that the gate cannot read."""
        return not word.literal or self.named(word) is not None

    def input_after(self, word, args, stdin):
        """The stdin of the programs that the arguments of this command name."""
        if not stdin.inherited:
            return stdin
        if not word.literal or not self.established(word.text):
            return stdin.unproven()
        name = posixpath.basename(word.text)
        facts = self.feed_facts
        # Some of these commands run what an option names. For them the words must show that
        # there is no such option.
        option = "-" if name in facts.data_without_options else "--"
        if stdin.by_data_name and (
            name in facts.data
            or name in facts.data_without_options | facts.data_without_long_options
            and self.shown
            and all(w.literal and not w.text.startswith(option) for w in args)
        ):
            return stdin.replaced()
        if stdin.by_wrapper and name in facts.starts_next_word and args and args[0].literal:
            row = self.lookup(args[0].text)
            if row and {"replaces_stdin", "null_stdin_actions"} & row.attrs.keys():
                # The row of that wrapper decides. All other findings are those of an
                # unclassified command.
                given = stdin._replace(by_data_name=False)
                self.feed_only(lambda trial: trial.command(args, given))
                return stdin.replaced()
        return stdin

    def input_of_command(self, row, opts, assigned, stdin):
        """The stdin that a wrapper gives its command, when its words are known up to that."""
        if not stdin.inherited:
            return stdin
        effects = [(row.effects.get(o), v) for o, v in opts]
        if stdin.by_wrapper and row.attrs.get("replaces_stdin"):
            files = [v.text for effect, v in effects if effect == "stdin-file"]
            given = [f"{o} {v.text}" if v else o for o, v in opts]
            passes = any_named(given, frozenset(row.attrs.get("passes_stdin", [])))
            if not passes and files[-1:] in ([], ["-"]):
                return stdin.replaced()
        names = assigned + [v.text for effect, v in effects if effect == "child-variable"]
        if (
            row.attrs.get("names_unproven")
            or any(effect == "environment-file" for effect, _ in effects)
            or any_named(names, {"PATH"} | self.loader_variables)
        ):
            return stdin.unproven()
        if row.attrs.get("assignments") and (opts or assigned):
            return stdin._replace(by_data_name=False)
        return stdin

    def keeps_launch(self, row, opts):
        """Whether the variables these options set in the child leave alone which program a
        name finds, what the loader puts into it and what sudo shows."""
        names = [v.text for o, v in opts if v and row.effects.get(o) == "child-variable"]
        return not any_named(names, {"PATH"} | self.loader_variables | self.forbidden_names)

    def command(
        self,
        words,
        stdin,
        elevated=False,
        *,
        reserved=False,
        reviewed=False,
        direct=False,
        splits=False,
    ):
        """``reviewed``: this argv is known to start as written, so a shell in it may be
        followed to the command it forwards. ``direct``: it also has the launcher's stdin.
        ``splits``: a split string in it may be read, though no shell may be followed."""
        if not words or not words[0].source:
            return
        word, *args = words
        if self.forwarded and _literal(word) in DECLARATION_BUILTINS:
            self.forwarded_declaration(args)
        if elevated and self.proposal and any(not arg.literal for arg in args):
            self.add("privileged", "unreadable elevated argv", True)
        if not word.literal and not _tilde(word):
            self.unknown(args, stdin)
            return
        rule = self.lookup(word.text)
        stdin = self.input_after(word, args, stdin)
        if self.forwarded and self.path_changed and word.literal and "/" not in word.text:
            # The shell looks this name up in the `PATH` it inherits.
            elevates = elevated or rule is not None and rule.floor == "privileged"
            self.add("destructive", OPAQUE, elevates and self.proposal)
        if rule is None:
            self.add("mutating", NOT_ALLOWLISTED)
            self.unplaced.extend(args)
            if (
                elevated
                and self.proposal
                and any(w.literal and w.text.startswith("-") for w in args)
            ):
                self.add("privileged", "undeclared elevated option", True)
            self.conservative(args, stdin, elevated)
            if stdin.inherited:
                self.read_lists(
                    args,
                    len(args),
                    lambda trial, made: trial.command([word, *made], stdin, elevated),
                )
        else:
            if reserved and rule.reserved and word.source == word.text and word.text in self.rows:
                rule = rule.reserved
            name = _literal(word)
            established = (reviewed or splits) and bool(name) and self.established(name)
            self.evaluate(
                rule,
                args,
                stdin,
                elevated,
                launcher=name if reviewed and established else None,
                direct=direct,
                splits=established,
            )
        self.open_shell(word, args, stdin, elevated)
        self.store_code(word, args, stdin)

    def fed(self, stdin):
        """Whether a command with this stdin may read a feed (§5)."""
        return (
            stdin.kind == "feed"
            or stdin.inherited
            or stdin.kind == "undecided"
            and self.feed_kept()
        )

    def store(self, code):
        # What decision B′ reads is behind the floor already, and code in it stays opaque.
        if code is not None and not self.partial:
            self.stored[code] = None

    def child_script(self, row, opts, operands, unknown, stdin):
        """Record the script of a shell that this command starts, as far as the words show it. That
        is the value of the row's text option. Bash and dash take `-c` for a flag and the first
        operand for the text (`bash -c -e TEXT`), so that operand counts as well, unless the value
        is a word that no shell takes for an option. Without a text option the shell reads its
        stdin, unless the words prove that it only prints something or that an operand names the
        file with the script. All of this only adds, so a word counts for each thing that it may
        be."""
        effects = [row.effects.get(opt) for opt, _ in opts]
        texts = [value for effect, (_, value) in zip(effects, opts) if effect == "text"]
        if not texts:
            # A lone `-` ends the options.
            named = operands[1:] if operands and _literal(operands[0]) == "-" else operands
            proven = not unknown and "stdin-script" not in effects
            queried = proven and "query" in effects and not operands
            file = proven and bool(named) and names_a_file(named[0])
            if stdin.kind in {"feed", "undecided"} and not queried and not file:
                self.scripts[Script(None, True)] = None
            return
        follows = all(
            value is not None
            and value.literal
            and not isinstance(value, _Attached)
            and not value.text.startswith("-")
            for value in texts
        )
        for word in texts + ([] if follows else operands[:1]):
            # Only a text in which a walk can find such code is read, and asks for the stdin of
            # the shell, which can take a walk too. Any other keeps its verdict and the allowance.
            if word is not None and _text_known(word) and may_store_code(word.text, self.storers):
                self.scripts[Script(word.text, self.fed(stdin))] = None

    def store_code(self, word, args, stdin):
        """Record the code that a builtin stores for later. What the words leave open counts as
        code that the gate cannot read."""
        storer = _lookup(self.storers, word.text)
        if storer is None or self.partial:
            return
        self.budget.spend(len(args))
        grammar, words = storer.grammar, self.budget.with_list_words(args)
        fed = self.fed(stdin) if storer.now else self.shell_fed
        opts, operands, _ = self.scan(grammar, words, stdin, False)
        if storer.form == "handler":
            if any(grammar.effects.get(o) == "query" for o, _ in opts):
                return
            if len(operands) == 1 and operands[0].literal:
                return  # `trap EXIT` takes a handler away
            for operand in operands:
                if _literal(operand) != "-":
                    self.store(_stored(operand, fed=fed))
                if _one_argument(operand):
                    break  # else it may be no word, and the next one is the handler
        elif storer.form == "definitions":
            for operand in operands:
                value = _behind(operand, _EQUALS, anywhere=True)
                if value is not None:
                    self.store(_stored(value, fed=fed))
                elif not operand.literal:
                    self.store(Stored(fed=fed))
        else:
            for value in self.code_values(grammar, words, opts, operands):
                if storer.form == "key":
                    self.store(_key_code(value, fed))
                else:
                    self.store(_stored(value, opaque=True, fed=fed))

    def code_values(self, grammar, words, opts, operands):
        """The value of each option that holds code, by what ``scan`` made of ``words``."""
        for opt, value in opts:
            if grammar.effects.get(opt) == "code":
                yield value or Word("", False, "")
        end = len(words) - len(operands)
        # A value that may be none or several words moves what follows. It is no option itself.
        start = next((i for i, w in enumerate(words[:end], 1) if not _one_argument(w)), None)
        if start is None:
            ended = end and _literal(words[end - 1]) == "--"
            if ended and all(value is not words[end - 1] for _, value in opts):
                return
            if not operands or operands[0].literal or _prefix(operands[0])[:1] not in ("", "-"):
                return
            # This word may be an option, and take the next one, even a `--`, as its value.
            start = end
        # From here on, each word may be an option.
        flags = "".join(o[1] for o, arity in grammar.options.items() if arity == "flags")
        codes = "".join(o[1] for o, effect in grammar.effects.items() if effect == "code")
        joined, open_end = rf"\A-[{flags}]*[{codes}]", rf"-[{flags}]*"
        for i, word in enumerate(words[start:], start + 1):
            value = _behind(word, re.compile(joined))
            if value is not None and value.literal and not value.text:
                yield words[i] if i < len(words) else Word("", False, "")
            elif value is not None:
                yield value
            elif not word.literal and re.fullmatch(open_end, _prefix(word)):
                yield Word("", False, "")

    def store_entries(self, words, stdin):
        """Record the code in the environment entries that start ``words``. `env` takes each word
        with a `=` for one, whatever its name."""
        fed = self.fed(stdin)
        for word in words:
            value = _behind(word, _EQUALS, anywhere=True)
            if value is None:
                break
            self.store(stored_in_variable(_prefix(word).partition("=")[0], value, fed=fed))

    def open_shell(self, word, args, stdin, elevated):
        """What a program adds that opens a shell, or queues shell text, unless the words prove a
        command of its own. Only the words before the first that is not literal can prove one: that
        word can be several arguments or none. What the words after it show still adds."""
        opener = _lookup(self.openers, word.text)
        if opener is None or self.partial:
            return  # decision B′ reads a text that is behind the floor already
        self.opener_seen = True
        self.budget.spend(len(args))
        fixed = list(takewhile(lambda w: w.literal, args))
        whole = len(fixed) == len(args)
        effects, unknown = set(), False
        if opener.shell_after:
            at = next((i for i, w in enumerate(fixed) if w.text in opener.shell_after), None)
            if at is None and whole:
                return  # it starts nothing
            command = [] if at is None else [_shell_named(opener, fixed[:at]), *fixed[at + 1 :]]
            own = len(command) > 1
            if whole and not own:
                self.shell_behind(command, stdin, elevated)  # `--shell` can name any program
        else:
            given, operands, unknown = self.opener_words(opener, fixed, stdin, elevated)
            effects = {effect for effect, _ in given}
            if not unknown and _reads_no_script(given):
                return
            if (unknown or not whole) and self.reads_no_script(opener, args, stdin, elevated):
                return
            starts = "starts-operands" in effects
            command = operands if opener.command or starts else []
            files = [value for effect, value in given if effect == "script-file"]
            coded = "text" in effects or _login_arguments(opener, effects, operands)
            if coded or files:
                self.gives_code(elevated)
            own = not unknown and (
                coded
                or bool(command and command[0].text)
                # `runuser -u USER` alone starts nothing.
                or whole and starts and not command
                # The job comes from this file, unless that is stdin under another name.
                or whole and bool(files) and names_a_file(files[-1])
            )
        self.moves_cwd |= (
            opener.moves_cwd
            or "moves-cwd" in effects
            or not own
            and (unknown or not whole)
            and "moves-cwd" in opener.grammar.effects.values()
        )
        if own:
            if command:
                self.shell_behind(command + args[len(fixed) :], stdin, elevated)
            return
        before = self.reads_feed
        if unknown or not whole:
            self.possible_shell(opener, args, stdin, elevated)
        if stdin.kind == "terminal" and not stdin.inherited:
            if opener.shell and whole and not unknown and not command:
                self.default("shell", elevated)
            return
        self.gives_code(elevated)
        if stdin.kind in {"feed", "undecided"}:
            # A command that shows gets the feed, whatever other places one could start at.
            self.reads_feed = before or not self.shows_command(opener, args, stdin, elevated)

    def opener_words(self, opener, words, stdin, elevated):
        """The options of a shell opener, each as its effect and value, and its operands, or the
        command they are, and whether a word left open what it is."""
        grammar = opener.grammar
        if opener.leading and words and not words[0].text.startswith("-"):
            words = words[1:]
        opts, operands, unknown = self.scan(grammar, words, stdin, elevated)
        if opener.skip:
            # uutils chroot still reads options between its operand and the command.
            more, operands, unread = self.scan(grammar, operands[opener.skip :], stdin, elevated)
            opts, unknown = opts + more, unknown or unread
        return [(grammar.effects.get(o), value) for o, value in opts], operands, unknown

    def reads_no_script(self, opener, words, stdin, elevated):
        """Whether the options prove that no script is read, up to the first word that leaves
        something open. A value that is one argument leaves nothing open, whatever it holds. An
        option that is not listed, wherever it stands, leaves all of them open."""
        grammar = opener.grammar
        words = self.budget.with_list_words(words)
        if self.scan(grammar, list(map(_as_argument, words)), stdin, elevated)[2]:
            return False
        sure = list(map(_option_shown, takewhile(_one_argument, words)))
        opts, _, _ = self.scan(grammar, sure, stdin, elevated, completed=True)
        return _reads_no_script([(grammar.effects.get(o), value) for o, value in opts])

    def shows_command(self, opener, args, stdin, elevated):
        """Whether the words show a command of this shell opener that is no shell and hides none.
        A word before it that is not literal must be one argument. It then counts as the operand
        or value that it looks like, although it could hold an option."""
        if opener.shell_after:
            return False  # what follows is for a shell
        sure = list(takewhile(_one_argument, args))
        plain = list(map(_as_argument, sure))
        given, operands, unknown = self.opener_words(opener, plain, stdin, elevated)
        effects = {effect for effect, _ in given}
        if (
            unknown
            or not operands
            or not (opener.command or "starts-operands" in effects)
            or "text" in effects
        ):
            return False
        written = {id(stand_in): word for stand_in, word in zip(plain, sure)}
        word, *rest = [written[id(w)] for w in operands] + args[len(sure) :]
        if not (word.literal or _tilde(word)) or not word.text:
            return False
        trial = self.behind([word, *rest], stdin, elevated)
        return not (
            trial.shell_seen
            or trial.opener_seen
            or {UNREADABLE, INDETERMINATE, OPENS_SHELL} & set(trial.reasons)
            or any(map(self.names_shell, trial.unplaced))  # `ionice bash`
        )

    def names_shell(self, word):
        """Whether a whole word names a shell, or a program that opens one or runs a command."""
        name = self.system_name(word)
        row, opener = name and self.lookup(name), name and _lookup(self.openers, name)
        return bool(row and row.mode == "shell" or opener and opener.command)

    def gives_code(self, elevated):
        """A shell that a shell opener starts, or may start, gets code the gate does not read."""
        self.add("destructive", OPAQUE, elevated and self.proposal)
        self.shell_seen = True

    def possible_shell(self, opener, words, stdin, elevated):
        """What the words of a shell opener show when they prove no command. This only raises, so
        a word counts for each thing that it may be."""
        words = self.budget.with_list_words(words)
        if opener.shell_after:
            may_be = (i for i, w in enumerate(words) if _may_be(w, opener.shell_after))
            surely = (i for i, w in enumerate(words) if _literal(w) in opener.shell_after)
            for at in {next(may_be, None), next(surely, None)} - {None}:
                shell = _shell_named(opener, words[:at])
                self.shell_behind([shell, *words[at + 1 :]], stdin, elevated)
            return
        if opener.command:
            starts = self.command_starts(opener, words)
        else:
            # Its options can follow its operands, so the scan reads all words.
            shown = list(map(_option_shown, words))
            opts, operands, unknown = self.scan(opener.grammar, shown, stdin, elevated)
            given = [(opener.grammar.effects.get(o), value) for o, value in opts]
            if not unknown and _reads_no_script(given):
                return
            effects = {effect for effect, _ in given}
            texts = [o for o, effect in opener.grammar.effects.items() if effect == "text"]
            if (
                effects & {"text", "script-file"}
                or _login_arguments(opener, effects, operands)
                or unknown and any(_shortens(w, texts) for w in shown)
            ):
                self.gives_code(elevated)
                return
            if "starts-operands" not in effects:
                return
            # An option that is not listed can take the word that seems to be the command.
            words = operands
            starts = [(i, i == 0) for i in range(len(words) if unknown else 1)]
        for at, shown in starts:
            if at >= len(words):
                continue
            word = words[at]
            if not word.literal and not _tilde(word):
                if shown:
                    self.gives_code(elevated)  # the command word itself
            elif self.lookup(word.text) or _lookup(self.openers, word.text):
                self.shell_behind(words[at:], stdin, elevated)

    def command_starts(self, opener, words):
        """Where the command of a shell opener may start, each with whether that is so when every
        word is what it looks like: one that is not literal an operand or a value. It may also be
        options, the last of which takes the next word, and unquoted it may be no word or several.
        An option that is not listed may be a listed one cut short, with a value or without."""
        grammar = opener.grammar
        # An architecture is the first word, or there is none.
        leading = opener.leading and bool(words) and _prefix(words[0])[:1] != "-"
        states = [(0, opener.skip + leading, True)]
        seen = set(states)
        for at, skip, shown in states:  # it grows while it is read
            if at >= len(words):
                continue
            self.budget.spend(1)
            word = _option_shown(words[at])
            name = _literal(word)
            if name == "--":
                yield at + 1 + skip, shown
                continue
            if name is not None and name.startswith("-") and name != "-":
                opts, _, unknown = self.scan(grammar, [word], _Input("unknown"), False)
                if not unknown:
                    ahead = [(at + 1, skip, shown)]
                elif opts and opts[-1][1] is None and grammar.options[opts[-1][0]] == "required":
                    ahead = [(at + 2, skip, shown)]
                    if not all(_one_field(w) or _tilde(w) for w in words[at + 1 : at + 2]):
                        ahead.append((at + 3, skip, False))
                        if skip:
                            ahead.append((at + 2, skip - 1, False))
                elif shown or _shortens(word, grammar.options):
                    ahead = [(at + 1, skip, shown), (at + 2, skip, shown)]
                else:
                    ahead = []  # the program refuses it
            else:
                if skip:
                    ahead = [(at + 1, skip - 1, shown)]
                else:
                    yield at, shown
                    ahead = []
                if name is None and not _tilde(word) and not _prefix(word):
                    ahead += [(at + 1, skip, False), (at + 2, skip, False)]
            for state in ahead:
                if not seen & {state, (*state[:2], True)}:
                    seen.add(state)
                    states.append(state)

    def behind(self, words, stdin, elevated):
        """The assessment of ``words`` alone, as the command that a shell opener starts."""
        trial = replace(
            self,
            cls="mutating",
            reasons=[],
            rejected=False,
            not_markers=set(),
            shell_seen=False,
            opener_seen=False,
            unplaced=[],
            refusal_seen=False,
        )
        trial.command(words, stdin, elevated, splits=True)
        return trial

    def shell_behind(self, words, stdin, elevated):
        """Add the verdict of the command that a shell opener starts when that is a shell, leads to
        one, elevates or is rejected, and the floor when a wrapper hides what it leads to. Any
        other command keeps the verdict of an unclassified wrapper."""
        trial = self.behind(words, stdin, elevated)
        if trial.shell_seen or trial.refusal_seen:
            for reason in trial.reasons:
                self.add(trial.cls, reason, trial.rejected)
        if trial.shell_seen:
            self.shell_seen = True
            self.reads_feed |= trial.reads_feed
            self.moves_cwd |= trial.moves_cwd
        elif {UNREADABLE, INDETERMINATE} & set(trial.reasons):
            self.gives_code(elevated)

    def code(self, words, stdin, elevated):
        self.add("destructive", OPAQUE, elevated and self.proposal)
        if not self.partial:
            self.conservative(words, stdin, elevated)

    def option_raise(self, effect, value):
        """The raise or refusal an option makes by itself, whatever else the argv holds."""
        if effect in {"recursive", "recursive-removal"}:
            self.settle(
                "destructive",
                "recursive removal" if effect == "recursive-removal" else "recursive change",
            )
        elif effect == "destructive":
            self.settle("destructive", "destructive option")
        elif effect and effect.startswith("forbid-"):
            self.settle("privileged", f"forbidden {effect[7:]} option", True)
        elif effect == "shell":
            self.settle("privileged", OPENS_SHELL, self.proposal)
        elif effect == "assignment" and value:
            key, sep, _ = _prefix(value).partition("=")
            if sep and key in self.forbidden_names:
                self.settle("mutating", f"assignment to {key} is rejected", True)

    def complete_text(self, text, stdin, read_text, names_kept):
        """The gate has every byte of the text: one simple command, literal up to a trailing
        scalar. Its argv is assessed as the direct command is. ``names_kept``: a bare name in
        it finds the program the target reviewed, as far as the input shows."""
        layer = read_text(text)
        if (
            layer.untrusted
            or len(layer.invocations) != 1
            or layer.assignments
            or layer.functions
            or layer.redirects
            or layer.process_substitutions
            or text_end(text, 0, layer.invocations[0]) != len(text)
        ):
            return
        words = layer.invocations[0].words
        self.budget.spend(len(words))
        *fixed, last = words
        if not fixed or not fixed[0].literal or not all(map(_unchanged, fixed)):
            return
        if not _SCALAR_WORD.fullmatch(last.source):
            return
        reserved = layer.invocations[0].time_reserved
        if stdin == "feed":
            # §5 needs only the stdin a command starts with. So it covers the whole argv, also
            # where code or an end-of-options marker holds the other findings back. The shell
            # may have inherited a function, so no name is taken for data.
            fed = _Input("unknown", True, by_wrapper=names_kept)
            self.feed_only(lambda trial: trial.command(words, fed, reserved=reserved))
        head = self.lookup(fixed[0].text)
        if head is not None and head.mode in _CODE_MODES:
            return
        # To every other rule the text's stdin is the terminal or not known.
        stdin = _Input(stdin if stdin == "terminal" else "unknown")
        dashes = [
            i
            for i, (word, after) in enumerate(pairwise(fixed))
            if word.text == "--" and after.text.startswith("-")
        ]
        if dashes:
            # The rows say which `--` is an option's value: assess the whole argv once for that.
            trial = replace(self, reasons=[], not_markers=set())
            trial.command(words, stdin, reserved=reserved)
            marker = next((i for i in dashes if id(fixed[i]) not in trial.not_markers), None)
            if marker is not None:
                # An option spelled after the end-of-options marker is an operand, or a command
                # name. What stands before the marker keeps only what it settled by then.
                words, self.settled_only = fixed[: marker + 1], True
        reason = command_path_reason(fixed[0].text, self.system_dirs)
        if reason:
            self.add("mutating", reason)
        self.command(words, stdin, reserved=reserved)

    def not_marker(self, word):
        """Record that ``word`` is, or may be, an option's value or replaced by input."""
        if _literal(word) == "--":
            self.not_markers.add(id(word))

    def completed_options(self, prefix):
        """``"COMMAND OPTION… $x"``: the shell puts unknown code after these literal words. Only
        an option they complete adds its own effect."""
        self.budget.spend(len(prefix))
        row = self.lookup(prefix[0])
        if "=" in prefix[0] or row is None or row.mode in _CODE_MODES | {"find", "keywords"}:
            return
        # What the prefix leaves open does not undo an option it completed before that.
        options = [Word(t, True, t) for t in prefix[1:]]
        opts, _, _ = self.scan(row, options, _Input("unknown"), False, completed=True)
        for opt, value in opts:
            self.option_raise(row.effects.get(opt), value)

    def default(self, action, elevated):
        if action == "code":
            self.add("destructive", OPAQUE, elevated and self.proposal)
        elif action == "shell" and elevated:
            self.add("privileged", OPENS_SHELL, self.proposal)
        elif action == "unknown-command":
            self.add("privileged", UNREADABLE, self.proposal)

    def evaluate(
        self,
        row,
        words,
        stdin,
        elevated,
        *,
        uncertain=False,
        dynamic=False,
        launcher=None,
        direct=False,
        splits=False,
        expanded=False,
    ):
        """``expanded``: ``words`` is the argv a reviewed split string gave."""
        self.budget.spend(1 + len(words))
        elevates = row.floor == "privileged"
        elevated |= elevates
        self.opener_seen |= row.mode == "text" and not uncertain
        if self.partial and row.mode in _CODE_MODES:
            self.scan(row, words, stdin, elevated)  # only for the `--` words it takes as values
            self.add(row.floor, row.reason)
            self.code(words, stdin, elevated)
            return
        if row.attrs.get("split_grammar") and not expanded:
            if self.split_string(row, words, stdin, elevated, launcher, direct, splits):
                return
        if row.mode != "find":
            opts, args, unknown = self.scan(row, words, stdin, elevated)
            if not unknown and any(row.effects.get(o) == "query-names" for o, _ in opts):
                self.add("mutating", NOT_ALLOWLISTED)
                return
        self.add(row.floor, row.reason, uncertain and elevates and self.proposal)
        if (self.nested or self.forwarded) and row.attrs.get("operand_role") == "stored-code":
            self.add("destructive", OPAQUE)
        if row.attrs.get("feed") and self.fed(stdin):
            self.add("privileged", FEED, True)
        if row.mode == "find":
            self.find_actions(row, words, stdin, elevated, launcher is not None and not elevated)
            return
        if (
            row.attrs.get("forwards")
            and launcher is not None
            and not elevated
            and words
            and _literal(words[0]) == "-c"
            and self.forwarded_string(words[1:], stdin, direct)
        ):
            return
        active = []
        values = []
        replacement = None
        signal, signal_unread = set(), set()  # which `kill` may send the signal of the row
        for opt, value in opts:
            effect = row.effects.get(opt)
            if effect:
                active.append(effect)
            self.option_raise(effect, value)
            if effect == "assignment" and value:
                self.store_entries([value], stdin)
            if effect in CODE_EFFECTS:
                if value:
                    values.append(value)
                self.code(([value] if value else []) + args, stdin, elevated)
            elif effect == "stdin-tty":
                stdin = stdin._replace(kind="terminal")
            elif effect == "replace":
                replacement = value.text if value and value.literal else "{}"
            elif effect == "kill":
                signal |= _KILLS
            elif effect == "signal" and value:
                readers = _signal_readers(opt, value, row.attrs["when"])
                if value.literal:
                    signal |= readers
                else:
                    signal_unread |= readers
        if row.mode == "shell" and not uncertain:
            # A word that only may be the command proves no shell.
            self.child_script(row, opts, args, unknown, stdin)
        if unknown:
            if row.attrs.get("feed") and not dynamic:
                self.add("privileged", "indeterminate elevation option", True)
            elif elevated:
                self.add("privileged", "indeterminate elevated argv", self.proposal)
            if row.mode in {"argv", "replace-argv", "subcommands"}:
                self.conservative(words, stdin, elevated)
            if row.mode in {"argv", "replace-argv"} and not dynamic:
                self.add("privileged", INDETERMINATE, self.proposal)
            if (
                row.mode in {"shell", "interpreter", "signal", "refspec"}
                or row.attrs.get("glob")
                or set(row.effects.values()).intersection(
                    {"recursive", "recursive-removal", "text", "shell-program", "destructive", "file-code"}
                )
            ):
                self.add("destructive", "indeterminate option")
            for child in row.subs.values():
                if child.floor == "privileged":
                    self.add("privileged", "indeterminate subcommand", self.proposal)
                elif child.floor == "destructive":
                    self.add("destructive", "indeterminate subcommand")
        assigned = []
        if row.attrs.get("assignments"):
            self.store_entries(args, stdin)
            while args:
                key, sep, _ = _prefix(args[0]).partition("=")
                if not sep or not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", key):
                    break
                if key in self.forbidden_names:
                    self.settle("mutating", f"assignment to {key} is rejected", True)
                assigned.append(key)
                args = args[1:]
        # The shell can make none or several arguments of a word that is not literal, so up to
        # the command word one can move or replace the command, also as an option value. A
        # command word that looks like an option or an assignment may still be read as one.
        command = len(words) - len(args) + row.attrs.get("skip", 0)
        up_to_command = words[: command + 1]
        proven = all(w.literal for w in up_to_command) and not any(
            w.text.startswith("-") or row.attrs.get("assignments") and "=" in w.text
            for w in words[command : command + 1]
        )
        if stdin.inherited:
            # The command of a wrapper is judged on its own, with the lists in its own words.
            wraps = row.mode in {"argv", "replace-argv"}
            self.read_lists(
                words,
                len(up_to_command) if wraps else len(words),
                lambda trial, made: trial.evaluate(
                    row,
                    made,
                    stdin,
                    elevated,
                    launcher=launcher,
                    splits=splits,
                    expanded=expanded,
                ),
            )
        if (
            stdin.inherited
            and row.mode in {"argv", "replace-argv"} | _CODE_MODES
            and (unknown or not self.shown or not all(map(_fixed, up_to_command)))
        ):
            # Another word may be the command, also one read as an option's value.
            self.feed_only(lambda trial: trial.conservative(words, stdin, elevated))
            stdin = stdin.unproven()
        if self.decoded and row.mode in {"argv", "replace-argv"} and not proven:
            self.add("destructive", OPAQUE)
        if expanded and any(o in row.attrs.get("split_unproven", []) for o, _ in opts):
            self.add("destructive", OPAQUE)
        if "query" in active and not unknown and not args:
            return
        if dynamic:
            self.conservative(args, stdin, True)
            return
        if values:
            if self.partial:
                return  # what follows belongs to code the gate did not read
            self.conservative(args, stdin, elevated)
        if row.mode in {"argv", "replace-argv"}:
            args = args[row.attrs.get("skip", 0) :]
            if args:
                # The consumed prefix includes the assignments stripped above. Every
                # word must match before the target's Bash row can vouch for the operand.
                clean_prefix = row.attrs.get("clean_environment")
                if (
                    clean_prefix
                    and launcher is not None
                    and not elevated
                    and not unknown
                    and clean_prefix == [launcher, *map(_literal, words[: len(words) - len(args)])]
                    and (
                        direct
                        and self.literal_command(args, stdin, forwarding=not expanded)
                        or not expanded
                        and self.clean_forwarding(args, stdin, direct)
                    )
                ):
                    return
                reviewed = False
                if row.mode == "replace-argv":
                    if "stdin-file" not in active and "stdin-tty" not in active:
                        stdin = stdin._replace(kind="unknown")
                    # An expansion in an option value can add or end words. Beside a
                    # replacement string, another option that takes a value can switch
                    # replacement off and append the input instead.
                    reviewed = (
                        self.in_full
                        and launcher is not None
                        and not elevated
                        and not unknown
                        and all(v is None or _verbatim(v) is not None for _, v in opts)
                        and self.keeps_launch(row, opts)
                        and (
                            "replace" not in active
                            or bool(replacement)
                            and all(
                                row.options[o] == "flags" or row.effects.get(o) == "replace"
                                for o, _ in opts
                            )
                        )
                    )
                    for word in args:
                        if replacement and replacement in word.text:
                            self.not_marker(word)  # xargs puts input in its place
                    # xargs fills its arguments, never the command name: `-I sh sh -c …`.
                    fixed = args[:1] if reviewed and self.follows(args[0]) else []
                    args = (
                        fixed + _replaced(args[len(fixed) :], replacement, _Filled)
                        if replacement
                        else [*args, Word("", False, "<input argument>")]
                    )
                # A child started with a changed environment may be another program, or
                # hold other code, so only an unchanged one keeps its split string readable.
                splits = (
                    splits
                    and proven
                    and "split_grammar" in row.attrs
                    and not opts
                    and not unknown
                    and not any_named(assigned, {"PATH"} | self.loader_variables)
                )
                stdin = self.input_of_command(row, opts, assigned, stdin)
                self.command(args, stdin, elevated, reviewed=reviewed, splits=splits)
            elif "query" not in active:
                self.default(
                    row.attrs["terminal" if stdin.kind == "terminal" else "no_command"], elevated
                )
        elif row.mode == "subcommands":
            if args:
                child = row.subs.get(_literal(args[0]))
                if child:
                    self.evaluate(child, args[1:], stdin, elevated, uncertain=uncertain)
                elif not args[0].literal:
                    self.conservative(args[1:], stdin, elevated)
                    if any(c.floor == "privileged" for c in row.subs.values()):
                        self.add("privileged", "indeterminate subcommand", self.proposal)
                    elif row.subs:
                        self.add("destructive", "indeterminate subcommand")
        elif row.mode in {"interpreter", "shell"}:
            if args or values or stdin.kind != "terminal":
                self.shell_seen |= row.mode == "shell"
                self.code(args, stdin, elevated)
            else:
                self.default(row.attrs["terminal"], elevated)
        elif row.mode in {"text", "stored"} and (args or elevated):
            self.code(args, stdin, elevated)
        elif row.mode == "signal":
            literal = [w.text for w in args if w.literal]
            every = set(_KILLS) if "target-all" in active else set()
            every = every.union(*map(_every_process_readers, literal))
            if signal & every:
                self.add("destructive", "signals all processes")
            elif not unknown:  # else the raise for an indeterminate option stands already
                # What the gate cannot read counts as a match, if the other half is one too.
                if signal_unread & every:
                    self.add("destructive", "indeterminate signal option")
                elif (signal or signal_unread) and len(literal) < len(args):
                    self.add("destructive", "indeterminate target operand")
        elif row.mode == "refspec" and any(
            w.literal and len(w.text) > 1 and w.text.startswith(tuple(row.attrs["postfix"]))
            for w in args
        ):
            self.add("destructive", "destructive refspec")
        elif row.mode == "declare" and any("=" in _prefix(w) for w in args):
            self.add("session-altering", "variable assignment")
        elif row.mode in {"operands", "keywords"} and (unknown or row.floor == "privileged"):
            self.conservative(args, stdin, elevated)
        if row.attrs.get("glob") and any(not w.literal and not _tilde(w) for w in args):
            self.add("destructive", "indeterminate removal operand")

    def split_string(self, row, words, stdin, elevated, launcher, direct, splits):
        """Whether a split string in this argv was read and the argv it gives assessed. When
        it was not, the floor for unreadable code is set and the caller goes on."""
        found = SPLIT_GRAMMARS[row.attrs["split_grammar"]](words)
        if found is None:
            return False
        readable = (
            found.argv is not None
            and splits
            and not elevated
            and self.in_full
            and self.launch is not None
        )
        if not readable or self.launch.loader_written:
            self.add("destructive", OPAQUE, elevated and self.proposal)
        if not readable:
            self.shell_seen = True  # as far as the gate can tell
            return False
        # The raise and the refusal that whole words of the unread string give still stand. The
        # decoded argv shows which of them gets the feed of the shell.
        self.conservative(found.unsplit, stdin.replaced(), elevated)
        outer, self.decoded = self.decoded, True
        self.evaluate(
            row,
            found.argv,
            stdin,
            elevated,
            # Only the top-level program itself can be the reviewed launcher.
            launcher=launcher if direct and not self.forwarded else None,
            direct=direct,
            splits=splits,
            expanded=True,
        )
        self.decoded = outer
        return True

    def forwarded_string(self, operands, stdin, direct, clean=False):
        """``-c TEXT NAME ARG…`` in a reviewed shell, where TEXT only runs its arguments."""
        if not operands or not operands[0].literal:
            return False
        argv = self.read_forwarding(operands[0].text, operands[1:])
        if argv is None:
            return False
        if self.launch.loader_written:
            # The shell itself may run unread code. Still assess what it is told to run.
            self.code(operands, stdin, False)
        self.run_forwarded(argv, stdin, direct, clean)
        return True

    def read_forwarding(self, text, slots):
        # Only a text that can match is walked: other code keeps its verdict and allowance.
        if not self.in_full or not text.lstrip(" \t").startswith(_FORWARDING_WORDS):
            return None
        self.budget.spend(1 + len(slots))
        return _forwarded_argv(text, self.launch.read_text(text), slots)

    def run_forwarded(self, argv, stdin, direct, clean):
        """§2 and §4 for the established runtime argv, as for a command of its own.
        ``clean``: the shell started with an empty environment, so with its own ``PATH``."""
        reason = command_path_reason(argv[0].text, self.system_dirs)
        if reason:
            self.add("mutating", reason)
        for name in forwarded_writes(argv):
            if name in self.forbidden_names:
                self.add("session-altering", f"write or export of {name} is rejected", True)
        outer = self.forwarded, self.path_changed
        self.forwarded, self.path_changed = True, self.path_changed and not clean
        self.command(argv, stdin, reviewed=True, direct=direct)
        self.forwarded, self.path_changed = outer

    def forwarded_declaration(self, words):
        """§5 for a declaration the shell layer saw only as data."""
        for word in words:
            key = _prefix(word).partition("=")[0].removesuffix("+")
            if key in self.forbidden_names and "=" in _prefix(word):
                self.add("mutating", f"assignment to {key} is rejected", True)
            elif not word.literal and "=" not in _prefix(word):
                self.add("mutating", "declaration with an operand the gate cannot name", True)

    def clean_forwarding(self, words, stdin, direct):
        """The clean launcher's Bash argv, ``-c`` form, when its text forwards a command."""
        row = self.lookup(words[0].text)
        prefix = row and row.attrs.get("literal_command")
        if not prefix or list(map(_literal, words[: len(prefix)])) != prefix:
            return False
        if not self.forwarded_string(words[len(prefix) :], stdin, direct, clean=True):
            return False
        self.add(row.floor, row.reason)
        return True

    def literal_command(self, words, stdin, forwarding=True):
        row = self.lookup(words[0].text)
        if row is None:
            return False
        if self.stdin_script is not None:
            spec = row.attrs.get("literal_stdin")
            argv = list(map(_literal, words))
            if (
                forwarding and spec and argv == [*spec["argv"], *spec["positional"], spec["leaf"]]
            ):
                # The feed holds the script, so only the reviewed leaf may share it. In this
                # form $0 is Bash itself; the slots start at the first operand.
                name = Word("", True, "")
                text = self.stdin_script.removesuffix("\n")
                forwarded = self.read_forwarding(text, [name, words[-1]])
                if forwarded is None:
                    return False
                if self.launch.loader_written:
                    self.add("destructive", OPAQUE)
                self.add(row.floor, row.reason)
                self.run_forwarded(forwarded, stdin, False, True)
                self.stdin_classed = True
                return True
            if not spec or argv != spec["argv"]:
                return False
            text = self.stdin_script
        else:
            spec = None
            prefix = row.attrs.get("literal_command")
            if (
                not prefix
                or len(words) != len(prefix) + 1
                or list(map(_literal, words[:-1])) != prefix
                or not words[-1].literal
            ):
                return False
            text = words[-1].text
        self.budget.spend(len(words))
        self.add(row.floor, row.reason)
        self.launch.assess_text(text, spec, self.stdin_script is not None or stdin.inherited)
        self.stdin_classed = self.stdin_script is not None
        return True

    def fills_plus(self, word):
        """Whether ``word`` is a `{}` after which this reading takes a `+` for the end of a find
        action."""
        if self.plus_ends:
            return word.text == "{}"
        return (_verbatim if self.in_full else _literal)(word) == "{}"

    def possible_command(self, row, action, words, stdin, elevated):
        """Beside an expansion, an option's value or an argument of find can be an exec action.
        Then the ``words`` after it are a command, readable or not, and §5 judges it as one. Where
        bash can split ``action``, the command starts with what that word shows after the action."""
        if shown := _shown_beside(action, row.attrs["exec_actions"]):
            after = action.text[shown[0][1] :]
            # Without its quotes, `$z'sudo'` looks like one expansion.
            as_written = action.source.rstrip('"').endswith(after)
            if after and not (as_written and _EXPANSION.fullmatch(after)):
                words = [Word("", False, after), *words]
        self.feed_only(lambda trial: trial.command(words, stdin.unproven(), elevated))

    def find_actions(self, row, args, stdin, elevated, reviewed=False):
        def is_action(word):
            """Whether this word starts a command where find reads an action. A word of a brace
            list counts when an expansion in it can make it one (`{x,-exec$z}`), also by splitting
            it."""
            actions = row.attrs["exec_actions"]
            return word.text in actions or (
                isinstance(word, _Listed)
                and (_may_be(word, actions) or bool(_shown_beside(word, actions)))
            )

        def splits_off_action(word):
            """Whether bash can put an action behind other text of this word in one of its own."""
            return any(at for at, _ in _shown_beside(word, row.attrs["exec_actions"]))

        if stdin.inherited and not self.plus_ends:
            self.read_lists(
                args,
                len(args),
                lambda trial, made: trial.find_actions(row, made, stdin, elevated, reviewed),
                shows=lambda w: is_action(w) or self.named(w) is not None,
            )
        if (
            stdin.inherited
            and not self.plus_ends
            and any(
                _literal(after) == "+" and word.text == "{}" and not self.fills_plus(word)
                for word, after in pairwise(args)
            )
        ):
            # The reading below takes what follows this `{} +` into the same action. That only
            # adds to its findings. But find ends the action there and starts the next one with
            # the feed too, so the feed is judged by a reading that ends it as find does. Without
            # such a `+` both readings are the same, and one is enough.
            self.feed_only(
                lambda trial: trial.find_actions(row, args, stdin, elevated), plus_ends=True
            )
            if self.shown:
                stdin = stdin.replaced()
        # An expansion can add or end an action, so beside one no argv is known.
        reviewed = reviewed and all(_verbatim(w) is not None for w in args)
        # Every word so far is one argument that the row reads, so an action is what it seems.
        placed = self.shown
        i = 0
        while i < len(args):
            name = _literal(args[i])
            if name is None:
                placed = False
                self.add("destructive", "indeterminate find action")
                self.conservative(args[i + 1 :], stdin, elevated)
                if stdin.inherited and is_action(args[i]):
                    self.possible_command(row, args[i], args[i + 1 :], stdin, elevated)
            elif name in row.attrs["actions"]:
                self.add("destructive", "destructive find action")
            elif name in row.attrs["exec_actions"]:
                start = i + 1
                i = start
                while i < len(args):
                    token = _literal(args[i])
                    if token == ";" or (
                        token == "+"
                        and name in row.attrs["plus_actions"]
                        and i > start
                        and self.fills_plus(args[i - 1])
                    ):
                        break
                    i += 1
                self.add("destructive", "find executes a command")
                # The terminator is never part of the argv. `;` fills each `{}` with one file
                # name; `+` passes a number of them that is not known.
                end = _literal(args[i]) if i < len(args) else None
                argv = args[start:i]
                given = stdin if placed else stdin.unproven()
                if given.by_wrapper and name in row.attrs.get("null_stdin_actions", []):
                    given = given.replaced()
                self.command(
                    _replaced(argv, "{}", _Filled if end == ";" else Word),
                    given,
                    elevated,
                    reviewed=reviewed and end is not None,
                )
                if stdin.inherited:
                    # An expansion in the action can end it, and the words after it start another.
                    # One before the action can do the same to any word of it.
                    open_at = next((n for n, w in enumerate(argv) if not _fixed(w)), len(argv))
                    rest = argv[open_at + 1 :]
                    self.feed_only(lambda trial: trial.conservative(rest, stdin, elevated))
                    for n, word in enumerate(argv):
                        # A word that bash splits can end this action and start the next one.
                        if is_action(word) and (
                            n > open_at or not placed or splits_off_action(word)
                        ):
                            self.possible_command(row, word, argv[n + 1 :], stdin, elevated)
                    placed = placed and open_at == len(argv)
            elif name in row.options:
                for value in args[i + 1 :][: {"required": 1, "two": 2}.get(row.options[name], 0)]:
                    self.not_marker(value)
                    placed = placed and _fixed(value)
                    i += 1
                    if stdin.inherited and not placed and is_action(value):
                        # Beside words that are not all known, this may be an action.
                        rest = args[i + 1 :]
                        self.feed_only(lambda trial: trial.conservative(rest, stdin, elevated))
                        self.possible_command(row, value, rest, stdin, elevated)
            elif name.startswith("-"):
                placed = False  # the row does not say how many values it takes
            i += 1

    def scan(self, row, words, stdin, elevated, completed=False, faults=None):
        """``completed``: unknown text follows ``words``. End before the first option they leave
        open: undeclared, without its value, or before a word that may be its value or the
        command. ``faults`` gets what the row does not fit: the place in ``words`` of each such
        option, and why."""
        faults = {} if faults is None else faults
        opts, operands = [], []
        unknown = False
        i = 0
        while i < len(words) and not (completed and unknown):
            word = words[i]
            name = _literal(word)
            if name == "--":
                if unknown:
                    self.not_marker(word)  # an option before it is open: this may be its value
                operands.extend(words[i + 1 :])
                break
            if row.mode == "keywords" and name in row.options:
                i += 1
                if row.options[name] == "required":
                    if i >= len(words):
                        unknown = True
                    else:
                        self.not_marker(words[i])
                        opts.append((name, words[i]))
                        i += 1
                continue
            if name is None or name == "-" or not name.startswith("-"):
                if name is None and not _tilde(word) and not re.match(r"^[^-].*", _prefix(word)):
                    unknown = True
                if not row.attrs.get("permute"):
                    operands.extend(words[i:])
                    break
                operands.append(word)
                i += 1
                continue
            i += 1
            if row.mode == "signal" and name not in row.options:
                signal_option = "-" + _signal(name[1:])
                if name.startswith("-s") and name[1:4].lower() == "sig":
                    # `/usr/bin/kill` reads `-sig9` as the signal `sig9`. The builtin reads it as
                    # `-s` with `ig9` and refuses it. `--signal` is the program's alone too.
                    name = "--signal=" + name[1:]
                elif row.effects.get(signal_option) == "kill":
                    name = signal_option
            long = name.startswith("--") or name in row.options
            letters = [name.split("=", 1)[0]] if long else ["-" + c for c in name[1:]]
            for j, opt in enumerate(letters):
                arity = row.options.get(opt)
                if not arity:
                    unknown = True
                    faults[i - 1] = f"option {opt} in {name} is not listed"
                    break
                attached = (
                    (name.partition("=")[2] if "=" in name else None)
                    if long
                    else name[j + 2 :] or None
                )
                if arity == "flags":
                    if long and attached is not None:
                        unknown = True
                        faults[i - 1] = f"option {opt} in {name} takes no value"
                        if completed:
                            break
                    opts.append((opt, None))
                    continue
                if completed and arity == "union" and attached is None:
                    if i >= len(words) or not words[i].text.startswith("-"):
                        # The next word is the value or the command: the row reads it as both.
                        unknown = True
                        break
                value = None
                if attached is not None:
                    # This slice is inside one proven literal option, never re-lexed.
                    value = _Attached(attached, True, attached, whole=name)
                elif i < len(words) and arity != "optional":
                    next_word = words[i]
                    if (
                        arity == "required"
                        and not row.attrs.get("feed")
                        or next_word.literal
                        and not next_word.text.startswith("-")
                    ):
                        if arity == "union":
                            # One implementation starts its child here. Check that reading
                            # as well as the implementation consuming the separate value.
                            self.command(words[i:], stdin, elevated)
                        self.not_marker(next_word)
                        value = next_word
                        i += 1
                    elif arity == "required":
                        unknown = True
                elif arity == "required":
                    unknown = True
                    faults[i - 1] = f"option {opt} in {name} has no value"
                if arity == "two":
                    if i >= len(words):
                        unknown = True
                    else:
                        self.not_marker(words[i])
                        i += 1
                if completed and unknown:
                    break
                opts.append((opt, value))
                if row.effects.get(opt) == "split":
                    return opts, operands + list(words[i:]), unknown
                break
        return opts, operands, unknown


def classify(
    invocation: Invocation,
    policy: Policy,
    proposal: bool,
    *,
    budget: CommandBudget,
    launch: Launch | None = None,
    nested: bool = False,
    in_full: bool = False,
    shown: bool = False,
    fed: bool = False,
    names_kept: bool = False,
    piped: Callable[[], bool] = lambda: False,
    entries: Iterable[Stored] = (),
) -> Verdict:
    """``fed``: the shell that runs ``invocation`` may have a feed as its stdin. ``shown``: no
    argument is missing from the published words. ``names_kept``: a bare name finds the program
    the target reviewed, as far as the input shows. ``piped``: whether a pipe of the line reaches
    ``invocation`` when redirects that prove no other stdin are left out of account. ``entries``:
    the code in its prefix assignments."""
    script = _literal_stdin(invocation)
    state = _Assessment(
        policy.rows,
        policy.dynamic,
        policy.forbidden_names,
        policy.system_dirs,
        _Links(policy.system_dir_links),
        proposal,
        budget,
        policy.loader_variables,
        policy.feed_facts,
        policy.openers,
        policy.storers,
        launch,
        script,
        nested,
        launch is not None and launch.path_changed,
        in_full,
        shown,
        lambda: _keeps_here_feed(invocation) or piped(),
        shell_fed=fed,
    )
    stdin = _Input(_stdin(invocation))
    kept = may_keep_stdin(invocation)
    if kept and stdin.kind == "unknown":
        stdin = _Input("undecided")
    if fed and kept:
        stdin = _Input(
            stdin.kind,
            inherited=True,
            by_wrapper=names_kept,
            by_data_name=names_kept and not invocation.assignments,
        )
    for code in entries:
        # Such a variable goes into the environment of the command, so its code gets that stdin. A
        # walk that distrusts the input does not prove the prefix: the shell may keep the variable.
        state.store(code._replace(fed=code.fed or state.fed(stdin)))
    reviewed = launch is not None and not invocation.assignments and not invocation.in_function
    direct = reviewed and (
        script is not None or (stdin.kind == "terminal" and not invocation.redirects)
    )
    state.with_links(
        lambda reading: reading.command(
            invocation.words,
            stdin,
            reserved=invocation.time_reserved,
            reviewed=reviewed,
            direct=direct,
        )
    )
    feed = _shown_script(invocation)
    # A feed that the walk does not show, such as a pipe, stays unread. So does one in which no
    # walk can find stored code.
    read_feed = feed is not None and may_store_code(feed, policy.storers)
    scripts = (
        script if script.text is not None else script._replace(text=feed)
        for script in state.scripts
        if script.text is not None or read_feed
    )
    return Verdict(
        state.cls,
        tuple(state.reasons) or (NOT_ALLOWLISTED,),
        state.rejected,
        stdin_classed=state.stdin_classed,
        script=feed if state.reads_feed else None,
        moves_cwd=state.moves_cwd,
        stored=tuple(state.stored),
        scripts=tuple(scripts),
    )


def stdin_kind(invocation: Invocation) -> str:
    """The stdin of ``invocation``: ``feed`` (a pipe or here-input), ``terminal`` or
    ``unknown``."""
    return _stdin(invocation)


def read_shape(
    invocation: Invocation, policy: Policy, options: Mapping[str, str]
) -> tuple[list, list[Word], dict[int, str]]:
    """The options and operands of an argv under the reviewed ``options``, and what does not
    fit them (``scan``, by the place in ``invocation.words[1:]``). An option counts wherever it
    stands before `--`, also after an operand."""
    attrs = {"permute": True}
    row = Rule("operands", "mutating", NOT_ALLOWLISTED, dict(options), {}, {}, None, attrs)
    state = _Assessment(
        policy.rows,
        policy.dynamic,
        policy.forbidden_names,
        policy.system_dirs,
        _Links(policy.system_dir_links),
        False,
        CommandBudget(),
        policy.loader_variables,
        policy.feed_facts,
        policy.openers,
        policy.storers,
        launch=None,
        stdin_script=None,
        nested=False,
        path_changed=False,
        in_full=True,
    )
    faults: dict[int, str] = {}
    words = invocation.words[1:]
    opts, operands, unknown = state.scan(row, words, _Input("unknown"), False, faults=faults)
    if unknown and not faults:
        faults[len(words)] = "its options cannot be read"
    return opts, operands, faults


_QUERIES = {"query", "query-names"}


def starts_command(policy: Policy, name: str, opts: list, operands: list[Word]) -> bool:
    """Whether the target's row for ``name`` lets this argv start another command (§4), or does
    not show that it cannot. A command without a row has no such grammar."""
    row = _lookup(policy.rows, name)
    if row is None:
        return False
    effects = {row.effects.get(opt) for opt, _ in opts} - {None}
    if effects:
        return not effects <= _QUERIES
    return not (row.mode in {"operands", "subcommands"} or row.mode == "argv" and not operands)


def partial_text(invocation: Invocation, policy: Policy) -> Word | None:
    """The command text of ``bash -c TEXT`` if it can match one of the two forms decision B′
    (§4.1) reads. Any other code keeps its verdict and allowance."""
    words = invocation.words
    if len(words) != 3 or not words[0].literal or _literal(words[1]) != "-c":
        return None
    row = _lookup(policy.rows, words[0].text)
    if row is None or not row.attrs.get("partial_evidence"):
        return None
    text = words[2]
    if text.literal:
        return text if _ENDS_IN_SCALAR.search(text.text) else None
    return text if _literal_prefix(text) is not None else None


def _behind_the_floor(policy: Policy, proposal: bool, budget: CommandBudget) -> _Assessment:
    """The state in which decision B′ reads a text that the gate does not know in full."""
    return _Assessment(
        policy.rows,
        policy.dynamic,
        policy.forbidden_names,
        policy.system_dirs,
        _Links(policy.system_dir_links),
        proposal,
        budget,
        policy.loader_variables,
        policy.feed_facts,
        policy.openers,
        policy.storers,
        launch=None,
        stdin_script=None,
        nested=False,
        path_changed=False,
        in_full=True,
        partial=True,
    )


def partial_evidence(
    invocation: Invocation,
    policy: Policy,
    proposal: bool,
    *,
    budget: CommandBudget,
    read_text: Callable[[str], ShellLayer],
    names_kept: bool = False,
) -> Verdict:
    """Decision B′ (§4.1): what the command text of ``bash -c TEXT`` establishes although the
    shell it starts stays opaque. It serves only to add to the verdict of ``classify``. The
    caller proves that ``invocation`` holds every argument bash passes. ``read_text`` walks the
    text under the shared walker allowance. ``names_kept`` is as for ``classify``."""
    state = _behind_the_floor(policy, proposal, budget)
    text = partial_text(invocation, policy)
    if text is not None and text.literal:
        names_kept = names_kept and state.established(invocation.words[0].text)
        read_once = cache(read_text)
        state.with_links(
            lambda reading: reading.complete_text(
                text.text, _stdin(invocation), read_once, names_kept
            )
        )
    elif text is not None:
        state.completed_options(_literal_prefix(text))
    return Verdict(state.cls, tuple(state.reasons), state.rejected)


def stored_evidence(
    prefix: tuple[str, ...], policy: Policy, proposal: bool, *, budget: CommandBudget
) -> Verdict:
    """What the literal words before an expansion establish in stored code, as decision B′ reads
    them in ``bash -c "WORDS… $x"``. It serves only to add to the floor."""
    state = _behind_the_floor(policy, proposal, budget)
    state.completed_options(list(prefix))
    return Verdict(state.cls, tuple(state.reasons), state.rejected)
