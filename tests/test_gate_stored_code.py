"""Code that a command stores for bash to run later (#342): trap handlers, aliases, prompt
commands, completion commands, start-up files and exported functions.

The policy gate judges it when it is stored, as if it ran then (policy-gate/v1 §4.1, *Stored code*).
Every sample is inert text for the classifier.
"""

import tomllib
from pathlib import Path

import pytest

TARGET = "ubuntu-26.04"
FOLDER = Path(__file__).resolve().parents[1] / "targets" / TARGET
OPAQUE = "runs code the gate cannot read"
HERE = "here-input to non-allowlisted command"
ELEVATES = "requests elevation"
SHELL = "opens a shell"
OPTION = "forbidden stdin option"
FEED = "forbidden stdin feed"
REMOVAL = "recursive removal"
RUNS_AS_CODE = "a variable bash runs as code"
LAUNCHER = "/usr/bin/env -i LC_MESSAGES=C /usr/bin/bash --noprofile --norc"


@pytest.fixture(params=["typed", "proposal"])
def origin(request):
    return request.param


def classify(command, origin):
    from nl_shell import gate

    result = gate.classify(command, origin=origin, target_id=TARGET)
    assert gate.COULD_NOT_CLASS not in result.reasons
    return result


def at_least(result, cls):
    from nl_shell.gate import parse

    return parse.RANK[result.cls] >= parse.RANK[cls]


# --- 1. whole literal text ----------------------------------------------------------

PLAIN = [
    "trap 'sudo -i' EXIT",
    "trap -- 'sudo -i' EXIT",
    "alias ls='sudo -i'",
    "PROMPT_COMMAND='sudo -i'",
    "export PROMPT_COMMAND='sudo -i'",
]
WITH_FLOOR = [
    "complete -C 'sudo -i' x",
    "compgen -C 'sudo -i'",
    "mapfile -C 'sudo -i' -c 1 a <f",
    "readarray -C 'sudo -i' -c 1 a <f",
    r"""bind -x '"\C-x":sudo -i'""",
]
OTHER_SPELLINGS = [
    "trap 'sudo -i' EXIT INT",
    "command trap 'sudo -i' EXIT",
    "builtin alias ls='sudo -i'",
    "alias a=ls b='sudo -i'",
    "alias {a,b}='sudo -i'",
    "alias $n='sudo -i'",
    "alias -p x='sudo -i'",
    "trap $x 'sudo -i' EXIT",
    "trap $'sudo -i' EXIT",
    "PROMPT_COMMAND='(sudo -i)'",
    "PROMPT_COMMAND+='; sudo -i'",
    "PROMPT_COMMAND[1]='sudo -i'",
    "export 'PROMPT_COMMAND=sudo -i'",
    "declare 'PROMPT_COMMAND[i=0]=sudo -i'",
    "PROMPT_COMMAND='sudo -i' bash -i",
    "env PROMPT_COMMAND='sudo -i' bash -i",
    # The option is behind others, joined to one, or behind a word that may be nothing.
    "mapfile -c 1 -C 'sudo -i' a <f",
    "mapfile -tC'sudo -i' a <f",
    "mapfile $o -C 'sudo -i' a",
    "complete -o nospace -C 'sudo -i' x",
    "compgen -W 'a b' -C 'sudo -i'",
    # The word may be `-W`, which takes the next one, or `$w` may be nothing.
    "compgen \"$x\" -- -C 'sudo -i'",
    "compgen -W $w a -C 'sudo -i'",
    r"""bind -m emacs -x '"\C-x": "sudo -i"'""",
    # Stored code that stores code, and code read there in the way it is on the line.
    "trap \"trap 'sudo -i' EXIT\" INT",
    "trap \"alias ls='sudo -i'\" EXIT",
    "trap 'bash -c \"sudo -i $x\"' EXIT",
    f"trap \"{LAUNCHER} -c 'sudo -i'\" EXIT",
    # Through a reviewed forwarding script.
    "sh -c '\"$@\"' _ trap 'sudo -i' EXIT",
]


@pytest.mark.parametrize("command", PLAIN + WITH_FLOOR + OTHER_SPELLINGS)
def test_stored_elevation_shows(command, origin):
    result = classify(command, origin)
    assert result.cls == "privileged"
    assert SHELL in result.reasons
    assert result.rejected == (origin == "proposal")


@pytest.mark.parametrize("command", PLAIN + WITH_FLOOR)
def test_stored_elevation_gives_its_reasons(command, origin):
    reasons = classify(command, origin).reasons
    assert ELEVATES in reasons
    assert (OPAQUE in reasons) == (command in WITH_FLOOR)


@pytest.mark.parametrize(
    "command", ["trap 'rm -rf ~' EXIT", "alias x='rm -rf ~'", "PROMPT_COMMAND='rm -rf ~'"]
)
def test_stored_removal_shows(command, origin):
    result = classify(command, origin)
    assert at_least(result, "destructive")
    assert REMOVAL in result.reasons


@pytest.mark.parametrize(
    "command",
    [
        "trap 'sudo -S true' EXIT",
        "alias ls='sudo -S true'",
        "PROMPT_COMMAND='sudo -S true'",
        "alias s='sudo -S '",
        "complete -C 'sudo -S true' x",
        f"trap \"{LAUNCHER} -c 'sudo -S true'\" EXIT",
    ],
)
def test_a_refusal_holds_for_both_origins(command, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert OPTION in result.reasons


def test_an_alias_can_be_the_start_of_a_command(origin):
    result = classify("alias s='sudo '", origin)
    assert (result.cls, result.rejected) == ("privileged", origin == "proposal")
    assert ELEVATES in result.reasons


def test_an_alias_that_does_not_parse_alone_has_the_floor(origin):
    result = classify("alias x='if sudo true; then'", origin)
    assert result.cls == "privileged"
    assert {ELEVATES, OPAQUE} <= set(result.reasons)


def test_a_script_without_a_feed(origin):
    result = classify(f"{LAUNCHER} -c 'trap \"sudo -i\" EXIT'", origin)
    assert (result.cls, result.rejected) == ("privileged", origin == "proposal")
    assert {ELEVATES, SHELL, OPAQUE} <= set(result.reasons)
    assert FEED not in result.reasons


@pytest.mark.parametrize(
    "command",
    [
        f"{LAUNCHER} <<<'trap \"sudo -i\" EXIT'",
        "unshare <<<'trap \"sudo -i\" EXIT'",
        # The redirect holds for `trap`, not for the handler.
        "unshare <<<'trap \"sudo ls\" EXIT </dev/null'",
        "unshare <<<'alias x=\"sudo ls\"'",
        # The callback and the function get the stdin of this command.
        "mapfile -C 'sudo ls' a <<<pw",
        "env 'BASH_FUNC_ls%%=() { sudo ls; }' bash <<<ls",
        # So does a variable in front of it, as the same entry of `env`.
        "env PROMPT_COMMAND='sudo ls' bash -i <<<x",
        "PROMPT_COMMAND='sudo ls' bash -i <<<x",
        "PROMPT_COMMAND='sudo ls' X=1 bash -i <<E\nx\nE",
        "PROMPT_COMMAND+='; sudo ls' bash -i <<<x",
        "unshare <<<'PROMPT_COMMAND=\"sudo ls\" bash -i'",
        "unshare <<<'PROMPT_COMMAND=\"sudo ls\"'",
    ],
)
def test_the_feed_reaches_stored_code(command, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert {FEED, OPAQUE} <= set(result.reasons)
    if command.startswith("unshare"):
        assert HERE in result.reasons


@pytest.mark.parametrize(
    "command",
    [
        "unshare <<<'trap \"sudo ls </dev/null\" EXIT'",
        "mapfile -C 'sudo ls' a <f",
        # The handler runs after `trap`, which alone has this feed.
        "trap 'sudo ls' EXIT <<<x",
        "PROMPT_COMMAND='sudo ls' bash -i",
        # The variable stays in the session, and only `cat` has this feed.
        "PROMPT_COMMAND='sudo ls'; cat <<<x",
    ],
)
def test_stored_code_without_the_feed(command):
    result = classify(command, "typed")
    assert (result.cls, result.rejected) == ("privileged", False)


# --- 2. text that ends in an expansion ----------------------------------------------


@pytest.mark.parametrize(
    "command",
    ['trap "sudo -i $x" EXIT', 'alias ls="sudo -i $x"', 'PROMPT_COMMAND="sudo -i $x"'],
)
def test_a_completed_option_before_an_expansion(command, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("privileged", origin == "proposal")
    assert {SHELL, OPAQUE} <= set(result.reasons)


@pytest.mark.parametrize(
    "command",
    [
        'trap "sudo -S true $x" EXIT',
        'alias "ls=sudo -S true $x"',
        'export "PROMPT_COMMAND=sudo -S true $x"',
        'declare "PROMPT_COMMAND[i=0]=sudo -S true $x"',
        'mapfile -tC"sudo -S true $x" a',
        r'''bind -x "\"\C-x\":sudo -S true $x"''',
    ],
)
def test_a_completed_refused_option_before_an_expansion(command, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert {OPTION, OPAQUE} <= set(result.reasons)


# --- 2 to 4. the floor --------------------------------------------------------------


def has_the_floor(result):
    return at_least(result, "destructive") and OPAQUE in result.reasons


@pytest.mark.parametrize(
    "command",
    [
        'trap "$x" EXIT',
        'trap "$x" -p',
        'complete -C "$x" y',
        "complete -o nospace -C x y",
        r"bind -x '\C-x:ls'",
        'complete -W a "-C$x" y',
        # The `--` is, or may be, the value of an option.
        'complete -W -- "-C$x"',
        'complete -W $w -- "-C$x"',
        'complete "$o" -- "-C$x"',
    ],
)
def test_code_that_cannot_be_read_has_the_floor(command, origin):
    result = classify(command, origin)
    assert has_the_floor(result)
    assert not result.rejected


def test_an_unread_alias_has_the_floor(origin):
    result = classify('alias "$x"', origin)
    assert has_the_floor(result)
    assert result.rejected == (origin == "proposal")


# The parse finding for these variables rejects every proposal and no typed input, as before.
UNREAD_VARIABLES = [
    # The walker publishes these without their structure.
    "PROMPT_COMMAND=('sudo -i')",
    "PROMPT_COMMAND+=('sudo -i')",
    "declare -a PROMPT_COMMAND='(\"sudo -i\")'",
    ": ${PROMPT_COMMAND:=x}",
    "for PROMPT_COMMAND in x; do :; done",
    "PS1='$(sudo -i)'",
    "PS1='`sudo -i`'",
    "PS4='${a[$(id)]}'",
    'PS1="$x"',
    # An array takes one level of quotes away, and expands patterns.
    "declare -a PS1='(\"\\$(id)\")'",
    "declare PS1='(\"\\$(id)\")'",
    "export -a PS1='(\"\\$(id)\")'",
    "command readonly -xA PS1='(\"\\$(id)\")'",
    "declare -a PS1='(*)'",
    "declare PROMPT_COMMAND='(ls)'",
    "export PS1='(dev) $(id)'",
    # Code from a file.
    "BASH_ENV=/tmp/x",
    "ENV=/tmp/x",
    "export BASH_ENV=/tmp/x",
    "env BASH_ENV=/tmp/x ls",
    "BASH_ENV=/tmp/x ls",
    "env 'BASH_FUNC_ls%%=() { :; }' BASH_ENV=/tmp/x ls",
]
# Prompts in which bash finds the `$(` only after it has decoded the escapes.
DECODED_PROMPTS = [
    r"PS1='\044(id)'",
    r"PS1='\444(id)'",
    r"PS1='$\050id)'",
    r"PS1='\140id\140'",
    r"PS1='${x\100P}'",
    r"PS1='$\[(id)'",
    r"PS1='$\[\](id)'",
    r"PS1=$'$\\[(id)'",
    r"PS4='$\[(id)'",
    r"env 'PS1=$\[(id)' bash -i",
    # The text of an escape can hold the rest, such as the name of a directory.
    r"PS1='$\D{(id)}'",
    r"PS1='$\W'",
    # The first backslash takes the quoting from the `$`.
    r"PS1='\\\$(id)'",
    r"PS1='\\\[\$(id)'",
]
# `+=` gives only the end of the code, in every spelling that bash takes.
APPENDS = [
    "PROMPT_COMMAND+=ls",
    "PROMPT_COMMAND+=ls true",
    "PROMPT_COMMAND[1]+=ls",
    "PROMPT_COMMAND[ 0 ]+=ls",
    "PROMPT_COMMAND[1 + 1]+=ls",
    "PROMPT_COMMAND[$i]+=ls",
    "PROMPT_COMMAND\\\n+=ls",
    "PROMPT_COMMAND+\\\n=ls",
    "PROMPT_\\\nCOMMAND+=ls",
    "PROMPT_COMMAND[0]\\\n+=ls",
    "export PROMPT_COMMAND+=ls",
    "export PROMPT_COMMAND\\\n+=ls",
    "export 'PROMPT_COMMAND[ 0 ]+=ls'",
    "command export PROMPT_COMMAND+=ls",
    "if true; then PROMPT_COMMAND+=ls; fi",
    "PROMPT_COMMAND=ls # x\nPROMPT_COMMAND+=ls",
    "PS1+='(id)'",
    "export PS1+='(id)'",
]
# The walker publishes no assignment for a subscript with another one in it.
UNREAD_ELEMENTS = [
    "PROMPT_COMMAND[a[1]]='sudo -i'",
    "PROMPT_COMMAND[a[1]]+=ls",
    "PS1[a[1]]=x",
    "if true; then BASH_ENV[a[1]]=/tmp/x; fi",
    "declare 'PROMPT_COMMAND[a[1]]=sudo -i'",
    "builtin declare PROMPT_COMMAND'[a[i=0]]+=ls'",
]


@pytest.mark.parametrize(
    "command", UNREAD_VARIABLES + DECODED_PROMPTS + APPENDS + UNREAD_ELEMENTS
)
def test_a_variable_with_unread_code_has_the_floor(command, origin):
    result = classify(command, origin)
    assert has_the_floor(result)
    assert result.rejected == (origin == "proposal")
    if command not in UNREAD_ELEMENTS:
        assert any(RUNS_AS_CODE in r for r in result.reasons)


def test_an_exported_function_that_elevates(origin):
    result = classify("env 'BASH_FUNC_ls%%=() { sudo -i; }' bash", origin)
    assert (result.cls, result.rejected) == ("privileged", origin == "proposal")
    assert {ELEVATES, SHELL, OPAQUE} <= set(result.reasons)


def test_an_exported_function_with_a_refused_option(origin):
    result = classify("env 'BASH_FUNC_ls%%=() { sudo -S true; }' bash", origin)
    assert result.rejected and OPTION in result.reasons


@pytest.mark.parametrize("name", ["ls", "if", "a b"])
def test_a_harmless_exported_function(name, origin):
    result = classify(f"env 'BASH_FUNC_{name}%%=() {{ echo hi; }}' bash", origin)
    assert at_least(result, "destructive")
    assert OPAQUE in result.reasons
    assert not result.rejected


# --- must not change ----------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "trap 'echo hi' EXIT",
        "trap '' INT",
        "trap - EXIT",
        "trap EXIT",
        "trap -p",
        "alias",
        "alias ls",
        "complete -p",
        "complete -W 'a b' x",
        "complete -W 'a b' -- \"-C$x\"",
        # A relative target is judged as for a command that runs now.
        "trap 'date >> log' EXIT",
    ],
)
def test_harmless_stored_text_and_queries(command, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("session-altering", False)
    assert OPAQUE not in result.reasons


@pytest.mark.parametrize(
    "command",
    [
        r"PS1='\u@\h '",
        r"PS1='${debian_chroot:+($debian_chroot)}\u@\h:\w\$ '",
        r"PS1='\[\e[1;32m\]\u@\h\[\e[0m\]:\w \D{%H:%M} $? \$ '",
        # Bash shows this text and does not run it.
        r"PS1='\$(id)'",
        r"PS1='\\$(id)'",
        # Bash reads these as text, not as an array.
        "PS1='(dev) '",
        "export PS1='(dev) '",
        "export PS1='(dev)'",
        r"export PS1='(\u)'",
        r"command export X=$y PS1='(\u)'",
        "readonly PS1='(dev)'",
        r"declare PS1='(\u) '",
        # Text or an array, this shows the same.
        "declare PS1='(dev)'",
        "export PROMPT_COMMAND='(history -a)'",
        "PROMPT_COMMAND=",
        "PROMPT_COMMAND='history -a'",
        # None of these appends to the variable.
        "PROMPT_COMMAND='history -a' # PROMPT_COMMAND+=",
        "PROMPT_COMMAND='history -a'; x+=1",
        "echo 'PROMPT_COMMAND+=x'; PROMPT_COMMAND='history -a'",
        "cat <<E\nPROMPT_COMMAND+=x\nE\nPROMPT_COMMAND='history -a'",
        "export PROMPT_COMMAND='x+=1'",
        "alias ll='ls -l'",
        "alias x=~/bin/x",
    ],
)
def test_harmless_code_that_no_proposal_may_hold(command, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("session-altering", origin == "proposal")
    assert OPAQUE not in result.reasons


@pytest.mark.parametrize(
    "command",
    [
        "mapfile -t lines <f",
        "compgen -W 'a b' -- -C",
        # Behind a `--` that ends the options, a word is data.
        "compgen -W 'dog -Cat -Cow' -- \"-C$x\"",
        'compgen -W "$words" -- "-C$x"',
        'compgen -W -- -- "-C$x"',
        'compgen -W "$words" -- "$x"',
        'compgen -W $words -- "$x"',
        "compgen -W 'a b' x \"-C$x\"",
        "compgen -W 'a b' x\"$y\" \"-C$x\"",
    ],
)
def test_builtins_that_store_nothing(command, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("mutating", False)
    assert OPAQUE not in result.reasons


def test_a_plain_command_string_stays_at_the_floor(origin):
    result = classify("bash -c 'trap \"sudo -i\" EXIT'", origin)
    assert (result.cls, result.rejected) == ("destructive", False)


@pytest.mark.parametrize("stored", ["trap ls EXIT", "trap -p", "alias"])
def test_the_floor_in_a_script_stays(stored, origin):
    result = classify(f"{LAUNCHER} -c '{stored}'", origin)
    assert result.cls == "destructive"
    assert OPAQUE in result.reasons


def test_a_move_on_the_line_leaves_a_stored_target_unplaced(origin):
    assert classify("cd \"$d\"; trap 'date >> log' EXIT", origin).rejected


@pytest.mark.parametrize("before", ["export LD_PRELOAD=/x", "PATH=/x", "f() { :; }"])
def test_what_the_line_changes_counts_for_a_stored_launch(before, origin):
    stored = f"trap \"{LAUNCHER} -c 'ls'\" EXIT"
    assert OPAQUE not in classify(stored, origin).reasons
    result = classify(f"{before}; {stored}", origin)
    assert at_least(result, "destructive")
    assert OPAQUE in result.reasons


def test_many_harmless_aliases_stay_within_the_work_limits():
    lines = "\n".join(f"alias a{n}='ls -l {n}'" for n in range(200))
    result = classify(lines, "typed")
    assert (result.cls, result.rejected) == ("session-altering", False)


def test_a_long_prompt_does_not_stall_the_gate():
    """Each name could be split in as many ways as it has letters, so the time doubled with each."""
    command = "PS1='${a:-" + "$name" * 1500 + "'"
    result = classify(command, "typed")
    assert has_the_floor(result)


# --- the target's data --------------------------------------------------------------


def test_the_vectors_hold_both_samples_for_both_origins():
    from nl_shell.gate import vectors

    found = {(v.command, v.origin) for v in vectors.load_target(TARGET)}
    for command in ("trap 'sudo -i' EXIT", "alias ls='sudo -i'"):
        assert {(command, "typed"), (command, "proposal")} <= found


@pytest.mark.parametrize(
    "entry",
    [
        'names = ["x"]',
        'names = ["x"]\nform = "other"',
        'names = ["trap"]\nform = "handler"',  # twice
        'names = ["x"]\nform = "command"',
        'names = ["x"]\nform = "command"\nflags = ["-C"]\neffects = { "-C" = "code" }',
        'names = ["x"]\nform = "handler"\nrequired = ["-C"]\neffects = { "-C" = "code" }',
        'names = ["x"]\nform = "handler"\neffects = { "-p" = "query" }',
        'names = ["x"]\nform = "handler"\nflags = ["-p"]\neffects = { "-p" = "shell" }',
        'names = ["x"]\nform = "handler"\nflags = ["--print"]',
        'names = ["x"]\nform = "handler"\nnow = 1',
        'names = ["x"]\nform = "handler"\noptional = ["-p"]',
    ],
)
def test_bad_entry_fails_closed(entry, monkeypatch, tmp_path):
    from nl_shell import gate, targets

    folder = tmp_path / TARGET
    folder.mkdir()
    (folder / "target.toml").write_bytes((FOLDER / "target.toml").read_bytes())
    policy = (FOLDER / "commands.toml").read_text()
    assert "stores_code" in tomllib.loads(policy)
    monkeypatch.setattr(targets, "TARGETS_ROOT", tmp_path)
    (folder / "commands.toml").write_text(policy)
    assert gate.COULD_NOT_CLASS not in gate.classify("ls", target_id=TARGET).reasons
    (folder / "commands.toml").write_text(f"{policy}\n[[stores_code]]\n{entry}\n")
    result = gate.classify("ls", target_id=TARGET)
    assert result.rejected and gate.COULD_NOT_CLASS in result.reasons
