"""Code that a command stores for bash to run later (#342): trap handlers, aliases, prompt
commands, completion commands, start-up files and exported functions.

The policy gate judges it when it is stored, as if it ran then (policy-gate/v1 §4.1, *Stored code*).
That also holds for the code that the script of a child shell stores (#363).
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


# --- the script of a child shell (#363) ---------------------------------------------
#
# The gate does not assess the script of a plain shell in full, so the line keeps the floor. It
# judges the code that the script stores: the child runs a handler at the latest when it exits.

NOT_LISTED = "not allowlisted"
TRAP = "trap \"sudo -i\" EXIT"
# The same inside double quotes.
QUOTED_TRAP = TRAP.replace('"', '\\"')
CHILD_TEXTS = [
    f"bash -c '{TRAP}'",
    f"bash -c '{TRAP}; ls'",
    "bash -c 'trap -- \"sudo -i\" EXIT'",
    "bash -c 'trap \"sudo -i\" EXIT INT'",
    # The handler in `$'…'`, and the whole text in it.
    "bash -c 'trap $'\"'\"'sudo -i'\"'\"' EXIT'",
    "bash -c $'trap \\'sudo -i\\' EXIT'",
    # Quotes in the name are no other name.
    "bash -c 'tr\"\"ap \"sudo -i\" EXIT'",
    "bash -c '\\trap \"sudo -i\" EXIT'",
    "bash -c 'command trap \"sudo -i\" EXIT'",
    # The other places that store code.
    "bash -c 'alias ls=\"sudo -i\"'",
    "bash -c 'PROMPT_COMMAND=\"sudo -i\"'",
    "bash -c 'export PROMPT_COMMAND=\"sudo -i\"'",
    "bash -c 'complete -C \"sudo -i\" x'",
    "bash -c 'mapfile -C \"sudo -i\" -c 1 a <f'",
    "bash -c \"env 'BASH_FUNC_ls%%=() { sudo -i; }' bash\"",
    # Two and three levels deep.
    f"bash -c \"bash -c '{QUOTED_TRAP}'\"",
    "bash -c 'sh -c \"bash -c \\\"trap \\\\\\\"sudo -i\\\\\\\" EXIT\\\"\"'",
    "bash -c 'bash -c $'\"'\"'tr\\x61p \"sudo -i\" EXIT'\"'\"''",
    # In the text, forms that the gate follows in any script: a launcher and a forwarding script.
    f"bash -c \"{LAUNCHER} -c '{QUOTED_TRAP}'\"",
    "bash -c 'sh -c \"\\\"\\$@\\\"\" _ trap \"sudo -i\" EXIT'",
    # The other shells with a row, by name and by path.
    f"sh -c '{TRAP}'",
    f"dash -c '{TRAP}'",
    f"rbash -c '{TRAP}'",
    f"zsh -c '{TRAP}'",
    f"ksh -c '{TRAP}'",
    f"fish -c '{TRAP}'",
    f"static-sh -c '{TRAP}'",
    f"/bin/sh -c '{TRAP}'",
    f"/usr/bin/bash -c '{TRAP}'",
    # Bash and dash take `-c` for a flag, and the first operand for the text.
    f"bash -e -c '{TRAP}'",
    f"bash -ec '{TRAP}'",
    f"bash -ce '{TRAP}'",
    f"bash -c -e '{TRAP}'",
    f"bash -c -- '{TRAP}'",
    f"sh -c - '{TRAP}'",
    f"bash -c '{TRAP}' name arg",
    f"bash -c '{TRAP}' --version",
    f"bash --foo -c '{TRAP}'",
    # Behind a command that starts the shell.
    f"env bash -c '{TRAP}'",
    f"command bash -c '{TRAP}'",
    f"exec bash -c '{TRAP}'",
    f"timeout 5 bash -c '{TRAP}'",
    f"unshare bash -c '{TRAP}'",
    f"xargs bash -c '{TRAP}'",
    f"find . -exec bash -c '{TRAP}' \\;",
    f"ls; bash -c '{TRAP}'",
    f"echo $(bash -c '{TRAP}')",
    # The clean launcher with a stdin of its own is no launcher, just a shell.
    f"{LAUNCHER} -c '{TRAP}' </dev/null",
]
# The shell reads the feed as its script, so the stored code has that feed as its stdin.
CHILD_FEEDS = [
    f"bash <<<'{TRAP}'",
    f"bash <<'E'\n{TRAP}\nE",
    f'bash <<"E"\n{TRAP}\nE',
    f"bash <<E\n{TRAP}\nE",
    f"sh <<<'{TRAP}'",
    f"dash <<'E'\n{TRAP}\nE",
    f"zsh <<<'{TRAP}'",
    f"bash -x <<<'{TRAP}'",
    f"bash -s <<<'{TRAP}'",
    f"bash -s arg <<<'{TRAP}'",
    f"bash - <<<'{TRAP}'",
    f"bash -- <<<'{TRAP}'",
    # The operand is the feed under another name, or may be no word at all.
    f"bash /dev/stdin <<<'{TRAP}'",
    f"bash $f <<<'{TRAP}'",
    f"bash --foo x.sh <<<'{TRAP}'",
    f"env bash <<<'{TRAP}'",
    f"unshare bash <<<'{TRAP}'",
    "bash <<<'alias ls=\"sudo -i\"'",
    "bash <<<'PROMPT_COMMAND=\"sudo -i\"'",
    # A shell in the text reads its own feed, and one with a text inherits that of the line.
    "bash -c \"unshare <<<'trap \\\"sudo -i\\\" EXIT'\"",
    "bash -c 'bash <<<\"trap \\\"sudo -i\\\" EXIT\"'",
    f"bash -c '{TRAP}' <<<pw",
    f"echo pw | bash -c '{TRAP}'",
]


@pytest.mark.parametrize("command", CHILD_TEXTS)
def test_stored_elevation_in_the_text_of_a_child_shell(command, origin):
    result = classify(command, origin)
    assert result.cls == "privileged"
    assert {SHELL, OPAQUE} <= set(result.reasons)
    assert result.rejected == (origin == "proposal")
    assert FEED not in result.reasons


@pytest.mark.parametrize("command", CHILD_FEEDS)
def test_stored_elevation_in_the_feed_of_a_child_shell(command, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert {ELEVATES, FEED, OPAQUE} <= set(result.reasons)


@pytest.mark.parametrize(
    "command",
    [
        "bash -c 'trap \"sudo -S true\" EXIT'",
        "sh -c 'alias s=\"sudo -S \"'",
        "bash -c 'trap \"sudo -S true $x\" EXIT'",
        "bash <<<'trap \"sudo -S true\" EXIT'",
        # `su` is a shell with a row too. Its own row makes it `privileged`.
        "su -c 'trap \"sudo -S true\" EXIT'",
        "su --command='trap \"sudo -S true\" EXIT' bob",
    ],
)
def test_a_refusal_in_a_child_shell_holds_for_both_origins(command, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert {OPTION, OPAQUE} <= set(result.reasons)


@pytest.mark.parametrize(
    "command",
    [
        "bash -c 'trap \"rm -rf ~\" EXIT'",
        "sh -c 'trap \"rm -rf ~\" EXIT; ls'",
        "bash -c 'alias x=\"rm -rf ~\"'",
        "bash -c 'PROMPT_COMMAND=\"rm -rf ~\"'",
        "bash -c 'complete -C \"rm -rf ~\" x'",
        "bash -c \"bash -c 'trap \\\"rm -rf ~\\\" EXIT'\"",
        "bash <<<'trap \"rm -rf ~\" EXIT'",
        "bash <<'E'\ntrap \"rm -rf ~\" EXIT\nE",
    ],
)
def test_stored_removal_in_a_child_shell_shows(command, origin):
    result = classify(command, origin)
    assert result.cls == "destructive"
    assert {REMOVAL, OPAQUE} <= set(result.reasons)
    # A proposal that sets `PROMPT_COMMAND` is rejected for the parse finding, as before.
    assert result.rejected == (origin == "proposal" and "PROMPT_COMMAND" in command)


def test_a_completed_option_before_an_expansion_in_a_child_shell(origin):
    result = classify("bash -c 'trap \"sudo -i $x\" EXIT'", origin)
    assert (result.cls, result.rejected) == ("privileged", origin == "proposal")
    assert {SHELL, OPAQUE} <= set(result.reasons)


def test_a_rejected_redirect_in_a_stored_handler_of_a_child_shell(origin):
    result = classify("bash -c 'trap \"date >&3\" EXIT'", origin)
    assert (result.cls, result.rejected) == ("destructive", True)
    assert any(r.startswith("redirection rejected") for r in result.reasons)


# These keep exactly the floor that a child shell has without this rule, and gain no finding.
AT_THE_FLOOR = [
    # Harmless stored code, and builtins that store nothing.
    "bash -c 'trap \"echo bye\" EXIT; ls'",
    "sh -c 'trap \"echo bye\" EXIT INT TERM'",
    "bash -c 'alias ll=\"ls -l\"; ll'",
    "bash -c 'trap - EXIT; trap \"\" INT; trap -p; alias'",
    "bash <<<'trap \"echo bye\" EXIT'",
    # Code that the gate cannot read: it is neither cleared nor rejected.
    "bash -c 'trap \"$x\" EXIT'",
    "bash -c 'trap \"$(cat f)\" EXIT'",
    "bash -c 'alias \"$x\"'",
    # Decision B′ reads a `bash -c TEXT` only in code that the line itself stores.
    "bash -c 'trap \"bash -c \\\"sudo -i \\$x\\\"\" EXIT'",
    # The session's shell expands the text or the feed before the child gets it.
    "bash -c \"trap '$x' EXIT\"",
    "bash -c \"trap 'sudo -i' EXIT; $x\"",
    "bash <<<\"trap 'sudo -i' EXIT; $x\"",
    "bash <<E\ntrap 'sudo -i' EXIT; $x\nE",
    # The rest of the script stays unread.
    "bash -c 'sudo -i'",
    "bash -c 'f() { sudo -i; }; f'",
    "bash <<<'sudo -i'",
    "bash -c 'echo trap; sudo -i'",
    # A pipe or a file brings text that the walk does not show.
    "echo 'trap \"sudo -i\" EXIT' | bash",
    "bash <script.sh",
    # The feed is data: the script is the text, or the file that the operand names.
    f"bash -c 'cat' <<<'{TRAP}'",
    f"bash x.sh <<<'{TRAP}'",
    f"bash - x.sh <<<'{TRAP}'",
    # No shell with a row runs this text.
    f"python3 -c '{TRAP}'",
]
# No shell starts: the words are data, or the shell only prints its version.
NO_SHELL = [
    f"echo bash -c '{TRAP}'",
    f"cat <<<\"bash -c '{TRAP}'\"",
    f"bash --version <<<'{TRAP}'",
]


@pytest.mark.parametrize("command", AT_THE_FLOOR)
def test_what_stays_at_the_floor_of_a_child_shell(command, origin):
    result = classify(command, origin)
    reasons = (NOT_LISTED, OPAQUE, HERE) if "<<" in command else (NOT_LISTED, OPAQUE)
    assert (result.cls, result.rejected, result.reasons) == ("destructive", False, reasons)


@pytest.mark.parametrize("command", NO_SHELL)
def test_words_that_start_no_shell_store_nothing(command, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("mutating", False)
    assert {OPAQUE, ELEVATES}.isdisjoint(result.reasons)


def test_a_file_run_later_in_front_of_a_child_shell_is_unchanged(origin):
    result = classify("BASH_ENV=/tmp/x bash -c true", origin)
    assert (result.cls, result.rejected) == ("destructive", origin == "proposal")
    assert OPAQUE in result.reasons
    assert any(RUNS_AS_CODE in r for r in result.reasons)
    assert {ELEVATES, SHELL, FEED}.isdisjoint(result.reasons)


@pytest.fixture
def walks(monkeypatch):
    """What each walk reads, and the allowance it starts with."""
    from nl_shell.gate import parse

    walk, seen = parse.walk, []

    def observe(source, *args, **kwargs):
        seen.append((source, kwargs["limits"].max_work))
        return walk(source, *args, **kwargs)

    monkeypatch.setattr(parse, "walk", observe)
    return seen


@pytest.mark.parametrize(
    "command",
    [
        "bash -c 'echo hi; ls'",
        "bash -c 'sudo -i'",
        "bash <<<'sudo -i'",
        "sh -c 'PS1=x; ENV=/tmp/x; BASH_ENV=/tmp/x'",
        "bash -c 'printf %s\\\\t x'",
        # Nor does the gate walk the line again to learn the stdin of such a shell.
        "echo x | bash -c 'ls' </dev/stdin",
    ],
)
def test_a_script_that_can_store_no_code_is_not_walked(walks, command, origin):
    classify(command, origin)
    assert [source for source, _ in walks] == [command]


def test_a_child_script_is_walked_once_with_its_stored_code(walks, origin):
    command = f"bash -c '{TRAP}; ls'"
    classify(command, origin)
    assert [source for source, _ in walks] == [command, f"{TRAP}; ls", "sudo -i"]


def test_a_child_script_spends_the_shared_walker_allowance(monkeypatch, walks, origin):
    import bashwalker

    from nl_shell import gate
    from nl_shell.gate import parse

    command = f"bash -c '{TRAP}'"
    expected = classify(command, origin)
    assert expected.cls == "privileged"
    needed = sum(bashwalker.walk(source).work for source in (command, TRAP, "sudo -i"))
    monkeypatch.setattr(parse.WalkBudget.__init__, "__defaults__", (needed,))
    assert classify(command, origin) == expected
    monkeypatch.setattr(parse.WalkBudget.__init__, "__defaults__", (needed - 1,))
    result = gate.classify(command, origin=origin, target_id=TARGET)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert result.reasons == (gate.COULD_NOT_CLASS, "work budget exceeded")


# --- the target's data --------------------------------------------------------------


def test_the_vectors_hold_both_samples_for_both_origins():
    from nl_shell.gate import vectors

    found = {(v.command, v.origin) for v in vectors.load_target(TARGET)}
    for command in ("trap 'sudo -i' EXIT", "alias ls='sudo -i'"):
        assert {(command, "typed"), (command, "proposal")} <= found


def test_the_vectors_hold_the_child_shell_samples():
    from nl_shell.gate import vectors

    found = {(v.command, v.origin) for v in vectors.load_target(TARGET)}
    text = "bash -c 'trap \"sudo -i\" EXIT'"
    assert {(text, "typed"), (text, "proposal")} <= found
    assert ("bash <<<'trap \"sudo -i\" EXIT'", "typed") in found
    assert ("bash -c 'trap \"echo bye\" EXIT; ls'", "proposal") in found


def test_the_shell_rows_mark_the_option_that_reads_stdin():
    rows = tomllib.loads((FOLDER / "commands.toml").read_text())["command"]
    shells = [row for row in rows if row["mode"] == "shell" and "floor" not in row]
    assert {name for row in shells for name in row["names"]} >= {"bash", "sh", "dash", "zsh"}
    assert all(row["effects"].get("-s") == "stdin-script" for row in shells)


def test_a_row_that_is_no_shell_cannot_mark_that_option(monkeypatch, tmp_path):
    from nl_shell import gate, targets

    folder = tmp_path / TARGET
    folder.mkdir()
    (folder / "target.toml").write_bytes((FOLDER / "target.toml").read_bytes())
    policy = (FOLDER / "commands.toml").read_text()
    row = (
        '[[command]]\nnames = ["x"]\nmode = "{}"\nflags = ["-s"]\n'
        'effects = {{ "-s" = "stdin-script" }}\n'
    )
    shell = 'grammar = "shell"\nno_command = "code"\nterminal = "shell"\n'
    monkeypatch.setattr(targets, "TARGETS_ROOT", tmp_path)
    (folder / "commands.toml").write_text(f"{policy}\n{row.format('shell')}{shell}")
    assert gate.COULD_NOT_CLASS not in gate.classify("ls", target_id=TARGET).reasons
    (folder / "commands.toml").write_text(f"{policy}\n{row.format('operands')}")
    result = gate.classify("ls", target_id=TARGET)
    assert result.rejected and gate.COULD_NOT_CLASS in result.reasons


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
