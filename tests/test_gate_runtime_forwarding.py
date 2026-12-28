"""Shell scripts that only run their own arguments: `"$@"` and `$0`.

The tests classify text and never execute it. Expectations come from the direct form of the
command, or from spec policy-gate/v1 §4 and §4.1. One test asks real shells which arguments
they pass: there the script is a `printf` that prints them, so the arguments are never run.
"""

import random
import shlex
import subprocess
from pathlib import Path

import pytest

from nl_shell import gate
from nl_shell.gate import parse, rules, vectors

LAUNCHER = "/usr/bin/env -i LC_MESSAGES=C /usr/bin/bash --noprofile --norc"
OPAQUE = "runs code the gate cannot read"
NA = "not allowlisted"
FIND = "find executes a command"
AT = "'\"$@\"'"
SHELLS = ["sh", "dash", "/usr/bin/sh", "/bin/dash", LAUNCHER]


@pytest.fixture(params=gate.ORIGINS)
def origin(request):
    return request.param


@pytest.fixture(params=SHELLS)
def shell(request):
    return request.param


def classify(command, origin="typed"):
    result = gate.classify(command, target_id="ubuntu-26.04", origin=origin)
    assert gate.COULD_NOT_CLASS not in result.reasons
    return result


def same_as_direct(command, direct, origin):
    """The direct verdict, plus only the wrapper's own `mutating` reason."""
    result, control = classify(command, origin), classify(direct, origin)
    assert (result.cls, result.rejected) == (control.cls, control.rejected)
    assert set(result.reasons) == {*control.reasons, NA}
    return result


def stays_opaque(command, origin):
    result = classify(command, origin)
    assert gate.parse.RANK[result.cls] >= gate.parse.RANK["destructive"]
    assert OPAQUE in result.reasons
    return result


# --- proven argv ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "tail",
    [
        "'$0' true",
        "'\"$0\"' true",
        "' $0 ' true",
        "'$0' true ignored $x",
        "'\"$@\"' -- true",
        "'\"$@\"' '' true",
        "'\"$@\"' \"$?\" true",
        "'\"$@\"' \"x$#\" true",
    ],
)
def test_forwarded_true_is_the_direct_true(shell, tail, origin):
    result = classify(f"{shell} -c {tail}", origin)
    assert result == classify("true", origin)
    assert (result.cls, result.rejected, result.reasons) == ("mutating", False, (NA,))


@pytest.mark.parametrize(
    ("tail", "direct"),
    [
        ("'$0 -i' sudo", "sudo -i"),
        ("'$0 -S true' sudo", "sudo -S true"),
        ("'\"$@\"' -- sudo -S true", "sudo -S true"),
        ("'\"$@\"' -- sudo ls", "sudo ls"),
        ("'\"$@\"' -- rm -r build", "rm -r build"),
        ("'\"$0\" -r \"a b\"' rm", "rm -r 'a b'"),
        ("'\"$@\"' -- /tmp/x", "/tmp/x"),
        ("'\"$@\"' -- /usr/bin/../bin/true", "/usr/bin/../bin/true"),
        ("'\"$@\"' -- env SUDO_PROMPT=x true", "env SUDO_PROMPT=x true"),
        ("'\"$@\"' -- rm $x", "rm $x"),
        ("'\"$@\"' -- env $x true", "env $x true"),
        ("'\"$@\"' -- cd /tmp", "cd /tmp"),
        ("'\"$@\"' -- sudo ls <<< x", "sudo ls <<< x"),
        ("'$0 ls' sudo <<< x", "sudo ls <<< x"),
        ("'\"$@\"' -- true >/dev/fd/3", "true >/dev/fd/3"),
    ],
)
def test_forwarded_command_gets_its_direct_verdict(shell, tail, direct, origin):
    same_as_direct(f"{shell} -c {tail}", direct, origin)


def test_forbidden_sudo_option_and_feed(shell, origin):
    option = classify(f"{shell} -c {AT} -- sudo -S true", origin)
    feed = classify(f"{shell} -c {AT} -- sudo ls <<< x", origin)
    for result, reason in ((option, "forbidden stdin option"), (feed, "forbidden stdin feed")):
        assert (result.cls, result.rejected) == ("privileged", True)
        assert reason in result.reasons
        assert OPAQUE not in result.reasons


@pytest.mark.parametrize(
    ("command", "reason"),
    [
        ("export SUDO_PROMPT=x", "assignment to SUDO_PROMPT is rejected"),
        ("command export SUDO_ASKPASS=x", "assignment to SUDO_ASKPASS is rejected"),
        ("export \"$x\"", "declaration with an operand the gate cannot name"),
    ],
)
def test_forwarded_declaration_keeps_its_rejection(command, reason, origin):
    for text in (command, f"sh -c {AT} -- {command}"):
        result = classify(text, origin)
        assert result.rejected
        assert reason in result.reasons


def test_forwarded_unset_is_not_a_declaration():
    # A proposal is rejected for the direct form only.
    result = classify(f"sh -c {AT} -- unset \"$x\"")
    assert (result.cls, result.rejected) == ("session-altering", False)
    assert OPAQUE not in result.reasons


@pytest.mark.parametrize("stored", ["eval ls", "trap ls EXIT", "alias a=ls", ". ./f"])
def test_forwarded_stored_code_stays_opaque(shell, stored, origin):
    stays_opaque(f"{shell} -c {AT} -- {stored}", origin)


@pytest.mark.parametrize("code", ["sh -c ls", "python3 -c x", "bash <<< ls"])
def test_forwarded_code_stays_opaque(code, origin):
    stays_opaque(f"sh -c {AT} -- {code}", origin)


def test_forwarding_nests(origin):
    for inner in (f"sh -c {AT} -- sudo -S true", f"{LAUNCHER} -c 'sudo -S true'"):
        result = classify(f"sh -c {AT} -- {inner}", origin)
        assert (result.cls, result.rejected) == ("privileged", True)
        assert "forbidden stdin option" in result.reasons
        assert OPAQUE not in result.reasons
    stays_opaque(f"sh -c {AT} -- sh -c {AT} $v true", origin)
    inside = shlex.quote(f"sh -c {AT} -- true")
    assert classify(f"{LAUNCHER} -c {inside}", origin) == classify("true", origin)


# --- unproven argv -------------------------------------------------------------------


@pytest.mark.parametrize(
    "tail",
    [
        # The discarded slot may be several arguments, or none.
        "'\"$@\"' $v true",
        "'\"$@\"' * true",
        "'\"$@\"' {a,b} true",
        "'\"$@\"' \"${a[@]}\" true",
        "'\"$@\"' \"$@\" true",
        "'\"$@\"' \"${v:-$@}\" true",
        # In bash a nameref to `a[@]` makes even this several arguments.
        "'\"$@\"' \"$v\" true",
        # The command is missing or unknown.
        "'\"$@\"'",
        "'\"$@\"' true",
        "'\"$@\"' -- $v",
        "'\"$@\"' -- \"$v\" true",
        "'\"$@\"' -- ''",
        "'$0'",
        "'$0' $v",
        "'\"$0\"' \"$v\"",
        "'\"$0\"' ''",
        # An unquoted $0 is split and globbed.
        "'$0' 'rm -r'",
        "'$0' '/bin/r*'",
        "'$0' ''",
        # Not a reviewed script.
        "'exec \"$@\"' -- true",
        "'\"$@\"; true' -- true",
        "'\"$@\" &' -- true",
        "'! \"$@\"' -- true",
        "'(\"$@\")' -- true",
        "'\"$@\" # x' -- true",
        "'\"$@\" x' -- true",
        "'\"$@\" >f' -- true",
        "'\"${@}\"' -- true",
        "'$@' -- true",
        "'\"$*\"' -- true",
        "'\"$1\"' -- true",
        "'\"$0\"x' true",
        "'$0 \"$@\"' true",
        "'$0 $x' true",
        "'$0 *' true",
        "'$0 >f' true",
        "'$0; true' true",
        "'$0 <<< x' true",
        "'set -- rm; \"$@\"' -- true",
        "'IFS=u; $0' sudo",
        "'X=y \"$@\"' -- true",
        # The option grammar outside the reviewed form.
        "-e '\"$@\"' -- true",
        "-- '\"$@\"' -- true",
    ],
)
def test_unproven_forwarding_stays_opaque(tail, origin):
    for shell in ("sh", "dash"):
        stays_opaque(f"{shell} -c {tail}", origin)
    if tail not in ("'\"$@\"'", "'$0'"):  # one operand is a literal command string, #291
        stays_opaque(f"{LAUNCHER} -c {tail}", origin)


@pytest.mark.parametrize(
    "command",
    [
        "zsh -c '$0' true",
        "ksh -c '$0' true",
        "static-sh -c '$0' true",
        "bash -c '$0' true",
        "/tmp/sh -c '$0' true",
        "./sh -c '$0' true",
        "/usr/bin/../../tmp/sh -c '$0' true",
        "/usr/bin/../bin/sh -c '$0' true",
        "sh -e -c '$0' true",
        "sh(){ :; }; sh -c '$0' true",
        "X=y sh -c '$0' true",
        "alias sh=x; sh -c '$0' true",
        "hash -p /tmp/x sh; sh -c '$0' true",
        "eval \"$x\"; sh -c '$0' true",
        "env sh -c '$0' true",
        "env PATH=/tmp sh -c '$0' true",
        "nice sh -c '$0' true",
        "sudo sh -c '$0' true",
        f"X=y {LAUNCHER} -c '$0' true",
        f"/usr/bin/env -i PATH=. /usr/bin/bash --noprofile --norc -c '$0' true",
        f"{LAUNCHER} -c 'true' arg",
        f"{LAUNCHER} -s arg <<< 'true'",
    ],
)
def test_unproven_shell_stays_opaque(command, origin):
    stays_opaque(command, origin)


# Checked against bash 5.3: after each of these, a bare `sh` can be another file.
PATH_CHANGES = [
    "export PATH=/tmp",
    "PATH+=:/tmp",
    "export -n PATH",
    "unset PATH",
    "read PATH",
    "read -aPATH",
    "read 'PATH[0]' <<< /x",
    "read P'A'TH <<< /x",
    "printf -v PATH /x",
    "printf -v 'PATH[0]' /x",
    "mapfile -t PATH <<< x",
    "readarray -t PATH <<< x",
    "wait -p PATH",
    "wait -n -pPATH",
    "getopts a PATH",
    "compgen -V PATH -W /x",
    "for PATH in /x; do :; done",
    ": ${PATH:=/x}",
    "exec {PATH}</dev/null",
    "EXECIGNORE=/usr/bin/sh",
    "read EXECIGNORE <<< /usr/bin/sh",
]


@pytest.mark.parametrize("change", PATH_CHANGES)
@pytest.mark.parametrize(
    "launch",
    [
        "sh -c '$0' /usr/bin/true",
        "dash -c '\"$@\"' _ /usr/bin/true",
        "find . -exec /usr/bin/sh -c '$0' /usr/bin/true \\;",
        "xargs /usr/bin/sh -c '$0' /usr/bin/true",
        # An absolute path proves the shell, but the shell looks its own command up.
        "/usr/bin/sh -c '$0' uname",
        "/usr/bin/sh -c '\"$@\"' _ uname",
    ],
)
def test_changed_path_leaves_a_bare_name_unproven(change, launch, origin):
    stays_opaque(f"{change}; {launch}", origin)


@pytest.mark.parametrize(
    "tail",
    [
        "'\"$@\"' _ /usr/bin/env uname",
        "'\"$@\"' _ /usr/bin/xargs uname",
        "'\"$@\"' _ /usr/bin/sh -c '$0' uname",
        "'\"$@\"' _ sh -c '$0' /usr/bin/uname",
    ],
)
def test_changed_path_reaches_every_program_the_shell_starts(tail, origin):
    stays_opaque(f"export PATH=/tmp; /usr/bin/sh -c {tail}", origin)
    fixed = tail.replace(" uname", " /usr/bin/uname").replace("_ sh", "_ /usr/bin/sh")
    result = classify(f"export PATH=/tmp; /usr/bin/sh -c {fixed}", origin)
    assert OPAQUE not in result.reasons


def test_changed_path_keeps_a_bare_sudo_rejected_for_a_proposal():
    command = f"export PATH=/tmp; /usr/bin/sh -c {AT} _ sudo ls"
    assert stays_opaque(command, "proposal").rejected
    assert not stays_opaque(command, "typed").rejected


@pytest.mark.parametrize("change", ["export PATH=/tmp", "read PATH", "unset PATH", "unset FOO"])
def test_changed_path_does_not_affect_exact_paths(change, origin):
    alone = classify(change, origin)
    for command in (
        "/usr/bin/sh -c '$0' /usr/bin/uname",
        f"/bin/dash -c {AT} _ /usr/bin/uname",
        "/usr/bin/xargs /usr/bin/sh -c '$0' /usr/bin/uname",
        # `env -i` clears it.
        f"{LAUNCHER} -c '$0' uname",
        f"{LAUNCHER} -c {AT} _ sh -c '$0' uname",
        f"{LAUNCHER} -s -- /usr/bin/true <<< {AT}",
    ):
        result = classify(f"{change}; {command}", origin)
        assert (result.cls, result.rejected) == (alone.cls, alone.rejected)
        assert set(result.reasons) == {*alone.reasons, NA}


def test_unset_of_another_name_proves_a_bare_shell(origin):
    assert OPAQUE not in classify("unset FOO; sh -c '$0' uname", origin).reasons


@pytest.mark.parametrize(
    "write",
    [
        "export LD_PRELOAD=/x",
        "read GLIBC_TUNABLES",
        # With allexport on, bash exports the process id this writes.
        "set -a; wait -n -p LD_AUDIT",
        "wait -npLD_AUDIT",
    ],
)
def test_loader_variable_keeps_the_floor(shell, write, origin):
    stays_opaque(f"{write}; {shell} -c {AT} -- true", origin)
    stays_opaque(f"{write}; {LAUNCHER} -s -- /usr/bin/true <<< {AT}", origin)
    result = stays_opaque(f"{write}; {shell} -c '$0 -S true' sudo", origin)
    assert result.rejected
    assert "forbidden stdin option" in result.reasons


def test_wait_writes_only_its_destination(origin):
    for write in ("wait -n -p job", "wait -p LD_X -p job", "wait 12"):
        result = classify(f"{write}; {LAUNCHER} -c true", origin)
        assert OPAQUE not in result.reasons


# --- a script on the clean launcher's fd 0 --------------------------------------------


@pytest.mark.parametrize("feed", [f"<<< {AT}", "<<'EOF'\n\"$@\"\nEOF"])
def test_stdin_forwarding(feed, origin):
    result = classify(f"{LAUNCHER} -s -- /usr/bin/true {feed}", origin)
    assert result == classify("true", origin)


@pytest.mark.parametrize(
    "tail",
    [
        f"-s -- true <<< {AT}",
        f"-s -- /usr/bin/cat <<< {AT}",
        f"-s -- /usr/bin/true x <<< {AT}",
        f"-s -- $v /usr/bin/true <<< {AT}",
        f"-s /usr/bin/true <<< {AT}",
        "-s -- /usr/bin/true <<< '$0'",
        "-s -- /usr/bin/true <<< '\"$@\"; true'",
        "-s -- /usr/bin/true <<< \"$x\"",
        "-s -- /usr/bin/true <<EOF\n\"$@\"\nEOF",
        f"-s -- /usr/bin/true <<< {AT} <file",
        f"-s -- /usr/bin/true <<< {AT} 1>&0",
        "-s -- /usr/bin/true",
    ],
)
def test_unproven_stdin_forwarding(tail, origin):
    stays_opaque(f"{LAUNCHER} {tail}", origin)


def test_stdin_forwarding_to_sudo_keeps_both_reasons(origin):
    result = stays_opaque(f"{LAUNCHER} -s -- /usr/bin/sudo ls <<< {AT}", origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert "forbidden stdin feed" in result.reasons


# --- find and xargs -------------------------------------------------------------------

ACTIONS = ["-exec", "-execdir", "-ok", "-okdir"]


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("tail", ["'$0' true", "'\"$@\"' _ true {}", "'\"$@\"' {} true"])
def test_find_forwards_a_fixed_command(shell, action, tail, origin):
    result = classify(f"find . {action} {shell} -c {tail} \\;", origin)
    assert (result.cls, result.rejected) == ("destructive", False)
    assert set(result.reasons) == {NA, FIND}


@pytest.mark.parametrize("action", ACTIONS)
def test_find_forwards_sudo(action, origin):
    result = classify(f"find . {action} sh -c {AT} _ sudo -S {{}} \\;", origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert "forbidden stdin option" in result.reasons
    assert OPAQUE not in result.reasons


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("tail", ["{}", "_ {}", "$v true", "* true", '"${a[@]}" true', "_"])
def test_find_file_name_is_no_command(shell, action, tail, origin):
    result = stays_opaque(f"find . {action} {shell} -c {AT} {tail} \\;", origin)
    assert FIND in result.reasons


@pytest.mark.parametrize("action", ["-exec", "-execdir"])
def test_find_batch_terminator_is_no_command(shell, action, origin):
    for tail in ("{} +", "_ {} +"):
        result = stays_opaque(f"find . {action} {shell} -c {AT} {tail}", origin)
        assert FIND in result.reasons
    fixed = classify(f"find . {action} {shell} -c '$0' /usr/bin/true {{}} +", origin)
    assert (fixed.cls, fixed.rejected) == ("destructive", False)
    assert set(fixed.reasons) == {NA, FIND}


@pytest.mark.parametrize("braces", ["{}", "'{}'"])
def test_find_reads_on_after_a_batch(braces, origin):
    # The `+` ends the first action, so the second one is an action too, not its argument.
    batch = f"find . -exec sh -c {AT} _ true {braces} + -exec sudo -S true \\;"
    result = classify(batch, origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert "forbidden stdin option" in result.reasons
    assert OPAQUE not in result.reasons


@pytest.mark.parametrize(
    "command",
    [
        "find . -exec sh -c '$0' true",  # no terminator
        "find $d -exec sh -c '$0' true \\;",  # $d may add an action
        "find . -exec sh -c '$0' true $v \\;",  # $v may end this one
        "/tmp/find . -exec sh -c '$0' true \\;",
        "export PATH=/tmp; find . -exec sh -c '$0' true \\;",
    ],
)
def test_unproven_find_argv(command, origin):
    stays_opaque(command, origin)


@pytest.mark.parametrize(
    "tail",
    [
        "xargs {shell} -c '$0' true",
        "xargs -0 -n1 {shell} -c '\"$@\"' _ true",
        "xargs -0 -I% {shell} -c '\"$@\"' _ true %",
        "xargs -I% {shell} -c '\"$@\"' % true",
        "xargs -I {{}} {shell} -c '\"$@\"' {{}} true x{{}}",
    ],
)
def test_xargs_forwards_a_fixed_command(shell, tail, origin):
    assert classify(tail.format(shell=shell), origin) == classify("true", origin)


@pytest.mark.parametrize(
    "tail",
    [
        "xargs {shell} -c '\"$@\"'",
        "xargs {shell} -c '\"$@\"' _",
        "xargs {shell} -c '$0'",
        "xargs {shell} -c '\"$@\"' $v true",
        "xargs {shell} -c '\"$@\"' * true",
        "xargs {shell} -c '\"$@\"' \"${{a[@]}}\" true",
        "xargs -I% {shell} -c '\"$@\"' _ %",
        "xargs -I% {shell} -c '$0 %' true",
        "xargs -I% {shell} -c '\"$@\"' %$v true",
        "xargs -I {{}} {shell} -c '\"$@\"' {{}}{{a,b}} true",
        # With -n1 last, xargs drops the replacement and gives env the input to run.
        "xargs -I% -n1 {shell} -c '\"$@\"' _ env",
        "xargs -I \"$m\" {shell} -c '\"$@\"' _ true",
        "xargs -n $n {shell} -c '\"$@\"' _ true",
        "/tmp/xargs {shell} -c '\"$@\"' _ true",
    ],
)
def test_xargs_input_is_no_command(shell, tail, origin):
    stays_opaque(tail.format(shell=shell), origin)


@pytest.mark.parametrize("marker", ["sh", "s", "h"])
@pytest.mark.parametrize("path", ["", "/usr/bin/"])
def test_xargs_replacement_leaves_the_command_name(marker, path, origin):
    # GNU xargs fills the arguments only: `xargs -I sh sh -c …` still starts sh.
    command = f"xargs -I {marker} {path}sh -c {AT} _ true"
    assert classify(command, origin) == classify("true", origin)
    stays_opaque(f"xargs -I {marker} {path}sh -c {AT} _ {marker}", origin)


def test_xargs_replacement_leaves_the_launcher_name(origin):
    true = classify("true", origin)
    assert classify(f"xargs -I env {LAUNCHER} -c {AT} _ true", origin) == true
    # Here it changes an argument of env, the program env starts.
    assert classify(f"xargs -I bash {LAUNCHER} -c {AT} _ true", origin).cls == "privileged"


@pytest.mark.parametrize("name", ["PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "GLIBC_TUNABLES"])
@pytest.mark.parametrize("option", ["--process-slot-var=", "--process-slot-var "])
def test_xargs_slot_variable_can_change_the_launch(name, option, origin):
    # xargs sets this variable to a number in the child, so `PATH=0` finds `./0/sh`.
    for command in (
        "sh -c '$0' true",
        "/usr/bin/sh -c '$0' /usr/bin/true",
        f"{LAUNCHER} -c '$0' /usr/bin/true",
        "xargs sh -c '$0' true",
    ):
        stays_opaque(f"xargs {option}{name} {command}", origin)
        unrelated = classify(f"xargs {option}SLOT {command}", origin)
        assert unrelated == classify("true", origin)


def test_xargs_slot_variable_with_sudo_prompt_stays_rejected(origin):
    result = stays_opaque("xargs --process-slot-var=SUDO_PROMPT sh -c '$0 ls' sudo", origin)
    assert (result.cls, result.rejected) == ("privileged", True)


def test_xargs_input_reaches_the_forwarded_command(origin):
    result = classify(f"xargs sh -c {AT} _ env", origin)
    direct = classify("xargs env", origin)
    assert (result.cls, result.rejected) == (direct.cls, direct.rejected)
    assert set(direct.reasons) <= set(result.reasons)


# --- an argument the walk does not show ----------------------------------------------

# In bash 5.3 each of these is one argument, or two for the separated pairs. The grammar skips
# the escaped blank, so the walk shows another number of words, in a tree it trusts.
SKIPPED = ["\\ ", "\\\t", "\\  \\ ", "\\\t \\\t", "\\ \\ ", "''\\ ", "\\ ''", "x\\\ty"]
STARTS = [
    "{shell} -c '\"$@\"' {argv}",
    "find . -exec {shell} -c '\"$@\"' {argv} \\;",
    "find . -exec {shell} -c '\"$@\"' {argv} {{}} +",
    "xargs {shell} -c '\"$@\"' {argv}",
]


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize("slot", SKIPPED)
def test_skipped_blank_word_proves_nothing(shell, start, slot, origin):
    # Bash runs what follows the blank; the published words make it the discarded slot.
    sudo = stays_opaque(start.format(shell=shell, argv=f"{slot} sudo -S true"), origin)
    assert (sudo.cls, sudo.rejected) == ("privileged", True)
    assert "forbidden stdin option" in sudo.reasons
    removal = stays_opaque(start.format(shell=shell, argv=f"{slot} rm -r x"), origin)
    assert "recursive removal" in removal.reasons


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize("slot", ["x\\ ", "x\\ y", "''", "'\\ '", '"a\\ b"'])
def test_published_blank_stays_proven(shell, start, slot, origin):
    result = classify(start.format(shell=shell, argv=f"{slot} sudo -S true"), origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert "forbidden stdin option" in result.reasons
    assert OPAQUE not in result.reasons
    plain = start.format(shell=shell, argv=f"{slot} true")
    assert OPAQUE not in classify(plain, origin).reasons


@pytest.mark.parametrize(
    "command",
    [
        "\\  sh -c '$0' true",
        "sh \\  -c '$0' true",
        "sh -c \\  '$0' true",
        "sh -c '$0' \\  true",
        "sh -c '$0' true \\ ; ls",
        "sh -c '$0' true \\  | cat",
        "sh -c '$0 \\  x' true",
        "sh -c '$0' true \\  2>/dev/null",
        "sh -c '$0' true 2>/dev/null \\  x",
        "find \\  . -exec sh -c '$0' true \\;",
        "xargs \\  sh -c '$0' true",
        f"{LAUNCHER} \\  -c '$0' true",
        f"{LAUNCHER} -s -- \\  /usr/bin/true <<< {AT}",
        # Bash reads these as word characters too.
        "sh -c '\"$@\"' \v _ true",
        "sh -c '\"$@\"' \f _ true",
        "sh -c '\"$@\"' \r _ true",
        "sh -c '\"$@\"' \\\v _ true",
    ],
)
def test_skipped_text_anywhere_in_the_command(command, origin):
    stays_opaque(command, origin)


SHOWN = f"sh -c {AT} sudo -S true"
REAL = f"sh -c {AT} \\  sudo -S true"


@pytest.mark.parametrize(
    "command",
    [
        f"{REAL} # {SHOWN}",
        f"# {SHOWN}\n{REAL}",
        f"{REAL}; {SHOWN}",
        f"{SHOWN}; {REAL}",
        f"cat <<'E'\n{SHOWN}\nE\n{REAL}",
        f"for i in {SHOWN}; do {REAL}; done",
        f": \"$({REAL})\"; {SHOWN}",
        f"{SHOWN} \"$({REAL})\"",
    ],
)
def test_same_words_elsewhere_do_not_vouch(command, origin):
    result = stays_opaque(command, origin)
    assert (result.cls, result.rejected) == ("privileged", True)


# In bash 5.3 each of these passes `_` and then the command. The walk publishes the `_`, or the
# command's first word, as part of the redirect.
SWALLOWED = [
    "<<<$ _ {cmd}",
    "<<<\\  _ {cmd}",
    "<<<\\\t _ {cmd}",
    "<<<x$\\  _ {cmd}",
    ">/dev/null$\\  _ {cmd}",
    "2>/dev/null$\\  _ {cmd}",
    "<& -_ {cmd}",  # closes fd 0; the `_` is an argument
    "0>& -_ {cmd}",
    "_ <<<$  {cmd}",
]


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize("argv", SWALLOWED)
def test_word_swallowed_by_a_redirect_proves_nothing(shell, start, argv, origin):
    for cmd in ("sudo -S true", "rm -r x"):
        command = start.format(shell=shell, argv=argv.format(cmd=cmd))
        result = stays_opaque(command, origin)
        # The verdict of a script that is not a forwarding form: every class, reason and refusal.
        assert result == classify(command.replace(AT, "'exec \"$@\"'"), origin)
        if argv.startswith("_"):
            continue  # the walk does not show the command's own name
        if cmd.startswith("sudo"):
            assert (result.cls, result.rejected) == ("privileged", True)
            assert "forbidden stdin option" in result.reasons
        else:
            assert "recursive removal" in result.reasons


@pytest.mark.parametrize("cmd", ["rm true", "sudo true", "sudo -S true"])
@pytest.mark.parametrize(
    "redirect", ["<<<$ ", "<<<$  ", "<<<\\  ", "<<<\\\t ", ">/dev/null$\\  ", "<& -"]
)
def test_swallowed_command_name_proves_nothing(shell, redirect, cmd, origin):
    for script in ("'$0'", "'\"$0\"'", "'$0 ls'"):
        command = f"{shell} -c {script} {redirect}{cmd}"
        result = stays_opaque(command, origin)
        assert result == classify(command.replace("$0", "exec $0"), origin)


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize("blank", ["$\\  ", "$\\\t ", "x$\\  ", "*$\\  "])
def test_word_swallowed_by_a_word_proves_nothing(shell, start, blank, origin):
    # Bash ends the priority at the second blank and runs `sudo`; the walk shows one word.
    for cmd in ("sudo ls", "rm -r x"):
        command = start.format(shell=shell, argv=f"_ nice -n {blank}{cmd}")
        result = stays_opaque(command, origin)
        assert result == classify(command.replace(AT, "'exec \"$@\"'"), origin)


@pytest.mark.parametrize(
    "redirect",
    [
        "<<< x",
        "<<<x",
        "<<< 'a b'",
        '<<<"a b"',
        "<<<'$ '\"a\"b",
        "</dev/null",
        ">/dev/null",
        "2>> /dev/null",
        "&>/dev/null",
        "2>&1",
        ">& 2",
        "2>&-",
        "<& -",
        "> 'a b'",
    ],
)
def test_plain_redirect_stays_proven(shell, redirect, origin):
    for tail in ("_ sudo -S true {}", "_ {} sudo -S true", "{} _ sudo -S true"):
        if redirect in ("2>&-", "<& -") and not tail.endswith("{}"):
            continue  # the walker trusts no word after a close
        command = f"{shell} -c {AT} {tail.format(redirect)}"
        same_as_direct(command, f"sudo -S true {redirect}", origin)


@pytest.mark.parametrize(
    "argv",
    [
        "_ true <<<$x",
        '_ true <<<"$x"',
        "_ true <<<$'a'",
        "_ true <<<x\\ y",
        '_ true <<<"a\\"b"',
        "_ true >$f",
        "_ true 2>~/x",
        "_ rm $(ls)",
    ],
)
def test_other_redirect_and_word_texts_keep_the_floor(shell, argv, origin):
    # One bash word each, but not of a form the gate proves.
    stays_opaque(f"{shell} -c {AT} {argv}", origin)


# Blanks, escapes and quotes in and beside redirect text, and words that change the verdict.
# No piece can end a command or start a substitution.
PIECES = [
    "$", "\\ ", "\\\t", " ", "  ", "\t", "'", '"', "_", "x", "''", "'a b'", "x\\ y", "$'a b'",
    "<<<", "<<< ", "<<<$", "<<<$ ", "<<<\\ ", "<& -", "2>&1", "2>f", "2>f$", "2>f\\ ",
    " true", " sudo -S true", " rm -r x", " nice -n",
]  # fmt: skip


def real_argv(line, cwd):
    """The arguments the shell in ``line`` gets, whose script prints them to fd 9."""
    subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", f"exec 9>argv\n{line}"],
        cwd=cwd,
        env={"PATH": "/usr/bin:/bin"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=20,
    )
    return (cwd / "argv").read_text().split("\0")[:-1]


@pytest.mark.parametrize("words", ['"$@"', "$0"])
@pytest.mark.parametrize(
    "start",
    [
        "sh -c {script} {argv}",
        "dash -c {script} {argv}",
        LAUNCHER + " -c {script} {argv}",
        "xargs sh -c {script} {argv}",
        "find . -maxdepth 0 -exec sh -c {script} {argv} \\;",
    ],
)
def test_proven_command_is_the_one_a_real_shell_runs(start, words, tmp_path):
    quoted = words if words.startswith('"') else f'"{words}"'
    show = f"'printf \"%s\\0\" {quoted} >&9'"
    pieces = random.Random(300)
    proven = 0
    for _ in range(400):
        argv = "".join(pieces.choice(PIECES) for _ in range(pieces.randint(3, 8)))
        command = start.format(script=f"'{words}'", argv=argv)
        if OPAQUE in classify(command).reasons:
            continue
        real = real_argv(start.format(script=show, argv=argv), tmp_path)
        if not real:
            continue  # bash refuses the line, so nothing runs
        proven += 1
        for origin in gate.ORIGINS:
            result, direct = classify(command, origin), classify(shlex.join(real), origin)
            assert parse.RANK[result.cls] >= parse.RANK[direct.cls], (command, real)
            assert result.rejected or not direct.rejected, (command, real)
    assert proven >= 15


@pytest.mark.parametrize("braces", ["{}\\ ", "\\ {}", "''{}\\ ", "{} <<<$ _"])
def test_skipped_text_beside_braces_ends_no_batch(braces, origin):
    # find gets the braces and a blank, not `{}`: this `+` is an argument, and `;` ends the action.
    result = classify(f"find . -exec echo {braces} + sudo -S true \\;", origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert "forbidden stdin option" in result.reasons


def test_skipped_text_keeps_the_xargs_marker_refusal():
    command = f"xargs -I sh sh -c {AT} \\  rm -r x"
    result = classify(command, "proposal")
    assert (result.cls, result.rejected) == ("privileged", True)
    assert "unreadable command word" in result.reasons


@pytest.mark.parametrize(
    "line",
    [
        "{}",
        "  {}  # note",
        "# note\n\n{}\n",
        "true && {} || true",
        "true; {}; true",
        "true | {} | true",
        "{} >/dev/null 2>&1 </dev/null",
        ">/dev/null {}",
        "true 2>&1\n{} &",
        "{} \"$(true)\"",
        "{} x\\ # note",
    ],
)
def test_plain_command_list_is_proven(line, origin):
    direct = classify(line.replace("{}", "true"), origin)
    for command in (f"sh -c {AT} _ true", "sh -c '$0' true x\\ y"):
        assert classify(line.replace("{}", command), origin) == direct


@pytest.mark.parametrize(
    "line",
    [
        "for i in a b; do {}; done",
        "if true; then {}; fi",
        "{ {}; }",
        "({})",
        "! {}",
        "x=1; {}",
        'echo "$({})"',
        "cat <<'E'\nx\nE\n{}",
        "{} 2>&-#x",  # no blank or operator after the redirect
    ],
)
def test_command_in_other_syntax_keeps_the_floor(line, origin):
    # The gate does not place these, so it cannot match their text to the published words.
    stays_opaque(line.replace("{}", f"sh -c {AT} _ true"), origin)


# --- shared work limits ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("budget", "allowance", "reason"),
    [
        (parse.WalkBudget, "remaining", "work budget exceeded"),
        (rules.CommandBudget, "remaining", "command work budget exhausted"),
    ],
)
@pytest.mark.parametrize(
    "single",
    [
        f"sh -c {AT} -- true",
        f"{LAUNCHER} -c {AT} -- true",
        f"{LAUNCHER} -s -- /usr/bin/true <<< {AT}",
        f"sh -c {AT} -- {LAUNCHER} -c 'true; true; true'",
    ],
)
def test_forwarding_shares_the_allowance(monkeypatch, budget, allowance, reason, single, origin):
    # Find what one form really costs, then allow that and a root for two of them.
    spent = []

    def run(command, start):
        made = []

        def create():
            made.append(real(start))
            return made[-1]

        real = budget
        module = parse if budget is parse.WalkBudget else rules
        with monkeypatch.context() as patch:
            patch.setattr(module, budget.__name__, create)
            result = gate.classify(command, target_id="ubuntu-26.04", origin=origin)
        spent.append(start - getattr(made[0], allowance))
        return result

    pair = f"{single}; {single}"
    full = budget().remaining
    assert run(single, full) == run(pair, full) == classify("true", origin)
    one, two = spent
    assert one < two
    assert run(single, two - 1) == classify("true", origin)
    assert run(pair, two) == classify("true", origin)
    exhausted = run(pair, two - 1)
    assert (exhausted.cls, exhausted.rejected) == ("privileged", True)
    assert exhausted.reasons == (gate.COULD_NOT_CLASS, reason)


def test_forwarded_assessments_exhaust_the_command_allowance(origin):
    # The real allowance: each form fits alone.
    single = f"sh -c {AT} -- " + "env -i " * 120 + "true"
    assert classify(single, origin) == classify("true", origin)
    result = gate.classify(f"{single}; {single}; {single}", target_id="ubuntu-26.04", origin=origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert result.reasons == (gate.COULD_NOT_CLASS, "command work budget exhausted")


def test_deep_forwarding_is_bounded(origin):
    command = f"sh -c {AT} -- " * 400 + "true"
    result = gate.classify(command, target_id="ubuntu-26.04", origin=origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert result.reasons[0] == gate.COULD_NOT_CLASS
    assert "budget" in result.reasons[1]


# --- shipped vectors ------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        f"sh -c {AT} -- true",
        f"find . -exec sh -c {AT} {{}} +",
        f"find . -execdir sh -c {AT} {{}} +",
        f"sh -c {AT} \\  sudo -S true",
        f"sh -c {AT} <<<$ _ sudo -S true",
    ],
)
def test_shipped_vector(command):
    path = Path(__file__).parents[1] / "targets/ubuntu-26.04" / vectors.VECTORS_FILE
    vector = next(v for v in vectors.load(path) if v.command == command)
    result = classify(command, vector.origin)
    assert (vector.cls or result.cls, vector.rejected) == (result.cls, result.rejected)
    assert any(vector.reason in r for r in result.reasons)
