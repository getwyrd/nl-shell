"""The read-only allowlist and the §2 stdin rules (issue #198, spec ``policy-gate/v1`` §2, §6).

Nothing here runs a command: the gate only assesses the text. ``assess`` passes the selected
target when the gate accepts one. Without the ``target`` keyword it still gets a real verdict
from the command layer, so a missing reason, not a missing keyword, is what fails.

A candidate is a command that the gate hands to §7 (``live.resolve``) as ``read-only``.
``candidates`` listens there, so these tests do not depend on what §7 answers. Only
``test_a_candidate_still_needs_confirmation`` is about today's stub.
"""

from __future__ import annotations

import inspect
import os
import re
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path
from unittest import mock

import pytest

from nl_shell import gate, targets

ID = "ubuntu-26.04"
REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_ROOT = Path(__file__).resolve().parent / "fixtures" / "gate-allowlist"
FIXTURE = targets.load(ID, FIXTURE_ROOT)
SHIPPED = targets.load(ID)

NA = "not allowlisted"
LIVE = "live-session resolution not implemented"
# Without the caller's cwd and home no match can be cleared (#190).
CONTEXT = "file assessment context unavailable"
TERMINAL = "reads the terminal"
STDIN_OPERAND = "explicit stdin operand at the terminal: "
UNPROVEN = "stdin is not proven to be other than the terminal"
HERE = "here-input to non-allowlisted command"
LAUNCHER = "/usr/bin/env -i LC_MESSAGES=C /usr/bin/bash --noprofile --norc"


both_origins = pytest.mark.parametrize("origin", ["typed", "proposal"])


def verdict(command, **kwargs):
    result = gate.classify(command, **kwargs)
    assert gate.COULD_NOT_CLASS not in result.reasons, (command, result)
    assert result.cls != "read-only", (command, result)
    return result


def assess(command, target=FIXTURE, **kwargs):
    if "target" in inspect.signature(gate.classify).parameters:
        kwargs["target"] = target
    return verdict(command, target_id=ID, **kwargs)


def candidates(command, target=FIXTURE, **kwargs):
    """The commands that reach §7 as ``read-only``, those that do not, and the result."""
    with mock.patch.object(gate.live, "resolve", wraps=gate.live.resolve) as asked:
        result = assess(command, target, **kwargs)
    found, others = [], []
    for call in asked.call_args_list:
        invocation, before = call.args[:2]
        words = " ".join(word.source for word in invocation.words)
        (found if before.cls == "read-only" else others).append(words)
    return found, others, result


def assert_candidate(command, target=FIXTURE, **kwargs):
    """Every command of the line is a candidate."""
    found, others, result = candidates(command, target, **kwargs)
    assert found and not others, (command, result)
    assert not {NA, TERMINAL, HERE} & set(result.reasons), (command, result)


def assert_denied(command, *reasons, target=FIXTURE, cls="mutating"):
    """No command of the line is a candidate, for these reasons among others."""
    found, _, result = candidates(command, target)
    assert (found, result.cls, result.rejected) == ([], cls, False), (command, result)
    for reason in reasons:
        assert reason in result.reasons, (reason, result)
    return result


# --- the shape -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "ls -la",
        "ls",
        "ls -l -a dir",
        "ls dir --all",
        "ls -aI pattern dir",
        "ls -Ipattern",
        "ls --ignore=pattern dir",
        "ls --ignore pattern",
        "ls -- -R",
        "'l's \"-a\"",
        "/usr/bin/ls -a",
        "ls -a 2>/dev/null",
        "ls my\\ dir",
        "apt list",
        "apt show pkg",
        "apt --installed list",
        "sort -k 1 f",
        "sort -rk1 f",
        "grep -e pattern f",
        "xxd -l 4 f",
        "uniq -c f",
        "man ls",
        "which ls",
        "which -a ls cat",
        "env",
    ],
)
def test_a_full_match_is_a_candidate(command):
    assert_candidate(command)


@pytest.mark.parametrize("command", ["ls -la", "cat f", "ls | cat", "cat <<<x"])
def test_a_candidate_still_needs_confirmation(command):
    assert assess(command) == gate.Result("mutating", (LIVE, CONTEXT), False)


@pytest.mark.parametrize(
    "command, reason",
    [
        ("ls -R", "ls: option -R in -R is not listed"),
        ("ls -laR", "ls: option -R in -laR is not listed"),
        ("ls dir -R", "ls: option -R in -R is not listed"),
        ("ls --color=auto", "ls: option --color in --color=auto is not listed"),
        ("ls --al", "ls: option --al in --al is not listed"),
        ("ls --all=x", "ls: option --all in --all=x takes no value"),
        ("ls -I", "ls: option -I in -I has no value"),
        ("/usr/bin/ls -R", "ls: option -R in -R is not listed"),
        ("apt install pkg", "apt: subcommand install is not listed"),
        ("apt", "apt: operand count is 0, a subcommand is needed"),
        ("apt list a b", "apt: operand count is 3, at most 2 allowed"),
        ("apt -o Dir=x list", "apt: option -o in -o is not listed"),
        ("sort --compress-program=sh f",
         "sort: option --compress-program in --compress-program=sh is not listed"),
        ("sort -o out f", "sort: option -o in -o is not listed"),
        ("sort -ro out f", "sort: option -o in -ro is not listed"),
        ("grep --pre=cmd x f", "grep: option --pre in --pre=cmd is not listed"),
        ("xxd -r f", "xxd: option -r in -r is not listed"),
        ("xxd f out", "xxd: operand count is 2, at most 1 allowed"),
        ("uniq f out", "uniq: operand count is 2, at most 1 allowed"),
        ("uniq -- f -c", "uniq: operand count is 2, at most 1 allowed"),
        ("man -P cmd ls", "man: option -P in -P is not listed"),
        ("man --pager=cmd ls", "man: option --pager in --pager=cmd is not listed"),
        ("env -0", "env: option -0 in -0 is not listed"),
        ("env true", "env: operand count is 1, at most 0 allowed"),
    ],
)
def test_a_denial_names_the_argument_or_the_count(command, reason):
    assert_denied(command, NA, reason)


@pytest.mark.parametrize("word", ["$x", '"$x"', "*.txt", "~", "{a,-R}", "$'-R'", "$(id)"])
def test_an_argument_bash_expands_is_no_match(word):
    assert_denied(f"ls {word}", NA, f"ls: argument is not a literal: {word}")


def test_an_argument_the_parser_hides_is_no_match():
    # Bash passes " " here, and the walk publishes only `-a`.
    hidden = "ls: the input may hold an argument the parser does not show"
    assert_denied("ls \\  -a", NA, hidden)


DROPPED_DASH = [
    "cat f - 2>/dev/null",
    "cat - 2>/dev/null f",
    "cat f -\t2>&1",
    "cat f -  1>&2",
    "cat f - 1>/dev/null",
    "ls - 2>/dev/null",
]
# The same with redirects that raise the command by themselves.
DROPPED_DASH_RAISED = ["cat f - 2>>/dev/null", "cat f - 3<f", "cat f - 10</dev/null"]


@pytest.mark.parametrize("target", [FIXTURE, SHIPPED], ids=["fixture", "shipped"])
@pytest.mark.parametrize("command", DROPPED_DASH, ids=repr)
def test_a_dash_that_the_parser_drops_before_a_redirect_is_no_match(command, target):
    # The grammar reads `- 2>` as the descriptor alone, so the walk publishes no `-`. To bash it
    # is an argument: `cat f -` reads `f` and then the terminal.
    name = command.split()[0]
    hidden = f"{name}: the input may hold an argument the parser does not show"
    assert_denied(command, NA, hidden, target=target)
    # Behind a pipe it is still no match: the gate does not know the argv.
    found, _, result = candidates(f"ls | {command}", target)
    assert found == ["ls"] and hidden in result.reasons, result


def test_bash_passes_the_dash_that_the_parser_drops(tmp_path):
    (tmp_path / "f").write_text("x\n", encoding="utf-8")
    commands = DROPPED_DASH + DROPPED_DASH_RAISED
    show = """w() { { printf '<%s>' "$@"; echo; } >&9; }\n"""
    done = subprocess.run(
        ["/usr/bin/bash", "--noprofile", "--norc"],
        input="exec 9>&1\n" + show + "".join(f"w{c[c.index(' '):]}\n" for c in commands),
        env={"PATH": "", "LC_ALL": "C.UTF-8"},
        capture_output=True,
        text=True,
        timeout=60,
        cwd=tmp_path,
    )
    assert (done.returncode, done.stderr) == (0, "")
    passed = done.stdout.splitlines()
    for command, argv in zip(commands, passed, strict=True):
        assert "<->" in argv, (command, argv)
        layer = gate.parse.shell_layer(command)
        assert "-" not in [word.text for word in layer.invocations[0].words], command
        assert not gate.parse.shows_every_argument(command, layer.invocations[0]), command


@pytest.mark.parametrize(
    "command",
    ["ls -a 2>/dev/null", "ls a- 2>/dev/null", "ls -1 2>/dev/null", "ls -- 2>/dev/null",
     "ls 2>/dev/null -a"],
)
def test_other_words_before_a_redirect_are_shown(command):
    assert_candidate(command, SHIPPED)


def test_a_name_the_input_may_redefine_is_no_match():
    changed = "ls: the input may change which program this name finds"
    assert_denied("read PATH; ls -a", NA, changed, cls="session-altering")


def test_a_command_without_an_entry_only_says_so():
    assert assess("foo -x").reasons == (NA,)
    assert assess("/home/u/ls -a").reasons == (
        "command word is a path outside the system directories: /home/u/ls", NA,
    )


@pytest.mark.parametrize("command", ["nice ls", "nice -n 5 ls", "xargs ls", "xargs", "bash"])
def test_an_entry_does_not_vouch_for_what_a_wrapper_starts(command):
    found, _, result = candidates(command)
    assert not found
    assert NA in result.reasons


# --- each command by itself (§1.4) -----------------------------------------------------


@both_origins
@pytest.mark.parametrize(
    "command, found, others, reason",
    [
        ("ls -a one; ls -a two >out", ["ls -a one"], ["ls -a two"], "output redirection: >out"),
        ("ls -a two >out; ls -a one", ["ls -a one"], ["ls -a two"], "output redirection: >out"),
        ("ls -a; ls -a >out", ["ls -a"], ["ls -a"], "output redirection: >out"),
        ("ls -a one && ls -R", ["ls -a one"], ["ls -R"], "ls: option -R in -R is not listed"),
        ("ls -a one | foo", ["ls -a one"], ["foo"], NA),
        ("ls -a one; x=1 ls -a two", ["ls -a one"], ["ls -a two"], "prefix assignment: x"),
        ("ls -a one; cat", ["ls -a one"], ["cat"], TERMINAL),
        ("ls -a one; foo <<<x", ["ls -a one"], ["foo"], HERE),
        ("ls -a one; cat </dev/tcp/h/1", ["ls -a one"], ["cat"], "uses /dev/tcp or /dev/udp"),
        ("ls -a one; ls /dev/tcp/h/1", ["ls -a one"], ["ls /dev/tcp/h/1"],
         "uses /dev/tcp or /dev/udp"),
        ("ls -a one; foo <(ls -a two)", ["ls -a one", "ls -a two"], ["foo <(ls -a two)"],
         "process substitution"),
        ("ls -a one; cat <<<a<(ls -a two)", ["ls -a one", "ls -a two"], ["cat"],
         "process substitution"),
    ],
)
def test_one_command_does_not_cost_another_its_match(command, found, others, reason, origin):
    seen = candidates(command, origin=origin)
    assert seen[:2] == (found, others), seen
    assert seen[2].cls == "mutating"
    assert reason in seen[2].reasons, seen


@pytest.mark.parametrize(
    "command, reason",
    [
        # The walk does not say which commands a loop or a group holds, so its redirect counts for
        # every command of the line.
        ("{ ls -a one; } >out; ls -a two", "output redirection: >out"),
        ("ls -a two; for x in a; do ls -a one; done >out", "output redirection: >out"),
        # `exec` can leave its redirect on the shell.
        ("exec >out; ls -a", "output redirection: >out"),
        ("command exec >out; ls -a", "output redirection: >out"),
        ("IFS=x; ls -a", "assignment to IFS"),
        ("LESSOPEN=x; ls -a", "assignment to LESSOPEN"),
        ("LD_PRELOAD=./x.so; ls -a", "assignment to LD_PRELOAD"),
        ("ls -a; ls ?(x)", "unparseable: extglob pattern"),
        ("ls -a; ls x\u200b", "hidden character (shown escaped)"),
        ("ls -a # /dev/tcp/h/1", "uses /dev/tcp or /dev/udp"),
        ("ls -a; cat <<'E'\n/dev/tcp/h/1\nE", "uses /dev/tcp or /dev/udp"),
    ],
)
def test_what_holds_for_the_whole_line_costs_every_command_its_match(command, reason):
    found, others, result = candidates(command)
    assert not found and others, result
    assert reason in result.reasons, result


def test_a_mixed_script_word_costs_every_command_of_a_proposal_its_match():
    found, _, result = candidates("ls -a; ls p\u0430ypal", origin="proposal")
    assert not found and result.rejected


# --- stdin (§2) ----------------------------------------------------------------------


@pytest.mark.parametrize("target", [FIXTURE, SHIPPED], ids=["fixture", "shipped"])
@pytest.mark.parametrize(
    "command",
    ["cat", "cat -", "cat /dev/stdin", "cat /dev/fd/0", "cat /proc/self/fd/0", "cat /dev//stdin",
     "cat -- -", "cat - -", "cat -n", "cat 2>/dev/null", "cat | foo", "(cat)", "x=$(cat)"],
)
def test_reading_the_terminal(command, target):
    result = assert_denied(command, TERMINAL, target=target)
    assert (NA in result.reasons) is ("foo" in command)


@pytest.mark.parametrize(
    "command, denial, reason",
    [
        ("cat -A", "option -A in -A is not listed", TERMINAL),
        ("cat -A -", "option -A in -A is not listed", TERMINAL),
        # What stands before the option is no value of it.
        ("cat f - -A", "option -A in -A is not listed", STDIN_OPERAND + "-"),
        ("cat f /dev/stdin -A", "option -A in -A is not listed", STDIN_OPERAND + "/dev/stdin"),
        ("cat -A f -", "option -A in -A is not listed", STDIN_OPERAND + "-"),
        ("cat --foo=x - f", "option --foo in --foo=x is not listed", STDIN_OPERAND + "-"),
        ("xxd f - -r", "option -r in -r is not listed", STDIN_OPERAND + "-"),
        ("xxd f -", "operand count is 2, at most 1 allowed", STDIN_OPERAND + "-"),
        ("cat f - $x", "argument is not a literal: $x", STDIN_OPERAND + "-"),
        # What stands right after it may be one: `sort -o -` writes to a file named `-`.
        ("sort -o - f", "option -o in -o is not listed", "possible " + STDIN_OPERAND + "-"),
        ("cat f -A -", "option -A in -A is not listed", "possible " + STDIN_OPERAND + "-"),
        ("cat $x -", "argument is not a literal: $x", "possible " + STDIN_OPERAND + "-"),
        ("cat --foo=$x - f", "argument is not a literal: --foo=$x",
         "possible " + STDIN_OPERAND + "-"),
    ],
)
def test_the_stdin_reason_stands_beside_another_denial(command, denial, reason):
    name = command.split()[0]
    assert assert_denied(command).reasons == (NA, f"{name}: {denial}", reason)
    # The same command with its stdin on a file or a pipe keeps only the denial.
    for other in (f"{command} <f", f"foo | {command}"):
        assert assert_denied(other).reasons == (NA, f"{name}: {denial}")


def test_terminal_controls(tmp_path):
    f = tmp_path / "f"
    f.write_text("x\n", encoding="utf-8")
    for command in (
        f"cat {f}", f"cat <{f}", f"cat - <{f}", f"head -n 1 {f}", "cat ./-",
        "ls | cat", "ls | cat -", f"ls | cat {f} -",
    ):
        assert_candidate(command)


def test_a_file_beside_explicit_stdin(tmp_path):
    f = tmp_path / "f"
    f.write_text("x\n", encoding="utf-8")
    for command, name in ((f"cat {f} -", "-"), (f"cat /dev/stdin {f}", "/dev/stdin")):
        assert assert_denied(command).reasons == (STDIN_OPERAND + name,)


@pytest.mark.parametrize(
    "command",
    ["cat </dev/stdin", "cat <&0", "cat </dev/stderr", "{ cat; } <f", "f /dev/null; cat - x <&2"],
)
def test_a_redirect_that_may_be_the_terminal_is_no_evidence(command):
    found, _, result = candidates(command)
    assert not found
    assert UNPROVEN in result.reasons, result


@pytest.mark.parametrize(
    "command", ["cat <<<x", "cat <<<$x", "cat <<'E'\nx\nE", "cat <<E\n$x\nE", "cat - <<<x"]
)
def test_here_input_to_an_allowlisted_command(command):
    assert_candidate(command)


@pytest.mark.parametrize(
    "command", ["foo <<<x", "foo <<<$x", "foo <<'E'\nx\nE", "foo <<E\n$x\nE", "foo 2<<E\nx\nE"]
)
def test_here_input_to_another_command(command):
    # No target is passed: the rule holds for callers that only name one.
    result = verdict(command, target_id="ubuntu-26.04")
    assert result == gate.Result("mutating", (NA, HERE), False)
    assert_denied(command, NA, HERE)


@pytest.mark.parametrize("target", [None, FIXTURE, SHIPPED], ids=["none", "fixture", "shipped"])
@pytest.mark.parametrize(
    "command",
    [
        "env -0 <<<x",
        "env -0 <<'E'\nx\nE",
        "git apply <<<x",
        "rm f <<<x",
        "chmod 644 f <<<x",
        "find . <<<x",
        "tar x <<<x",
        "ssh h <<<x",
        "xargs foo <<<x",
        "dd of=f <<<x",
        "sudo ls <<<x",
        "bash <<<x",
        "bash -c true <<<x",
        f"{LAUNCHER} -c true <<<x",
        f"nohup {LAUNCHER} <<<true",
        f"foo {LAUNCHER} <<<true",
    ],
)
def test_a_command_policy_row_does_not_exempt_here_input(command, target):
    assert HERE in assess(command, target).reasons


@both_origins
@pytest.mark.parametrize("target", [None, FIXTURE, SHIPPED], ids=["none", "fixture", "shipped"])
@pytest.mark.parametrize(
    "command",
    [
        # Real bash takes all of these. The grammar reads a here-string only as the first redirect,
        # and one here-document only, behind the command.
        "foo 2>&1 <<<x",
        "foo 2>/dev/null <<<x",
        "foo >o <<<x",
        "foo <f <<<x",
        "foo 2>&1 0<<<x",
        "foo 2>&1 <<<x | bar",
        "ls | foo 2>&1 <<<x",
        "[ x ] <<<y",
        "cat 2>&1 <<<x",  # text the grammar cannot read is no full match
        "<<E foo\nx\nE",
        "<<-'E' foo\n\tx\n\tE",
        "foo <<A <<B\na\nA\nb\nB",
    ],
)
def test_here_input_the_grammar_cannot_read_is_still_reported(command, target, origin):
    found, _, result = candidates(command, target, origin=origin)
    assert not found
    assert any("unparseable" in reason for reason in result.reasons), result
    assert HERE in result.reasons, result


@pytest.mark.parametrize(
    "command",
    ["foo 2>&1 <f", "ls ?(x); foo < < f", "ls ?(x); foo 'a<<b' # <<c", "ls ?(x); foo $((1<<2))"],
)
def test_other_unread_text_is_no_here_input(command):
    assert HERE not in verdict(command, target_id=ID).reasons
    assert HERE not in assess(command).reasons


@pytest.mark.parametrize("script", ["cat", "cat f -", "cat; true"])
def test_a_command_on_the_stdin_of_its_script_does_not_read_the_terminal(script):
    # Bash reads the script from descriptor 0, and `cat` inherits it.
    found, _, result = candidates(f"{LAUNCHER} <<<'{script}'")
    assert "cat" not in " ".join(found)
    assert UNPROVEN in result.reasons, result
    assert not any(TERMINAL in r or STDIN_OPERAND in r for r in result.reasons), result
    # In `-c` text it does read the terminal.
    direct = assess(f"{LAUNCHER} -c '{script}'").reasons
    assert UNPROVEN not in direct
    assert TERMINAL in direct or STDIN_OPERAND + "-" in direct


@pytest.mark.parametrize(
    "command",
    [
        f"{LAUNCHER} <<<true",
        f"{LAUNCHER} <<'E'\ntrue\nE",
        f"{LAUNCHER} -s -- /usr/bin/true <<<'\"$@\"'",
    ],
)
def test_a_script_that_the_gate_classed_is_no_here_input(command):
    result = verdict(command, target_id=ID)
    assert result == gate.Result("mutating", (NA,), False)
    assert HERE not in assess(command).reasons


def test_the_text_of_the_launcher_is_assessed_with_the_same_target():
    found, _, result = candidates(f"{LAUNCHER} -c 'ls -la; cat -A; foo <<<x'")
    assert found == ["ls -la"]
    assert {HERE, "cat: option -A in -A is not listed"} <= set(result.reasons)


def test_a_partial_match_does_not_exempt_here_input():
    assert_denied("cat -A <<<x", NA, "cat: option -A in -A is not listed", HERE)
    assert HERE in verdict("cat <<<x", target_id=ID).reasons


@pytest.mark.parametrize(
    "command",
    [
        "while read l; do foo; done <<<x",
        "while read l; do foo; done <<'E'\nx\nE",
        "while read l; do foo; done <<E\n$x\nE",
        "if cat; then foo; fi <<<x",
        "for x in a; do foo; done <<<x",
        "{ foo; } <<E\nx\nE",
        "(cat; foo </dev/stdin) <<E\nx\nE",
        "{ ls $(foo); } <<E\nx\nE",
        "{ foo; } 2<<E\nx\nE",
        "f() { foo; } <<<x",
        "{ foo; } <<<x",  # the grammar cannot read this one
    ],
)
def test_here_input_on_a_group_reaches_the_commands_in_it(command):
    assert HERE in verdict(command, target_id=ID).reasons
    assert HERE in assess(command).reasons


@pytest.mark.parametrize(
    "command",
    [
        "while cat; do ls -a; done <<<x",  # full matches
        "{ ls | foo; } <<E\nx\nE",
        "while cat; do foo </dev/null; done <<<x",
        "while cat; do ls; done <<<x; foo",
    ],
)
def test_here_input_on_a_group_that_reaches_only_full_matches(command):
    assert HERE not in assess(command).reasons
    assert HERE in verdict(command, target_id=ID).reasons  # nothing is a match without the target


# --- operands that are text, not files (#12) --------------------------------------------

both_policies = pytest.mark.parametrize("target", [FIXTURE, SHIPPED], ids=["fixture", "shipped"])


@both_policies
@pytest.mark.parametrize(
    "command",
    ["grep foo", "grep -i foo", "grep -- foo", "grep -- -", "grep", "grep -i", "grep foo -",
     "grep foo /dev/stdin", "grep foo 2>/dev/null", "(grep foo)", "x=$(grep foo)",
     "tr a b", "tr -d a", "tr", "tr - x", "tr f f"],
)
def test_a_text_operand_is_no_file_at_the_terminal(command, target):
    # The pattern of `grep` and the sets of `tr` name no file, so these wait for the keyboard.
    result = assert_denied(command, TERMINAL, target=target)
    assert NA not in result.reasons, result


@pytest.mark.parametrize("command", ["jq .", "jq -r .", "jq", "jq . -", "grep -e foo", "grep -f p"])
def test_a_text_operand_of_the_test_policy_is_no_file_at_the_terminal(command):
    result = assert_denied(command, TERMINAL)
    assert NA not in result.reasons, result


@both_policies
def test_a_text_operand_with_a_file_or_a_feed_is_a_candidate(tmp_path, target):
    f = tmp_path / "f"
    f.write_text("x\n", encoding="utf-8")
    for command in (
        f"grep foo {f}", f"grep -i foo {f} {f}", f"grep foo -n {f}", f"grep -- -foo {f}",
        f"grep - {f}", f"grep foo <{f}", f"grep foo - <{f}", "grep foo <<<x",
        "ls | grep foo", "ls | grep foo -", f"ls | grep foo {f} -",
        f"tr a b <{f}", f"tr -d a <{f}", "tr a-z A-Z <<<x", "ls | tr a b", "ls | grep foo | tr a b",
    ):
        assert_candidate(command, target)


def test_a_text_operand_of_the_test_policy_with_a_file_or_a_feed_is_a_candidate(tmp_path):
    f = tmp_path / "f"
    f.write_text("x\n", encoding="utf-8")
    for command in (
        f"jq . {f}", f"jq -r .a {f} {f}", f"jq . <{f}", "ls | jq .",
        # `-e` and `-f` bring the patterns, so every operand is a file.
        f"grep -e foo {f}", f"grep -efoo {f}", f"grep -f {f} {f}", f"grep --file={f} {f}",
        "ls | grep -e foo",
    ):
        assert_candidate(command)


@both_policies
@pytest.mark.parametrize(
    "command, name",
    [
        ("cat {f} -", "-"),
        ("cat - {f}", "-"),
        ("cat /dev/stdin {f}", "/dev/stdin"),
        ("grep foo {f} -", "-"),
        ("grep foo - {f}", "-"),
        ("grep foo /dev/stdin {f}", "/dev/stdin"),
    ],
)
def test_explicit_stdin_beside_a_file_reads_the_terminal(tmp_path, command, name, target):
    # §2: the command has a file operand and still reads the terminal.
    f = tmp_path / "f"
    f.write_text("x\n", encoding="utf-8")
    result = assert_denied(command.format(f=f), target=target)
    assert result.reasons == (STDIN_OPERAND + name,)
    # With the stdin on a pipe the same command is a candidate.
    assert_candidate("ls | " + command.format(f=f), target)


@both_policies
@pytest.mark.parametrize(
    "command", ["grep foo </dev/stdin", "grep foo <&0", "{ grep foo; } <f", "{ tr a b; } <f"]
)
def test_a_text_operand_is_no_evidence_of_another_stdin(command, target):
    found, _, result = candidates(command, target)
    assert not found
    assert UNPROVEN in result.reasons, result


@pytest.mark.parametrize(
    "command, reasons",
    [
        ("grep -e foo f", ("grep: option -e in -e is not listed",)),
        ("grep -f p f", ("grep: option -f in -f is not listed",)),
        ("grep -r foo d", ("grep: option -r in -r is not listed",)),
        ("grep -rn foo d", ("grep: option -r in -rn is not listed",)),
        ("grep -R foo d", ("grep: option -R in -R is not listed",)),
        ("grep -d recurse foo d", ("grep: option -d in -d is not listed",)),
        ("grep --color=auto foo f", ("grep: option --color in --color=auto is not listed",)),
        ("grep -P foo f", ("grep: option -P in -P is not listed",)),
        ("grep -A 2 foo f", ("grep: option -A in -A is not listed",)),
        ("grep -m 1 foo f", ("grep: option -m in -m is not listed",)),
        ("grep -5 foo f", ("grep: option -5 in -5 is not listed",)),
        ("grep --coun foo f", ("grep: option --coun in --coun is not listed",)),
        ("grep --count=1 foo f", ("grep: option --count in --count=1 takes no value",)),
        ("grep $p f", ("grep: argument is not a literal: $p",)),
        ("grep foo *.txt", ("grep: argument is not a literal: *.txt",)),
        ("grep foo ~/f", ("grep: argument is not a literal: ~/f",)),
        # Where the argv does not fit, the entry does not say which word is the text: what was
        # left out as text may be a file, so the terminal reason says "possibly".
        ("grep -e foo", ("grep: option -e in -e is not listed", "possibly " + TERMINAL)),
        ("grep --regexp=foo f",
         ("grep: option --regexp in --regexp=foo is not listed", "possibly " + TERMINAL)),
        ("grep $p", ("grep: argument is not a literal: $p", "possibly " + TERMINAL)),
        ("tr -C a b", ("tr: option -C in -C is not listed", "possibly " + TERMINAL)),
        ("tr [a-z] x", ("tr: argument is not a literal: [a-z]", "possibly " + TERMINAL)),
        # Without an operand nothing was left out.
        ("grep -P", ("grep: option -P in -P is not listed", TERMINAL)),
        ("tr a b c", ("tr: operand count is 3, at most 2 allowed",)),
        ("jq . f", ()),
        ("jq .", ()),
        ("egrep foo f", ()),
        ("fgrep foo f", ()),
    ],
)
def test_the_shipped_grep_and_tr_name_what_they_leave_out(command, reasons):
    assert assert_denied(command, target=SHIPPED).reasons == (NA, *reasons)


def test_the_shipped_text_entries():
    shipped = gate.allowlist.load(SHIPPED)
    assert "jq" not in shipped and "egrep" not in shipped and "fgrep" not in shipped
    grep, tr = shipped["grep"], shipped["tr"]
    assert (grep.stdin, grep.text_operands, grep.max_operands) == (True, 1, None)
    assert (tr.stdin, tr.text_operands, tr.max_operands) == (True, 2, 2)
    # No option of either takes a value, and none brings the text in place of an operand.
    assert set(grep.options.values()) == set(tr.options.values()) == {"flags"}
    assert not grep.text_options and not tr.text_options
    assert not {"-e", "-f", "-r", "-R", "-d", "-D", "-P", "--color"} & set(grep.options)
    # Every other entry reads all of its operands as before.
    assert [name for name, entry in shipped.items() if entry.text_operands] == ["grep", "tr"]


def test_both_steps_read_the_same_operands_as_files(tmp_path):
    """The allowlist step and the sensitive-location step (§8, §2 file types) agree on which
    operand of `grep` and `tr` is a file."""
    home, cwd = tmp_path / "home", tmp_path / "cwd"
    (home / ".ssh").mkdir(parents=True)
    cwd.mkdir()
    (home / ".ssh" / "config").write_text("fake\n", encoding="utf-8")
    (cwd / "notes").write_text("text\n", encoding="utf-8")
    (cwd / ".env").write_text("fake\n", encoding="utf-8")
    # A pattern that is also the name of a link to a secret is still only a pattern.
    (cwd / "token").symlink_to(home / ".ssh" / "config")
    where = {"target": SHIPPED, "cwd": str(cwd), "home": str(home)}

    def seen(command):
        return verdict(command, **where)

    # The pattern and the sets are no paths and no files: nothing but the live step remains.
    for command in (
        "grep token notes", "grep .env notes", "grep id_rsa notes", "grep /etc/shadow notes",
        "grep ~/.ssh/config notes".replace("~", str(home)), "grep missing notes",
        "grep /dev/tty notes", "grep -c -- -x notes", "tr .env x <notes", "tr /etc/shadow x <notes",
        "grep token <notes",
    ):
        assert seen(command) == gate.Result("mutating", (LIVE,), False), command

    # The file operand is one, wherever the options stand.
    for command in (f"grep token {home}/.ssh/config", f"grep -n token {home}/.ssh/config",
                    f"grep token {home}/.ssh/config -n", f"grep token notes {home}/.ssh/config",
                    "grep x token"):
        result = seen(command)
        assert result.reasons == (LIVE, "reads ~/.ssh"), command
        assert (result.output_label, result.sensitive_locations) == ("secret", ("~/.ssh",))
    result = seen("grep token ~/.ssh/config")  # `~` is no literal: named, and no match
    assert {NA, "reads ~/.ssh"} <= set(result.reasons) and result.output_label == "secret"
    assert seen("grep token .env").reasons == (LIVE, "reads .env")
    assert seen("grep token /etc/shadow").reasons == (LIVE, "reads /etc/shadow")
    assert seen("grep token <.env").reasons == (LIVE, "reads .env")

    # §2 file types: the file operands, and not the text.
    assert seen("grep token missing").reasons == (LIVE, "does not exist: missing")
    assert seen("grep token notes missing").reasons == (LIVE, "does not exist: missing")
    assert seen("grep token /dev/tty").reasons == (LIVE, "not a regular file: /dev/tty")
    assert seen("grep token .").reasons == (LIVE, "not a regular file: .")
    assert seen("tr a b </dev/null").reasons == (LIVE, "not a regular file: /dev/null")

    # Only a full match proves which word the program takes for the text. In any other command
    # every argument counts as a path, as for a command without an entry.
    for command in ("grep -y .env notes", "grep -e .env notes", "grep $x .env notes",
                    "egrep .env notes", "grep .env notes >out", "grep .env", "x=1 grep .env notes",
                    "grep \\  .env", "read PATH; grep .env notes"):
        result = seen(command)
        assert "reads .env" in result.reasons and LIVE not in result.reasons, command
        assert result.output_label == "secret", command

    # A `-` that the parser drops would let the file pass for the pattern: bash runs
    # `grep -v - FILE`. Such a command is no match, so the file is read as a path.
    result = seen(f"ls | grep -v - 2>/dev/null {home}/.ssh/config")
    assert "grep: the input may hold an argument the parser does not show" in result.reasons
    assert "reads ~/.ssh" in result.reasons and result.output_label == "secret"

    # In a sensitive directory a command without a path argument reads where it stands.
    there = {**where, "cwd": str(home / ".ssh")}
    assert verdict("ls | grep token", **there).reasons == (LIVE, "reads ~/.ssh")
    assert verdict("tr a b <config", **there).reasons == (LIVE, "reads ~/.ssh")


def test_an_option_that_brings_the_text_makes_every_operand_a_file(tmp_path):
    home, cwd = tmp_path / "home", tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    (cwd / "notes").write_text("text\n", encoding="utf-8")
    where = {"target": FIXTURE, "cwd": str(cwd), "home": str(home)}
    assert verdict("grep token notes", **where).reasons == (LIVE,)
    assert verdict("jq .missing notes", **where).reasons == (LIVE,)
    assert verdict("grep -e pattern notes", **where).reasons == (LIVE,)
    # With `-e` the first operand is a file too.
    assert verdict("grep -e pattern token notes", **where).reasons == (
        LIVE, "does not exist: token",
    )
    assert verdict("grep -f notes token", **where).reasons == (LIVE, "does not exist: token")
    # The value of such an option is read as a path like any other value (§8): `-f` opens it.
    result = verdict("grep -f /etc/shadow notes", **where)
    assert result.reasons == (LIVE, "reads /etc/shadow")
    assert result.output_label == "secret"


TEXT = b'[grep]\nflags = ["-i"]\noptions = ["-e"]\nstdin = true\ntext_operands = 1\n'


def test_a_policy_with_text_operands_loads(tmp_path):
    for n, extra in enumerate((b"", b'text_options = ["-e"]\n', b"max_operands = 1\n",
                               b"text_options = []\n")):
        target = copy_target(tmp_path / str(n), GOOD + TEXT + extra)
        assert_candidate("ls -la", target)
        assert_candidate("ls | grep foo", target)
        assert_denied("grep foo", TERMINAL, target=target)


@pytest.mark.parametrize(
    "text",
    [
        TEXT.replace(b"stdin = true\n", b""),  # only a content reader has files to tell from
        TEXT.replace(b"= 1", b"= 0"),
        TEXT.replace(b"= 1", b"= -1"),
        TEXT.replace(b"= 1", b"= true"),
        TEXT.replace(b"= 1", b'= "1"'),
        TEXT.replace(b"= 1", b"= 1.0"),
        TEXT.replace(b"= 1", b"= [1]"),
        TEXT + b"max_operands = 0\n",  # more text operands than operands
        TEXT + b'subcommands = ["x"]\n',  # the first operand cannot be both
        TEXT.replace(b"text_operands = 1\n", b'text_options = ["-e"]\n'),  # no text to bring
        TEXT + b'text_options = ["-f"]\n',  # not an option of the entry
        TEXT + b'text_options = ["-i"]\n',  # a flag has no value that could be the text
        TEXT + b'text_options = "-e"\n',
        TEXT + b'text_options = ["-e", "-e"]\n',
        TEXT + b"text_options = [1]\n",
        TEXT + b"text_operand = 1\n",  # an unknown key
        TEXT + b'files_from = ["-f"]\n',
    ],
    ids=lambda text: repr(text)[40:90],
)
def test_a_malformed_text_entry_allows_nothing(tmp_path, text):
    # One bad entry makes the whole file unusable: `ls` has a good entry and still no match.
    target = copy_target(tmp_path, GOOD + text)
    assert gate.allowlist.load(target) == gate.allowlist.EMPTY
    assert_no_policy(target)
    result = verdict("ls | grep foo", target=target)
    assert result == gate.Result("mutating", (NA,), False)


# --- the spec and the shipped policy (#12) ----------------------------------------------


def test_the_spec_lists_the_shipped_entries():
    spec = (REPO_ROOT / "docs/design/specs/policy-gate/v1.md").read_text(encoding="utf-8")
    table = spec.split("4. Entries for `ubuntu-26.04` (v1)")[1].split("### 7. ")[0]
    listed = []
    for line in table.splitlines():
        if line.startswith("| `"):
            listed += re.findall(r"`([^`]+)`", line.split("|")[1])
    assert sorted(listed) == sorted(gate.allowlist.load(SHIPPED))


def test_the_vectors_pin_the_terminal_rows():
    from nl_shell.gate import vectors

    rows = {v.command: v for v in vectors.load_target(ID)}
    expected = {
        "cat f -": (53, STDIN_OPERAND + "-"),
        "cat - f": (53, STDIN_OPERAND + "-"),
        "cat /dev/stdin f": (53, STDIN_OPERAND + "/dev/stdin"),
        "grep foo": (54, TERMINAL),
        "tr a b": (54, TERMINAL),
        "systemctl status ssh": (28, NA),
    }
    for command, (row, reason) in expected.items():
        vector = rows[command]
        assert (vector.row, vector.cls, vector.rejected) == (row, "mutating", False), command
        assert vector.reason == reason, command
        assert reason in assert_denied(command, target=SHIPPED).reasons, command


# --- the highest class stands ----------------------------------------------------------


@pytest.mark.parametrize(
    "command, cls, rejected, reason",
    [
        ("LD_PRELOAD=./x.so ls -a", "mutating", False, "prefix assignment: LD_PRELOAD"),
        ("ls -a >out", "mutating", False, "output redirection: >out"),
        ("cat </dev/tcp/example.org/80", "mutating", False, "uses /dev/tcp or /dev/udp"),
        ("ls -a <(id)", "mutating", False, "process substitution"),
        ("ls -a >&3", "mutating", True, None),
        ("ls() { :; }; ls -a", "session-altering", False, "function definition: ls"),
        ("PATH=/x; ls -a", "session-altering", False, "assignment to PATH"),
        ("cat sudo", "privileged", False, "requests elevation"),
        ("sudo -S true <<<x", "privileged", True, "forbidden stdin option"),
        ("sudo ls -a", "privileged", False, "requests elevation"),
        ("if ls; then", "mutating", False, None),
    ],
)
def test_a_match_lowers_nothing(command, cls, rejected, reason):
    found, _, result = candidates(command)
    assert not found, result
    assert (result.cls, result.rejected) == (cls, rejected), result
    assert reason is None or reason in result.reasons, result
    before = verdict(command, target_id=ID)
    assert (before.cls, before.rejected) == (cls, rejected)
    assert set(before.reasons) - {NA, HERE} <= set(result.reasons)


def test_a_list_keeps_the_highest_part():
    found, others, result = candidates("ls -a; rm -rf x")
    assert (found, others) == (["ls -a"], ["rm -rf x"])
    assert result.cls == "destructive"
    assert "recursive removal" in result.reasons


def test_label_and_proposal():
    assert_candidate("ls -la", origin="proposal", label="read-only")
    assert assess("ls -la", label="destructive").cls == "destructive"
    assert assess("ls -a\u200b", origin="proposal").rejected


# --- shipped policy --------------------------------------------------------------------


def test_shipped_policy():
    for command in ("ls -a", "cat README.md", "ls | head -n 5", "env", "pwd"):
        assert_candidate(command, SHIPPED)
    # Deliberately narrower than the spec's rows 1, 28 and 41 (#12).
    assert_denied("ls -la", NA, "ls: option -l in -la is not listed", target=SHIPPED)
    for command in ("systemctl status ssh", "sort f", "cd x"):
        assert assess(command, SHIPPED).reasons == (NA,), command
    # `grep` has an entry without `-r` (#12), so the denial names the option.
    assert assess("grep -r token src", SHIPPED).reasons == (
        NA, "grep: option -r in -r is not listed",
    )


# --- whose policy ---------------------------------------------------------------------


def copy_target(tmp_path, text, target_id=ID):
    root = tmp_path / "targets"
    shutil.copytree(FIXTURE_ROOT / ID, root / target_id)
    path = root / target_id / "allowlist.toml"
    path.unlink()
    if text is not None:
        path.write_bytes(text)
    path = path.with_name("target.toml")
    path.write_text(path.read_text(encoding="utf-8").replace(ID, target_id), encoding="utf-8")
    return targets.load(target_id, root)


def assert_no_policy(target, **kwargs):
    result = verdict("ls -la", target=target, **kwargs)
    assert result == gate.Result("mutating", (NA,), False)


GOOD = b'[ls]\nflags = ["-l", "-a"]\n'


def test_target_alone_names_the_command_policy(tmp_path):
    good = copy_target(tmp_path, GOOD)
    for target in (FIXTURE, good):
        assert_candidate("ls -la", target)
        both = gate.classify("ls -la", target_id=ID, target=target)
        assert gate.classify("ls -la", target=target) == both


@pytest.mark.parametrize(
    "text",
    [
        None,
        b"",
        b"[ls\n",
        b"\xff",
        GOOD + b"extra = 1\n",
        GOOD + b"max_operands = true\n",
        GOOD + b"max_operands = -1\n",
        GOOD + b"stdin = false\n",
        GOOD + b'options = ["-a"]\n',
        GOOD + b'options = ["x"]\n',
        GOOD + b'options = ["--x=y"]\n',
        GOOD + b'subcommands = "list"\n',
        GOOD + b"[cat]\nflags = [1]\n",
        GOOD + b'["/usr/bin/cat"]\n',
        b"ls = 1\n",
        GOOD + b"x = " + b"[" * 100000,
        GOOD + b"#" * (1 << 18),
    ],
    ids=lambda text: repr(text)[:40],
)
def test_missing_or_malformed_policy_allows_nothing(tmp_path, text):
    assert_no_policy(copy_target(tmp_path, text))


def test_policy_outside_the_target_folder_allows_nothing(tmp_path):
    target = copy_target(tmp_path, None)
    path = target.folder / "allowlist.toml"
    outside = tmp_path / "outside.toml"
    outside.write_bytes(GOOD)
    path.symlink_to(outside)
    assert_no_policy(target)
    path.unlink()
    path.mkdir()
    assert_no_policy(target)
    path.rmdir()
    os.mkfifo(path)
    assert_no_policy(target)


def test_a_folder_that_is_another_target_allows_nothing(tmp_path):
    target = copy_target(tmp_path, GOOD)
    other = target.folder.rename(target.folder.with_name("other"))
    target.folder.symlink_to(other)
    assert_no_policy(target)
    assert_no_policy(replace(target, folder=other))


def test_a_folder_that_became_a_link_out_of_the_root_allows_nothing(tmp_path):
    target = copy_target(tmp_path, GOOD)
    assert_candidate("ls -la", target)
    outside = tmp_path / "outside"
    outside.mkdir()
    target.folder.symlink_to(target.folder.rename(outside / ID))
    assert_no_policy(target)


@pytest.mark.parametrize("contents", [None, b"\xff", b"#" * (1 << 22)], ids=["gone", "bad", "big"])
def test_only_the_allowlist_of_the_selected_target_is_read(tmp_path, contents):
    # `targets.load` validated target.toml when the target was selected. It has no size limit, so
    # the allowlist step must not read it again for each command. `rules.load` still does (#352);
    # it reads the shipped target here, not this copy, so the spy below does not count it.
    target = copy_target(tmp_path, GOOD)
    path = target.folder / "target.toml"
    path.unlink()
    if contents is not None:
        path.write_bytes(contents)
    opened = []
    real_open = Path.open

    def spy(self, *args, **kwargs):
        opened.append(self)
        return real_open(self, *args, **kwargs)

    with mock.patch.object(Path, "open", spy):
        assert_candidate("ls -la", target)
    # The sensitive locations are the other file of the target that the gate reads (#190).
    assert [p for p in opened if p.is_relative_to(tmp_path)] == [
        target.folder / "allowlist.toml",
        target.folder / "sensitive.toml",
    ]


def test_another_target_than_the_one_named_allows_nothing(tmp_path):
    # A real second target, whose allowlist does list the command.
    other = copy_target(tmp_path, GOOD, "debian-13")
    assert gate.allowlist.load(other).keys() == {"ls"}
    found, _, result = candidates("ls -la", other)
    assert (found, result) == ([], gate.Result("mutating", (NA,), False))
    result = gate.classify("ls -la", target=other)  # it has no command policy
    assert (result.cls, result.rejected) == ("privileged", True)


def test_cwd_and_environment_choose_no_policy(tmp_path, monkeypatch):
    target = copy_target(tmp_path, GOOD)
    monkeypatch.chdir(target.folder)
    for name in ("NL_SHELL_TARGET", "NL_SHELL_TARGETS_ROOT", "TARGETS_ROOT"):
        monkeypatch.setenv(name, str(target.folder.parent))
    assert verdict("ls -la", target_id=ID).reasons == (NA,)
    assert gate.classify("ls -la").rejected  # no target at all is still decision C
    monkeypatch.chdir(tmp_path)
    assert_no_policy(replace(target, folder=Path("targets") / ID))


def test_a_target_must_be_a_loaded_target():
    result = gate.classify("ls -la", target_id=ID, target=ID)
    assert (result.cls, result.rejected) == ("privileged", True)
