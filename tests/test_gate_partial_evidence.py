"""Decision B′ (spec ``policy-gate/v1`` §4.1): facts added to the unreadable-code floor."""

import random
import re
import shutil
import subprocess
import sys

import bashwalker
import pytest

from nl_shell import gate, targets
from nl_shell.gate import parse

OPAQUE = "runs code the gate cannot read"
NA = "not allowlisted"
STDIN = "forbidden stdin option"
ARGV = "unreadable elevated argv"
ELEVATES = "requests elevation"
SHELL = "opens a shell"
FLOOR = ("destructive", False, (NA, OPAQUE))
LAUNCHER = "/usr/bin/env -i LC_MESSAGES=C /usr/bin/bash --noprofile --norc -c"

both_origins = pytest.mark.parametrize("origin", ["typed", "proposal"])


def classify(command, origin="typed"):
    return gate.classify(command, target_id="ubuntu-26.04", origin=origin)


def verdict(command, origin):
    result = classify(command, origin)
    return result.cls, result.rejected, result.reasons


def bash_calls(scripts, name, cwd):
    """For each script, the arguments of each call of ``name``. One real bash runs them all,
    with ``name`` as a function that writes them down and with no program to find."""
    driver = f"""
        exec 9>calls
        {name}() {{ printf '%s\\0' "$@" $'\\n' >&9; }}
        x='$x' y=v
        for script; do (eval "$script"); printf '\\n\\n\\0' >&9; done
    """
    subprocess.run(
        ["/usr/bin/bash", "--noprofile", "--norc", "-c", driver, "_", *scripts],
        cwd=cwd,
        env={"PATH": "", "LC_ALL": "C.UTF-8"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=60,
    )
    found, calls, arguments = [], [], []
    for token in (cwd / "calls").read_text(encoding="utf-8").split("\0")[:-1]:
        if token == "\n\n":
            found, calls = [*found, calls], []
        elif token == "\n":
            calls, arguments = [*calls, arguments], []
        else:
            arguments.append(token)
    assert len(found) == len(scripts)
    return found


# --- Rule 1: complete text -----------------------------------------------------------


@both_origins
@pytest.mark.parametrize("shell", ["bash", "rbash", "/usr/bin/bash"])
@pytest.mark.parametrize(
    ("text", "reason", "rejected"),
    [
        ("sudo -S $x", STDIN, {"typed", "proposal"}),
        ('sudo /usr/bin/true "$x"', ARGV, {"proposal"}),
        ("/opt/sudo -S $x", STDIN, {"typed", "proposal"}),
    ],
)
def test_complete_text_adds_the_direct_verdict(origin, shell, text, reason, rejected):
    direct = classify(text, origin)
    result = classify(f"{shell} -c '{text}'", origin)
    assert (result.cls, result.rejected) == ("privileged", origin in rejected)
    assert (direct.cls, direct.rejected) == (result.cls, result.rejected)
    assert {NA, OPAQUE, *direct.reasons} == set(result.reasons)
    assert (reason in result.reasons) == (origin in rejected)


@both_origins
def test_wholly_literal_controls(origin):
    for command in ("sudo -S true", f"{LAUNCHER} 'sudo -S true'"):
        control = classify(command, origin)
        assert (control.cls, control.rejected) == ("privileged", True)
        assert STDIN in control.reasons
    # Without the expansion the elevated argv is readable, so that reason came from it.
    for command in ("sudo /usr/bin/true x", f"{LAUNCHER} 'sudo /usr/bin/true x'"):
        control = classify(command, origin)
        assert (control.cls, control.rejected) == ("privileged", False)
        assert ARGV not in control.reasons


@both_origins
@pytest.mark.parametrize(
    "scalar", ["$x", '"$x"', "${x}", '"${x}"', "$1", '"${10}"', '"$?"', "$x "]
)
def test_scalar_spellings(origin, scalar):
    result = classify(f"bash -c 'sudo -S {scalar}'", origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert {STDIN, OPAQUE} <= set(result.reasons)


@both_origins
@pytest.mark.parametrize(
    "command",
    [
        "x=1; bash -c 'sudo -S $x'",
        "x=1 bash -c 'sudo -S $x'",
        "( bash -c 'sudo -S $x' )",
        "if true; then bash -c 'sudo -S $x'; fi",
        "f() { :; }; bash -c 'sudo -S $x'",
        "true && bash -c 'sudo -S $x' >/dev/null",
        "bash -c 'sudo -S $x' <<<\"$y\"",
        "bash -c 'sudo -S $x' 2>&-",
        # An escaped blank in another command hides nothing in this one.
        "if test -d My\\ Dir; then bash -c 'sudo -S $x'; fi",
        "x=1; echo a\\ b; bash -c 'sudo -S $x'",
        "x=1; printf '\\ '; bash -c 'sudo -S $x'",
        "x=1; echo a \\  b; bash -c 'sudo -S $x'",
        "x=1; cp My\\ bash b; bash -c 'sudo -S $x'",
        "x=1; bash -c 'sudo -S $x' >/dev/null; echo \\  b",
        "y=a\\ b bash -c 'sudo -S $x'",
        # Nor does one that reads like a gap in this command.
        "x=1; printf '[%s]' bash\\ -c; bash -c 'sudo -S $x'",
        "x=1; bash\\ -c 'sudo -S $x'; bash -c 'sudo -S $x'",
        "x=1; bash -c \\  'sudo -S $x'; bash -c 'sudo -S $x'",
        "x=1; echo >&- \\ ; bash -c 'sudo -S $x' >&-",
        "x=1; echo $$\\  b; ( bash -c <<<$y 'sudo -S $x' )",
        "x=1; echo \v bash -c; bash -c 'sudo -S $x'",
        # Where the blank is a command name, bash runs " " and the words after it are data.
        "x=1; \\  y=2 true; bash -c 'sudo -S $x'",
        "x=1; \\  [[ a == b ]]; bash -c 'sudo -S $x'",
        "x=1; y=1 \\ ; bash -c 'sudo -S $x'",
        # The walk drops a bare Unicode space too.
        "x=1; echo \u2003 a\u3000b; bash -c 'sudo -S $x'",
        # A close or a blank that the grammar reads as part of something else.
        "x=1; bash -c 'sudo -S $x'; y=a>&-b",
        "x=1; echo ${y\\ }; bash -c 'sudo -S $x'",
        # The grammar reads no other text in place of these blanks.
        "bash -c 'sudo -S $x'; [ a ] \\ ;",
        "x=1; bash -c 'sudo -S $x'; [ a ] \\ ;",
        "x=1; bash -c 'sudo -S $x'; : ${y[1]\\ }",
        # A lone `-` that the walk drops from another command.
        "x=1; bash -c 'sudo -S $x'; bash -c - 2>/dev/null 'sudo -S $x'",
        "x=1; bash -c - 2>/dev/null 'sudo -S $x'; bash -c 'sudo -S $x'",
        # The same text as data.
        "x=1; bash -c 'sudo -S $x' # ; bash -c 'sudo -S $x'",
        "x=1; echo \"; bash -c 'sudo -S $x'\"; bash -c 'sudo -S $x'",
        # Text that looks like what the second walk puts into the command.
        "x=1; bash -c M13_'sudo -S $x'; bash -c 'sudo -S $x'",
        # A command that is only the beginning of this one.
        "x=1; bash; bash >f -c 2>&1; bash -c 'sudo -S $x'",
        # Other places where a command begins and ends.
        "x=1\nbash -c 'sudo -S $x'\ny=2",
        "x=1; bash -c 'sudo -S $x'& y=2",
        "x=1; { bash -c 'sudo -S $x' | cat; }",
        "while ! bash -c 'sudo -S $x'; do true; done",
        "if true; then true; else bash  -c\t'sudo -S $x'; fi",
        "echo \"$(bash -c 'sudo -S $x')\"",
        "cat <(bash -c 'sudo -S $x')",
        "x=1; echo \\\\; bash -c 'sudo -S $x'",
        # Its own redirects, wherever they stand.
        "bash -c 'sudo -S $x' 2>&1",
        "x=1; bash -c 'sudo -S $x' 2>&1",
        "x=1; 2>&1 bash >f -c</dev/null 'sudo -S $x' &> \"$y\"",
        "x=1; bash -c 'sudo -S $x' {a}>f",
        "\u00e9() { :; }; x=1; bash -c 2>&1 'sudo -S $x'",
        # Text in several bytes for each character, before and in its redirects.
        ": >'caf\u00e9'; x=1; bash -c 'sudo -S $x' >/dev/null",
        ": >\u65e5\u672c\u8a9e; x=1; 2>\u65e5\u672c bash >\u00e9 -c <\u00e9 'sudo -S $x' >f",
        ": <<<'\u00e9'; x=1; bash -c 'sudo -S $x' 2>&1 >'\u00e9 \u00e9' 2>f; : \u00e9 >\u00e9",
        ": >'\udc80'; x=1; bash -c 'sudo -S $x' >/dev/null",  # no valid UTF-8
        # An assignment without a value, and values that are one word.
        "x= bash -c 'sudo -S $x'",
        "x=\"$(id)\" bash -c 'sudo -S $x'",
        "x=`id` bash -c 'sudo -S $x'",
        "x=1; x=$HOME bash -c 'sudo -S $x'",
        # The same text in a value of a command that stands before it.
        "x=1; y=\"; bash -c 'sudo -S $x' ;\" bash -c 'true $x'; bash -c 'sudo -S $x'",
        # A separator after an escaped `>`, and a reserved word right before a redirect.
        "x=1; : >a\\>& bash -c 'sudo -S $x'",
        "x=1; {<f bash -c 'sudo -S $x'; }",
        # A redirect on its own line, which the walk gives to the command before it.
        "x=1; true | bash -c 'sudo -S $x'\n>f",
        # A redirect of the command that the walk gives to none.
        "x=1; ! \\  # y\nbash -c 'sudo -S $x' >f",
    ],
)
def test_the_invocation_may_stand_anywhere(origin, command):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert {STDIN, OPAQUE} <= set(result.reasons)


@both_origins
@pytest.mark.parametrize("before", ["", "x=1; ", "x=1; : >'caf\u00e9'; "])
@pytest.mark.parametrize(
    "redirect",
    [
        "0<f", "2>f", "10>f", "{a}>f", "&>f", ">| f", "0<&0", "2>& 1", "2>&1-", "2>&$y", "{a}>&1",
        "<<<y", "0<<<y", "{a}<<<y", '<<<"$y z"', ">a\\ b", ">$'a b'", '>"$y"b',
    ],
)
def test_its_own_redirects(origin, before, redirect):
    commands = [
        f"{before}bash -c 'sudo -S $x' {redirect}",
        f"{before}bash {redirect} -c {redirect} 'sudo -S $x' {redirect} 2>&1; : {redirect}",
    ]
    for command in commands:
        assert STDIN in classify(command, origin).reasons


@both_origins
@pytest.mark.parametrize("close", [">&-", "0<&-", "2>&-", "{a}>&-", ">& -"])
def test_its_own_close(origin, close):
    # The walk trusts a close only at the end of a command.
    result = classify(f"x=1; bash -c 'sudo -S $x' {close}; true", origin)
    assert STDIN in result.reasons


@both_origins
@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize(
    "delimiter", ["ab", "a>&-b", "2<&-", "a\vb", "a\fb", ">&-\v", "a b\v", "A0_\v", "-"]
)
@pytest.mark.parametrize(
    "command",
    [
        ": <<{0}\n{1}\nbash -c 'sudo -S $x'",
        "x=1; bash -c 'sudo -S $x'\n: <<{0}\n{1}",
        # With an escaped blank in the body too.
        ": <<{0} a\\ b\ny\\ z\n{1}\nbash -c 'sudo -S $x'",
        "x=1; bash -c 'sudo -S $x'\n: <<{0} a\\ b\ny\\ z\n{1}",
        ": <<{0}\n{1}\nx=1; bash -c 'sudo -S $x'\n: <<'<&-\v'\ny {1}\n<&-\v",
    ],
)
def test_a_here_doc_does_not_hide_the_command(origin, command, delimiter, quote):
    result = classify(command.format(quote + delimiter + quote, delimiter), origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert {STDIN, OPAQUE} <= set(result.reasons)


@both_origins
@pytest.mark.parametrize("delimiter", ["ab", "a>&-b", "a\vb"])
@pytest.mark.parametrize(
    "command",
    [
        ": <<'{0}'\nbash -c 'sudo -S $x'\n{0}\nbash -c \\  'sudo -S $x'",
        "x=1; bash -c \\  'sudo -S $x'\n: <<'{0}'\nbash -c 'sudo -S $x'\n{0}",
        # Only the whole delimiter ends the body.
        "x=1; bash -c \\  'sudo -S $x'\n: <<'{0}'\ny{0}\nbash -c 'sudo -S $x'\n{0}",
    ],
)
def test_a_here_doc_body_does_not_vouch(origin, command, delimiter):
    result = classify(command.format(delimiter), origin)
    assert result.cls == "destructive"
    assert OPAQUE in result.reasons and STDIN not in result.reasons


@both_origins
@pytest.mark.parametrize(
    "command",
    [
        "x=1; {0}\n: <<'{0}'\ny\n{0}",
        ": <<'{0}'\ny\n{0}\nx=1; {0}",
        "x=1\n{0}\n: <<'{0}'\ny\n{0}\n: <<'; {0}'\ny\n; {0}",
    ],
)
def test_a_here_doc_that_ends_in_the_same_text_does_not_hide_the_command(origin, command):
    result = classify(command.format('bash -c "sudo -S $x"'), origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert {STDIN, OPAQUE} <= set(result.reasons)


@both_origins
@pytest.mark.parametrize(
    "command",
    [
        "case a in a) bash -c 'sudo -S $x';; esac",
        "f() { bash -c 'sudo -S $x'; }",
        "x=1; y+=2 bash -c 'sudo -S $x'",
        "x=1; y=(1 2) bash -c 'sudo -S $x'",
        "x=1; >&-bash -c 'sudo -S $x'",
        "x=1; >$(true) bash -c 'sudo -S $x'",
        "x=1; >$((1)) bash -c 'sudo -S $x'",
        "x=1; >`echo a b` bash -c 'sudo -S $x'",
        "y=$(id) bash -c 'sudo -S $x'",
        "x=1; y=$(id) bash -c 'sudo -S $x'",
        "y=$((1)) bash -c 'sudo -S $x'",
        "y=<(id) bash -c 'sudo -S $x'",
        "y=`echo a b` bash -c 'sudo -S $x'",
    ],
)
def test_places_the_gate_does_not_prove_keep_the_floor(origin, command):
    # The documented limits (spec §4.1). At the start of a line the command counts.
    result = classify(command, origin)
    assert result.cls == "destructive"
    assert OPAQUE in result.reasons and STDIN not in result.reasons
    result = classify(command.replace("bash", "true\nbash"), origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert STDIN in result.reasons


@both_origins
def test_backticks_keep_the_floor(origin):
    assert verdict("x=1; echo `bash -c 'sudo -S $x'`", origin) == FLOOR


@pytest.mark.parametrize("other", ["alias ll=ls", "cat <<\\EOF\ny\nEOF"])
def test_other_text_the_walk_does_not_trust_keeps_the_floor(other):
    # The documented limit (spec §4.1). A proposal with such text is rejected as a whole.
    command = f"bash -c 'sudo -S $x'; {other}"
    typed, proposal = classify(command), classify(command, "proposal")
    assert (typed.cls, typed.rejected) == ("destructive", False)
    assert proposal.rejected
    for result in (typed, proposal):
        assert OPAQUE in result.reasons and STDIN not in result.reasons


@both_origins
@pytest.mark.parametrize(
    "text",
    [
        "sudo -S true",  # no expansion: not a reviewed form
        "$x -S",
        "su$x -S",
        "sudo $x -S",  # a hole before the option
        "sudo -S$x",  # the option is not completed
        'sudo -S "$@"',
        "sudo -S ${x[@]}",
        "sudo -S ${x:-y}",
        "sudo -S $(id)",
        "sudo -S y$x",
        "sudo -S $x $y",
        "sudo -S $x (",
        "sudo -S ( $x",
        "sudo -S \\  $x",  # the walk hides the argument " "
        "A=1 sudo -S $x",
        ">/dev/null sudo -S $x",
        "sudo -S <f $x",
        ": ; sudo -S $x",
        "sudo -S $x ;",
        "sudo -S $x &",
        "true | sudo -S $x",
        "! sudo -S $x",
        "( sudo -S $x )",
        "true # sudo -S $x",
        "sudo -- -S $x",
        "sudo rm -- -f $x",
        "sudo -u root -- -S $x",
        "systemd-run --description -- -- -S $x",  # the first `--` is a value
        "sudo unknown -u -- -S $x",  # no row says what its `--` is
        "xargs sudo -- -S $x",
        "xargs -I% sudo -- -S $x",
        "xargs -I% sudo rm -- -f $x",
        "xargs -I-S sudo -- -S $x",  # xargs replaces `-S`, not the `--`
        "xargs -I -S -- sudo -- -S $x",
        "find . -exec sudo -- -S {} $x",
        "sudo bash -- -x $x",
        "env -C sudo -i -- -x $x",  # `sudo` is a value here, and `-i` belongs to env
        "bash -c sudo $x",
        "sh -c sudo $x",
        "python3 -c sudo $x",
        "su $x",
        "env bash -c sudo $x",
        "unknown bash -c sudo $x",
        "env -S sudo true $x",  # a split string is code the gate does not read here
        'env -S "bash -c" sudo $x',
        "enable -f sudo $x",
    ],
)
def test_other_literal_text_stays_opaque(origin, text):
    assert verdict(f"bash -c '{text}'", origin) == FLOOR


@both_origins
@pytest.mark.parametrize(
    ("text", "reason", "rejected"),
    [
        ("find . -exec sudo -S chown {} $x", STDIN, {"typed", "proposal"}),
        ("sudo -S mv {} $x", STDIN, {"typed", "proposal"}),
        ("sudo chown {} $x", ELEVATES, {"proposal"}),
        ("xargs -I{} sudo -S $x", STDIN, {"typed", "proposal"}),
        ("xargs -I{} sudo rm -r {}/{a}.b $x", "recursive removal", {"proposal"}),
        ("sudo -S mv {a}{{b}} $x", STDIN, {"typed", "proposal"}),
    ],
)
def test_braces_bash_does_not_expand(origin, text, reason, rejected):
    direct = classify(text, origin)
    result = classify(f"bash -c '{text}'", origin)
    assert (result.cls, result.rejected) == ("privileged", origin in rejected)
    assert (direct.cls, direct.rejected) == (result.cls, result.rejected)
    assert reason in direct.reasons
    assert set(result.reasons) == {NA, OPAQUE, *direct.reasons}


@both_origins
@pytest.mark.parametrize(
    "text",
    [
        "sudo -S mv {a,b} $x",
        "sudo -S mv {1..3} $x",
        "sudo -S mv {}{a,b} $x",
        "sudo {-S,a} $x",
        "xargs -I{a,b} sudo -S $x",
        # A `,` or `..` that bash would not expand is not looked at more closely.
        "sudo -S mv {}a,b $x",
        # The command word must be literal.
        "{} $x",
        "x{} sudo -S $x",
        "sudo -S mv {}* $x",
    ],
)
def test_other_braces_keep_the_floor(origin, text):
    assert verdict(f"bash -c '{text}'", origin) == FLOOR


def test_accepted_braces_are_one_argument_in_real_bash(tmp_path):
    pieces, words = random.Random(301), []
    parts = ["{", "}", "{}", "{", "}", "a", ",", "..", "1", "3", "-I", '"b"', '","', "\\,"]
    for _ in range(400):
        word = "".join(pieces.choices(parts, k=pieces.randint(2, 6)))
        if STDIN in classify(f"bash -c 'sudo -S mv {word} $x'").reasons:
            words.append(word)
    assert sum("{" in word or "}" in word for word in words) > 50
    calls = bash_calls([f"mv {word}" for word in words], "mv", tmp_path)
    for word, found in zip(words, calls):
        assert found == [[word.replace('"', "").replace("\\,", ",")]], word


@both_origins
def test_braces_and_the_marker(origin):
    for text in ("xargs -I{} sudo -S -- -x $x", "sudo -S mv {} -- -f $x"):
        result = classify(f"bash -c '{text}'", origin)
        assert (result.cls, result.rejected, result.reasons[-1]) == ("privileged", True, STDIN)
    for text in ("sudo mv {} -- -f $x", "sudo {} -- -S $x"):
        assert verdict(f"bash -c '{text}'", origin) == FLOOR


@both_origins
@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("sudo -S -- -x $x", STDIN),
        ("sudo -S /usr/bin/rm -- -f $x", STDIN),
        ("sudo -S -- rm -- -f $x", STDIN),
        ("nice sudo -S -- -x $x", STDIN),
        ("sudo -i -- -S $x", SHELL),
    ],
)
def test_option_before_the_marker_keeps_its_effect(origin, text, reason):
    rejected = reason == STDIN or origin == "proposal"
    direct = classify(text, origin)
    assert (direct.cls, direct.rejected) == ("privileged", rejected)
    assert reason in direct.reasons
    # Only that option counts, not the elevation or anything after the marker.
    assert verdict(f"bash -c '{text}'", origin) == ("privileged", rejected, (NA, OPAQUE, reason))


@both_origins
@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("systemd-run --description -- -S $x", SHELL),
        ("sudo systemd-run --description -- -S $x", SHELL),
        # These rows leave `-u` open before a word that starts with `-`.
        ("sudo -u -- -S $x", "indeterminate elevation option"),
        ("sudoedit -u -- -S $x", "indeterminate elevation option"),
        ("doas -u -- -s $x", "indeterminate elevation option"),
        ("sudo find . -name -- -delete $x", "destructive find action"),
        ("sudo find . -fprintf f -- -delete $x", "destructive find action"),
        ("pppd active-filter -- -x $x", ELEVATES),
    ],
)
def test_a_dash_value_is_not_the_marker(origin, text, reason):
    direct = classify(text, origin)
    result = classify(f"bash -c '{text}'", origin)
    assert (result.cls, result.rejected) == ("privileged", direct.rejected)
    assert reason in direct.reasons
    assert set(result.reasons) == {NA, OPAQUE, *direct.reasons}


@both_origins
@pytest.mark.parametrize(
    "option", ["-I-", "-I -", "-I --", "-I-- --", "-i-", "--replace=-", "-I- -n1"]
)
@pytest.mark.parametrize(
    "text",
    [
        "xargs {} sudo -u -- -S $x",
        "xargs {} sudo -- -S $x",
        "xargs {} sudo -S -- -x $x",
        "nice xargs {} sudo -- -S $x",
        "xargs -I% xargs {} sudo -- -S $x",
        "xargs {} xargs -I% sudo -- -S $x",
    ],
)
def test_a_dash_that_xargs_replaces_is_not_the_marker(origin, option, text):
    text = text.format(option)
    direct = classify(text, origin)
    result = classify(f"bash -c '{text}'", origin)
    assert (direct.cls, direct.rejected) == (result.cls, result.rejected) == ("privileged", True)
    assert "indeterminate elevation option" in direct.reasons
    assert set(result.reasons) == {NA, OPAQUE, *direct.reasons}


@both_origins
def test_a_marker_after_a_dash_value(origin):
    assert verdict("bash -c 'systemd-run --description -- -S -- -x $x'", origin) == (
        "privileged",
        origin == "proposal",
        (NA, OPAQUE, SHELL),
    )
    # A command that takes code: its words add nothing, but `sudo` before it does.
    assert ELEVATES in classify("bash -c 'sudo python3 -W -- -c $x'", origin).reasons


@both_origins
def test_an_empty_replacement_string_replaces_nothing(origin):
    assert verdict("bash -c \"xargs -I '' sudo -- -S \\$x\"", origin) == FLOOR


@both_origins
def test_other_facts_before_the_marker(origin):
    assert verdict("bash -c 'rm -r -- -f $x'", origin) == (
        "destructive",
        False,
        (NA, OPAQUE, "recursive removal"),
    )
    assert verdict("bash -c 'env SUDO_PROMPT=y true -- -x $x'", origin) == (
        "destructive",
        True,
        (NA, OPAQUE, "assignment to SUDO_PROMPT is rejected"),
    )


@both_origins
def test_split_string_exception_is_an_under_raise(origin):
    # The direct command is `privileged`; its text form keeps the floor (spec §4.1).
    direct = classify("env -S sudo true $x", origin)
    assert (direct.cls, direct.rejected) == ("privileged", origin == "proposal")
    assert verdict("bash -c 'nice env -S sudo true $x'", origin) == FLOOR


@both_origins
@pytest.mark.parametrize("builtin", ["export", "declare -x"])
def test_declaration_operand_exception_is_an_under_raise(origin, builtin):
    # The direct command is rejected; its text form keeps the floor (spec §4.1).
    direct = classify(f"{builtin} SUDO_PROMPT=a $x", origin)
    assert direct.rejected
    assert "assignment to SUDO_PROMPT is rejected" in direct.reasons
    assert verdict(f"bash -c '{builtin} SUDO_PROMPT=a $x'", origin) == FLOOR


@both_origins
def test_elevation_before_nested_code_still_counts(origin):
    result = classify("bash -c 'sudo bash $x'", origin)
    assert (result.cls, result.rejected) == ("privileged", origin == "proposal")
    assert {ELEVATES, OPAQUE} <= set(result.reasons)


@both_origins
@pytest.mark.parametrize("inner", ["bash", "sh", "rbash"])
def test_nested_bash_stays_opaque(origin, inner):
    assert verdict(f"bash -c \"{inner} -c 'sudo -S \\$x'\"", origin) == FLOOR
    assert verdict(f"{LAUNCHER} \"{inner} -c 'sudo -S \\$x'\"", origin)[:2] == FLOOR[:2]


@both_origins
@pytest.mark.parametrize("shell", ["sh", "dash", "zsh"])
def test_other_rows_stay_opaque(origin, shell):
    for operand in ("'sudo -S $x'", '"sudo -i $x"'):
        assert verdict(f"{shell} -c {operand}", origin) == FLOOR


# --- Rule 2: expanding operand -------------------------------------------------------


@both_origins
@pytest.mark.parametrize("shell", ["bash", "rbash"])
@pytest.mark.parametrize(
    "text",
    [
        "sudo -i $x",
        "sudo  --login ${x}",
        " sudo -u root -i $1",
        "sudo --preserve-env=A -i $x",
        "sudo -h true -i $x",
        "systemd-run --description -- -S $x",
    ],
)
def test_completed_option_adds_its_effect(origin, shell, text):
    control = classify("sudo -i", origin)
    result = classify(f'{shell} -c "{text}"', origin)
    assert (result.cls, result.rejected) == ("privileged", origin == "proposal")
    assert (control.cls, control.rejected) == (result.cls, result.rejected)
    assert SHELL in control.reasons
    # The option's effect alone: nothing claims to know the argv.
    assert result.reasons == (NA, OPAQUE, SHELL)


@both_origins
@pytest.mark.parametrize(
    "text",
    [
        "sudo -S $x",
        "sudo -n -S $x",
        "sudo -h -S $x",
        # sudo.ws and sudo-rs both take the word after `-h` as its value, so it is not the
        # command. sudo-rs then refuses the option.
        "sudo.ws -l -h localhost -S $x",
        "sudo -l -h localhost -S $x",
        "sudo -h true -S $x",
        "sudo -nh true -S $x",
        "sudoedit -h f -S $x",
    ],
)
def test_completed_forbidden_option_rejects(origin, text):
    for control in (text, f"bash -c '{text}'"):
        assert classify(control, origin).rejected
        assert STDIN in classify(control, origin).reasons
    assert verdict(f'bash -c "{text}"', origin) == ("privileged", True, (NA, OPAQUE, STDIN))


@both_origins
@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("sudo -S -u $x", STDIN),
        ("sudo -S -p $x", STDIN),
        ("sudo -S --user $x", STDIN),
        ("sudo -S -u -i $x", STDIN),
        ("sudo -S -z $x", STDIN),
        ("sudo -S --login=y $x", STDIN),
        # The row leaves open whether `true` is the value or the command.
        ("sudo -S --preserve-env true -i $x", STDIN),
        ("sudo -i -u $x", SHELL),
        ("sudo -iu $x", SHELL),
    ],
)
def test_open_option_keeps_the_completed_ones_before_it(origin, text, reason):
    rejected = reason == STDIN or origin == "proposal"
    # Only the completed option counts, not the open one or anything after it.
    assert verdict(f'bash -c "{text}"', origin) == (
        "privileged",
        rejected,
        (NA, OPAQUE, reason),
    )


@both_origins
@pytest.mark.parametrize(
    "operand",
    [
        '"sud${x}o -i"',
        '"sudo -i $x ("',
        '"sudo -S mv {} $x"',  # its words are plainer than those of complete text
        "\"sudo '-i $x'\"",
        '"sudo\\\\ -i $x"',
        '"sudo -i$x"',
        '"sudo -u -i $x"',
        '"sudo -p $x"',
        '"sudo --login=y $x"',
        '"env -S sudo -i $x"',
        '"sudo $x"',
        '"sudo $x -i"',
        '"sudo -i $x "',
        '"sudo -i $x$y"',
        '"sudo -i $(id)"',
        '"sudo -i ${x:-y}"',
        '"sudo -i $@"',
        '"sudo -- -i $x"',
        '"sudo true -i $x"',
        '"sudo --preserve-env true -i $x"',
        '"sudo -h true true -S $x"',
        '"sudo -hS $x"',
        '"A=1 sudo -i $x"',
        '">f sudo -i $x"',
        '": ; sudo -i $x"',
        '"true | sudo -i $x"',
        '"# sudo -i $x"',
        '"bash -i $x"',
        '"bash -c sudo -i $x"',
        '"unknown sudo -i $x"',
        "\"sudo -i \"$x",
        "'sudo -i '\"$x\"",
        "$'sudo -i '$x",
    ],
)
def test_other_expanding_text_stays_opaque(origin, operand):
    assert verdict(f"bash -c {operand}", origin) == FLOOR


# --- Both rules ----------------------------------------------------------------------


@both_origins
@pytest.mark.parametrize(
    "command",
    [
        "bash -x -c 'sudo -S $x'",
        "bash -xc 'sudo -S $x'",
        "bash -c 'sudo -S $x' name",
        "bash -c \\  'sudo -S $x'",  # bash runs " "; the walk hides that argument
        "x=1; bash -c \\  'sudo -S $x'",
        "nice bash -c 'sudo -S $x'",
        "bash -c 'sudo /usr/bin/true \"$x\"' <<< y",
        "echo y | bash -c 'sudo /usr/bin/true \"$x\"'",
    ],
)
def test_unpinned_forms_keep_the_floor(origin, command):
    result = classify(command, origin)
    assert result.cls in {"destructive", "privileged"}
    assert OPAQUE in result.reasons
    assert "could not class" not in result.reasons


@both_origins
@pytest.mark.parametrize(
    "command",
    [
        "bash -c \\  'sudo -S $x'",
        "x=1; bash -c \\  'sudo -S $x'",
        "x=1; bash \\  -c 'sudo -S $x'",
        "x=1; bash -c \\\t 'sudo -S $x'",
        "x=1; \\  bash -c 'sudo -S $x'",
        "x=1; \\  ! bash -c 'sudo -S $x'",
        "if true; then \\  bash -c 'sudo -S $x'; fi",
        "x=1; bash -c 'sudo -S $x' \\ ;",
        # The same text elsewhere does not vouch for the command.
        "x=1; bash -c \\  'sudo -S $x'; echo \"bash -c 'sudo -S $x'\"",
        "x=1; bash -c \\  'sudo -S $x' # bash -c 'sudo -S $x'",
        # Here `bash -c` is one word, the name of another program.
        "x=1; bash -c true; bash\\ -c 'sudo -S $x'",
        # The walk drops a word after a close.
        "x=1; bash -c 'sudo -S $x' <&- \\ ;",
        "x=1; bash -c 'sudo -S $x' <&-\\ ;",
        # It drops a lone `-` before a numbered redirect.
        "bash -c - 2>/dev/null 'sudo -S $x'",
        "x=1; bash -c - 2>/dev/null 'sudo -S $x'",
        "bash -c - 2>&1 'sudo -S $x'",
        "x=1; bash -c - 1>/dev/null 'sudo -S $x'",
        "bash -c 'sudo -S $x' - 2>&1",
        "x=1; bash -c 'sudo -S $x' - 2>&1",
        "bash - 2>&1 -c 'sudo -S $x'",
        "x=1; - 2>&1 bash -c 'sudo -S $x'",
        "bash -c - 2>/dev/null \"sudo -S $x\"",
        # The same text as data does not vouch for it either.
        "x=1; bash -c - 2>&1 'sudo -S $x' # ; bash -c 'sudo -S $x'",
        "x=1; bash -c - 2>&1 'sudo -S $x'; echo \"; bash -c 'sudo -S $x'\"",
        # Bash runs " y=2", which is no assignment, and passes it the words after it.
        "x=1; \\ y=2 bash -c 'sudo -S $x'; bash -c \\  'sudo -S $x'",
        "x=1; \\ y+=2 bash -c 'sudo -S $x'; bash -c \\  'sudo -S $x'",
    ],
)
def test_hidden_argument_adds_nothing(origin, command):
    assert verdict(command, origin) == FLOOR


@both_origins
@pytest.mark.parametrize(
    "command",
    [
        "x=1; bash -c - 2>&1 'sudo -S $x'\n: <<'E'\nbash -c 'sudo -S $x'\nE",
        "x=1; bash -c - 2>&1 \"sudo -S $x\"\n: <<'bash -c \"sudo -S $x\"'\nbash -c \"sudo -S $x\"",
    ],
)
def test_text_in_a_here_document_vouches_for_nothing(origin, command):
    here = "here-input to non-allowlisted command"  # for the `:` that gets it (§2)
    assert verdict(command, origin) == (*FLOOR[:2], (*FLOOR[2], here))


@both_origins
@pytest.mark.parametrize(
    "command, here",
    [
        ("x=1; printf %s $\\ bash -c; bash -c 'sudo -S $x'", ()),
        # The published redirect holds the argument `_`, which is the text.
        ("x=1; bash -c <<<$ _ 'sudo -S $x'", ("here-input to non-allowlisted command",)),
    ],
)
def test_untrusted_dollar_adds_nothing_and_is_rejected(origin, command, here):
    prefix = "unparseable proposal" if origin == "proposal" else "unparseable"
    finding = f"{prefix}: lone `$` the parser joined to the word after it"
    assert verdict(command, origin) == ("destructive", True, (finding, NA, OPAQUE, *here))


def test_accepted_text_is_what_real_bash_runs(tmp_path):
    # What may stand before, in and after the command: redirects, assignments, separators,
    # reserved words and text that the walk skips or misreads.
    parts = [
        " ", "\t", "\\ ", "\\\t", "-", " - ", "2>&1", ">f", " 2>f ", "0<f", ">\u00e9",
        ">'\u00e9 b' ", "{a}>f", "<<<$ ", "<<<y ", "0<<<y ", "<& -x ", " >&-", " >& - ", ">a\\ b", "&>f ",
        "$", "$y ", "{}", "\u00e9 ", "y=2 ", "y=a\\ b ", ";", "x=1; ", "\n", "&& ", "| ", "! ",
        "{ ", "( ", "true ", ": >'\u00e9'; ", ": <<'\u00e9'\ny\n\u00e9\n", "# ", "\v", "=",
    ]  # fmt: skip
    pieces, accepted = random.Random(301), []
    for _ in range(1500):
        a, b, c, d, e = (pieces.choice(parts) if pieces.random() < 0.4 else "" for _ in "abcde")
        command = f"x=1; {a}{b}bash{c or ' '}-c{d or ' '}'sudo -S $x'{e}"
        if STDIN in classify(command).reasons:
            accepted.append(command)
    assert len(accepted) > 200
    calls = bash_calls(accepted, "bash", tmp_path)
    # No call when bash skips the command (`true || `) or fails at a redirect.
    assert sum(map(bool, calls)) > 150
    for command, found in zip(accepted, calls):
        for option, *text in found:
            assert option == "-c" and len(text) == 1, command
            assert text[0].startswith("sudo -S $x"), command


@both_origins
@pytest.mark.parametrize("gap", ["\v", "\f", "\r", ">f \\ ", "\\  \\ ", "<& -x", ">& -$y"])
def test_other_hidden_arguments_add_nothing(origin, gap):
    for command in (f"x=1; bash -c {gap} 'sudo -S $x'", f"x=1; y=2 {gap} bash -c 'sudo -S $x'"):
        result = classify(command, origin)
        assert result.cls == "destructive"
        assert OPAQUE in result.reasons and STDIN not in result.reasons


@both_origins
@pytest.mark.parametrize("operator", [">", "&>", "2>", "<", "<<<"])
def test_a_redirect_that_holds_an_argument_adds_nothing(origin, operator):
    # The walk shows `>$ y` as one redirect. Bash writes to `$` and passes `y`.
    for command in (f"bash -c 'sudo -S $x' {operator}$ y", f"bash -c {operator}$ y 'sudo -S $x'"):
        for before in ("", "x=1; "):
            result = classify(before + command, origin)
            assert OPAQUE in result.reasons and STDIN not in result.reasons


@both_origins
@pytest.mark.parametrize("word", ["{a\\ }", "{a\v}", "{\\ a}"])
def test_a_brace_word_before_a_redirect_is_an_argument(origin, word):
    # `{a}>f` names a descriptor. Bash passes these words on.
    assert STDIN in classify("x=1; echo \\ ; bash -c 'sudo -S $x' {a}>f", origin).reasons
    for command in (f"bash -c 'sudo -S $x' {word}>f", f"bash -c {word}>f 'sudo -S $x'"):
        result = classify(f"x=1; {command}; bash -c \\  'sudo -S $x'", origin)
        assert result.cls == "destructive"
        assert OPAQUE in result.reasons and STDIN not in result.reasons


@pytest.mark.parametrize("space", ["\u1680", "\u2003", "\u2028", "\u3000", "\u00a0", "\u202f"])
@pytest.mark.parametrize(
    "command",
    [
        "bash {} -c 'sudo -S $x'",
        "bash {}-c 'sudo -S $x'",
        "bash -c {} 'sudo -S $x'",
        "bash -c {}'sudo -S $x'",
        'bash {} -c "sudo -S $x"',
        "x=1; bash {} -c 'sudo -S $x'; echo \"bash -c 'sudo -S $x'\"",
    ],
)
def test_unicode_space_is_an_argument(command, space):
    # Bash passes it on. The walk drops some of them, which ones depends on the locale.
    assert verdict(command.format(space), "typed") == (
        "destructive",
        False,
        ("hidden character (shown escaped)", NA, OPAQUE),
    )
    proposal = classify(command.format(space), "proposal")
    assert (proposal.cls, proposal.rejected) == ("destructive", True)
    assert {"proposal holds a hidden character", OPAQUE} <= set(proposal.reasons)
    assert STDIN not in proposal.reasons


@both_origins
def test_existing_rejections_survive(origin):
    result = classify("export SUDO_PROMPT=x; bash -c 'sudo -S $x'", origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert {"assignment to SUDO_PROMPT is rejected", OPAQUE, STDIN} <= set(result.reasons)

    result = classify("sudo bash -c 'true $x'", origin)
    assert (result.cls, result.rejected) == ("privileged", origin == "proposal")
    assert {ELEVATES, OPAQUE} <= set(result.reasons)


@pytest.fixture
def walks(monkeypatch):
    """What each walk reads, and the allowance it starts with."""
    walk, seen = parse.walk, []

    def observe(source, *args, **kwargs):
        seen.append((source, kwargs["limits"].max_work))
        return walk(source, *args, **kwargs)

    monkeypatch.setattr(parse, "walk", observe)
    return seen


@both_origins
def test_partial_text_spends_the_shared_walker_allowance(monkeypatch, walks, origin):
    text = "sudo -S $x"
    single = f"bash -c '{text}'"
    pair = f"{single}; {single}"
    pair_work, text_work = bashwalker.walk(pair).work, bashwalker.walk(text).work
    expected = verdict(single, origin)
    assert expected[:2] == ("privileged", True) and STDIN in expected[2]
    limit = pair_work + text_work
    monkeypatch.setattr(parse.WalkBudget.__init__, "__defaults__", (limit,))
    assert verdict(single, origin) == expected
    walks.clear()
    assert verdict(pair, origin) == (
        "privileged",
        True,
        ("could not class", "work budget exceeded"),
    )
    # The pair and one text use the whole allowance; the second text has none left.
    assert walks == [(pair, limit), (text, text_work), (text, 0)]


@pytest.mark.parametrize("before", ["", "x=1; cp a\\ b c; "])
def test_text_that_cannot_match_is_not_walked(walks, before):
    command = f"{before}bash -c 'echo $x; true'"
    assert verdict(command, "typed") == FLOOR
    assert [source for source, _ in walks] == [command]


@pytest.mark.parametrize(
    "other",
    [
        "",
        # No command starts, or ends, where this text is.
        "; echo \\; bash -c 'sudo -S $x'",
        "; bash-c 'sudo -S $x'",
        "; !bash -c 'sudo -S $x'",
        "; bash -c 'sudo -S $x' true",
    ],
)
def test_a_command_with_a_hidden_argument_is_not_walked_again(walks, other):
    command = f"x=1; bash -c - 2>&1 'sudo -S $x'{other}"
    assert verdict(command, "typed") == FLOOR
    assert [source for source, _ in walks] == [command]


def test_commands_outside_a_plain_list_take_one_more_walk(walks):
    command = "x=1; bash -c 'sudo -S M0_a\\ b $x'; bash -c 'sudo -S $y'"
    result = classify(command)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert STDIN in result.reasons
    sources, allowances = zip(*walks)
    # Each text is read as the input spells it.
    assert (sources[0], *sources[2:]) == (command, "sudo -S M0_a\\ b $x", "sudo -S $y")
    assert len(sources) == 4
    # Every walk spends the one allowance.
    assert sorted(allowances, reverse=True) == list(allowances)
    assert len(set(allowances)) == 4


@both_origins
@pytest.mark.parametrize(
    "command",
    [
        # Bash passes " " or `-` as the text of one command. Only the other runs `text`.
        "x=1; bash -c \\  '{0}'; bash -c '{0}'",
        "x=1; bash -c - 2>&1 '{0}'; bash -c '{0}' 2>&1",
        "bash -c '{0}'; bash -c \\  '{0}'",
        # `&` starts a redirect here. It does not end the first command.
        "bash -c '{0}' &>/dev/nul\\l; bash -c \\  '{0}'",
    ],
)
def test_a_neighbour_does_not_vouch_for_a_command(monkeypatch, walks, origin, command):
    text = "printf %s $x"
    command = command.format(text)
    assert verdict(command, origin) == FLOOR
    assert [source for source, _ in walks if source == text] == [text]
    # So an allowance for the input, its second walk and that one text is enough.
    work = [bashwalker.walk(source).work for source, _ in walks]
    assert len(work) == 3
    monkeypatch.setattr(parse.WalkBudget.__init__, "__defaults__", (sum(work),))
    walks.clear()
    assert verdict(command, origin) == FLOOR
    assert [allowance for _, allowance in walks] == [sum(work), sum(work[1:]), work[2]]


@both_origins
def test_second_walk_can_exhaust_the_allowance(monkeypatch, walks, origin):
    command = "x=1; bash -c 'sudo -S $x'"
    limit = bashwalker.walk(command).work
    monkeypatch.setattr(parse.WalkBudget.__init__, "__defaults__", (limit,))
    assert verdict(command, origin) == (
        "privileged",
        True,
        ("could not class", "work budget exceeded"),
    )
    assert [allowance for _, allowance in walks] == [limit, 0]


@pytest.mark.parametrize("filler", ["a", ";"])
def test_a_full_size_input_keeps_its_evidence(filler):
    # The input just meets the size cap. What the second walk reads is longer, and with `;` the
    # search for the command starts at every character of the string.
    command = "x=1; : '{}' >f; bash -c 'sudo -S $x'"
    command = command.format(filler * (parse.MAX_INPUT_BYTES + 2 - len(command)))
    assert len(command) == parse.MAX_INPUT_BYTES
    result = classify(command)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert STDIN in result.reasons


def parser_lines(command):
    """How many lines of the gate's parser module run to class ``command``."""
    lines, outer = 0, sys.gettrace()

    def trace(frame, event, _):
        nonlocal lines
        lines += event == "line"
        return trace if frame.f_code.co_filename == parse.__file__ else None

    sys.settrace(trace)
    try:
        result = classify(command)
    finally:
        sys.settrace(outer)
    assert OPAQUE in result.reasons  # not decision C, which would cut the work short
    return lines


@pytest.mark.parametrize(
    "unit",
    [
        "bash -c 'printf %s {} $x'; ",
        "bash -c 'a $x' >f{}; ",
        "/{}/bash -c 'a $x'; ",
        "y={} bash -c 'a $x'; ",
        "bash -c \"sudo -n $x\"; : {}; ",
    ],
)
def test_the_search_for_commands_is_linear(monkeypatch, unit):
    # Each command is searched for among all the others. Four times as many, four times the work.
    with monkeypatch.context() as patched:
        patched.setattr(re, "compile", None)  # a pattern built from the input would hide work
        few, many = (
            parser_lines("x=1; " + "".join(unit.format(n) for n in range(100, 100 + count)))
            for count in (25, 100)
        )
    assert many < 4.2 * few


@both_origins
def test_the_search_spends_the_command_allowance(origin):
    # The search starts at each `&` too, and reads the rest of these redirects each time.
    command = "x=1; bash {} >f -c 'sudo -S $x'"
    assert STDIN in classify(command.format("&>f" * 20), origin).reasons
    assert verdict(command.format("&>f" * 200), origin) == (
        "privileged",
        True,
        ("could not class", "command work budget exhausted"),
    )


def edited_policy(monkeypatch, tmp_path, edit):
    shutil.copytree(targets.TARGETS_ROOT / "ubuntu-26.04", tmp_path / "ubuntu-26.04")
    path = tmp_path / "ubuntu-26.04" / "commands.toml"
    path.write_text(edit(path.read_text(encoding="utf-8")), encoding="utf-8")
    monkeypatch.setattr(targets, "TARGETS_ROOT", tmp_path)


@both_origins
def test_a_dash_as_second_value_is_not_the_marker(monkeypatch, tmp_path, origin):
    # No shipped row outside `find` has an option that takes two values.
    row = """
[[command]]
names = ["fixture"]
mode = "operands"
flags = ["-x"]
two = ["--pair"]
effects = { "-x" = "forbid-stdin" }
"""
    edited_policy(monkeypatch, tmp_path, lambda policy: policy + row)
    for text, rejected in (("--pair a -- -x $x", True), ("--pair a b -- -x $x", False)):
        assert classify(f"bash -c 'fixture {text}'", origin).rejected == rejected


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("partial_evidence = true", "partial_evidence = false"),
        ('grammar = "shell"', 'grammar = "shell"\npartial_evidence = true'),
    ],
)
def test_invalid_policy_is_refused(monkeypatch, tmp_path, old, new):
    def edit(policy):
        assert old in policy
        return policy.replace(old, new, 1)

    edited_policy(monkeypatch, tmp_path, edit)
    assert verdict("true", "typed") == (
        "privileged",
        True,
        ("could not class", "invalid or missing command policy"),
    )
