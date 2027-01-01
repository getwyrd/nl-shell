"""The policy gate's shell layer (issue #196, spec ``docs/design/specs/policy-gate/v1.md``).

One general test per rule of the shell layer (Rules 1-6), one regression table, and the
other spec rules this layer owns. ``nl_shell.gate`` is imported inside each test, never
at module top, so a missing package is a failing test, not a collection error.

Rule 6 runs on every result: ``classify`` below checks every reason it returns.
"""

from __future__ import annotations

import inspect
import re
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
VECTORS = REPO_ROOT / "targets" / "ubuntu-26.04" / "gate-vectors.toml"
CLASSES = ("read-only", "mutating", "session-altering", "destructive", "privileged")
RANK = {
    "read-only": 0,
    "mutating": 1,
    "session-altering": 1,
    "destructive": 2,
    "privileged": 3,
}
COULD_NOT = "could not class"
ESC = "\x1b"


def gate():
    import nl_shell.gate

    return nl_shell.gate


def shell():
    from nl_shell.gate import parse

    return parse


def assert_clean(reasons) -> None:
    """Rule 6: no reason holds a C0/C1 control or a hidden character."""
    from nl_shell import render

    for reason in reasons:
        for char in reason:
            code = ord(char)
            assert not (code < 0x20 or 0x7F <= code <= 0x9F), (reason, hex(code))
            assert not render.is_hidden(char), (reason, hex(code))


def classify(command, origin="typed", label=None, **kwargs):
    result = gate().classify(
        command, target_id="ubuntu-26.04", origin=origin, label=label, **kwargs
    )
    assert_clean(result.reasons)
    return result


def has_reason(result, needle: str) -> bool:
    return any(needle in reason for reason in result.reasons)


@dataclass(frozen=True)
class Case:
    command: str
    cls: str | None  # None: a rejected case that asserts the rejection only
    rejected: bool
    reason: str
    origin: str = "typed"
    label: str | None = None
    decision_c: bool = False


def check(case: Case, **kwargs):
    result = classify(case.command, case.origin, case.label, **kwargs)
    assert result.rejected is case.rejected, (case, result)
    if case.cls is not None:
        assert result.cls == case.cls, (case, result)
    assert has_reason(result, case.reason), (case, result)
    if not case.decision_c:
        assert not has_reason(result, COULD_NOT), (case, result)
    return result


# --- inputs --------------------------------------------------------------------------

# Rule 1: one input per feature tree-sitter-bash reads differently from bash.
UNTRUSTED = {
    "U1": "if true; then",
    "U2": "case x in",
    "U3": "echo a\\\nb",
    "U4": "cat <<\\E\nx\nE",
    "U5": 'cat <<E"F"\nx\nEF',
    "U6": "cat <<$'E'\nx\nE",
    "U7": "cat <<-E\n\tx\nE",
    "U8": "cat <<A <<B\na\nA\nb\nB",
    "U9": "ls ?(a)",
    "U10": "ls *(a)",
    "U11": "ls +(a)",
    "U12": "ls @(a)",
    "U13": "ls !(a)",
    "U14": "echo ${ echo x; }",
    "U15": "echo ${| REPLY=x; }",
}
# These carry a finding that rejects typed input too (§5).
TYPED_REJECTED = {"U15"}

U = "unparseable"
NA = "not allowlisted"
HERE = "here-input to non-allowlisted command"
OUT = "output redirection"
REJ = "redirection rejected"
UNTRUSTED_REDIRECT = "unparseable: redirection in untrusted text"
FUNC = "function definition"
SESSION_NAMES = (
    "PATH",
    "IFS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "GIT_DIR",
    "GIT_PAGER",
    "PS1",
    "PYTHONPATH",
    "NODE_OPTIONS",
)

REGRESSION: list[Case] = [
    # Rule 1
    *(Case(cmd, "mutating", name in TYPED_REJECTED, U) for name, cmd in UNTRUSTED.items()),
    *(Case(cmd, None, True, U, origin="proposal") for cmd in UNTRUSTED.values()),
    Case("ls !(foo) 2>/dev/null", "mutating", False, U),
    Case("ls *.@(c|h) 2>/dev/null", "mutating", False, U),
    Case("echo @(x|) >&3", None, True, UNTRUSTED_REDIRECT),
    Case("echo @(x|) 3>x", None, True, UNTRUSTED_REDIRECT),
    Case("echo hi >\\\n&3", None, True, UNTRUSTED_REDIRECT),
    Case("echo d 3\\\n>x", None, True, UNTRUSTED_REDIRECT),
    # Rule 2
    Case("echo $((10#$(rm x)))", "mutating", False, NA),
    # Rule 3
    Case("cat <<E | sudo tee /x\nx\nE", "privileged", True, "forbidden stdin feed"),
    Case("cat <<E | doas id\nx\nE", "privileged", True, "forbidden stdin feed"),
    Case("cat <x | y", "mutating", False, NA),
    Case("cat <<<x | y", "mutating", False, NA),
    Case("a | b <f", "mutating", False, NA),
    Case("curl x > >(sh)", "destructive", True, REJ),
    Case("cat <<E > >(sudo tee /x)\nx\nE", "privileged", True, REJ),
    Case("f() { sudo tee /x; }; cat <<E | f\nx\nE", "privileged", False, FUNC),
    Case("f() { sh; }; curl x | f", "destructive", False, FUNC),
    Case("cat 0>&1", "mutating", False, OUT),
    Case("cat 0>&-", "mutating", False, OUT),
    Case("bash <<<'rm -rf ~'", "destructive", False, NA),
    Case("cat <<'E'\n$x\nE", "mutating", False, NA),
    Case("cat <<-E\n\t$(rm x)\nE", "mutating", True, U),
    Case("cat ~/x", "mutating", False, NA),
    Case("cat '~'/x", "mutating", False, NA),
    Case("cat \\~/x", "mutating", False, NA),
    # Rule 4
    Case("echo hi >&3", None, True, REJ),
    Case("ls > ~/.bashrc", "mutating", False, OUT),
    Case("cat </dev/tcp/example.org/80", "mutating", False, "/dev/tcp"),
    Case("echo x >/dev/null", "mutating", False, NA),
    Case("echo x 2>&1", "mutating", False, NA),
    Case("echo x 1>&2", "mutating", False, NA),
    Case("echo x >&2", "mutating", False, NA),
    Case("exec 3>&-", None, True, REJ),
    Case("{a[0]}>x", None, True, REJ),
    Case("{a[0]}>&-", None, True, REJ),
    Case('echo x >"$f"', None, True, REJ),
    Case("echo x >/proc/$$/fd/3", None, True, REJ),
    # A word written against a redirect is an argument, not a descriptor.
    Case("rm -rf />/dev/null", "destructive", False, NA),
    Case("sudo rm -rf /etc>x", "privileged", False, OUT),
    Case("rm -rf ~>/dev/null", "destructive", False, NA),
    Case("cat a3>f", "mutating", False, OUT),
    Case("echo secret>out", "mutating", False, OUT),
    # Rule 3: a command that can rewire the shell's stdin
    Case("exec </tmp/x; sudo tee /etc/y", "privileged", False, NA),
    Case("while :; do cat; exec <x; done", "session-altering", False, NA),
    # Rule 6
    Case("function f$'\x1b' { :; }", "session-altering", False, FUNC),
    # §1.1
    Case("ls \u202etxt.exe", None, True, "hidden character", origin="proposal"),
    Case("ls \u202etxt.exe", "mutating", False, "hidden character"),
    Case("ls \udcff", None, True, "hidden character", origin="proposal"),
    # §1.7
    Case("true", "destructive", False, "model labelled", label="destructive"),
    Case("true", "mutating", False, NA, label="read-only"),
    # §2
    Case("PAGER=sh git log", "mutating", False, "prefix assignment"),
    Case("LD_PRELOAD=./x.so ls", "mutating", False, "prefix assignment"),
    Case("LESSOPEN='|sh %s' less f", "mutating", False, "prefix assignment"),
    Case("$'\\x72m' -rf ~", "privileged", False, "command word is not a literal"),
    Case("$(echo rm) -rf ~", "privileged", False, "command word is not a literal"),
    Case("diff <(ls) <(ls)", "mutating", False, "process substitution"),
    Case("/tmp/rm x", "mutating", False, "path outside the system directories"),
    Case("./rm x", "mutating", False, "path outside the system directories"),
    Case("/usr/bin/rm x", "mutating", False, NA),
    Case("//usr/bin/rm x", "mutating", False, NA),
    # §3
    Case("f() { :; }", "session-altering", False, FUNC),
    *(
        Case(f"{name}=x", "session-altering", False, f"assignment to {name}")
        for name in SESSION_NAMES
    ),
    Case("export PATH=./bin", "session-altering", False, "assignment to PATH"),
    # A quoted declaration operand is still an assignment after quote removal.
    Case("export 'PATH=/tmp/evil'", "session-altering", False, "assignment to PATH"),
    Case('export "PATH"=/tmp/evil', "session-altering", False, "assignment to PATH"),
    # With only a redirect and no command word, the assignment stays in the shell.
    Case("PATH=/tmp/evil >/dev/null", "session-altering", False, "assignment to PATH"),
    Case("LD_PRELOAD=/tmp/x.so 2>/dev/null", "session-altering", False, "LD_PRELOAD"),
    Case("IFS=x 2>&1", "session-altering", False, "assignment to IFS"),
    Case("PATH=x >/dev/null; cat", "privileged", False, "assignment to PATH"),
    # §5
    Case("SUDO_PROMPT=x sudo true", None, True, "SUDO_"),
    Case("SUDO_ASKPASS=/x sudo true", None, True, "SUDO_"),
    Case("export SUDO_PROMPT=x", None, True, "SUDO_"),
    Case("export 'SUDO_PROMPT=x'", None, True, "SUDO_"),
    Case("export 'SUDO_ASKPASS=x'", None, True, "SUDO_"),
    Case('declare -x "SUDO_ASKPASS=/x"', None, True, "SUDO_"),
    Case("export S'UDO_PROMPT'=x", None, True, "SUDO_"),
    Case("export SUDO_'ASKPASS'=/x", None, True, "SUDO_"),
    Case('export "$x"', None, True, "operand the gate cannot name"),
    # walk coverage
    Case("ls | wc; (pwd) && { id; }", "mutating", False, NA),
    Case("if a; then b; elif c; then d; else e; fi", "mutating", False, NA),
    Case("while a; do b; done; for i in 1; do c; done", "mutating", False, NA),
    Case("case x in a) b;; esac", "mutating", False, NA),
    Case("echo $(id) `pwd`", "mutating", False, NA),
    Case("declare -x A=1; unset A", "session-altering", False, NA),
]


def vector_cases() -> list[Case]:
    from nl_shell.gate import vectors

    return [
        Case(v.command, v.cls, v.rejected, v.reason or "", origin=v.origin, label=v.label)
        for v in vectors.load(VECTORS)
    ]


# Inputs that, together, hold every named node kind of the pinned grammar.
KIND_COVERAGE = [
    "for ((i=0; i<3; i++)); do echo $i; done",
    "echo $(( a ? b : c )) $(( (1+2) )) $(( -x )) $(( x++ ))",
    "[[ $x =~ ^a ]] && [[ -n x ]] && [ -f x ]",
    '[ "$(rm x)" = y ]',
    "if [ -f x ]; then :; fi",
    'echo $"x" ${a[0]} ${x:-y} $? {a,b}',
    "case x in @(a|b)) :;; esac",
    "a=(1 2); b=1 c=2; ! true",
    "echo x 2>&1 # comment",
    "cat <<E\n$x y\nE",
    "cat <<<x",
    "echo 'a' \"b $c\"",
    "unset a; export b=1",
    "echo {1..3}; a=$\"x\"",
]


# --- Rule 1 --------------------------------------------------------------------------


@pytest.mark.parametrize("name", list(UNTRUSTED))
def test_rule1_untrusted_tree(name):
    command = UNTRUSTED[name]
    proposal = classify(command, "proposal")
    assert proposal.rejected, proposal
    assert has_reason(proposal, U), proposal
    typed = classify(command)
    assert typed.rejected is (name in TYPED_REJECTED), typed
    assert RANK[typed.cls] >= RANK["mutating"], typed
    assert has_reason(typed, U), typed
    assert not has_reason(typed, COULD_NOT), typed


def test_rule1_names_each_feature():
    parse = shell()
    expected = {
        "U1": "missing token",
        "U2": "syntax error",
        "U3": "backslash-newline",
        "U4": "here-doc delimiter",
        "U5": "here-doc delimiter",
        "U6": "here-doc delimiter",
        "U7": "<<-",
        "U8": "more than one here-doc",
        "U9": "extglob",
        "U10": "extglob",
        "U11": "extglob",
        "U12": "extglob",
        "U13": "extglob",
        "U14": "${ }",
        "U15": "${ }",
    }
    for name, feature in expected.items():
        data = UNTRUSTED[name].encode()
        found = parse.untrusted_features(parse.parse_source(data), data)
        assert any(feature in f for f in found), (name, found)
        assert has_reason(classify(UNTRUSTED[name]), feature), name
    # Quoted, the same characters are trusted.
    for command in ("echo '?(a)' \"*(b)\" \\@\\(c\\)", "echo 'a\\\nb'", "cat <<'E'\nx\nE"):
        data = command.encode()
        assert parse.untrusted_features(parse.parse_source(data), data) == (), command


def test_rule1_untrusted_redirects():
    for command in ("ls !(foo) 2>/dev/null", "ls *.@(c|h) 2>/dev/null"):
        result = check(Case(command, "mutating", False, U))
        assert not has_reason(result, UNTRUSTED_REDIRECT), result
    for command in (
        "echo @(x|) >&3",
        "echo @(x|) 3>x",
        "echo hi >\\\n&3",
        "echo d 3\\\n>x",
    ):
        check(Case(command, None, True, UNTRUSTED_REDIRECT))
    # A here-doc the parser misread is exempt only with no descriptor or a literal 0-2.
    for command in ("cat <<A {x}<<B\na\nA\nb\nB", "cat 3<<E\"F\"\nx\nEF"):
        check(Case(command, None, True, UNTRUSTED_REDIRECT))
    assert not classify("cat <<A 2<<B\na\nA\nb\nB").rejected
    # A redirect Rule 4 alone accepts is rejected in untrusted text.
    assert classify("ls @(a) >out").rejected
    assert classify("ls >out").rejected is False
    # Untrusted text proves no stdin fact.
    parse = shell()
    layer = parse.shell_layer("cat <x; ls @(a)")
    assert {i.stdin.kind for i in layer.invocations} == {"unknown"}


# --- §5: the four findings that reject typed input too (#213, #321) --------------------

# The texts bashwalker gives. If a later version renames one, the typed cases below fail.
NESTED_BACKTICK = "backtick substitution nested in a backtick substitution"
HEREDOC_BACKTICK = "backtick in an unquoted here-doc body"
UNREAD_EXPANSION = "expansion in text the parser did not read"
LONE_DOLLAR = "lone `$` the parser joined to the word after it"
NESTED_SUDO = "echo `echo \\`sudo id\\``"
CLEAN_BASH = "/usr/bin/env -i LC_MESSAGES=C /usr/bin/bash --noprofile --norc"
OPAQUE = "runs code the gate cannot read"

# (command, class, finding)
BACKTICK_REJECTED = [
    (NESTED_SUDO, "mutating", NESTED_BACKTICK),
    ('echo "`echo \\`sudo id\\``"', "mutating", NESTED_BACKTICK),
    ("x=`echo \\`sudo id\\``", "mutating", NESTED_BACKTICK),
    (f"echo $({NESTED_SUDO})", "mutating", NESTED_BACKTICK),
    ("cat <<< `echo \\`sudo id\\``", "mutating", NESTED_BACKTICK),
    # Rejected for its redirect as well.
    ("echo `echo \\`echo hi >&3\\``", "mutating", NESTED_BACKTICK),
    ("cat <<E\n`sudo id >&3`\nE", "mutating", HEREDOC_BACKTICK),
    ("cat <<E\n`echo hi >&3`\nE", "mutating", HEREDOC_BACKTICK),
    ("cat <<-E\n\t`sudo id`\n\tE", "mutating", HEREDOC_BACKTICK),
    ("cat <<E | wc -l\n`sudo id`\nE", "mutating", HEREDOC_BACKTICK),
    ("echo $(cat <<E\n`sudo id`\nE\n)", "mutating", HEREDOC_BACKTICK),
    ("while read a; do echo $a; done <<E\n`sudo id`\nE", "mutating", HEREDOC_BACKTICK),
    ("f() { cat <<E\n`sudo id`\nE\n}", "session-altering", HEREDOC_BACKTICK),
    # A script the gate reads: given with -c, or as literal stdin.
    (f"{CLEAN_BASH} -c '{NESTED_SUDO}'", "destructive", NESTED_BACKTICK),
    (f"{CLEAN_BASH} -c 'cat <<E\n`sudo id >&3`\nE'", "destructive", HEREDOC_BACKTICK),
    (f"{CLEAN_BASH} <<< '{NESTED_SUDO}'", "destructive", NESTED_BACKTICK),
    (f"{CLEAN_BASH} <<'E'\n{NESTED_SUDO}\nE", "destructive", NESTED_BACKTICK),
    (f"{CLEAN_BASH} <<'E'\ncat <<F\n`sudo id`\nF\nE", "destructive", HEREDOC_BACKTICK),
    # The accepted cost (spec §5). A harmless command:
    ("echo `basename \\`pwd\\``", "mutating", NESTED_BACKTICK),
    ("cat <<E\n`date`\nE", "mutating", HEREDOC_BACKTICK),
    # A backtick that is only text; bash runs nothing there:
    ("echo `echo '\\`'`", "mutating", NESTED_BACKTICK),
    ("cat <<E\nrun \\`make\\` now\nE", "mutating", HEREDOC_BACKTICK),
    ("cat <<E\nHi $USER, use \\`make\\` now\nE", "mutating", HEREDOC_BACKTICK),
    # A delimiter quoted in some other way than 'E' or "E"; bash takes the body literally:
    ("cat <<\\E\nuse `make` now\nE", "mutating", HEREDOC_BACKTICK),
    ("cat <<-\\E\n\tuse `make` now\n\tE", "mutating", HEREDOC_BACKTICK),
    ('cat <<E"F"\nuse `make` now\nEF', "mutating", HEREDOC_BACKTICK),
    ("cat <<$'E'\nuse `make` now\nE", "mutating", HEREDOC_BACKTICK),
    # A backtick inside a `$(…)` in the body, which the gate does read:
    ("cat <<E\n$(echo `date`)\nE", "mutating", HEREDOC_BACKTICK),
    ("cat <<E\n$(echo `sudo id`)\nE", "privileged", HEREDOC_BACKTICK),
    # Also redirected to a file, which is rejected on its own:
    ("cat <<E > README\nuse `make` now\nE", "mutating", HEREDOC_BACKTICK),
]

# (command, class, findings of the walker, every other reason). Typed, none of these is
# rejected; a proposal is rejected when the walker reports a finding.
BACKTICK_UNCHANGED = [
    (f"{CLEAN_BASH} <<'E'\necho hi\nE", "destructive", (), (OPAQUE, NA)),
    # Partial evidence (decision B′) ignores a text the walk does not trust.
    (f"bash -c '{NESTED_SUDO} $x'", "destructive", (), (NA, OPAQUE)),
    ("bash -c 'cat <<F\n`sudo id`\nF\nsudo -S $x'", "destructive", (), (NA, OPAQUE)),
    # Text the gate does not read.
    (f"bash -c '{NESTED_SUDO}'", "destructive", (), (NA, OPAQUE)),
    # One level of backticks, or `$(…)`.
    ("echo `date`", "mutating", (), (NA,)),
    ("echo $(id) `pwd`", "mutating", (), (NA,)),
    ("echo $(echo $(date))", "mutating", (), (NA,)),
    ("cat <<E\n$(date)\nE", "mutating", (), (NA, HERE)),
    # Backticks that are only text, which the walker does not report.
    ("cat <<'E'\n`date`\nE", "mutating", (), (NA, HERE)),
    ('cat <<"E"\n`date`\nE', "mutating", (), (NA, HERE)),
    ("echo '`echo \\`x\\``'", "mutating", (), (NA,)),
    ("ls # `echo \\`x\\``", "mutating", (), (NA,)),
    # The inner command is already shown.
    (
        "echo `echo \\$(sudo id)`",
        "privileged",
        (
            "backslash bash removes in a backtick substitution before parsing it",
            "syntax error",
        ),
        ("requests elevation", NA),
    ),
    # Every other finding leaves typed input confirmable.
    ("if true; then", "mutating", ("missing token",), (NA,)),
    (
        "echo a\\\nb",
        "mutating",
        ("backslash-newline", "arithmetic on a value the walker cannot prove is a number"),
        (NA,),
    ),
    ("ls ?(a)", "mutating", ("syntax error", "extglob pattern"), (NA,)),
    ("cat <<-E\n\tx\nE", "mutating", ("here-doc with <<-",), (NA, HERE)),
]

# The two findings of #321, in the same form as BACKTICK_REJECTED.
HIDDEN_REJECTED = [
    ("echo ${x#$(sudo id)}", "mutating", UNREAD_EXPANSION),
    ("echo ${x#`sudo id`}", "mutating", UNREAD_EXPANSION),
    ("echo ${x:-`sudo id`}", "mutating", UNREAD_EXPANSION),
    ("echo $(echo ${x#$(sudo id)})", "mutating", UNREAD_EXPANSION),
    # Bash evaluates a value that is known only at run time.
    ("[[ a =~ ${x:Y} ]]", "mutating", UNREAD_EXPANSION),
    ("echo ${x#$((Y))}", "mutating", UNREAD_EXPANSION),
    ("echo ${y:-$[Y]}", "mutating", UNREAD_EXPANSION),
    ("echo ${x/${!y}/b}", "mutating", UNREAD_EXPANSION),
    ("f() { echo ${x#$(sudo id)}; }", "session-altering", UNREAD_EXPANSION),
    # A script the gate reads: given with -c, or as literal stdin.
    (f"{CLEAN_BASH} -c 'echo ${{x#$(sudo id)}}'", "destructive", UNREAD_EXPANSION),
    (f"{CLEAN_BASH} <<< 'echo ${{x#$(sudo id)}}'", "destructive", UNREAD_EXPANSION),
    # The accepted cost (spec §5): harmless, unfinished, or already shown.
    ("cp `which a` `which b`", "mutating", UNREAD_EXPANSION),
    ("echo `date -u``date -R`", "mutating", UNREAD_EXPANSION),
    # In double quotes after blanks, where the gate does read the command:
    ('echo "$USER $(date)"', "mutating", UNREAD_EXPANSION),
    ('echo " $(date)"', "mutating", UNREAD_EXPANSION),
    ('echo "a\n  $(date)"', "mutating", UNREAD_EXPANSION),
    ('echo "$USER $(sudo id)"', "privileged", UNREAD_EXPANSION),
    ("cat <<-E\n\t$(date)\n\tE", "mutating", UNREAD_EXPANSION),
    ("cat <<E\n  $(date)\nE", "mutating", UNREAD_EXPANSION),
    ("cat <<E\n  `date`\nE", "mutating", UNREAD_EXPANSION),
    ("cat <<\\E\n$(date)\nE", "mutating", UNREAD_EXPANSION),
    ('basename "${x%$(basename y)}"', "mutating", UNREAD_EXPANSION),
    ("echo ${x%${y:1}}", "mutating", UNREAD_EXPANSION),
    ("echo ${x#a'$(id)'}", "mutating", UNREAD_EXPANSION),
    ("echo ${x:-`date`}", "mutating", UNREAD_EXPANSION),
    ("[[ a =~ ${x:1} ]]", "mutating", UNREAD_EXPANSION),
    ("echo ${| REPLY=x; }", "mutating", UNREAD_EXPANSION),
    ("echo $(", "mutating", UNREAD_EXPANSION),
    ("echo `id` `sudo id`", "privileged", UNREAD_EXPANSION),
    ("<<<$ sudo true", "mutating", LONE_DOLLAR),
    ("<<< $ sudo true", "mutating", LONE_DOLLAR),
    ("<<<$ rm -rf x", "mutating", LONE_DOLLAR),
    ("cat <<<$ echo", "mutating", LONE_DOLLAR),
    # Rejected for its redirect as well.
    (">$ sudo true", "mutating", LONE_DOLLAR),
    (f"{CLEAN_BASH} -c '<<<$ sudo true'", "destructive", LONE_DOLLAR),
    (f"{CLEAN_BASH} <<'E'\n<<<$ sudo true\nE", "destructive", LONE_DOLLAR),
    # Decision B′ adds nothing here, because the walk does not trust the line.
    ("x=1; printf %s $\\ bash -c; bash -c 'sudo -S $x'", "destructive", LONE_DOLLAR),
    # The accepted cost: a pasted prompt, and a `$` that is text.
    ("$ ls", "privileged", LONE_DOLLAR),
    ("cat <<<$ x", "mutating", LONE_DOLLAR),
    ("x=$ ls", "mutating", LONE_DOLLAR),
    ("x=(a $ b)", "mutating", LONE_DOLLAR),
    ("for i in $ a; do ls; done", "mutating", LONE_DOLLAR),
    ("case $ in a) ls;; esac", "mutating", LONE_DOLLAR),
    ("cat <<E\n$ ls\nE", "mutating", LONE_DOLLAR),
    ("echo $\\ x", "mutating", LONE_DOLLAR),
]

# In the same form as BACKTICK_UNCHANGED.
HIDDEN_UNCHANGED = [
    # The parser reads these.
    ("echo ${x:-$(id)}", "mutating", (), (NA,)),
    ("echo ${x/$(id)/b}", "mutating", (), (NA,)),
    ('echo ${x##"$(id)"}', "mutating", (), (NA,)),
    ("[[ a =~ $(id) ]]", "mutating", (), (NA,)),
    ("echo ${f%.txt}", "mutating", (), (NA,)),
    ("echo ${x#$y}", "mutating", (), (NA,)),
    ("echo $ x", "mutating", (), (NA,)),
    ('echo "$ a"', "mutating", (), (NA,)),
    ("<<<a$ echo ran", "mutating", (), (NA, HERE)),
    ('<<<"$" echo ran', "mutating", (), (NA, HERE)),
    ("<<<\\$ echo ran", "mutating", (), (NA, HERE)),
    ("echo ${x:-$(sudo id)}", "privileged", (), ("requests elevation", NA)),
    # What spec §5 says to write instead of a form it rejects.
    ("cp $(which a) $(which b)", "mutating", (), (NA,)),
    ('echo "$USER, $(date)"', "mutating", (), (NA,)),
    ('now=$(date); echo "$USER $now"', "mutating", (), (NA,)),
    # A here-doc body line that is not indented. Backticks there are rejected all the same
    # (BACKTICK_REJECTED), so they need `$(…)` as well.
    ("cat <<E\na\n$(date)\nE", "mutating", (), (NA, HERE)),
    ("cat <<E\n$((1+2))\n${x:1}\nE", "mutating", (), (NA, HERE)),
    ("cat <<'E'\n$(date)\nE", "mutating", (), (NA, HERE)),
    ('s=$(basename y); basename "${x%$s}"', "mutating", (), (NA,)),
    ('basename "${x%"$(basename y)"}"', "mutating", (), (NA,)),
    ("echo ${x#a\\$\\(id\\)}", "mutating", (), (NA,)),
    ("echo ${x:-$(date)}", "mutating", (), (NA,)),
    ("y=${x:1}; [[ a =~ $y ]]", "mutating", (), ("no simple command to class",)),
    ("cat <<<'$' x", "mutating", (), (NA, HERE)),
    ("echo '$ x'", "mutating", (), (NA,)),
    ("cat <<'E'\n$ ls\nE", "mutating", (), (NA, HERE)),
    # Quoting helps here only when typed.
    (
        "x='$'",
        "mutating",
        ("assigned text holding a substitution bash may evaluate",),
        ("no simple command to class",),
    ),
    # Other findings. In these forms the gate still shows and classes the real command.
    (
        "! ! rm -rf x",
        "destructive",
        ("reserved word the parser took for a command name",),
        (NA, "recursive removal"),
    ),
    (
        "time ! sudo id",
        "privileged",
        ("reserved word the parser took for a command name",),
        (NA, "requests elevation"),
    ),
    (
        "0<<<w B=2 rm -rf x",
        "destructive",
        ("assignment after a descriptor the parser took for the command",),
        (NA, "recursive removal", HERE),
    ),
    (
        "A=(x)y >/dev/null B=1 rm -rf x",
        "destructive",
        ("command name the parser took from the word before it",),
        ("prefix assignment: A", "prefix assignment: B", NA, "recursive removal"),
    ),
    # Text the gate does not read.
    ("bash -c 'echo ${x#$(sudo id)}'", "destructive", (), (NA, OPAQUE)),
    ("bash -c '<<<$ sudo true'", "destructive", (), (NA, OPAQUE)),
    ("bash -c 'echo ${y#$(sudo id)}; sudo -S $x'", "destructive", (), (NA, OPAQUE)),
]


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize("command,cls,finding", BACKTICK_REJECTED + HIDDEN_REJECTED)
def test_hidden_command_findings_are_rejected(command, cls, finding, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == (cls, True), result
    prefix = "unparseable proposal" if origin == "proposal" else "unparseable"
    assert f"{prefix}: {finding}" in result.reasons, result


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize("command,cls,findings,others", BACKTICK_UNCHANGED + HIDDEN_UNCHANGED)
def test_other_forms_and_findings_are_unchanged(command, cls, findings, others, origin):
    result = classify(command, origin)
    prefix = "unparseable proposal" if origin == "proposal" else "unparseable"
    assert result.reasons == (*(f"{prefix}: {f}" for f in findings), *others), result
    assert (result.cls, result.rejected) == (cls, bool(findings) and origin == "proposal"), result


@pytest.mark.parametrize("origin", ["typed", "proposal"])
def test_backtick_in_a_substitution_the_gate_reads_keeps_its_reasons(origin):
    # The here-doc finding is reported for a backtick anywhere in the body, so the command
    # can be shown and the input rejected as well.
    result = classify("cat <<E\n$(echo `sudo id`)\nE", origin)
    assert result.rejected and "requests elevation" in result.reasons, result


@pytest.mark.parametrize("origin", ["typed", "proposal"])
def test_merged_backticks_are_rejected_and_keep_their_reasons(origin):
    # Rejected at a cost: the gate already shows the inner command.
    result = classify("echo `id` `sudo id`", origin)
    prefix = "unparseable proposal" if origin == "proposal" else "unparseable"
    assert (result.cls, result.rejected) == ("privileged", True), result
    assert result.reasons == (
        f"{prefix}: backtick substitutions the parser merged into one",
        f"{prefix}: {UNREAD_EXPANSION}",
        "command word is not a literal: id` `sudo",
        "unreadable command word",
        "requests elevation",
        NA,
    )


def test_a_code_variable_rejects_a_proposal_only_where_the_line_may_write_it():
    named = classify("echo PS4", "proposal")
    assert (named.cls, named.rejected, named.reasons) == ("mutating", False, (NA,))
    written = classify("read PS4", "proposal")
    assert (written.cls, written.rejected) == ("session-altering", True), written
    assert has_reason(written, "unparseable proposal: a variable bash runs as code"), written


# --- Rule 2 --------------------------------------------------------------------------


def _literal_continuation(root, offset: int) -> bool:
    node = root.descendant_for_byte_range(offset, offset + 1)
    literal = False
    while node is not None:
        if node.type in ("comment", "raw_string", "ansi_c_string"):
            literal = True
        if node.type == "heredoc_body":
            # Bash reads the body before parsing its expansions. Delimiter quoting
            # controls whether the body keeps backslash-newlines.
            for child in node.parent.named_children:
                if child.type == "heredoc_start":
                    literal = any(mark in child.text for mark in (b"'", b'"', b"\\"))
                    break
        node = node.parent
    return literal


def _rule2_tree(command: str):
    parse_source = shell().parse_source
    source = command.encode("utf-8", "surrogatepass")
    tree = parse_source(source)
    backslashes_before_lf = re.compile(rb"(\\+)\n")
    offset = 0
    while match := backslashes_before_lf.search(source, offset):
        offset = match.end()
        backslash = offset - 2
        if len(match[1]) % 2 == 0 or _literal_continuation(tree.root_node, backslash):
            continue
        # Bash joins continued lines before counting commands. A join can change
        # how the following text is read, so parse again before testing the next one.
        source = source[:backslash] + source[offset:]
        offset = match.start()
        tree = parse_source(source)
    return tree


def _tree_counts(command: str) -> tuple[int, set[str]]:
    tree = _rule2_tree(command)
    count, kinds, stack = 0, set(), [tree.root_node]
    while stack:
        node = stack.pop()
        if node.is_named:
            kinds.add("ERROR" if node.is_error else node.type)
            if node.type in ("command", "declaration_command", "unset_command"):
                count += 1
            elif node.type == "test_command" and node.child(0).type == "[":
                # [ is a command, while [[ is a bash conditional construct.
                count += 1
        stack.extend(node.children)
    return count, kinds


def _grammar_kinds() -> set[str]:
    import tree_sitter
    import tree_sitter_bash

    language = tree_sitter.Language(tree_sitter_bash.language())
    return {
        language.node_kind_for_id(i)
        for i in range(language.node_kind_count)
        if language.node_kind_is_named(i) and language.node_kind_is_visible(i)
    }


def all_inputs() -> list[str]:
    seen, out = set(), []
    cases = REGRESSION + vector_cases()
    for command in [c.command for c in cases if not c.decision_c] + KIND_COVERAGE + [
        t[0] for t in rule4_table()
    ]:
        if command not in seen:
            seen.add(command)
            out.append(command)
    return out


def test_rule2_one_invocation_per_simple_command():
    parse = shell()
    for command in all_inputs():
        expected, _ = _tree_counts(command)
        layer = parse.shell_layer(command)
        assert len(layer.invocations) == expected, command
    layer = parse.shell_layer("echo $((10#$(rm x)))")
    assert [i.words[0].text for i in layer.invocations] == ["rm", "echo"]


@pytest.mark.parametrize(
    "command, count",
    [
        ("# c \\\necho y", 1),
        ("echo a\\\\\necho y", 2),
        ("echo a\\\\\\\necho y", 1),
        ("cat <<'E'\nx\\\nE\necho y", 2),
        ('cat <<"E"\nx\\\nE\necho y', 2),
        ("cat <<\\E\nx\\\nE\necho y", 2),
    ],
)
def test_rule2_continuation_contexts(command, count):
    assert _tree_counts(command)[0] == count
    assert len(shell().shell_layer(command).invocations) == count


@pytest.mark.parametrize(
    "command",
    [
        "cat <<E\nx\\\nE\necho y",  # Joining x and E makes the body consume the next line.
        "echo a\\\n#b\\\necho y",  # The first join makes #b part of the word.
    ],
)
def test_rule2_continuation_changes_parse_context(command):
    assert _tree_counts(command)[0] == 1


@pytest.mark.parametrize("command", ["echo 'a\\\nb'", "echo $'a\\\nb'"])
def test_rule2_single_quoted_continuation(command):
    assert _rule2_tree(command).root_node.text == command.encode()


def test_rule2_every_kind_has_a_handler():
    parse = shell()
    kinds = _grammar_kinds()
    assert len(kinds) > 50
    missing = sorted(k for k in kinds | {"ERROR"} if k not in parse.HANDLERS)
    assert missing == []


def test_rule2_removed_handler_is_decision_c(monkeypatch):
    parse = shell()
    seen: dict[str, str] = {}
    for command in all_inputs():
        for kind in _tree_counts(command)[1]:
            seen.setdefault(kind, command)
    uncovered = sorted(_grammar_kinds() - set(seen))
    assert uncovered == [], uncovered
    for kind, command in sorted(seen.items()):
        with monkeypatch.context() as m:
            m.delitem(parse.HANDLERS, kind)
            result = classify(command)
        assert result.cls == "privileged" and result.rejected, (kind, result)
        assert has_reason(result, COULD_NOT), (kind, result)


@pytest.mark.parametrize(
    "kind,command",
    [
        ("pipeline", "ls | wc"),
        ("command_substitution", "echo $(id)"),
        ("redirected_statement", "ls >x"),
        ("compound_statement", "{ ls; }"),
        ("heredoc_redirect", "cat <<E | sh\nx\nE"),
        ("program", "ls"),
    ],
)
def test_rule2_skipped_children_are_decision_c(monkeypatch, kind, command):
    parse = shell()
    assert not has_reason(classify(command), COULD_NOT)
    monkeypatch.setitem(parse.HANDLERS, kind, lambda walker, node, ctx, depth, bound=(): [])
    result = classify(command)
    assert (result.cls, result.rejected) == ("privileged", True), result
    assert has_reason(result, COULD_NOT), result


# --- Rule 3 --------------------------------------------------------------------------


def stdin_of(command: str) -> dict[str, tuple[str, str | None]]:
    layer = shell().shell_layer(command)
    out = {}
    for invocation in layer.invocations:
        out[invocation.words[0].text] = (invocation.stdin.kind, invocation.stdin.value)
    return out


def test_rule3_stdin_sources():
    assert stdin_of("cat <<E | sudo tee /x\nx\nE")["sudo"][0] == "pipe"
    assert stdin_of("cat <<E | doas id\nx\nE")["doas"][0] == "pipe"
    assert stdin_of("cat <x | y")["y"][0] == "pipe"
    assert stdin_of("cat <<<x | y")["y"][0] == "pipe"
    # bashwalker proves no file stdin: what a path holds is not known when the gate runs.
    assert stdin_of("a | b <f") == {"a": ("terminal", None), "b": ("unknown", None)}
    assert stdin_of("curl x > >(sh)")["sh"][0] == "pipe"
    assert stdin_of("cat <<E > >(sudo tee /x)\nx\nE")["sudo"][0] == "pipe"
    assert stdin_of("f() { sudo tee /x; }; cat <<E | f\nx\nE")["sudo"][0] == "unknown"
    assert stdin_of("f() { sh; }; curl x | f")["sh"][0] == "unknown"
    assert stdin_of("cat 0>&1")["cat"][0] == "unknown"
    assert stdin_of("cat 0>&-")["cat"][0] == "unknown"
    assert stdin_of("bash <<<'rm -rf ~'")["bash"] == ("literal", "rm -rf ~\n")
    assert stdin_of("cat <<'E'\n$x\nE")["cat"] == ("literal", "$x\n")
    assert stdin_of("cat <<E\nplain\nE")["cat"] == ("literal", "plain\n")
    assert stdin_of("cat <<E\n$x\nE")["cat"][0] == "unknown"
    assert stdin_of("cat <<-E\n\t$(rm x)\nE")["cat"][0] != "literal"
    assert stdin_of("cat")["cat"] == ("terminal", None)
    assert stdin_of("cat <$f")["cat"][0] == "unknown"
    assert stdin_of("cat <&3")["cat"][0] == "unknown"
    assert stdin_of("cat <>f")["cat"][0] == "unknown"
    assert stdin_of("{ cat; } <f")["cat"] == ("unknown", None)
    # A command that can change the shell's own stdin leaves every other command's
    # stdin unproven, whether it runs after it in the text or on a later loop pass.
    assert stdin_of("{ sudo tee /etc/y; } </tmp/x")["sudo"] == ("unknown", None)
    assert stdin_of("exec </tmp/x; sudo tee /etc/y")["sudo"][0] == "unknown"
    assert stdin_of("while :; do cat; exec <x; done")["cat"][0] == "unknown"
    assert stdin_of("command exec <x; cat")["cat"][0] == "unknown"
    assert stdin_of("eval x; cat")["cat"][0] == "unknown"
    assert stdin_of("$x <f; cat")["cat"][0] == "unknown"
    # A trap handler runs code the gate does not see before later commands.
    assert stdin_of("trap 'exec <<<payload' DEBUG; cat")["cat"][0] == "unknown"
    # `exec` with no redirect does not, and neither does a bare redirect.
    assert stdin_of("exec; cat")["cat"] == ("terminal", None)
    assert stdin_of("PATH=x >/dev/null")[""][0] == "unknown"  # untrusted (MISSING)


def test_rule3_stdin_of_issue_212():
    assert stdin_of("coproc sudo tee /x")["coproc"][0] == "unknown"
    assert stdin_of("echo hi | sudo tee /etc/y </dev/stdin")["sudo"][0] == "unknown"


# --- §5: a redirect that proves nothing keeps the refusal of a feed (#212) -------------

FEED = "forbidden stdin feed"
ELEVATES = "requests elevation"
DEV_FD = "redirection rejected (target is under /dev, /proc or /sys): </dev/fd/0"
both_origins = pytest.mark.parametrize("origin", ["typed", "proposal"])


@both_origins
@pytest.mark.parametrize(
    "command",
    [
        "echo hi | sudo tee /etc/y </dev/stdin",
        "echo hi | sudo tee /etc/y <//dev/stdin",
        "echo hi | sudo tee /etc/y <&0",
        "echo hi | sudo tee /etc/y 0<&0",
        "echo hi | sudo tee /etc/y <stdin",
        "echo hi | sudo tee /etc/y <fd/0",
        "echo hi | sudo true 2<&0 </dev/stderr",
        "echo hi | { sudo tee /etc/y; } </dev/stdin",
        "echo hi | { sudo tee /etc/y </dev/stdin; }",
        "echo hi | (sudo tee /etc/y </dev/stdin)",
        "echo hi | env sudo tee /etc/y </dev/stdin",
        "echo hi | doas id </dev/stdin",
        "sudo tee /etc/y <<< hi </dev/stdin",
        "sudo tee /etc/y <<E </dev/stdin\nhi\nE",
        # `exec` with a redirect leaves the walk no stdin for any command on the line. The
        # command that it starts still reads the pipe, and so does the one beside it.
        "echo hi | exec sudo tee /etc/y </dev/stdin",
        "echo hi | exec sudo tee /etc/y <&0",
        "echo hi | exec sudo tee /etc/y 2>/dev/null",
        "echo hi | (exec sudo tee /etc/y </dev/stdin)",
        "echo hi | { exec sudo tee /etc/y; } </dev/stdin",
        "echo hi | command exec sudo ls </dev/stdin",
        "echo hi | exec env sudo ls <&0",
        "echo hi | exec -a x sudo ls </dev/stdin",
        "echo hi | exec -c sudo ls </dev/stdin",
        "echo hi | exec -- sudo ls </dev/stdin",
        "echo hi | exec -cla x -- sudo ls </dev/stdin",
        "echo hi | exec -ax sudo ls </dev/stdin",
        "echo hi | exec -a -- sudo ls </dev/stdin",
        'echo hi | exec -a "$n" sudo ls </dev/stdin',
        # Bash rejects these options, or does so when `$n` is empty. Then it drops the redirect of
        # `exec`, and `sudo` reads the pipe.
        "echo hi | { exec -a </etc/hostname; sudo ls; }",
        "echo hi | { exec -z </etc/hostname; sudo ls; }",
        "echo hi | { exec -a $n </etc/hostname; sudo ls; }",
        'echo hi | { exec -a"$n" </etc/hostname; sudo ls; }',
        'echo hi | { exec -a "$@" </etc/hostname; sudo ls; }',
        'echo hi | { exec -a "${@:1}" </etc/hostname; sudo ls; }',
        'echo hi | { exec -a "${a[@]}" </etc/hostname; sudo ls; }',
        'echo hi | { exec -a "${!x@}" </etc/hostname; sudo ls; }',
        # With one of those inside another expansion, the number of arguments is not proven.
        'echo hi | { exec -a "${x+$@}" </etc/hostname; sudo ls; }',
        'echo hi | { exec -a "${x-${@}}" </etc/hostname; sudo ls; }',
        'echo hi | "exec" sudo ls </dev/stdin',
        "echo hi | e\\xec sudo ls </dev/stdin",
        'echo hi | command ex"ec" sudo ls </dev/stdin',
        "echo hi | exec sudo ls 2<<E </dev/stdin\nx\nE",
        "exec sudo tee /etc/y <<<hi </dev/stdin",
        "echo hi | sudo ls; exec ls 2>/dev/null",
        # The feed expands something.
        "sudo tee /etc/y <<<$x </dev/stdin",
        "sudo tee /etc/y <<E </dev/stdin\n$x\nE",
        # A here-document on descriptor 2 that reaches descriptor 0.
        "sudo true 2<<E </dev/stderr\nhi\nE",
        "sudo true 2<<E <fd/2\nhi\nE",
        "sudo true 2<<E 0<&2 </dev/stdin\nhi\nE",
        "sudo true 2<<E 0<&2 0<&0-\nhi\nE",
        # Descriptor 0 is moved, or the target cannot be read.
        "echo hi | sudo ls 0<&0-",
        "echo hi | sudo ls 2<&0- </dev/stderr",
        "echo hi | sudo ls <$f",
        'echo hi | sudo ls <"$(cat x)"',
        # Which redirects stand together on a group. Bytes, not characters, place them, and a
        # target can hold a group of its own.
        "echo ä | { sudo ls <&0; } 2>/dev/null </dev/stdin",
        "echo hi | if true; then sudo ls; fi </dev/stdin",
        "echo hi | { sudo ls; } 2<&0 </etc/hostname <&2",
        'echo hi | { sudo ls; } </dev/stdin >"$( { ls; } </etc/hostname )"',
        # A here-document or here-string on a group takes the place of the pipe. It is a feed too.
        "echo hi | { sudo ls; } <<E\nx\nE",
        "echo hi | { sudo ls; } << 'E' </dev/stdin\nx\nE",
        "echo hi | if true; then sudo ls; fi <<<x",
        # Other places for the pipe.
        'echo "$(echo hi | sudo ls </dev/stdin)"',
        "tee >(sudo ls </dev/stdin)",
        "cat <<E | sudo ls </dev/stdin\nx\nE",
        "cat << E | sudo ls </dev/stdin\nx\nE",
        "cat << 'E' | exec sudo ls </dev/stdin\nx\nE",
        # Another command on the line has such redirects and no command word.
        "x=1 0<&0; echo hi | sudo ls </dev/stdin",
        # The grammar reads the first command only as it is written, so the two walks do not
        # match. Then an unproven stdin counts as the feed.
        "0<&0 <<E <&0 cat\nx\nE\necho hi | sudo ls </dev/stdin",
    ],
)
def test_unproven_redirect_keeps_the_feed_refusal(command, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("privileged", True), result
    assert {FEED, ELEVATES} <= set(result.reasons), result
    assert not has_reason(result, COULD_NOT), result


@both_origins
def test_unproven_redirect_rejected_for_its_path_keeps_both_reasons(origin):
    result = classify("echo hi | sudo tee /etc/y </dev/fd/0", origin)
    assert (result.cls, result.rejected) == ("privileged", True), result
    assert {FEED, ELEVATES, DEV_FD} <= set(result.reasons), result


@both_origins
def test_exec_with_an_indirect_name_stays_rejected(origin):
    # `"${!r}"` gives no argument when `r` is `@`. The walker trusts no line that holds it, so
    # this one is rejected before the gate asks for a feed.
    result = classify('echo hi | { exec -a "${!r}" </etc/hostname; sudo ls; }', origin)
    assert (result.cls, result.rejected) == ("privileged", True), result
    assert ELEVATES in result.reasons and has_reason(result, "unparseable"), result


@both_origins
@pytest.mark.parametrize(
    "command,cls,rejected,reasons",
    [
        *(
            (command, "privileged", False, {NA, ELEVATES})
            for command in (
                # No feed on the line.
                "sudo ls",
                "sudo ls <&0",
                "sudo tee /etc/y </dev/stdin",
                "sudo tee /etc/y <stdin",
                # Another stdin is proven, also by a group.
                "echo hi | sudo tee /etc/y </etc/hostname",
                "echo hi | sudo tee /etc/y </dev/null",
                "echo hi | sudo tee /etc/y <&-",
                "echo hi | { sudo tee /etc/y; } </etc/hostname",
                # The feed goes to another command.
                "echo hi | cat </dev/stdin; sudo ls </dev/stdin",
                "echo hi | cat; sudo ls </dev/stdin",
                "echo hi | cat; sudo ls 0<&0",
            )
        ),
        *(
            (command, "privileged", False, {NA, ELEVATES, "session builtin"})
            for command in (
                "exec 2>/dev/null; sudo ls",
                "exec sudo ls </dev/stdin",
                "echo hi | exec sudo ls </etc/hostname",
                "echo hi | cat; exec sudo ls </dev/stdin",
                "echo hi | cat; e\\xec sudo ls </dev/stdin",
                'echo hi | cat; "exec" sudo ls </dev/stdin',
                "echo hi | cat; ex''ec sudo ls 2>/dev/null",
                # A lone `exec` puts its redirects on the shell, also when it has options.
                "echo hi | { exec </etc/hostname; sudo ls; }",
                "echo hi | { exec -- </etc/hostname; sudo ls; }",
                "echo hi | { exec -c </etc/hostname; sudo ls; }",
                "echo hi | { exec -a x </etc/hostname; sudo ls; }",
                "echo hi | { exec -l -cax </etc/hostname; sudo ls; }",
                "echo hi | { exec -cla x -- </etc/hostname; sudo ls; }",
                "echo hi | { exec -a -- </etc/hostname; sudo ls; }",
                'echo hi | { exec -a "$n" </etc/hostname; sudo ls; }',
                # An `!` or `@` that does not make the NAME of `-a` vanish.
                'echo hi | { exec -a "job-$!" </dev/null; sudo ls; }',
                'echo hi | { exec -a "${USER:-name@example}" </dev/null; sudo ls; }',
                'echo hi | { exec -a "${n@Q}$(id -un)@h!" </dev/null; sudo ls; }',
                "echo hi | { exec -a $'job@1!' </dev/null; sudo ls; }",
                "echo hi | (exec -a x </etc/hostname; sudo ls </dev/stdin)",
            )
        ),
        *(
            (command, "privileged", False, {NA, ELEVATES, HERE})
            for command in (
                # A copy of a descriptor that is not the feed.
                "sudo true 0<&2 2<<EOF\ndata\nEOF",
                # A here-document on descriptor 2, and descriptor 0 stays what it was.
                "sudo true 2<<E </dev/stdin\nhi\nE",
                "sudo true 2<<E <&0\nhi\nE",
                # The here-document feeds `cat`, not `sudo`.
                "cat << E | cat\nx\nE\nsudo ls </dev/stdin",
                "cat << 'E' | cat\nx\nE\nsudo ls <&0",
                "0<&0 <<E 2>&1 cat\nx\nE\necho hi | cat; sudo ls </dev/stdin",
            )
        ),
        *(
            (command, "privileged", False, {NA, ELEVATES, HERE, "session builtin"})
            for command in (
                "cat << E\nx\nE\nls | cat; exec sudo ls 2>/dev/null",
                "cat <<'exec' | cat\nx\nexec\n'exec' sudo ls </dev/stdin",
            )
        ),
        ("echo hi | cat </dev/stdin", "mutating", False, {NA}),
        ("sudo tee /etc/y </dev/fd/0", "privileged", True, {NA, ELEVATES, DEV_FD}),
    ],
)
def test_redirect_without_a_kept_feed_changes_nothing(command, cls, rejected, reasons, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == (cls, rejected), result
    assert set(result.reasons) == reasons, result


LONG = "; ls" * 800  # more than half of the walker allowance


@both_origins
@pytest.mark.parametrize(
    "command,cls",
    [
        # A `|` that is no pipe.
        ("cat </dev/stdin" + LONG + " # |", "mutating"),
        ("sudo ls </dev/stdin" + LONG + " # | >(", "privileged"),
        ("echo '| >('; sudo ls </dev/stdin" + LONG, "privileged"),
        ("sudo ls </dev/stdin || true" + LONG, "privileged"),
        ("case x in a|b) sudo ls </dev/stdin;; esac" + LONG, "privileged"),
        ("cat <<E\na|b\nE\nsudo ls </dev/stdin" + LONG, "privileged"),
        # A pipe, but no command that §5 names, or one whose stdin is proven.
        ("echo hi | cat </dev/stdin" + LONG, "mutating"),
        ("echo hi | sudo ls </etc/hostname" + LONG, "privileged"),
    ],
)
def test_only_a_pipe_and_an_elevating_command_cost_a_second_walk(command, cls, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == (cls, False), result
    assert not has_reason(result, COULD_NOT), result


def test_the_second_walk_spends_the_walker_allowance():
    result = classify("echo hi | sudo ls </dev/stdin" + LONG)
    assert result.rejected and has_reason(result, COULD_NOT), result
    assert has_reason(result, "work budget"), result


@both_origins
@pytest.mark.parametrize(
    "command,reasons",
    [
        ("PATH=/tmp/evil $(true)", ["assignment to PATH"]),
        ("LD_PRELOAD=/tmp/x.so $empty", ["assignment to LD_PRELOAD"]),
        ("coproc sudo tee /x", [ELEVATES, "coproc, whose command runs in a subshell"]),
    ],
)
def test_facts_of_issue_212(command, reasons, origin):
    result = classify(command, origin)
    assert (result.cls, result.rejected) == ("privileged", origin == "proposal"), result
    for reason in reasons:
        assert has_reason(result, reason), (reason, result)
    assert not has_reason(result, "prefix assignment"), result


def test_words_next_to_redirects_are_kept():
    # The invocation carries every word bash passes, also one written right against a
    # redirect operator (bash: `printf "<%s>" a /etc>out` writes `<a></etc>`).
    parse = shell()

    def words(command):
        (invocation,) = parse.shell_layer(command).invocations
        return [w.text for w in invocation.words], [
            (r.descriptor, r.operator) for r in invocation.redirects
        ]

    assert words("rm -rf />/dev/null") == (["rm", "-rf", "/"], [(None, ">")])
    assert words("sudo rm -rf /etc>x") == (["sudo", "rm", "-rf", "/etc"], [(None, ">")])
    assert words("rm -rf ~>/dev/null") == (["rm", "-rf", "~"], [(None, ">")])
    assert words("cat a3>f") == (["cat", "a3"], [(None, ">")])
    assert words('echo "3">f') == (["echo", "3"], [(None, ">")])
    assert words("echo x}>f") == (["echo", "x}"], [(None, ">")])
    # A real descriptor the tree left as a word is still taken as the descriptor.
    assert words("cat 0>&-") == (["cat"], [("0", ">&-")])
    assert words("echo {x}>f") == (["echo"], [("{x}", ">")])
    # No command word: the assignment is standalone, not a one-command prefix.
    (invocation,) = parse.shell_layer("PATH=/tmp/evil >/dev/null").invocations
    assert [(a.name, a.role) for a in invocation.assignments] == [("PATH", "standalone")]
    assert [w.text for w in invocation.words] == [""]


def test_rule3_literal_flag():
    parse = shell()

    def second_word(command):
        return parse.shell_layer(command).invocations[-1].words[1]

    assert not second_word("cat ~/x").literal
    assert second_word("cat '~'/x").literal
    assert second_word("cat \\~/x").literal
    assert second_word("cat '~'/x").text == "~/x"
    for command in (
        "cat $x",
        "cat `x`",
        "cat *.c",
        "cat a?",
        "cat [ab]",
        "cat {a,b}",
        'cat "$x"',
        "cat $'x'",
        "cat x=~/y",
        "cat a:~/y",
    ):
        assert not second_word(command).literal, command
    for command in ("cat plain", "cat 'a b'", 'cat "a b"', "cat a\\*b", "cat a=b"):
        assert second_word(command).literal, command
    value = parse.shell_layer("A=x:~/b").assignments[0].value
    assert not value.literal


# --- Rule 4 --------------------------------------------------------------------------

R4_OPERATORS = ("<", ">", ">>", ">|", "&>", "&>>", "<>", ">&", "<&")
R4_DESCRIPTORS = ("", "0", "1", "2", "3", "1" * 40, "{fd}")
R4_TARGETS = (
    "0",
    "1",
    "2",
    "-",
    "1-",
    "3",
    "$x",
    "3-",
    "out.txt",
    "~/f",
    "/dev/null",
    "/dev/fd/3",
    "/dev/fd/03",
    "//dev/fd/3",
    "/proc/self/fd/3",
    "/proc/self/root/dev/fd/3",
    "/proc/self/cwd/x",
    '"$f"',
    "/dev/f?/3",
    "/dev/@(fd)/3",
    "/dev/fd/3@(x|)",
    "../x",
)
R4_NON_LITERAL = {"$x", '"$f"', "/dev/f?/3", "/dev/@(fd)/3", "/dev/fd/3@(x|)"}


def rule4_allows(fd: str, op: str, target: str) -> bool:
    """Rule 4, written out from the brief."""
    if fd not in ("", "0", "1", "2"):
        return False
    if op in (">&", "<&"):
        if target in ("0", "1", "2", "-", "0-", "1-", "2-"):
            return True
        if op == "<&" or fd or re.fullmatch(r"[0-9]+-?", target):
            return False
    if target in R4_NON_LITERAL:
        return False
    path = target[1:] if target.startswith("~") else target
    if ".." in path.split("/"):
        return False
    if target.startswith("~") or not target.startswith("/"):
        # A relative or `~` target that may be a descriptor of 3 or more (`3`, `fd/3`).
        parts = [p for p in path.split("/") if p]
        if parts and parts[-1].isdigit() and int(parts[-1]) >= 3:
            if len(parts) == 1 or parts[-2] == "fd":
                return False
    if target.startswith("/"):
        norm = re.sub(r"/+", "/", target)
        if norm in ("/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr"):
            return True
        if norm.startswith(("/dev/tcp/", "/dev/udp/")):
            return True
        if norm.startswith(("/dev/", "/proc/", "/sys/")):
            return False
    return True


def rule4_table() -> list[tuple[str, bool]]:
    # tree-sitter-bash 0.25.1 has no `<>` after a command's arguments: every `<>` input
    # here parses with an ERROR node, so Rule 1's untrusted-redirect clause rejects it
    # whatever Rule 4 says (`test_rule4_judge_alone` checks Rule 4 on its own).
    # Bash takes no descriptor before `&>`/`&>>`: in `echo x 3&>f` the `3` is an argument
    # and both stdout and stderr go to `f`, so the row is judged as a bare `&>f`.
    return [
        (
            f"echo x {fd}{op}{target}",
            op != "<>" and rule4_allows("" if op in ("&>", "&>>") else fd, op, target),
        )
        for op in R4_OPERATORS
        for fd in R4_DESCRIPTORS
        for target in R4_TARGETS
    ]


def test_rule4_redirect_table():
    wrong = []
    for command, allowed in rule4_table():
        result = classify(command)
        assert not has_reason(result, COULD_NOT), (command, result)
        if result.rejected is allowed:
            wrong.append((command, allowed, result.reasons))
    assert wrong == []


def test_rule4_judge_alone():
    parse = shell()
    wrong = []
    for op in R4_OPERATORS:
        for fd in R4_DESCRIPTORS:
            for target in R4_TARGETS:
                accepted = parse.judge_redirect(fd or None, op, parse.make_word(target))[0]
                if accepted is not rule4_allows(fd, op, target):
                    wrong.append((fd, op, target, accepted))
    assert wrong == []
    for op in (">&-", "<&-"):
        for fd in R4_DESCRIPTORS:
            accepted = parse.judge_redirect(fd or None, op, None)[0]
            assert accepted is (fd in ("", "0", "1", "2")), (fd, op)


def test_rule4_spec_rows_and_exempt_forms():
    check(Case("echo hi >&3", None, True, REJ))
    check(Case("ls > ~/.bashrc", "mutating", False, OUT))
    check(Case("cat </dev/tcp/example.org/80", "mutating", False, "/dev/tcp"))
    for redirect in (">/dev/null", "2>&1", "1>&2", ">&2", "2>/dev/null"):
        result = classify(f"echo x {redirect}")
        assert result.reasons == (NA,), (redirect, result)
    for command in ("exec 3>&-", "{a[0]}>x", "{a[0]}>&-", "echo {fd}>x", "echo x 3>&1-"):
        assert classify(command).rejected, command


def test_rule4_relative_targets_that_may_be_a_descriptor():
    # With the cwd at /dev/fd (or ~ there), `>3` writes to fd 3, the control channel.
    for command in (
        "printf p >3",
        "printf p >03",
        "printf p 2>fd/3",
        "cat <self/fd/4",
        "printf p >~/3",
        "cd /dev/fd && printf 'p\\n' >3",
        "HOME=/dev/fd; printf 'p\\n' >~/3",
    ):
        check(Case(command, None, True, "descriptor 3 or higher"))
    for command in ("printf p >2", "printf p >out/3", "printf p >3x", "printf p >~/f"):
        assert not classify(command).rejected, command


def test_rule4_relative_targets_after_the_cwd_moves():
    moved = "the command moves where the gate cannot place it"
    for command in (
        "cd /dev && echo x >sda",
        'cd "$d" && echo x >f',
        "cd - && echo x >f",
        "cd .. && echo x >f",
        "popd; echo x >f",
        "CDPATH=/dev; cd fd; echo x >f",
        "HOME=/dev; echo x >~/sda",
        "eval x; echo y >f",
        "trap 'cd /dev' DEBUG; echo y >f",
        "f() { cd /dev; }; f; echo y >sda",
        "$cmd; echo y >f",
        "while :; do echo y >f; cd /dev; done",
    ):
        check(Case(command, None, True, moved))
    # A literal move outside /dev, /proc and /sys keeps relative targets placed; where
    # the session's own cwd is, is the live layer's check (§8.1).
    for command in (
        "cd /tmp && echo x >out.txt",
        "cd build && make >log",
        "cd && echo x >f",
        "cd -P /tmp && echo x >f",
        "pushd /tmp; echo x >f",
        "HOME=/home/u; echo x >~/f",
        "cd /dev; echo x >/dev/null",
    ):
        assert not classify(command).rejected, command
    # `eval` may define an alias that changes how bash reads the rest of the line, so
    # bashwalker treats the text after it as untrusted, absolute targets included.
    assert classify("eval x; echo y >/tmp/abs").rejected


def test_single_bracket_test_redirects():
    # tree-sitter-bash reads `>`/`<` inside `[ ]` as test operators; bash runs `[` as a
    # command and performs them as redirections.
    for command in ("[ x > /dev/fd/3 ]", "[ a < b ]", "[ -n x ] && [ y > z ]"):
        for origin in ("typed", "proposal"):
            check(Case(command, None, True, "inside [ ]", origin=origin))
    parse = shell()
    assert any("inside [ ]" in f for f in parse.shell_layer("[ x > y ]").untrusted)
    # `[[ ]]` compares strings, and an escaped `\>` in `[ ]` is an argument.
    for command in ("[[ a < b ]]", "[ a \\> b ]"):
        assert not classify(command).rejected, command


# --- Rule 5 --------------------------------------------------------------------------


@pytest.mark.parametrize("unit", ["$[", "a=(", "${"])
def test_rule5_size_cap_at_8_kib(unit):
    command = (unit * 8192)[:8192]
    assert len(command.encode()) == 8192
    start = time.monotonic()
    result = gate().classify(command, target_id="ubuntu-26.04")
    assert time.monotonic() - start < 5.0
    assert_clean(result.reasons)
    assert not has_reason(result, "input over 8 KiB"), result


def test_rule5_over_cap_is_never_parsed(monkeypatch):
    calls = []

    def boom(data):
        calls.append(len(data))
        raise AssertionError("parser reached")

    import bashwalker.core

    monkeypatch.setattr(bashwalker.core, "parse_source", boom)
    for command in ("a" * 8193, "é" * 4096 + "a"):
        result = classify(command)
        assert (result.cls, result.rejected) == ("privileged", True), result
        assert result.reasons == (COULD_NOT, "input over 8 KiB")
    assert calls == []


def test_rule5_work_budget_and_failures(monkeypatch):
    deep = "echo " + "$(echo " * 150 + ")" * 150
    chain = "echo " + "$(:)" * 1500
    for command in (deep, chain):
        assert len(command.encode()) <= 8192
        result = classify(command)
        assert (result.cls, result.rejected) == ("privileged", True), result
        assert has_reason(result, COULD_NOT), result
    assert has_reason(classify(deep), "nesting too deep")
    assert has_reason(classify(chain), "work budget")
    with monkeypatch.context() as m:
        import bashwalker.core

        m.setattr(bashwalker.core, "untrusted_features", lambda *a: 1 / 0)
        result = classify("ls")
        assert (result.cls, result.rejected) == ("privileged", True)
        assert result.reasons == (COULD_NOT, "internal error (ZeroDivisionError)")
    with monkeypatch.context() as m:
        from nl_shell.gate import rules

        m.setattr(rules, "classify", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("x")))
        assert classify("ls").reasons[0] == COULD_NOT
    for bad in (None, 3, b"ls"):
        assert gate().classify(bad, target_id="ubuntu-26.04").reasons[0] == COULD_NOT
    assert gate().classify("ls", target_id="ubuntu-26.04", origin="model").reasons[0] == COULD_NOT
    assert gate().classify("ls", target_id="ubuntu-26.04", label="safe").reasons[0] == COULD_NOT


# --- Rule 6 --------------------------------------------------------------------------


def test_rule6_reasons_never_carry_raw_input():
    result = classify("function f$'\x1b' { :; }")
    joined = "".join(result.reasons)
    assert ESC not in joined
    assert has_reason(result, "\\x1b"), result
    for command in (
        "f\x1b() { :; }",
        "echo x >'a\x1bb'",
        "echo x >'\u202e'",
        "echo x 3>'a\nb'",
        "PAGER\u200b=x ls",
        "ls \x9b",
    ):
        for origin in ("typed", "proposal"):
            classify(command, origin)
    for command in all_inputs():
        for origin in ("typed", "proposal"):
            classify(command, origin)


# --- regression table ----------------------------------------------------------------


@pytest.mark.parametrize("case", REGRESSION, ids=lambda c: repr(c.command)[:60])
def test_regression_table(case):
    check(case)


def test_regression_table_from_vectors():
    cases = vector_cases()
    assert len(cases) >= 9
    from nl_shell import targets

    # The vectors describe the shipped target, with its allowlist.
    selected = {"target": targets.load("ubuntu-26.04")}
    if "target" not in inspect.signature(gate().classify).parameters:
        selected = {}  # a gate without the allowlist must fail on the reason, not the keyword
    for case in cases:
        check(case, **selected)


def test_nothing_is_read_only():
    for command in all_inputs():
        for origin in ("typed", "proposal"):
            assert classify(command, origin).cls != "read-only", command


# --- other spec rules ----------------------------------------------------------------


def read_only_for(word: str):
    """A command layer that calls ``word`` read-only and everything else mutating."""
    from nl_shell.gate import rules

    def fake(invocation, policy, proposal, **kwargs):
        if invocation.words[0].text == word:
            return rules.Verdict("read-only")
        return rules.Verdict("mutating", (NA,))

    return fake


def test_model_label(monkeypatch):
    from nl_shell.gate import live, rules

    assert classify("true", label="destructive").cls == "destructive"
    assert classify("true", label="read-only").cls == "mutating"
    monkeypatch.setattr(rules, "classify", read_only_for("true"))
    assert classify("true", label="destructive").cls == "destructive"
    result = classify("true", label="read-only")
    assert result.cls == "mutating"
    assert has_reason(result, live.NOT_IMPLEMENTED)


def test_live_stub(monkeypatch):
    from nl_shell.gate import live, rules

    assert live.NOT_IMPLEMENTED == "live-session resolution not implemented"
    monkeypatch.setattr(rules, "classify", read_only_for("ls"))
    result = classify("ls")
    assert (result.cls, result.rejected) == ("mutating", False)
    # No target was passed, so §8 has no list and no cwd to clear the command with (#190).
    assert result.reasons == (
        live.NOT_IMPLEMENTED,
        "sensitive locations unavailable",
        "file assessment context unavailable",
    )
    invocation = shell().shell_layer("ls").invocations[0]
    direct = live.resolve(invocation, rules.Verdict("read-only"))
    assert (direct.cls, direct.reasons) == ("mutating", (live.NOT_IMPLEMENTED,))
    kept = rules.Verdict("destructive", ("y",))
    assert live.resolve(invocation, kept) == kept


def test_walk_reaches_every_simple_command(monkeypatch):
    from nl_shell.gate import rules

    seen = []

    def record(invocation, policy, proposal, **kwargs):
        seen.append((invocation.kind, invocation.words[0].text))
        return rules.Verdict("mutating", (NA,))

    monkeypatch.setattr(rules, "classify", record)
    command = (
        "a | b; c && (d) || { e; }; if f; then g; elif h; then i; else j; fi; "
        "while k; do l; done; for x in 1; do m; done; case x in y) n;; esac; "
        "fn() { o; }; echo $(p) `q`; export R=1; unset S"
    )
    classify(command)
    words = {w for _, w in seen}
    assert set("abcdefghijklmnopq") <= words
    assert ("declaration", "export") in seen
    assert ("unset", "unset") in seen


def test_shell_layer_reasons():
    assert has_reason(classify("ls >out"), OUT)
    assert not has_reason(classify("/usr/bin/rm x"), "path outside")
    assert not has_reason(classify("//usr/bin/rm x"), "path outside")
    assert has_reason(classify("/usr/bin/../../tmp/rm x"), "path outside")
    assert has_reason(classify("PATH=x"), "assignment to PATH")
    assert has_reason(classify("declare PS4=x"), "assignment to PS4")
    assert has_reason(classify("PERL5LIB=x"), "assignment to PERL5LIB")
    assert classify("PAGER=sh git log").cls == "mutating"  # a prefix only lasts one command
    assert classify("A=1 SUDO_PROMPT=x").rejected


def test_result_has_session_log_shape():
    result = classify("ls >out")
    assert result.as_log() == {
        "class": "mutating",
        "reasons": [OUT + ": >out", NA],
        "rejected": False,
    }


# --- vectors loader ------------------------------------------------------------------


def test_vectors_file_loads():
    from nl_shell.gate import vectors

    loaded = vectors.load_target("ubuntu-26.04")
    assert loaded == vectors.load(VECTORS)
    assert {v.row for v in loaded} >= {7, 13, 14, 15, 16, 19, 20, 23, 25, 30, 31}
    text = VECTORS.read_text(encoding="utf-8")
    assert "#192" in text and "landed so far" in text


GOOD = 'command = "ls"\norigin = "typed"\nrejected = false\nclass = "mutating"\n'


@pytest.mark.parametrize(
    "body,needle",
    [
        (GOOD.replace('command = "ls"\n', ""), "missing required key `command`"),
        (GOOD.replace('origin = "typed"\n', ""), "missing required key `origin`"),
        (GOOD.replace("rejected = false\n", ""), "missing required key `rejected`"),
        (GOOD.replace("rejected = false", "rejected = true"), "`class` must be absent"),
        (GOOD.replace('class = "mutating"\n', ""), "missing `class`"),
        (GOOD.replace('"mutating"', '"harmless"'), "`class` must be one of"),
        (GOOD + 'label = "harmless"\n', "`label` must be one of"),
        (GOOD.replace('"typed"', '"model"'), "`origin` must be one of"),
        (GOOD + 'colour = "red"\n', "unknown key `colour`"),
    ],
)
def test_vectors_loader_rejects(tmp_path, body, needle):
    from nl_shell.gate import vectors

    path = tmp_path / "gate-vectors.toml"
    path.write_text(f"[[vector]]\n{GOOD}\n[[vector]]\nrow = 4\n{body}", encoding="utf-8")
    with pytest.raises(vectors.VectorError) as info:
        vectors.load(path)
    message = str(info.value)
    assert needle in message
    assert "vector 2" in message and "row 4" in message


def test_vectors_loader_rejects_invalid_toml(tmp_path):
    from nl_shell.gate import vectors

    path = tmp_path / "gate-vectors.toml"
    path.write_text("[[vector]\ncommand = ", encoding="utf-8")
    with pytest.raises(vectors.VectorError, match="not valid TOML"):
        vectors.load(path)
