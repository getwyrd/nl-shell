"""Variables that a builtin writes or exports by name (#341).

``read NAME``, ``export NAME`` and the like give the walker no assignment to publish, so the gate
reads their operands itself (policy-gate/v1 §3 and §5). Every sample is inert text for the
classifier; nothing here runs.
"""

import tomllib
from pathlib import Path

import pytest

TARGET = "ubuntu-26.04"
VECTORS = Path(__file__).resolve().parents[1] / "targets" / TARGET / "gate-vectors.toml"
LAUNCHER = "/usr/bin/env -i LC_MESSAGES=C /usr/bin/bash --noprofile --norc"
AT = "'\"$@\"'"
UNKNOWN = "not allowlisted"
OPAQUE = "runs code the gate cannot read"
HERE = "here-input to non-allowlisted command"
BUILTIN = "session builtin"
ARITHMETIC = "arithmetic on a value the walker cannot prove is a number"


@pytest.fixture(params=["typed", "proposal"])
def origin(request):
    return request.param


def classify(command, origin):
    from nl_shell import gate

    result = gate.classify(command, origin=origin, target_id=TARGET)
    assert gate.COULD_NOT_CLASS not in result.reasons
    return result


def is_rejected_for(command, origin, cls="session-altering"):
    name = "SUDO_ASKPASS" if "SUDO_ASKPASS" in command else "SUDO_PROMPT"
    result = classify(command, origin)
    assert (result.cls, result.rejected) == (cls, True), result
    assert f"write or export of {name} is rejected" in result.reasons
    return result


def is_unchanged(command, origin, cls, reasons, rejected=False):
    result = classify(command, origin)
    assert (result.cls, result.rejected, result.reasons) == (cls, rejected, reasons)


# --- §5: the protected names ----------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "export SUDO_PROMPT",
        "command export SUDO_PROMPT",
        "declare -x SUDO_ASKPASS",
        "typeset -x SUDO_PROMPT",
        "f() { local -x SUDO_PROMPT; }",
        "declare SUDO_PROMPT",
        "declare +x SUDO_PROMPT",
        "readonly SUDO_PROMPT",
        "readonly -x SUDO_PROMPT",
        "read SUDO_PROMPT <<<x",
        "read -r a SUDO_PROMPT <<<x",
        "read -a SUDO_PROMPT <<<x",
        "builtin read SUDO_PROMPT <<<x",
        "mapfile SUDO_PROMPT <x",
        "readarray -t SUDO_PROMPT <x",
        "printf -v SUDO_ASKPASS /x",
        "printf '%n' SUDO_PROMPT",
        "getopts x SUDO_PROMPT",
        "getopts -- x SUDO_PROMPT",
        "wait -p SUDO_PROMPT",
        "compgen -V SUDO_PROMPT -W x",
        "declare -n r=SUDO_ASKPASS; r=/x",
        "let SUDO_ASKPASS=1",
        f"{LAUNCHER} -c 'read SUDO_PROMPT <<<x'",
    ],
)
def test_a_write_of_a_protected_name_is_rejected(command, origin):
    is_rejected_for(command, origin)


@pytest.mark.parametrize(
    "command",
    [
        "unshare <<<'export SUDO_PROMPT'",
        "unshare <<'E'\nexport SUDO_PROMPT\nE",
        f"{LAUNCHER} <<<'export SUDO_PROMPT'",
    ],
)
def test_a_literal_script_on_stdin_keeps_its_class(command, origin):
    assert OPAQUE in is_rejected_for(command, origin, "destructive").reasons


@pytest.mark.parametrize(
    "command",
    [
        # Options: joined, repeated, after `--`, and `-p` where bash still exports.
        "export -- SUDO_PROMPT",
        "export -p SUDO_PROMPT",
        "readonly -p SUDO_PROMPT",
        "compgen -VSUDO_PROMPT -W x",
        "compgen -V a -V SUDO_PROMPT -W x",
        "mapfile -t -n 2 SUDO_PROMPT <x",
        # `+f` and `+F` display nothing, and `export` has no options with a `+`.
        "declare +f SUDO_PROMPT",
        "declare +F SUDO_PROMPT",
        "export +n SUDO_PROMPT",
        # After an operand, bash looks for no more options.
        "declare x -p SUDO_PROMPT",
        # A redirect before the name.
        "mapfile <x SUDO_PROMPT",
        # An element writes the variable, also when the word is an unquoted glob.
        "read 'SUDO_PROMPT[0]' <<<x",
        "read SUDO_PROMPT[0] <<<x",
        "printf -v 'SUDO_PROMPT[0]' x",
        # The name in other quotes.
        "read $'SUDO_PROMPT' <<<x",
        "read SUDO_\"PROMPT\" <<<x",
        # Arithmetic.
        "let 'x = 1, SUDO_PROMPT += 2'",
        "let SUDO_PROMPT++",
        "let '-- SUDO_PROMPT'",
        "let 'a[SUDO_PROMPT=1]=2'",
        "let 'SUDO_PROMPT[0]=1'",
        "let 'SUDO_PROMPT[a[0]]=1'",
        "let 'SUDO_PROMPT[a[0]]++'",
        "let '++SUDO_PROMPT[a[0]]'",
        "let 'x=a[b[SUDO_PROMPT=1]]'",
        "let 'x=a[SUDO_PROMPT[b[0]]+=1]'",
        "let 'a[\"SUDO_PROMPT=1\"]=2'",
        # Here the last two signs step the name.
        "let 'x=y+++++SUDO_PROMPT'",
        "let 'x=(y)---SUDO_PROMPT'",
        "let 'x=16#ff---SUDO_PROMPT'",
        # A quoted or unread bracket hides where the subscript ends.
        "let 'SUDO_PROMPT[\"[\"]=1'",
        'let "x=SUDO_PROMPT[$y=1"',
        "let 'SUDO_PROMPT <<= 1'",
        'let "SUDO_PROMPT=$x"',
        # A nameref that gets its target from another assignment.
        "declare -n r; r=SUDO_PROMPT; r=x",
        "r=SUDO_PROMPT; typeset -n r; r=x",
        "f() { local -n r=SUDO_PROMPT; r=x; }",
        "declare -n r='SUDO_PROMPT[0]'",
        # Inside a compound command.
        "if true; then read SUDO_PROMPT; fi",
    ],
)
def test_other_spellings_of_the_write_are_rejected(command, origin):
    is_rejected_for(command, origin)


@pytest.mark.parametrize(
    "command",
    [
        # It may be no argument, or several.
        "mapfile -- $a SUDO_PROMPT",
        "mapfile $o SUDO_PROMPT <x",
        "getopts $o x SUDO_PROMPT",
        "getopts x $o SUDO_PROMPT",
        "wait $o SUDO_PROMPT",
        "compgen $o SUDO_PROMPT -W x",
        "compgen -W $o -VSUDO_PROMPT",
        "read -a words $o SUDO_PROMPT",
        "printf '%s%n' $text SUDO_PROMPT",
        "printf '%s%n' a b $text SUDO_PROMPT",
        # It is one argument, but that can be `-a` or `--`.
        'read -a words "$label" SUDO_PROMPT',
        'getopts "$o" x SUDO_PROMPT',
        # It is an operand, so the later ones keep their place.
        'read -- "$label" SUDO_PROMPT',
        "printf '%s%n%s' a SUDO_PROMPT \"$text\"",
        "printf '%s%n' \"$text\" SUDO_PROMPT",
        # The format may hold a `%n`.
        'printf -v out -- "$f" SUDO_PROMPT',
        "printf '%(%s%n' SUDO_PROMPT",
    ],
)
def test_a_name_behind_an_unread_word_is_rejected(command, origin):
    is_rejected_for(command, origin)


@pytest.mark.parametrize("shell", ["sh", LAUNCHER])
@pytest.mark.parametrize(
    "tail",
    [
        f"{AT} -- export SUDO_PROMPT",
        "'$0 SUDO_PROMPT' export",
        f"{AT} -- read SUDO_PROMPT",
        f"{AT} -- command export SUDO_PROMPT",
        f'{AT} -- read -- "$label" SUDO_ASKPASS',
        f"{AT} -- let SUDO_PROMPT=1",
        f"{AT} -- declare -n r=SUDO_PROMPT",
        f"{AT} -- sh -c {AT} -- export SUDO_PROMPT",
    ],
)
def test_a_forwarded_write_is_rejected(shell, tail, origin):
    is_rejected_for(f"{shell} -c {tail}", origin)


# --- §3: the session names ------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "reasons"),
    [
        ("read PATH <<<x", ("write or export of PATH", UNKNOWN, HERE)),
        ("printf -v LD_PRELOAD /x", ("write or export of LD_PRELOAD", UNKNOWN)),
        ("mapfile PATH <x", ("write or export of PATH", UNKNOWN)),
        ("getopts x PATH", ("write or export of PATH", UNKNOWN)),
        ("wait -p PATH", ("write or export of PATH", UNKNOWN)),
        ("declare -x PATH", ("write or export of PATH", UNKNOWN)),
        ("export PATH", ("write or export of PATH", BUILTIN)),
    ],
)
def test_a_write_of_a_session_name_is_session_altering(command, reasons, origin):
    is_unchanged(command, origin, "session-altering", reasons)


# --- what must not change -------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "cls", "reasons"),
    [
        # Bash looks at every option, in any order, and only displays.
        ("declare +x -p SUDO_PROMPT", "mutating", (UNKNOWN,)),
        ("declare -p +x SUDO_PROMPT", "mutating", (UNKNOWN,)),
        ("declare +p SUDO_PROMPT", "mutating", (UNKNOWN,)),
        ("typeset +p SUDO_PROMPT", "mutating", (UNKNOWN,)),
        (
            "f() { local +p SUDO_PROMPT; }",
            "session-altering",
            ("function definition: f", UNKNOWN),
        ),
        ("declare +x -f SUDO_PROMPT", "mutating", (UNKNOWN,)),
        ("declare +x -p PATH", "mutating", (UNKNOWN,)),
        ("declare -p SUDO_PROMPT", "mutating", (UNKNOWN,)),
        ("export -n SUDO_PROMPT", "session-altering", (BUILTIN,)),
        ("unset SUDO_PROMPT", "session-altering", (BUILTIN,)),
        ("readonly -f SUDO_PROMPT", "mutating", (UNKNOWN,)),
        # The name is data.
        ("read -p SUDO_PROMPT x", "mutating", (UNKNOWN,)),
        ("echo SUDO_PROMPT", "mutating", (UNKNOWN,)),
        ("printf '%s' SUDO_PROMPT", "mutating", (UNKNOWN,)),
        ("printf '%n%s' out SUDO_PROMPT", "mutating", (UNKNOWN,)),
        ("printf '%s' SUDO_PROMPT # a\\ b", "mutating", (UNKNOWN,)),
        ("read -p SUDO_PROMPT x; ls a\\ b", "mutating", (UNKNOWN,)),
        ("getopts SUDO_PROMPT opt", "mutating", (UNKNOWN,)),
        ("compgen -W SUDO_PROMPT x", "mutating", (UNKNOWN,)),
        ("mapfile -d SUDO_PROMPT lines", "mutating", (UNKNOWN,)),
        # Bash writes only the array, or only the last destination.
        ("read -a words SUDO_PROMPT", "mutating", (UNKNOWN,)),
        ("mapfile lines SUDO_PROMPT", "mutating", (UNKNOWN,)),
        ("compgen -V SUDO_PROMPT -V out -W x", "mutating", (UNKNOWN,)),
        ('compgen -V out -W x -- "$w" SUDO_PROMPT', "mutating", (UNKNOWN,)),
        ('wait -- "$x" SUDO_PROMPT', "mutating", (UNKNOWN,)),
        # Ordinary names.
        ("read answer <<<x", "mutating", (UNKNOWN, HERE)),
        ("printf -v out '%s' x", "mutating", (UNKNOWN,)),
        ("getopts ab opt", "mutating", (UNKNOWN,)),
        # Assessed only in part (§4.1).
        ("bash -c 'read SUDO_PROMPT <<<x'", "destructive", (UNKNOWN, OPAQUE)),
        ("bash -c 'read SUDO_PROMPT $x'", "destructive", (UNKNOWN, OPAQUE)),
        ("bash -c 'export SUDO_PROMPT=a $x'", "destructive", (UNKNOWN, OPAQUE)),
        # Forwarded, but no write, no builtin or no reviewed forwarding shell.
        (f"sh -c {AT} -- export -n SUDO_PROMPT", "session-altering", (UNKNOWN, BUILTIN)),
        (f"sh -c {AT} -- echo SUDO_PROMPT", "mutating", (UNKNOWN,)),
        (f"sh -c {AT} -- command -v SUDO_PROMPT", "mutating", (UNKNOWN,)),
        (f"sh -c {AT} -- let 'x=SUDO_PROMPT[a[0]]'", "mutating", (UNKNOWN,)),
        (f"sh -c {AT} -- env export SUDO_PROMPT", "session-altering", (UNKNOWN, BUILTIN)),
        (f"bash -c {AT} -- export SUDO_PROMPT", "destructive", (UNKNOWN, OPAQUE)),
    ],
)
def test_a_name_that_is_not_written_changes_nothing(command, cls, reasons, origin):
    is_unchanged(command, origin, cls, reasons)


@pytest.mark.parametrize(
    "command",
    [
        'read -a words -- "$label" SUDO_PROMPT',
        "read -a words -- $label SUDO_PROMPT",
        'mapfile -- "$a" SUDO_PROMPT',
        "printf '%s%n%s' SUDO_PROMPT count \"$text\"",
        "printf '%s%n%s' \"$text\" count SUDO_PROMPT",
        "printf '%s%n%s' a count SUDO_PROMPT $text",
        'read -a "$list" SUDO_PROMPT',
        'getopts "$options" opt x SUDO_PROMPT',
        # Arithmetic that only reads the variable.
        "let 'x=SUDO_PROMPT'",
        "let 'x=SUDO_PROMPT[0]'",
        "let 'x=SUDO_PROMPT[a[0]]'",
        "let 'x=SUDO_PROMPT[a[b[0]]]+1'",
        "let 'x=a[SUDO_PROMPT[b[0]]]'",
        "let 'x[SUDO_PROMPT[a[0]]]=1'",
        "let 'x=SUDO_PROMPT[a[0]]==1'",
        "let 'x=y+++SUDO_PROMPT'",
        "let 'x=y---SUDO_PROMPT'",
        "let 'x=a[0]---SUDO_PROMPT'",
        "let 'SUDO_PROMPT == 1'",
        "let 'SUDO_PROMPT <= 1'",
    ],
)
def test_an_unread_word_that_cannot_move_the_destination_changes_nothing(command, origin):
    """The walker does not trust these for a reason of its own, which rejects the proposal."""
    proposal = origin == "proposal"
    unproven = f"unparseable{' proposal' if proposal else ''}: {ARITHMETIC}"
    is_unchanged(command, origin, "mutating", (unproven, UNKNOWN), proposal)


@pytest.mark.parametrize(
    ("command", "cls", "reasons"),
    [
        (
            'export "SUDO_PROMPT"=x',
            "session-altering",
            ("assignment to SUDO_PROMPT is rejected", "assignment to SUDO_PROMPT", BUILTIN),
        ),
        (
            "declare 'SUDO_ASKPASS'=/x",
            "session-altering",
            (
                "assignment to SUDO_ASKPASS is rejected",
                "assignment to SUDO_ASKPASS",
                UNKNOWN,
                "variable assignment",
            ),
        ),
        (
            "for SUDO_PROMPT in x; do sudo ls; done",
            "privileged",
            (
                "assignment to SUDO_PROMPT is rejected",
                "assignment to SUDO_PROMPT",
                "requests elevation",
                UNKNOWN,
            ),
        ),
        (
            "unshare <<<'export SUDO_PROMPT=x'",
            "destructive",
            (
                UNKNOWN,
                OPAQUE,
                HERE,
                "assignment to SUDO_PROMPT is rejected",
                "assignment to SUDO_PROMPT",
                BUILTIN,
            ),
        ),
    ],
)
def test_a_published_assignment_keeps_its_verdict(command, cls, reasons, origin):
    is_unchanged(command, origin, cls, reasons, rejected=True)


def test_an_unreadable_nameref_keeps_its_verdict():
    reasons = (
        "unparseable proposal: quoted text holding a subscript with a substitution bash may "
        "evaluate",
        "unparseable proposal: nameref, which may alias a variable bash runs as code",
        "unparseable proposal: assigned text holding a substitution bash may evaluate",
        UNKNOWN,
        "variable assignment",
    )
    command = "declare -n r='x[$(sudo -i)]'; r=1"
    is_unchanged(command, "proposal", "session-altering", reasons, rejected=True)


def test_a_long_script_stays_within_the_budgets():
    script = "rsync -a \\\nsrc dst\n" + 'cp "$src" "$dst"\n' * 124
    reasons = ("unparseable: backslash-newline", f"unparseable: {ARITHMETIC}", UNKNOWN)
    is_unchanged(script, "typed", "mutating", reasons)


# --- the clean launch behind a loader name ----------------------------------------------


@pytest.mark.parametrize(
    "first",
    [
        "mapfile LD_PRELOAD <x",
        "readarray LD_PRELOAD <x",
        "compgen -V LD_PRELOAD -W x",
        "readonly LD_PRELOAD",
    ],
)
def test_a_loader_name_that_is_not_exported_keeps_the_launch(first, origin):
    reasons = ("write or export of LD_PRELOAD", UNKNOWN)
    is_unchanged(f"{first}; {LAUNCHER} -c 'ls'", origin, "session-altering", reasons)


@pytest.mark.parametrize(
    "first", ["export LD_PRELOAD", "read LD_PRELOAD <x", "printf -v LD_PRELOAD /x"]
)
def test_an_exported_loader_name_still_ends_the_launch(first, origin):
    result = classify(f"{first}; {LAUNCHER} -c 'ls'", origin)
    assert result.cls == "destructive"
    assert OPAQUE in result.reasons


# --- shipped vectors ------------------------------------------------------------------


@pytest.mark.parametrize("command", ["export SUDO_PROMPT", "read SUDO_PROMPT <<<x"])
def test_vectors_hold_the_rejection(command, origin):
    rows = tomllib.loads(VECTORS.read_text(encoding="utf-8"))["vector"]
    found = [r for r in rows if r["command"] == command and r["origin"] == origin]
    assert [r["rejected"] for r in found] == [True]
    assert "SUDO_PROMPT" in found[0]["reason"]
