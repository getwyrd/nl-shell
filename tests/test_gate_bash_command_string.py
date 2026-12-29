"""Literal Bash command strings under the reviewed Ubuntu 26.04 launcher."""

import shlex

import pytest

from nl_shell import gate

ENV = "/usr/bin/env -i LC_MESSAGES=C"
BASH = "/usr/bin/bash --noprofile --norc"
LAUNCHER = f"{ENV} {BASH}"
OPAQUE = "runs code the gate cannot read"


def command_string(text):
    return f"{LAUNCHER} -c {shlex.quote(text)}"


def classify(command, origin="typed", *, label=None):
    return gate.classify(command, target_id="ubuntu-26.04", origin=origin, label=label)


@pytest.mark.parametrize("origin", ["typed", "proposal"])
def test_literal_command_string(origin):
    direct = classify("true", origin)
    assert (direct.cls, direct.rejected, direct.reasons) == (
        "mutating",
        False,
        ("not allowlisted",),
    )
    assert classify(command_string("true"), origin) == direct
    assert classify(f"{LAUNCHER} <<< 'true'", origin) == direct


@pytest.mark.parametrize(
    ("origin", "reason", "rejected"),
    [
        ("typed", "unparseable: ", False),
        ("proposal", "unparseable proposal: ", True),
    ],
)
def test_nested_syntax_error(origin, reason, rejected):
    direct = classify("true &&", origin)
    assert direct.rejected is rejected
    parse_reason = next(r for r in direct.reasons if r.startswith(reason))
    result = classify(command_string("true &&"), origin)
    assert (result.cls, result.rejected) == (direct.cls, rejected)
    assert parse_reason in result.reasons
    assert OPAQUE not in result.reasons


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("export SUDO_PROMPT=x", "assignment to SUDO_PROMPT is rejected"),
        ("sudo -S true", "forbidden stdin option"),
        ("true >/dev/fd/3", "redirection rejected"),
    ],
)
def test_nested_policy(origin, text, reason):
    direct = classify(text, origin)
    result = classify(command_string(text), origin)
    assert direct.rejected and result.rejected
    assert result.cls == direct.cls
    assert any(reason in r for r in direct.reasons)
    assert set(direct.reasons) <= set(result.reasons)


MOVED = "the command moves where the gate cannot place it"


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize(
    ("outer", "target"),
    [("cd /dev && ", "sda"), ("cd /proc && ", "f"), ('cd "$d" && ', "f")],
)
@pytest.mark.parametrize("depth", [1, 2])
def test_outer_cwd_move_reaches_nested_redirects(origin, outer, target, depth):
    # The launched Bash inherits the outer cwd, so the direct form's Rule 4 rejection holds.
    text = f"echo x >{target}"
    direct = classify(outer + text, origin)
    assert direct.rejected and any(MOVED in r for r in direct.reasons)
    for _ in range(depth):
        text = command_string(text)
    result = classify(outer + text, origin)
    assert result.rejected
    assert any(MOVED in r for r in result.reasons)


@pytest.mark.parametrize("origin", ["typed", "proposal"])
def test_placed_outer_cwd_keeps_nested_redirects(origin):
    result = classify("cd /tmp && " + command_string("echo x >f"), origin)
    assert not result.rejected
    assert not any(MOVED in r for r in result.reasons)


def test_outer_label_keeps_nested_rejection():
    result = classify(command_string("export SUDO_PROMPT=x"), "proposal", label="privileged")
    assert (result.cls, result.rejected) == ("privileged", True)
    assert "model labelled it privileged" in result.reasons
    assert "assignment to SUDO_PROMPT is rejected" in result.reasons


def test_outer_rejection_and_deeper_assessment_survive():
    nested = command_string(command_string("true &&"))
    result = classify(f"sudo -S true; {nested}", "proposal")
    assert (result.cls, result.rejected) == ("privileged", True)
    parse_reason = next(r for r in classify("true &&", "proposal").reasons if "unparseable" in r)
    assert parse_reason in result.reasons
    assert "forbidden stdin option" in result.reasons
    assert OPAQUE not in result.reasons


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize(
    "command",
    [
        "bash -c 'true'",
        f"{ENV} /usr/bin/rbash --noprofile --norc -c 'true'",
        f"{LAUNCHER} -O extglob -c 'true'",
        f"{LAUNCHER} -c 'true' arg",
        f"{LAUNCHER} -c 'true' <<< 'true'",
        f"{LAUNCHER} -c \"trap ':' EXIT; true\"",
        f"{LAUNCHER} -c \"trap ':' EXIT\"",
        f"/usr/bin/env --debug LC_MESSAGES=C {BASH} -c 'true'",
        f"PATH=. {LAUNCHER} -c 'true'",
        f"{ENV} PATH=. {BASH} -c 'ls'",
        f"/usr/bin/env -i PATH=. {BASH} -c 'ls'",
    ],
)
def test_unproven_context_stays_opaque(origin, command):
    result = classify(command, origin)
    assert result.cls in {"destructive", "privileged"}
    assert OPAQUE in result.reasons
    assert "could not class" not in result.reasons


@pytest.mark.parametrize("origin", ["typed", "proposal"])
def test_untrusted_nested_text_keeps_opaque_floor(origin):
    direct = classify("coproc true", origin)
    assert (direct.cls, direct.rejected) == ("mutating", origin == "proposal")
    reason = next(r for r in direct.reasons if "coproc" in r)
    result = classify(command_string("coproc true"), origin)
    assert (result.cls, result.rejected) == ("destructive", direct.rejected)
    assert reason in result.reasons
    assert OPAQUE in result.reasons


def test_elevated_opaque_payload_rejects_proposal():
    result = classify(f"sudo {LAUNCHER} -c \"trap ':' EXIT; true\"", "proposal")
    assert (result.cls, result.rejected) == ("privileged", True)
    assert OPAQUE in result.reasons


NA = "not allowlisted"
SESSION = "session builtin"
LAUNCH_FORMS = [f"{LAUNCHER} -c 'true'", f"{LAUNCHER} <<< 'true'"]


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize("launch", LAUNCH_FORMS)
@pytest.mark.parametrize(
    ("before", "reasons"),
    [
        # Published as assignments.
        ("export LD_LIBRARY_PATH=/x", {"assignment to LD_LIBRARY_PATH", SESSION, NA}),
        ("LD_PRELOAD=/x", {"assignment to LD_PRELOAD", NA}),
        ("typeset -x LD_AUDIT=/x", {"assignment to LD_AUDIT", "variable assignment", NA}),
        ("export GLIBC_TUNABLES=x", {SESSION, NA}),
        ("for LD_PRELOAD in /x; do :; done", {"assignment to LD_PRELOAD", NA}),
        (": ${LD_PRELOAD:=/x}", {"assignment to LD_PRELOAD", NA}),
        # Named by an operand only: no assignment record.
        ("export LD_PRELOAD", {SESSION, NA}),
        ("export -p LD_PRELOAD", {SESSION, NA}),
        ("declare -x LD_PRELOAD", {NA}),
        ("typeset -x LD_PRELOAD", {NA}),
        ("read LD_PRELOAD", {NA}),
        ("read -r a LD_PRELOAD", {NA}),
        ("read -rp prompt LD_PRELOAD", {NA}),
        ("read -d '' -- LD_PRELOAD", {NA}),
        ('read -p "$p" LD_PRELOAD', {NA}),
        ("printf -v LD_PRELOAD x", {NA}),
        ("printf -vLD_PRELOAD x", {NA}),
        # Bash writes the last `-v` name, and the count to the argument each `%n` takes.
        ("printf -v a -v LD_PRELOAD x", {NA}),
        ("printf 'a%n' LD_LIBRARY_PATH", {NA}),
        ("printf -v a -- '%s%%%-5hhn' x LD_LIBRARY_PATH", {NA}),
        ("printf '%*.*f%n' 1 2 3 LD_PRELOAD", {NA}),
        ("printf '%(%s)T%n' 1 LD_PRELOAD", {NA}),
        ("printf '%s%n' a b c LD_PRELOAD", {NA}),  # the format is used twice
        ("printf '%(x)X%n' LD_PRELOAD a", {NA}),  # a bad time format takes no argument
        ("getopts a LD_PRELOAD", {NA}),
        ("getopts -- a LD_PRELOAD", {NA}),
        ("builtin read LD_PRELOAD", {SESSION, NA}),
        ("command -p printf -v LD_PRELOAD x", {SESSION, NA}),
        ("command builtin export LD_PRELOAD", {SESSION, NA}),
    ],
)
def test_loader_variable_leaves_launch_unestablished(origin, launch, before, reasons):
    # /usr/bin/env starts under the calling shell's environment: `-i` clears Bash's only.
    result = classify(f"{before}; {launch}", origin)
    assert (result.cls, result.rejected) == ("destructive", False)
    assert reasons | {OPAQUE} <= set(result.reasons)


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize("launch", LAUNCH_FORMS)
def test_loader_variable_after_an_unquoted_prompt_keeps_floor(origin, launch):
    # Bash drops an empty $p, so `-p` is the prompt and LD_PRELOAD the destination. The
    # walker cannot prove what `read` writes, so a proposal is rejected as well.
    result = classify(f"read -p $p -p LD_PRELOAD answer; {launch}", origin)
    prefix = "unparseable proposal" if origin == "proposal" else "unparseable"
    unproven = f"{prefix}: arithmetic on a value the walker cannot prove is a number"
    assert (result.cls, result.rejected) == ("destructive", origin == "proposal")
    assert {unproven, NA, OPAQUE} <= set(result.reasons)


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize("launch", LAUNCH_FORMS)
@pytest.mark.parametrize("before", ["printf \"$f\" LD_PRELOAD", "printf '%n' \"$x\""])
def test_unread_printf_destination_keeps_floor(origin, launch, before):
    # Preservation: the walker already refuses a format or `%n` argument it cannot read.
    result = classify(f"{before}; {launch}", origin)
    assert (result.cls, result.rejected) == ("destructive", origin == "proposal")
    assert OPAQUE in result.reasons


@pytest.mark.parametrize("origin", ["typed", "proposal"])
def test_nested_loader_variable_leaves_launch_unestablished(origin):
    text = f"export LD_PRELOAD=/x; {command_string('true')}"
    result = classify(command_string(text), origin)
    assert (result.cls, result.rejected) == ("destructive", False)
    assert {"assignment to LD_PRELOAD", SESSION, NA, OPAQUE} <= set(result.reasons)


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize("form", ["-c", "<<<"])
def test_loader_floor_keeps_nested_results(origin, form):
    launch = f"{LAUNCHER} {form} 'export SUDO_PROMPT=x'"
    result = classify(f"export LD_LIBRARY_PATH=/x; {launch}", origin)
    assert (result.cls, result.rejected) == ("destructive", True)
    assert {"assignment to SUDO_PROMPT is rejected", OPAQUE} <= set(result.reasons)

    # Red for `-c` only: a syntax error already keeps the floor on the stdin form.
    parse_reason = next(r for r in classify("true &&", origin).reasons if "unparseable" in r)
    result = classify(f"export LD_PRELOAD=/x; {LAUNCHER} {form} 'true &&'", origin)
    assert (result.cls, result.rejected) == ("destructive", origin == "proposal")
    assert {parse_reason, OPAQUE} <= set(result.reasons)


@pytest.mark.parametrize("origin", ["typed", "proposal"])
@pytest.mark.parametrize("launch", LAUNCH_FORMS)
@pytest.mark.parametrize(
    ("before", "expected"),
    [
        ("export FOO=x", ("session-altering", False, (SESSION, NA))),
        ("export PATH=/tmp", ("session-altering", False, ("assignment to PATH", SESSION, NA))),
        ("cd /tmp", ("mutating", False, (NA,))),
        (
            "sudo -S true",
            ("privileged", True, ("requests elevation", "forbidden stdin option", NA)),
        ),
        # The name is data here: nothing writes the variable.
        ("read -p LD_PRELOAD answer", ("mutating", False, (NA,))),
        ("read -rpLD_PRELOAD answer", ("mutating", False, (NA,))),
        ("read -p 'LD_PRELOAD? ' -n 1 answer", ("mutating", False, (NA,))),
        ("read -e -i LD_PRELOAD answer", ("mutating", False, (NA,))),
        ("declare -p LD_PRELOAD", ("mutating", False, (NA,))),
        ("typeset -xf LD_PRELOAD", ("mutating", False, (NA,))),
        ("export -n LD_PRELOAD", ("session-altering", False, (SESSION, NA))),
        ("printf LD_PRELOAD", ("mutating", False, (NA,))),
        ("printf '%s\\n%%n' LD_PRELOAD", ("mutating", False, (NA,))),
        ("printf '%s=%s\\n' LD_PRELOAD \"$LD_PRELOAD\"", ("mutating", False, (NA,))),
        ("printf -v a LD_PRELOAD", ("mutating", False, (NA,))),
        # Only the last `-v` name, a `%n` argument or a `read -a` array is written.
        ("printf -v LD_PRELOAD -v a x", ("mutating", False, (NA,))),
        ("printf -vLD_PRELOAD -va x", ("mutating", False, (NA,))),
        ("printf '%s%n' LD_PRELOAD count", ("mutating", False, (NA,))),
        ("printf '%*s%n' 9 LD_PRELOAD count", ("mutating", False, (NA,))),
        ("read -a words LD_PRELOAD", ("mutating", False, (NA,))),
        ("getopts LD_PRELOAD a", ("mutating", False, (NA,))),
        ("echo LD_PRELOAD=/x", ("mutating", False, (NA,))),
        ("export LDFLAGS=x", ("session-altering", False, (SESSION, NA))),
    ],
)
def test_other_input_keeps_established_launch(origin, launch, before, expected):
    result = classify(f"{before}; {launch}", origin)
    assert (result.cls, result.rejected, result.reasons) == expected


def assert_exhausted(command, reason):
    result = classify(command)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert result.reasons == ("could not class", reason)


def test_walker_allowance_spans_nested_strings(monkeypatch):
    from nl_shell.gate import parse

    text = "; ".join([":"] * 679)
    single = command_string(text)
    pair = f"{single}; {single}"
    assert classify(single) == classify(text)

    walk = parse.walk
    starts = []
    work = []

    def observe(source, *args, **kwargs):
        starts.append((source, kwargs["limits"].max_work))
        walked = walk(source, *args, **kwargs)
        work.append(walked.work)
        return walked

    with monkeypatch.context() as patch:
        patch.setattr(parse, "walk", observe)
        assert_exhausted(pair, "work budget exceeded")
    root_work, first_nested_work = work
    assert starts == [
        (pair, 4096),
        (text, 4096 - root_work),
        (text, 4096 - root_work - first_nested_work),
    ]
    assert classify(command_string("true")) == classify("true")


@pytest.mark.parametrize("nested", [False, True])
def test_command_allowance_spans_sibling_invocations(nested):
    text = "env -i " * 128 + "true"
    single = command_string(text) if nested else text
    assert classify(single) == classify("true")
    assert_exhausted(f"{single}; {single}", "command work budget exhausted")
    assert classify(command_string("true")) == classify("true")
