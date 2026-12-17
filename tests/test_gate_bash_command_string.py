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
