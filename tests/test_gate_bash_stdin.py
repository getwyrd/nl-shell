"""Public classifier decisions for the reviewed Ubuntu Bash stdin launcher."""

import shlex

import pytest

from nl_shell import gate

LAUNCHER = "/usr/bin/env -i LC_MESSAGES=C /usr/bin/bash --noprofile --norc"
OPAQUE = "runs code the gate cannot read"


@pytest.fixture(params=["typed", "proposal"])
def origin(request):
    return request.param


def classify(command, origin):
    return gate.classify(command, target_id="ubuntu-26.04", origin=origin)


def here(script):
    return f"{LAUNCHER} <<< {shlex.quote(script)}"


@pytest.mark.parametrize("feed", ["<<< 'true'", "<<'EOF'\ntrue\nEOF", '<<"EOF"\ntrue\nEOF'])
def test_literal_true(feed, origin):
    direct = classify("true", origin)
    assert (direct.cls, direct.rejected, direct.reasons) == (
        "mutating", False, ("not allowlisted",)
    )
    assert classify(f"{LAUNCHER} {feed}", origin) == direct


@pytest.mark.parametrize(
    ("feed", "effective"),
    [
        ("<<< 'true' <<< 'export SUDO_PROMPT=x'", "export SUDO_PROMPT=x"),
        ("<<< 'export SUDO_PROMPT=x' <<< 'true'", "true"),
        ("<<'EOF'\ntrue\nexport SUDO_ASKPASS=x\nEOF", "true\nexport SUDO_ASKPASS=x"),
        ("<<< 'export PATH=/tmp; false; :'", "export PATH=/tmp; false; :"),
    ],
)
def test_effective_script(feed, effective, origin):
    result = classify(f"{LAUNCHER} {feed}", origin)
    direct = classify(effective, origin)
    assert (result.cls, result.rejected) == (direct.cls, direct.rejected)
    assert set(result.reasons) == {*direct.reasons, "not allowlisted"}
    if "SUDO_" in effective:
        assert result.rejected
        assert any("assignment to SUDO_" in reason for reason in result.reasons)


@pytest.mark.parametrize(
    "feed",
    [
        '<<< "$x"',
        "<<EOF\n$x\nEOF",
        "<<EOF\ntrue\nEOF",
        "<<< 'true' <file",
        "<<< 'true' 1>&0",
        "<<< 'true' 0<&-",
        "-s arg <<< 'true'",
        "-c 'true' <<< 'true'",
    ],
)
def test_unproven_feed_or_launcher(feed, origin):
    result = classify(f"{LAUNCHER} {feed}", origin)
    assert result.cls in {"destructive", "privileged"}
    assert OPAQUE in result.reasons


@pytest.mark.parametrize(
    "command",
    [
        f"echo true | {LAUNCHER}",
        "bash --noprofile --norc <<< 'true'",
        f"PATH=. {LAUNCHER} <<< 'true'",
        f"f() {{ :; }}; {LAUNCHER} <<< 'true'",
    ],
)
def test_unproven_context(command, origin):
    result = classify(command, origin)
    assert result.cls in {"destructive", "privileged"}
    assert OPAQUE in result.reasons


@pytest.mark.parametrize(
    "script",
    [
        "read x; true",
        "trap ':' EXIT; true",
        "env -i cat",
        "env true",
        "export -f x",
        "export PATH=/tmp; env -i true",
        "true; env -i true",
        "env -i true # x",
        "env -i true",
        "env -i /usr/bin/true",
        "/usr/bin/env -i true",
        "/usr/bin/env -i env -i /usr/bin/true",
        "/bin/env -i /usr/bin/true",
        "/usr/bin/env --ignore-environment /usr/bin/true",
        "/usr/bin/env -i /usr/bin/true # x",
        "true; /usr/bin/env -i /usr/bin/true",
        "/usr/bin/env -i /usr/bin/true\ntrue",
        "case x in x) /usr/bin/env -i /usr/bin/true;; esac",
        "export LC_ALL=C; true",
        "export LC_CTYPE=en_US.UTF-8\ntrue",
        "export LANG=C; true",
        "LC_ALL=C true",
        "true <file",
        "true 1>&0",
        "true | true",
        "true &",
        "true; # true",
        "for x in a; do true; done",
        "f() { true; }; f",
        "true $(read x)",
        "export SUDO_PROMPT=$x",
        "export PATH=x LANG=C; true",
    ],
)
def test_unproven_stream_is_opaque(script, origin):
    result = classify(here(script), origin)
    assert result.cls in {"destructive", "privileged"}
    assert OPAQUE in result.reasons


@pytest.mark.parametrize(
    ("feed", "features"),
    [
        (r"<<\EOF" + "\ntrue\nEOF", ["here-doc delimiter is not a plain or fully quoted word"]),
        (
            "<<E'O'F\ntrue\nEOF",
            [
                "syntax error",
                "here-doc delimiter is not a plain or fully quoted word",
                "here-doc the parser did not place",
            ],
        ),
        ("<<-'EOF'\n\ttrue\nEOF", ["here-doc with <<-"]),
    ],
)
def test_untrusted_delimiter_preserves_parse_verdict(feed, features, origin):
    result = classify(f"{LAUNCHER} {feed}", origin)
    assert (result.cls, result.rejected) == ("destructive", origin == "proposal")
    prefix = "unparseable proposal" if origin == "proposal" else "unparseable"
    assert OPAQUE in result.reasons
    for feature in features:
        assert f"{prefix}: {feature}" in result.reasons


def test_descriptor_rejection_survives(origin):
    result = classify(f"{LAUNCHER} <<< 'true' 0<&3", origin)
    assert (result.cls, result.rejected) == ("destructive", True)
    assert OPAQUE in result.reasons
    assert any("duplicates a descriptor other than 0, 1 or 2" in r for r in result.reasons)


@pytest.mark.parametrize("feed", ["<<< 'true'", '<<< "$x"'])
def test_elevated_feed_is_rejected(feed, origin):
    result = classify(f"sudo {LAUNCHER} {feed}", origin)
    assert (result.cls, result.rejected) == ("privileged", True)
    assert "forbidden stdin feed" in result.reasons
    assert OPAQUE in result.reasons


@pytest.mark.parametrize(
    ("script", "reason"),
    [("sudo -S true", "forbidden stdin option"), ("true >/dev/fd/3", "redirection rejected")],
)
def test_independent_rejection_in_uncertain_script(script, reason, origin):
    result = classify(here(script), origin)
    assert result.rejected
    assert OPAQUE in result.reasons
    assert any(reason in r for r in result.reasons)


def test_outer_label_retains_nested_rejection():
    result = gate.classify(
        here("export SUDO_PROMPT=x"), target_id="ubuntu-26.04", origin="proposal", label="privileged"
    )
    assert (result.cls, result.rejected) == ("privileged", True)
    assert "model labelled it privileged" in result.reasons
    assert "assignment to SUDO_PROMPT is rejected" in result.reasons
    assert OPAQUE not in result.reasons


@pytest.mark.parametrize(
    ("script", "reason"),
    [
        pytest.param("; ".join([":"] * 679), "work budget exceeded", id="walker"),
        pytest.param(
            "/usr/bin/env -i " * 128 + "/usr/bin/true",
            "command work budget exhausted",
            id="command",
        ),
    ],
)
def test_mixed_scripts_share_allowance(script, reason, origin):
    string = f"{LAUNCHER} -c {shlex.quote(script)}"
    stdin = here(script)
    direct = classify("true", origin)
    assert classify(string, origin) == classify(stdin, origin) == direct
    for pair in (f"{string}; {stdin}", f"{stdin}; {string}"):
        result = classify(pair, origin)
        assert (result.cls, result.rejected) == ("privileged", True)
        assert result.reasons == ("could not class", reason)


def test_default_path_does_not_certify_an_env_chain(origin):
    script = "env -i " * 128 + "true"
    string = f"{LAUNCHER} -c {shlex.quote(script)}"
    assert classify(string, origin) == classify("true", origin)
    result = classify(here(script), origin)
    assert (result.cls, result.rejected) == ("destructive", False)
    assert OPAQUE in result.reasons
    pair = classify(f"{string}; {here(script)}", origin)
    assert (pair.cls, pair.rejected) == ("privileged", True)
    assert pair.reasons == ("could not class", "command work budget exhausted")
