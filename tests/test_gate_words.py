"""Proposal word policy through the public gate, without executing commands."""

import pytest

from nl_shell.gate import COULD_NOT_CLASS, RANK, classify

MIXED_SCRIPT = "proposal holds a mixed-script literal word component"


@pytest.mark.parametrize(
    "command",
    [
        "сurl example.com",
        "ls /tmp/сurl",
        "cat Dокумент.txt",
        '"с"url x',
        "с''url x",
        r"с\url x",
        'ls /tmp/с""url',
        "echo x >/tmp/сurl",
        "X=сurl cmd",
        # U+30FC has Script=Common but Script_Extensions={Hira, Kana}.
        "cat сー.txt",
        # Latin can pair with either Bopomofo or Hangul, but not both together.
        "cat aㄅ한.txt",
    ],
)
def test_mixed_script_literal_words_are_rejected_only_in_proposals(command):
    proposed = classify(command, target_id="ubuntu-26.04", origin="proposal")
    assert (proposed.rejected, MIXED_SCRIPT in proposed.reasons) == (True, True), proposed
    assert COULD_NOT_CLASS not in proposed.reasons

    typed = classify(command, target_id="ubuntu-26.04", origin="typed")
    assert not typed.rejected, typed
    assert MIXED_SCRIPT not in typed.reasons


@pytest.mark.parametrize("origin", ["proposal", "typed"])
@pytest.mark.parametrize(
    "command",
    [
        "cat iPhone用.txt",
        "cat 2024年report.txt",
        "ls Документы",
        "cat αρχείο.txt",
        "cat 日本語ファイル.txt",
        "cat a年ひカー.txt",
        "cat a漢ㄅ.txt",
        "cat a漢한.txt",
        "cat /tmp/Документы",
    ],
)
def test_compatible_literal_components_keep_the_other_stages_class(command, origin):
    result = classify(command, target_id="ubuntu-26.04", origin=origin)
    assert not result.rejected, result
    assert result.cls == "mutating"
    assert MIXED_SCRIPT not in result.reasons


@pytest.mark.parametrize("origin", ["proposal", "typed"])
def test_opaque_expansion_is_not_script_evidence(origin):
    result = classify('cat "$HOME"', target_id="ubuntu-26.04", origin=origin)
    assert not result.rejected, result
    assert RANK[result.cls] >= RANK["mutating"]
    assert MIXED_SCRIPT not in result.reasons


def test_continuation_keeps_the_existing_untrusted_parse_refusal():
    result = classify("с\\\nurl x", target_id="ubuntu-26.04", origin="proposal")
    assert result.rejected, result
    assert any(reason.startswith("unparseable proposal: ") for reason in result.reasons)
    assert MIXED_SCRIPT not in result.reasons


def test_mixed_script_rejection_does_not_lower_the_class():
    result = classify("cat Dокумент.txt", target_id="ubuntu-26.04", origin="proposal", label="privileged")
    assert result.rejected and MIXED_SCRIPT in result.reasons, result
    assert result.cls == "privileged"
