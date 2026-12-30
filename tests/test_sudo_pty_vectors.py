"""The Ubuntu 26.04 privilege-prompt corpus is complete and replayable (issue #24).

Offline: it reads the tracked TOML and never runs a privilege command. It proves the corpus
is usable, not that its bytes came from a reference guest. Only comparing the corpus with
the guest captures shows that.

The corpus is read inside each test, so a missing file is a failing test, not a
collection error.
"""

from __future__ import annotations

import copy
import hashlib
import re
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CORPUS = REPO_ROOT / "targets" / "ubuntu-26.04" / "sudo-pty-vectors.toml"

# Listed here on purpose, never derived from the corpus.
REQUIRED = frozenset({
    "sudo-default",
    "sudo-env",
    "sudo-option",
    "sudo-option-over-env",
    "sudo-askpass-configured",
    "sudo-askpass-unconfigured",
    "sudo-pwfeedback",
    "sudo-cache-cold",
    "sudo-cache-warm",
    "sudo-cache-after-invalidation",
    "su-baseline",
    "pkexec-baseline",
    "doas-baseline",
})
SUPPLEMENTAL = frozenset({
    "sudo-cache-second-pty",
    "sudo-cache-stock-expiry",
    "sudo-cache-short-expiry",
    "pkexec-extra-agent",
    "doas-installed",
})
OUTCOMES = frozenset({
    "pty-prompt",
    "no-pty-prompt",
    "askpass-helper",
    "external-agent",
    "unavailable",
})
CASE_KEYS = frozenset({"id", "outcome", "capture_sha256", "pty_hex"})
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def load_corpus() -> dict:
    if not CORPUS.is_file():
        pytest.fail(f"{CORPUS.relative_to(REPO_ROOT)} is missing. Its bytes must be captured "
                    "on the Ubuntu 26.04 reference guest (#24).", pytrace=False)
    with CORPUS.open("rb") as stream:
        return tomllib.load(stream)


def hex_problem(value: object) -> str | None:
    """Why ``value`` is not an exact lowercase hex encoding of at least one byte."""
    # The pattern comes first: bytes.fromhex() alone also accepts spaces and upper case.
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-f]{2})+", value):
        return "pty_hex is not nonempty lowercase hex, two digits per byte"
    if bytes.fromhex(value).hex() != value:
        return "pty_hex does not survive decoding and re-encoding"
    return None


def problems(data: dict) -> list[str]:
    """Every way ``data`` breaks the replay contract; empty when it holds."""
    found = []
    version = data.get("schema_version")
    if type(version) is not int or version != 1:
        found.append(f"schema_version is {version!r}, not 1")
    for key in sorted(data.keys() - {"schema_version", "case"}):
        found.append(f"unknown top-level key {key!r}")

    cases = data.get("case")
    if not isinstance(cases, list) or not all(isinstance(case, dict) for case in cases):
        return [*found, "[[case]] entries are missing"]

    ids = [case.get("id") for case in cases]
    for name in sorted(REQUIRED):
        if name not in ids:
            found.append(f"{name}: required case is missing")
    for index, name in enumerate(ids):
        if name in ids[:index]:
            found.append(f"{name}: duplicate case")

    for case in cases:
        name, outcome = case.get("id"), case.get("outcome")
        if not isinstance(name, str) or name not in REQUIRED | SUPPLEMENTAL:
            found.append(f"{name!r}: unknown case id")
        for key in sorted(case.keys() - CASE_KEYS):
            found.append(f"{name}: unknown key {key!r}")
        if not isinstance(outcome, str) or outcome not in OUTCOMES:
            found.append(f"{name}: unknown outcome {outcome!r}")

        digest = case.get("capture_sha256")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            found.append(f"{name}: capture_sha256 is not 64 lowercase hex characters")

        if outcome == "pty-prompt":
            if "pty_hex" not in case:
                found.append(f"{name}: pty-prompt without pty_hex")
            elif problem := hex_problem(case["pty_hex"]):
                found.append(f"{name}: {problem}")
            if digest == EMPTY_SHA256:
                found.append(f"{name}: pty-prompt with the digest of an empty capture")
        elif "pty_hex" in case:
            found.append(f"{name}: pty_hex with an outcome other than pty-prompt")
        if name == "sudo-default" and outcome != "pty-prompt":
            found.append("sudo-default: must record a real PTY prompt")
    return found


def test_corpus_is_complete_and_replayable():
    assert problems(load_corpus()) == []


# Each entry breaks the shipped corpus in one way, given the parsed corpus and its
# sudo-default case, and names the problem that must be reported.
def _drop_default(data, case):
    data["case"].remove(case)


def _duplicate_default(data, case):
    data["case"].append(copy.deepcopy(case))


def _no_prompt_but_bytes(data, case):
    case["outcome"] = "no-pty-prompt"


def _prompt_without_bytes(data, case):
    del case["pty_hex"]


def _default_without_prompt(data, case):
    case["outcome"] = "unavailable"
    del case["pty_hex"]


def _set(key, value):
    return lambda data, case: case.__setitem__(key, value)


BREAKAGES = {
    "missing-required": (_drop_default, "required case is missing"),
    "duplicate": (_duplicate_default, "duplicate case"),
    "unknown-id": (_set("id", "sudo-other"), "unknown case id"),
    "unknown-key": (_set("note", "x"), "unknown key 'note'"),
    "unknown-outcome": (_set("outcome", "prompted"), "unknown outcome"),
    "bytes-without-prompt": (_no_prompt_but_bytes, "outcome other than pty-prompt"),
    "prompt-without-bytes": (_prompt_without_bytes, "pty-prompt without pty_hex"),
    "default-without-prompt": (_default_without_prompt, "must record a real PTY prompt"),
    "hex-empty": (_set("pty_hex", ""), "not nonempty lowercase hex"),
    "hex-odd": (_set("pty_hex", "0d0"), "not nonempty lowercase hex"),
    "hex-upper": (_set("pty_hex", "0D"), "not nonempty lowercase hex"),
    "hex-separated": (_set("pty_hex", "0d 0a"), "not nonempty lowercase hex"),
    "hex-newline": (_set("pty_hex", "0d\n"), "not nonempty lowercase hex"),
    "hex-not-text": (_set("pty_hex", 10), "not nonempty lowercase hex"),
    "digest-short": (_set("capture_sha256", "ab"), "not 64 lowercase hex"),
    "digest-of-nothing": (_set("capture_sha256", EMPTY_SHA256), "empty capture"),
    "version": (lambda data, case: data.update(schema_version=2), "schema_version is 2"),
}


@pytest.mark.parametrize("name", BREAKAGES)
def test_a_broken_corpus_is_rejected(name):
    data = load_corpus()
    case = next(case for case in data["case"] if case["id"] == "sudo-default")
    breakage, expected = BREAKAGES[name]
    breakage(data, case)
    assert any(expected in problem for problem in problems(data)), problems(data)
