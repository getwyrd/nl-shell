"""The secret filter masks what ADR-0030 §2 covers and never returns partly scanned text
(issue #11, first slice; #273 items 1 to 7).

Offline: every input is a string or bytes value from ``tests/fixtures/secret-filter/
vectors.toml``. No PTY, bash, model or network is used.

The filter module and the data file are read inside each test, so a missing module or a
missing file is a failing test, not a collection error.
"""

from __future__ import annotations

import pickle
import random
import time
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
VECTORS = REPO_ROOT / "tests" / "fixtures" / "secret-filter" / "vectors.toml"
SENSITIVE = REPO_ROOT / "targets" / "ubuntu-26.04" / "sensitive.toml"
HOME = "/home/example"
CWD = "/home/example/proj"
MARKER = "[REDACTED]"

# Listed here on purpose, never derived from the data file. The first set of each kind is
# the ADR-0030 decision-review rows and the rows for #273 items 1 to 7; the second is the
# vectors for details the implementation decides.
REQUIRED_SCRUB = frozenset({
    "named-toml", "colour-grep", "assignments", "name-forms", "plural-and-list",
    "env-seed", "env-not-seeded", "weak-seed", "url", "url-reserved", "url-port",
    "headers-trace", "headers-schemes", "header-argument", "header-key", "help-row",
    "option-value", "numeric", "stdin-and-file", "file-names", "home-path", "home-cwd",
    "home-cwd-is-home", "sensitive-path", "prose", "pem", "pem-open", "short-payload",
    "planted", "seed-across-spans", "no-join", "truncated-head", "truncated-pem",
    "overwrite", "control-failure", "budget", "bound",
})
FURTHER_SCRUB = frozenset({
    "header-forms", "header-scheme-blank", "header-near-miss", "name-near-miss",
    "name-components", "option-near-miss", "help-row-near-miss", "value-forms",
    "reference-in-output", "marker-in-capture", "url-near-miss", "home-forms", "home-near-miss",
    "home-near-miss-at-home", "sensitive-near-miss", "reader-operand",
    "reader-operand-quoted", "pem-end-only", "pem-near-miss", "control-forms",
    "control-failure-more", "utf8-tail", "truncated-forms", "bound-more",
})
REQUIRED_CHECK = frozenset({
    "typed-export", "executed-option", "plain", "cwd", "numeric", "stdin-and-file",
    "seeded-word", "accepted-false-positive", "short-bare", "planted-copy", "marker",
    "derived-home", "header-argument", "header-option", "reference", "reference-literal",
    "url-port", "file-operand", "concealed",
})
FURTHER_CHECK = frozenset({
    "header-scheme-blank", "reference-near-miss", "redirection-forms",
    "derived-marker-forms", "help-row-kinds", "path-kinds", "file-operand-quoted",
    "private-key", "control-views",
})

VECTOR_KEYS = frozenset({"id", "env", "cwd", "truncated", "case"})
SCRUB_INPUTS = ("spans", "spans_hex", "template", "repeat")
SCRUB_RESULTS = ("expect", "expect_template", "failure", "within_seconds")
SCRUB_CASE_KEYS = frozenset(SCRUB_INPUTS) | frozenset(SCRUB_RESULTS) | {"count"}
CHECK_CASE_KEYS = frozenset({"text", "kind", "expect", "env", "prior"})
FAILURE_REASONS = frozenset({"input", "size", "context", "budget", "encoding", "control",
                             "internal"})


def secret_filter():
    from nl_shell import secret_filter as module

    return module


def load_vectors() -> dict:
    if not VECTORS.is_file():
        pytest.fail(f"{VECTORS.relative_to(REPO_ROOT)} is missing", pytrace=False)
    with VECTORS.open("rb") as stream:
        return tomllib.load(stream)


def vector(table: str, vector_id: str) -> dict:
    found = [entry for entry in load_vectors().get(table, []) if entry.get("id") == vector_id]
    if len(found) != 1:
        pytest.fail(f"[[{table}]] {vector_id!r}: expected one entry in the data file, "
                    f"found {len(found)}", pytrace=False)
    return found[0]


def with_key_delimiters(text: str) -> str:
    """Put the PEM private-key delimiters in. They are built here, at run time, so that
    no key block is written in any committed file."""
    label = " ".join(("PRIVATE", "KEY"))
    dashes = "-" * 5
    return (text.replace("<<BEGIN-KEY>>", f"{dashes}BEGIN {label}{dashes}")
            .replace("<<END-KEY>>", f"{dashes}END {label}{dashes}"))


def context(module, cwd: str = CWD):
    with SENSITIVE.open("rb") as stream:
        sensitive = tomllib.load(stream)
    return module.Context(home=HOME, cwd=cwd, sensitive_paths=tuple(sensitive["paths"]),
                          sensitive_names=tuple(sensitive["names"]))


def repeated(spec: dict) -> bytes:
    prefix = with_key_delimiters(spec.get("prefix", "")).encode()
    unit = with_key_delimiters(spec["unit"]).encode()
    suffix = with_key_delimiters(spec.get("suffix", "")).encode()
    room = spec["bytes"] - len(prefix) - len(suffix)
    return prefix + unit * (room // len(unit)) + suffix


def case_spans(case: dict) -> list[bytes]:
    if "spans" in case:
        return [with_key_delimiters(span).encode() for span in case["spans"]]
    if "spans_hex" in case:
        return [bytes.fromhex(span) for span in case["spans_hex"]]
    if "template" in case:
        lines = (case["template"].format(n=n) for n in range(case["count"]))
        return ["".join(line + "\n" for line in lines).encode()]
    return [repeated(spec) for spec in case["repeat"]]


def case_expect(case: dict) -> list[str]:
    if "expect" in case:
        return [with_key_delimiters(text) for text in case["expect"]]
    lines = (case["expect_template"].format(n=n) for n in range(case["count"]))
    return ["".join(line + "\n" for line in lines)]


def scrub_case(module, entry: dict, case: dict):
    return module.scrub(case_spans(case), truncated=entry.get("truncated", False),
                        context=context(module, entry.get("cwd", CWD)),
                        seeds=module.seeds_from_env(entry.get("env", {})))


def assert_failure(module, result) -> None:
    assert isinstance(result, module.Failure), result
    assert result.reason in FAILURE_REASONS
    assert not hasattr(result, "texts"), "a failure carries no text"


def test_the_data_file_holds_exactly_the_listed_vectors():
    data = load_vectors()
    assert set(data) == {"scrub", "check"}
    problems = []
    for table, known, case_keys in (("scrub", REQUIRED_SCRUB | FURTHER_SCRUB, SCRUB_CASE_KEYS),
                                    ("check", REQUIRED_CHECK | FURTHER_CHECK, CHECK_CASE_KEYS)):
        ids = [entry.get("id") for entry in data[table]]
        problems += [f"[[{table}]] {name!r} is listed twice" for name in set(ids)
                     if ids.count(name) > 1]
        problems += [f"[[{table}]] {name!r} is missing" for name in sorted(known - set(ids))]
        problems += [f"[[{table}]] {name!r} is not listed in the test"
                     for name in sorted(set(ids) - known, key=str)]
        for entry in data[table]:
            where = f"[[{table}]] {entry.get('id')!r}"
            if set(entry) - VECTOR_KEYS:
                problems.append(f"{where}: unknown keys {sorted(set(entry) - VECTOR_KEYS)}")
            if not entry.get("case"):
                problems.append(f"{where}: no case")
            for case in entry.get("case", []):
                if set(case) - case_keys:
                    problems.append(f"{where}: unknown case keys {sorted(set(case) - case_keys)}")
                if table == "scrub":
                    if sum(key in case for key in SCRUB_INPUTS) != 1:
                        problems.append(f"{where}: a case needs exactly one input")
                    if sum(key in case for key in SCRUB_RESULTS) != 1:
                        problems.append(f"{where}: a case needs exactly one result")
                elif not {"text", "kind", "expect"} <= set(case):
                    problems.append(f"{where}: a case needs text, kind and expect")
    assert not problems, "\n".join(problems)


@pytest.mark.parametrize("vector_id", sorted(REQUIRED_SCRUB | FURTHER_SCRUB))
def test_scrub_vector(vector_id):
    entry = vector("scrub", vector_id)
    module = secret_filter()
    for number, case in enumerate(entry["case"]):
        where = f"{vector_id} case {number}"
        started = time.monotonic()
        result = scrub_case(module, entry, case)
        elapsed = time.monotonic() - started
        if case.get("failure"):
            assert_failure(module, result)
        elif "within_seconds" in case:
            # A linear scan needs a fraction of the bound; a quadratic one does not finish.
            assert elapsed < case["within_seconds"], f"{where}: scrub took {elapsed:.1f} s"
            assert isinstance(result, (module.Scrubbed, module.Failure)), where
            text = b"".join(case_spans(case)).decode()
            started = time.monotonic()
            verdict = module.check(text, "command", context=context(module),
                                   seeds=module.SeedSet())
            elapsed = time.monotonic() - started
            assert elapsed < case["within_seconds"], f"{where}: check took {elapsed:.1f} s"
            assert isinstance(verdict, module.Verdict), where
        else:
            assert isinstance(result, module.Scrubbed), f"{where}: {result!r}"
            assert list(result.texts) == case_expect(case), where


@pytest.mark.parametrize("vector_id", sorted(REQUIRED_CHECK | FURTHER_CHECK))
def test_check_vector(vector_id):
    entry = vector("check", vector_id)
    module = secret_filter()
    for number, case in enumerate(entry["case"]):
        seeds = module.seeds_from_env(case.get("env", {}))
        if "prior" in case:
            prior = module.scrub([with_key_delimiters(span).encode() for span in case["prior"]],
                                 truncated=False, context=context(module), seeds=seeds)
            assert isinstance(prior, module.Scrubbed), prior
            seeds = prior.seeds
        verdict = module.check(with_key_delimiters(case["text"]), case["kind"],
                               context=context(module), seeds=seeds)
        assert verdict is module.Verdict(case["expect"]), f"{vector_id} case {number}"


def test_scrubbed_text_is_clean_as_derived_text():
    """What scrub returns passes the pre-write check of a derived context item, with the
    seed set scrub returned: its own markers are not payloads."""
    module = secret_filter()
    checked = 0
    for entry in load_vectors()["scrub"]:
        for number, case in enumerate(entry["case"]):
            if "expect" not in case and "expect_template" not in case:
                continue
            result = scrub_case(module, entry, case)
            assert isinstance(result, module.Scrubbed), f"{entry['id']} case {number}"
            for text in result.texts:
                verdict = module.check(text, "derived", seeds=result.seeds,
                                       context=context(module, entry.get("cwd", CWD)))
                assert verdict is module.Verdict.CLEAN, f"{entry['id']} case {number}: {text!r}"
                checked += 1
    assert checked > 50


def test_a_seed_set_never_shows_a_seed():
    module = secret_filter()
    secret = "invented-db-password"
    seeds = module.seeds_from_env({"PGPASSWORD": secret})
    result = module.scrub([b'api_key = "invented-key-long"'], truncated=False,
                          context=context(module), seeds=seeds)
    assert isinstance(result, module.Scrubbed)
    assert len(seeds) == 1 and len(result.seeds) == 2, "scrub returns a new set"
    for shown in (repr(seeds), str(seeds), f"{seeds}", f"{seeds!r:>40}", "%s" % (seeds,),
                  ascii(seeds), repr(result), str(result), repr([seeds]), repr(result.seeds)):
        assert secret not in shown, shown
        assert "invented-key-long" not in shown, shown
    with pytest.raises(TypeError):
        pickle.dumps(seeds)
    assert not hasattr(seeds, "__dict__")


def test_the_env_rule_picks_the_seeds():
    module = secret_filter()
    env = {
        "GITHUB_TOKEN": "invented-gh-token",
        "DB_PASS": "invented-db-pass",
        "COOKIE": "invented-cookie-value",
        "TOKEN_FILE": "/run/invented/token-path",
        "TOKEN_TTL": "3600000000",
        "COMPASS": "north-north-east",
        "HOME_NOTE": "invented-home-note",
        "PIN_TOKEN": "abc",
    }
    seeds = module.seeds_from_env(env)
    assert len(seeds) == 4, "three long seeds and one short one"
    capture = "\n".join(env.values())
    result = module.scrub([capture.encode()], truncated=False, context=context(module),
                          seeds=seeds)
    assert isinstance(result, module.Scrubbed)
    assert result.texts == (
        f"{MARKER}\n{MARKER}\n{MARKER}\n/run/invented/token-path\n3600000000\n"
        "north-north-east\ninvented-home-note\nabc",)


def test_an_unreadable_environment_fails_every_call():
    module = secret_filter()
    seeds = module.seeds_from_env({"GITHUB_TOKEN": b"invented-gh-token"})
    assert_failure(module, module.scrub([b"ok"], truncated=False, context=context(module),
                                        seeds=seeds))
    assert module.check("ok", "other", context=context(module),
                        seeds=seeds) is module.Verdict.FAILURE


def test_the_payload_budget_counts_environment_seeds():
    module = secret_filter()

    def env(count):
        return {f"TOKEN_{n}": f"invented-env-seed-{n}" for n in range(count)}

    full = module.seeds_from_env(env(128))
    assert isinstance(module.scrub([b"plain text"], truncated=False, context=context(module),
                                   seeds=full), module.Scrubbed)
    assert module.check("plain text", "other", context=context(module),
                        seeds=full) is module.Verdict.CLEAN
    one_more = module.scrub([b"api_key=invented-new-payload"], truncated=False,
                            context=context(module), seeds=full)
    assert_failure(module, one_more)
    assert len(full) == 128, "a failed scrub leaves the seed set as it was"
    over = module.seeds_from_env(env(129))
    assert_failure(module, module.scrub([b"plain text"], truncated=False,
                                        context=context(module), seeds=over))
    assert module.check("plain text", "other", context=context(module),
                        seeds=over) is module.Verdict.FAILURE


def test_input_above_the_capture_budget_is_a_failure():
    module = secret_filter()
    limit = 1 << 20
    fits = module.scrub([b"a" * (limit - 1), b"b"], truncated=False, context=context(module),
                        seeds=module.SeedSet())
    assert isinstance(fits, module.Scrubbed)
    assert_failure(module, module.scrub([b"a" * limit, b"b"], truncated=False,
                                        context=context(module), seeds=module.SeedSet()))
    assert module.check("a" * (limit + 1), "other", context=context(module),
                        seeds=module.SeedSet()) is module.Verdict.FAILURE


def test_arguments_the_filter_cannot_use_fail_closed():
    module = secret_filter()
    good = context(module)
    empty = module.SeedSet()

    def scrub(spans=(b"ok",), truncated=False, ctx=good, seeds=empty):
        return module.scrub(spans, truncated=truncated, context=ctx, seeds=seeds)

    assert isinstance(scrub(), module.Scrubbed)
    relative_home = module.Context(home="home/example", cwd=CWD)
    relative_cwd = module.Context(home=HOME, cwd="proj")
    bad_prefix = module.Context(home=HOME, cwd=CWD, sensitive_paths=("etc/shadow",))
    bad_name = module.Context(home=HOME, cwd=CWD, sensitive_names=("id_[rd]sa",))
    for result in (scrub(spans=b"ok"), scrub(spans=["ok"]), scrub(truncated=None),
                   scrub(ctx=relative_home), scrub(ctx=relative_cwd), scrub(ctx=bad_prefix),
                   scrub(ctx=bad_name), scrub(ctx=None), scrub(seeds=None),
                   scrub(seeds={"invented-db-password"})):
        assert_failure(module, result)
    failure = module.Verdict.FAILURE
    assert module.check("ok", "other", context=good, seeds=empty) is module.Verdict.CLEAN
    assert module.check("ok", "output", context=good, seeds=empty) is failure
    assert module.check(b"ok", "other", context=good, seeds=empty) is failure
    assert module.check("ok\udcff", "other", context=good, seeds=empty) is failure
    assert module.check("ok", "other", context=relative_home, seeds=empty) is failure
    assert module.check("ok", "other", context=bad_name, seeds=empty) is failure
    assert module.check("ok", "other", context=good, seeds=None) is failure


def test_an_error_inside_the_filter_returns_no_text(monkeypatch):
    module = secret_filter()

    def broken(*args, **kwargs):
        raise RuntimeError("invented-key-long")

    monkeypatch.setattr(module, "_match", broken)
    result = module.scrub([b'api_key = "invented-key-long"'], truncated=False,
                          context=context(module), seeds=module.SeedSet())
    assert_failure(module, result)
    assert "invented-key-long" not in repr(result)
    assert module.check("printf hello", "command", context=context(module),
                        seeds=module.SeedSet()) is module.Verdict.FAILURE


def test_literal_copies_match_a_naive_search():
    """The one-pass search masks exactly what a search for every seed on its own masks."""
    module = secret_filter()
    rng = random.Random(11)
    for _ in range(300):
        seeds = {"".join(rng.choice("ab") for _ in range(rng.randint(8, 11)))
                 for _ in range(rng.randint(1, 5))}
        text = "".join(rng.choice("aab ") for _ in range(rng.randint(0, 120)))
        covered = [False] * len(text)
        for seed in seeds:
            at = text.find(seed)
            while at >= 0:
                covered[at:at + len(seed)] = [True] * len(seed)
                at = text.find(seed, at + 1)
        expected = []
        for index, char in enumerate(text):
            if not covered[index]:
                expected.append(char)
            elif index == 0 or not covered[index - 1]:
                expected.append(MARKER)
        env = {f"TOKEN_{n}": seed for n, seed in enumerate(sorted(seeds))}
        result = module.scrub([text.encode()], truncated=False, context=context(module),
                              seeds=module.seeds_from_env(env))
        assert isinstance(result, module.Scrubbed)
        assert result.texts == ("".join(expected),), (sorted(seeds), text)


def test_the_module_docstring_describes_the_three_operations():
    module = secret_filter()
    for signature in ("seeds_from_env(env)", "scrub(spans, *, truncated, context, seeds)",
                      "check(text, kind, *, context, seeds)"):
        assert signature in module.__doc__
    assert module.MARKER == MARKER
    assert module.KINDS == ("command", "derived", "other")
