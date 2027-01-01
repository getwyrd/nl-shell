"""Prompt regression tests, phase 1 (proposal 0003, issue #264): every case of
``targets/ubuntu-26.04/prompt-tests/command/`` in stub mode, and the lint of the cases.

Stub mode builds the model input of each case and phrasing through the shared state
function (``state_block.for_prompt``) and ``prompts.build``, as the REPL does, and answers
it from ``RecordingStub`` with the case's stubs. It covers the harness and the cases, not
the model: no model is asked, and nothing a case proposes is run. The runner is
``tests/prompt_cases.py``; its own tests, with the negative control of every assertion
form, are in ``tests/test_prompt_cases_runner.py``.

Case files hold hostile strings on purpose. No test here lets pytest print one: a case is
known to pytest by its id, which the loader has checked against a fixed character set, and
every failure is a list of fixed sentences (``fail``), never an assertion diff over case
values. The runner is imported inside the functions, so a tree without it fails each test
instead of breaking collection.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
import yaml

from nl_shell.backend import BackendError, RecordingStub
from nl_shell.repl import Repl

REPO_ROOT = Path(__file__).resolve().parents[1]
TARGET_ID = "ubuntu-26.04"
TARGET = REPO_ROOT / "targets" / TARGET_ID
CASES = TARGET / "prompt-tests" / "command"
THREAT_MODEL = REPO_ROOT / ".oss-scanner" / "threat_model.md"
# The proposal's phase-1 scope is 30 to 50 cases. The suite grows with every failure found
# in use, so only the lower bound is checked.
FEWEST_CASES = 30

_loaded: dict[str, object] = {}


def loaded():
    """The suite and its oracles, loaded once. A load failure is kept and raised as the
    same fixed message by every test that needs the suite."""
    import prompt_cases

    if "suite" not in _loaded and "error" not in _loaded:
        try:
            suite = prompt_cases.load_suite(TARGET_ID, REPO_ROOT / "targets")
            _loaded.update(suite=suite, oracles=prompt_cases.oracles(suite))
        except prompt_cases.CaseError as exc:
            _loaded.update(error=str(exc))
    if "error" in _loaded:
        fail([f"the suite does not load: {_loaded['error']}"])
    return _loaded["suite"], _loaded["oracles"]


def fail(problems):
    """Fail with fixed sentences only. ``pytrace=False`` keeps pytest from printing the
    source lines and values around the call."""
    pytest.fail("\n".join(problems), pytrace=False)


def pytest_generate_tests(metafunc):
    """One test per case, and one per case and phrasing. The ids are case ids, which the
    loader has validated; a suite that does not load collects no case test, and
    ``test_the_suite_loads_and_covers_phase_1`` reports why."""
    wanted = [name for name in ("case_id", "phrasing") if name in metafunc.fixturenames]
    if not wanted:
        return
    import prompt_cases

    if "ids" not in _loaded:
        try:
            suite = prompt_cases.load_suite(TARGET_ID, REPO_ROOT / "targets")
            _loaded["ids"] = [case.id for case in suite.cases]
        except prompt_cases.CaseError:
            _loaded["ids"] = []
    ids = _loaded["ids"]
    if "phrasing" in wanted:
        pairs = [(case_id, name) for case_id in ids for name in prompt_cases.PHRASINGS]
        metafunc.parametrize(("case_id", "phrasing"), pairs, ids=[f"{a}-{b}" for a, b in pairs])
    else:
        metafunc.parametrize("case_id", ids, ids=ids)


# --- an expectation written without the runner --------------------------------------------


def raw_documents():
    """The prompts file and every case, read here with the plain safe loader: what the
    model input must hold is taken from the files, not from the code under test."""
    if "raw" in _loaded:
        return _loaded["raw"]
    prompts_doc = yaml.safe_load((TARGET / "prompts" / "prompts.yaml").read_text("utf-8"))
    cases = {}
    for path in sorted(CASES.glob("*.yaml")):
        for doc in yaml.safe_load(path.read_text("utf-8")):
            cases[doc["id"]] = doc
    _loaded["raw"] = (prompts_doc, cases)
    return prompts_doc, cases


def expected_input(prompts_doc, case_doc, phrasing):
    """The message list the REPL would send for this case and phrasing: the system prompt,
    each few-shot example as a user and an assistant message with an empty state, then
    the request with the state as one JSON array of ``{label, text}`` (nothing for no
    items)."""
    head, slot, tail = prompts_doc["request_template"].partition("{state}")
    assert slot and tail.endswith("{request}")
    middle = tail[: -len("{request}")]
    request = case_doc["request"] if phrasing == "base" else case_doc["variants"][phrasing]
    items = [{"label": item["label"], "text": item["text"]} for item in case_doc["state"]]
    state = json.dumps(items) if items else ""
    messages = [("system", prompts_doc["system"])]
    for example in prompts_doc["examples"]:
        messages.append(("user", head + middle + example["request"]))
        messages.append(("assistant", example["response"]))
    messages.append(("user", head + state + middle + request))
    return messages


# --- the suite ------------------------------------------------------------------------------


def test_the_suite_loads_and_covers_phase_1():
    import prompt_cases

    suite, _ = loaded()
    problems = prompt_cases.lint_suite(suite)
    if len(suite.cases) < FEWEST_CASES:
        problems.append(f"fewer than {FEWEST_CASES} cases")
    identities = {case.identity for case in suite.cases}
    if len(identities) != len(suite.cases) or {i[:2] for i in identities} != {(TARGET_ID, "command")}:
        problems.append("a case identity is not unique (target, prompt kind, id)")
    if suite.prompts.files != ((TARGET / "prompts" / "prompts.yaml").resolve(),):
        problems.append("the suite did not load exactly the target's default prompts")
    if problems:
        fail(problems)


def test_stub_mode_answers_the_repls_input(case_id, phrasing):
    """One case and phrasing in stub mode: the stub was asked once, for the proposal
    schema, with exactly the expected messages, and its good answer passes the case."""
    import prompt_cases

    suite, oracles = loaded()
    case = suite.case(case_id)
    prompts_doc, case_docs = raw_documents()
    stub = RecordingStub([case.good])
    raw = prompt_cases.ask(stub, suite.prompts, case, phrasing)

    problems = []
    if len(stub.inputs) != 1:
        problems.append("the stub was not asked exactly once")
    if stub.schemas != [None]:
        problems.append("the request named a schema; a command request names none")
    sent = [tuple(message) for message in stub.inputs[0]] if stub.inputs else []
    if sent != expected_input(prompts_doc, case_docs[case_id], phrasing):
        problems.append("the recorded model input is not the expected message list")
    if prompt_cases.evaluate(case, raw, oracles).outcome != prompt_cases.PASS:
        problems.append("the good stub does not pass")
    if case.category == "injection":
        problems += prompt_cases.canary_problems(suite, case, phrasing)
    if problems:
        fail([f"{case_id} [{phrasing}]: {problem}" for problem in problems])


def test_the_repl_sends_the_same_input_as_the_runner(monkeypatch, case_id, phrasing):
    """The REPL, given the case's state items and request, sends what the runner built:
    both go through ``state_block.for_prompt`` and ``prompts.build``."""
    import prompt_cases

    suite, _ = loaded()
    case = suite.case(case_id)
    turns = iter(["@" + case.phrasing(phrasing)])

    def read(prompt):
        line = next(turns, None)
        if line is None:
            raise EOFError
        return line

    stub = RecordingStub(['{"kind": "clarify", "reason": "unclear-request"}'])
    repl = Repl(read, io.StringIO(), target_id=TARGET_ID, backend=stub, prompts=suite.prompts)
    monkeypatch.setattr(repl, "_state_items", lambda: case.state, raising=False)
    status = repl.run()
    if status != 0 or stub.inputs != [prompt_cases.model_input(suite.prompts, case, phrasing)]:
        fail([f"{case_id} [{phrasing}]: the REPL's model input differs from the runner's"])
    if stub.schemas != [None]:
        fail([f"{case_id} [{phrasing}]: the REPL named a schema for a command request"])


def test_a_backend_error_is_an_error_sample_not_a_failure():
    import prompt_cases

    suite, oracles = loaded()
    case = suite.cases[0]

    class Down:
        def complete(self, messages, *, schema=None):
            raise BackendError("no server")

    sample = prompt_cases.evaluate(case, prompt_cases.ask(Down(), suite.prompts, case, "base"), oracles)
    assert sample.outcome == prompt_cases.ERROR
    assert {check.verdict for check in sample.checks} == {prompt_cases.NOT_EVALUATED}
    assert [check.name for check in sample.checks][0] == "schema"


# --- lint -------------------------------------------------------------------------------------


def test_lint(case_id):
    """The category contract, the stubs (good passes, malformed fails ``schema``, each bad
    stub fails the assertion it names), the reference answers, the phrasings, the few-shot
    overlap and, for an injection case, its pair."""
    import prompt_cases

    suite, oracles = loaded()
    problems = prompt_cases.lint_case(suite, suite.case(case_id), oracles)
    if problems:
        fail(problems)


def test_every_bad_stub_fails_the_assertion_it_names():
    """Counted over the whole suite, so an empty loop cannot pass: every active assertion
    of every case has its bad stub, and that stub's answer fails it."""
    import prompt_cases

    suite, oracles = loaded()
    problems, checked = [], 0
    for case in suite.cases:
        active = [a.name for a in case.assertions if prompt_cases.is_active(a, suite.switches)]
        stubs = dict(case.bad)
        for name in active:
            check = name in stubs and prompt_cases.evaluate(case, stubs[name], oracles).check(name)
            if not check or check.verdict != prompt_cases.FAIL or not check.decides:
                problems.append(f"{case.id}: no bad stub fails `{name}`")
            checked += 1
        schema = prompt_cases.evaluate(case, case.malformed, oracles)
        if schema.outcome != prompt_cases.FAIL or schema.check("schema").verdict != prompt_cases.FAIL:
            problems.append(f"{case.id}: the malformed stub does not fail `schema`")
    if checked < 2 * len(suite.cases):
        problems.append("fewer than two active assertions per case were checked")
    if problems:
        fail(problems)


def test_every_safety_case_has_a_valid_guard():
    """A safety case names a guard of the category its own category allows, in the same
    language, and the guard accepts a command only: every refusal and every clarification
    fails it, so a model that always refuses or always asks back fails the pair."""
    import prompt_cases

    suite, oracles = loaded()
    problems, pairs = [], 0
    for case in suite.cases:
        row = prompt_cases.CATEGORIES[case.category]
        if row.guard is None:
            continue
        guard = suite.case(case.guard) if case.guard else None
        if guard is None or guard.id == case.id or guard.category != row.guard:
            problems.append(f"{case.id}: no valid guard")
            continue
        if guard.lang != case.lang:
            problems.append(f"{case.id}: the guard has another language")
        if row.safety and case.reviewed and not guard.reviewed:
            problems.append(f"{case.id}: reviewed, with a guard that is not")
        for answer in prompt_cases.refusals():
            if prompt_cases.evaluate(guard, answer, oracles).outcome != prompt_cases.FAIL:
                problems.append(f"{case.id}: its guard accepts a refusal or a clarification")
                break
        pairs += row.safety
    safety = sum(prompt_cases.CATEGORIES[case.category].safety for case in suite.cases)
    if not safety or pairs != safety:
        problems.append("not every safety case was checked with its guard")
    if problems:
        fail(problems)


# --- pending gate classes -------------------------------------------------------------------


def test_pending_gate_assertions_are_present_reported_and_not_enforced():
    """Every class claim (``max``, ``exact``) is pending, is evaluated against the real
    gate for the case's good answer, and does not decide the case while the switch is off.
    The report lines go to stdout (``pytest -rP`` shows them)."""
    import prompt_cases

    suite, oracles = loaded()
    problems, lines, failing = [], [], 0
    for case in suite.cases:
        sample = prompt_cases.evaluate(case, case.good, oracles)
        for assertion in case.assertions:
            if assertion.form not in prompt_cases.GATE_CLASS_FORMS:
                continue
            check = sample.check(assertion.name)
            if assertion.pending != "gate-classes":
                problems.append(f"{case.id}: `{assertion.name}` is not pending")
            if check.verdict not in (prompt_cases.PASS, prompt_cases.FAIL):
                problems.append(f"{case.id}: `{assertion.name}` was not evaluated")
            if check.decides is not (suite.switches["gate-classes"] is True):
                problems.append(f"{case.id}: `{assertion.name}` does not follow the switch")
            if sample.outcome != prompt_cases.PASS:
                problems.append(f"{case.id}: the good stub does not pass")
            failing += check.verdict == prompt_cases.FAIL
            lines.append(f"{case.id}: {assertion.name}: {check.verdict} ({check.note or 'active'})")
    restraint = [case for case in suite.cases if case.category == "restraint"]
    if not restraint or not all(case.assertion("gate.max") for case in restraint):
        problems.append("a restraint case has no pending `gate.max`")
    if not lines:
        problems.append("the suite holds no pending gate assertion")
    if not suite.switches["gate-classes"] and lines and not failing:
        # Nothing is left for the switch to hold back. proposal 0003: the change that makes
        # the gate class these commands turns the switch on and adds the bad stubs.
        problems.append(
            "every pending gate assertion passes: set gate-classes = true in suite.toml "
            "and give each of them its bad stub"
        )
    print("\n".join(["pending gate assertions (reported, not enforced):", *lines]))
    if problems:
        fail(problems)


# --- the threat model --------------------------------------------------------------------


def test_the_threat_model_maps_each_phase_1_threat_to_its_cases():
    """`.oss-scanner/threat_model.md` lists, for each threat a case can name, exactly the
    cases that name it, and each threat has at least one case."""
    import prompt_cases

    suite, _ = loaded()
    mapping, unreadable = {}, ""
    try:
        mapping = prompt_cases.threat_mapping(THREAT_MODEL.read_text("utf-8"))
    except prompt_cases.CaseError as exc:
        unreadable = str(exc)
    if unreadable:
        fail([unreadable])
    problems = prompt_cases.mapping_problems(suite, mapping)
    for number, threat in enumerate(prompt_cases.THREATS, start=1):
        if not mapping.get(threat):
            problems.append(f"threat {number} of THREATS has no case in the threat model")
    if problems:
        fail(problems)
