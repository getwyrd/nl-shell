"""Issue #76: drive the real REPL and CLI, recording their external boundaries only."""

import io
import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from nl_shell import cli, confirm, gate, prompts, targets
from nl_shell.backend import BackendError, RecordingStub
from nl_shell.repl import Repl
from nl_shell.session import CommandRefused, CommandResult, Session, Snapshot

PROMPT = "nl> "
STAGED = "Run this proposal with y [No]: "
SIMPLE = "Approve with y [No]: "
TYPED = "Type yes to approve [No]: "
EDIT = "Edit command: "
UNAVAILABLE = "Agent execution unavailable."
AUTHORITY_LOST = "Command not submitted: execution authority unavailable."
DECLINED = "Command not submitted: approval not recorded."
FAILED = "Agent loop did not complete."
CLEANUP_FAILED = "Agent credential cleanup failed. Ending this session."
SNAPSHOT = Snapshot(0, (), "", "", "", "", "/usr/bin", 0, "hook", "")
TERMINAL = object()
FIRST = "echo 'first  step'"
SECOND = "echo second"
PRIVILEGED = "sudo example-task"
STOP = '{"kind":"stop"}'
MODEL = ("model",)
CLEANUP = ("cleanup",)


def command(source=FIRST, risk="read-only"):
    return json.dumps({"kind": "command", "command": source, "risk": risk})


def submitted(source, terminal=None):
    return ("submit", source, terminal)


class TraceBackend(RecordingStub):
    def __init__(self, trace, responses):
        super().__init__(responses)
        self.trace = trace

    def complete(self, messages, *, schema=None):
        self.trace.append(MODEL)
        response = super().complete(messages, schema=schema)
        if isinstance(response, BaseException):
            raise response
        return response() if callable(response) else response


class Recorder:
    """Stand-in only at the protected session and authority boundaries. No paste or sudo."""

    pid = 123
    degraded = False
    background_waiting = False

    def __init__(self):
        self.snapshot = SNAPSHOT
        self.trace = []
        self.decisions = {}
        self.outcomes = {}
        self.warm = False
        self.cache_at_submit = []

    def authorize(self, source, *, origin, session, snapshot):
        self.trace.append(("gate", source, origin, session, snapshot))
        level = self.decisions.get(source, "read-only")
        if level is None:
            return None
        if isinstance(level, Exception):
            raise level
        verdict = gate.Result(level, (), level == "reject")
        return SimpleNamespace(
            assessment=confirm.Assessment(verdict, confirm.Operand.ABSENT),
            terminal=TERMINAL if level == "privileged" else None,
        )

    def run(self, source, *, terminal=None, approval=None):
        self.trace.append(submitted(source, terminal))
        self.cache_at_submit.append((source, self.warm))
        if terminal is TERMINAL:
            self.warm = True
        outcome = self.outcomes.get(source, (True, 0))
        if isinstance(outcome, BaseException):
            raise outcome
        ran, status = outcome
        before = self.snapshot
        self.snapshot = replace(before)
        return CommandResult(
            1, ran, status, (status,), b"never-in-model-output", False,
            self.snapshot, False, before,
        )


class Cleanup:
    def __init__(self, session):
        self.session = session
        self.calls = 0
        self.fail_on = set()

    def invalidate(self):
        self.calls += 1
        self.session.trace.append(CLEANUP)
        if self.calls in self.fail_on:
            raise OSError("private cleanup detail")
        self.session.warm = False


class Scenario:
    def __init__(self, monkeypatch, responses, *turns):
        self.recorder = Recorder()
        self.trace = self.recorder.trace
        self.cleanup = Cleanup(self.recorder)
        self.backend = TraceBackend(self.trace, responses)
        self.out = io.StringIO()
        self.unexpected = []
        self.turns_read = []
        remaining = iter(turns)
        replies = iter(())

        def read(prompt):
            nonlocal replies
            if prompt == PROMPT:
                self.unexpected.extend(("unused", expected) for expected, _ in replies)
                line, *pending = next(remaining, (None,))
                if line is None:
                    raise EOFError
                self.turns_read.append(line)
                replies = iter(pending)
                return line
            expected, reply = next(replies, (None, None))
            self.trace.append(("review", prompt))
            if prompt != expected:
                # The production error boundary may swallow exceptions, so assert outside it.
                self.unexpected.append(("wrong prompt", expected, prompt))
                raise EOFError
            if callable(reply):
                reply = reply()
            if isinstance(reply, BaseException):
                raise reply
            return reply

        loaded = prompts.Prompts("Fixture", (), "State={state}\nRequest={request}", ())
        self.repl = Repl(
            read, self.out, target_id="ubuntu-26.04", backend=self.backend, prompts=loaded,
            session=self.recorder, authority=self.recorder.authorize,
        )
        # Keep the existing constructor usable when the C4 runner reverts production hunks.
        monkeypatch.setattr(self.repl, "_agent_cleanup", self.cleanup, raising=False)

    def run(self, *, status=0):
        assert self.repl.run() == status
        return self.out.getvalue()

    def approved_trace(self, source=FIRST, prompt=STAGED, terminal=None, *, snapshot=SNAPSHOT):
        return [
            ("gate", source, "proposal", self.recorder, snapshot),
            ("review", prompt),
            submitted(source, terminal),
        ]


def test_five_fresh_approvals_use_only_current_loop_status_and_reset(monkeypatch):
    prior = "echo prior"
    responses = [command()] * 6 + [STOP]
    script = [(STAGED, "y")] * 5
    scenario = Scenario(
        monkeypatch, responses, ("\\" + prior,), ("@@goal", *script), ("@@new goal", (STAGED, "y")),
    )
    scenario.recorder.outcomes[prior] = (True, 37)
    out = scenario.run()
    assert [event for event in scenario.trace if event[0] == "submit"] == [
        submitted(prior), *[submitted(FIRST)] * 6,
    ]
    assert [event[1] for event in scenario.trace if event[0] == "review"] == [STAGED] * 6
    decisions = [event for event in scenario.trace if event[:3] == ("gate", FIRST, "proposal")]
    assert len(decisions) == 6 and all(event[3] is scenario.recorder for event in decisions)
    assert len({id(event[4]) for event in decisions}) == 6
    assert scenario.trace.count(CLEANUP) == 4
    assert len(scenario.backend.inputs) == 7
    assert "Agent loop reached the 5-step limit." in out
    assert scenario.unexpected == []
    # Agent-only interface checks follow the real submission/approval proof above.
    assert {schema.name for schema in scenario.backend.schemas} == {"agent_loop_v1"}
    assert scenario.backend.schemas[0].schema["properties"]["kind"]["enum"] == [
        "command", "clarify", "refuse", "stop",
    ]
    requests = [messages[-1].content for messages in scenario.backend.inputs]
    assert requests[0] == "State=\nRequest=goal"
    state = json.dumps([{"label": "trusted", "text": "Last command exit status: 0"}])
    assert requests[1:5] == [f"State={state}\nRequest=goal"] * 4
    assert requests[5:] == ["State=\nRequest=new goal", f"State={state}\nRequest=new goal"]


@pytest.mark.parametrize(("response", "message"), [
    (STOP, "Agent loop stopped."),
    ('{"kind":"stop","command":"echo not a stop","risk":"read-only"}', "No usable proposal"),
    ('{"kind":"stop","reason":"unclear-request"}', "No usable proposal"),
    ('{"kind":"stop","risk":"read-only"}', "No usable proposal"),
    ('{"kind":"stop","kind":"stop"}', "No usable proposal"),
    ('[["kind", "stop"]]', "No usable proposal"),
    ("not JSON", "No usable proposal"),
    ('{"kind":"refuse","reason":"unsafe-request"}', "The model will not propose"),
    ('{"kind":"clarify","reason":"missing-information"}', "The model needs more"),
    (BackendError("offline"), "The model server could not be used"),
    (RuntimeError("unexpected backend error"), FAILED),
    (KeyboardInterrupt(), FAILED),
    (EOFError(), FAILED),
])
def test_model_exit_paths_request_cleanup_without_gating_or_submitting(monkeypatch, response, message):
    scenario = Scenario(monkeypatch, [response, command()], ("@@goal",))
    out = scenario.run()
    assert scenario.trace == [CLEANUP, MODEL, CLEANUP]
    assert message in out and scenario.unexpected == []


@pytest.mark.parametrize(("level", "approval", "outcome", "message"), [
    ("read-only", (STAGED, "no"), None, DECLINED),
    ("read-only", (STAGED, EOFError()), None, DECLINED),
    ("read-only", (STAGED, KeyboardInterrupt()), None, DECLINED),
    ("mutating", (SIMPLE, "yes"), None, DECLINED),
    ("mutating", (SIMPLE, EOFError()), None, DECLINED),
    ("mutating", (SIMPLE, KeyboardInterrupt()), None, DECLINED),
    ("mutating", (SIMPLE, RuntimeError("reader")), None, FAILED),
    ("reject", None, None, "Command rejected."),
    (None, None, None, AUTHORITY_LOST),
    (RuntimeError("provider"), None, None, AUTHORITY_LOST),
    ("mutating", (SIMPLE, "y"), (False, 0), "No command ran."),
    ("mutating", (SIMPLE, "y"), (True, 17), "Command exited with status 17."),
    ("mutating", (SIMPLE, "y"), CommandRefused("no"), "Command submission did not complete."),
    ("mutating", (SIMPLE, "y"), KeyboardInterrupt(), "Command submission did not complete."),
    ("mutating", (SIMPLE, "y"), RuntimeError("run"), FAILED),
])
def test_failed_step_prevents_further_steps_and_cleans_original_session(
    monkeypatch, level, approval, outcome, message,
):
    replies = () if approval is None else (approval,)
    scenario = Scenario(monkeypatch, [command(), command(SECOND)], ("@@goal", *replies))
    scenario.recorder.decisions[FIRST] = level
    if outcome is not None:
        scenario.recorder.outcomes[FIRST] = outcome
    out = scenario.run()
    expected = [CLEANUP, MODEL, ("gate", FIRST, "proposal", scenario.recorder, SNAPSHOT)]
    if approval:
        expected.append(("review", approval[0]))
    if outcome is not None:
        expected.append(submitted(FIRST))
    assert scenario.trace == [*expected, CLEANUP]
    assert scenario.unexpected == [] and message in out


@pytest.mark.parametrize(("level", "prompt"), [("read-only", STAGED), ("mutating", SIMPLE)])
@pytest.mark.parametrize("change", ["authority", "snapshot", "session", "degraded"])
def test_approval_is_discarded_when_authority_is_no_longer_current(monkeypatch, level, prompt, change):
    other = Recorder()

    def approve():
        if change == "authority":
            # Keep snapshot/terminal eligible. Only the post-approval authority check can deny.
            scenario.repl._authority = other.authorize
        elif change == "snapshot":
            scenario.recorder.snapshot = replace(SNAPSHOT)
        elif change == "session":
            scenario.repl._session = other
            scenario.repl._agent_cleanup = Cleanup(other)
        else:
            scenario.recorder.degraded = True
        return "y"

    scenario = Scenario(monkeypatch, [command(), command(SECOND)], ("@@goal", (prompt, approve)))
    scenario.recorder.decisions[FIRST] = level
    out = scenario.run()
    assert submitted(FIRST) not in scenario.trace
    assert scenario.trace == [
        CLEANUP, MODEL, ("gate", FIRST, "proposal", scenario.recorder, SNAPSHOT),
        ("review", prompt), CLEANUP,
    ]
    assert AUTHORITY_LOST in out and not other.trace and scenario.unexpected == []


def test_snapshot_changed_by_backend_is_not_reviewed_or_submitted(monkeypatch):
    def change_snapshot():
        scenario.recorder.snapshot = replace(SNAPSHOT)
        return command()

    scenario = Scenario(monkeypatch, [change_snapshot, command(SECOND)], ("@@goal",))
    assert AUTHORITY_LOST in scenario.run()
    assert scenario.trace == [CLEANUP, MODEL, CLEANUP]
    assert scenario.unexpected == []


@pytest.mark.parametrize("classification", ["read-only", "destructive", "privileged"])
def test_edited_source_is_regated_and_never_inherits_consent(monkeypatch, classification):
    responses = [command(risk="mutating"), STOP]
    fresh = [(TYPED, "yes")] if classification != "read-only" else []
    scenario = Scenario(
        monkeypatch, responses, ("@@goal", (SIMPLE, "edit"), (EDIT, SECOND), *fresh),
    )
    scenario.recorder.decisions[SECOND] = classification
    out = scenario.run()
    steps = [
        CLEANUP, MODEL, ("gate", FIRST, "proposal", scenario.recorder, SNAPSHOT),
        ("review", SIMPLE), ("review", EDIT),
        ("gate", SECOND, "typed", scenario.recorder, SNAPSHOT),
    ]
    if classification == "read-only":
        assert DECLINED in out
    else:
        protected = classification == "privileged"
        steps.extend([("review", TYPED), submitted(SECOND, TERMINAL if protected else None)])
        if protected:
            steps.append(CLEANUP)
        steps.append(MODEL)
    assert scenario.trace == [*steps, CLEANUP]
    assert scenario.unexpected == []


@pytest.mark.parametrize("keep", [False, True])
def test_warm_cache_on_admission_clears_or_warns_before_first_submission(monkeypatch, keep):
    scenario = Scenario(
        monkeypatch, [command(risk="mutating"), STOP], ("@@goal", (SIMPLE, "y")),
    )
    scenario.repl._keep_credentials = keep
    scenario.recorder.warm = True  # A previous one-shot privileged turn could leave it warm.
    scenario.recorder.decisions[FIRST] = "mutating"
    out = scenario.run()
    housekeeping = [] if keep else [CLEANUP]
    assert scenario.trace == [
        *housekeeping, MODEL, *scenario.approved_trace(prompt=SIMPLE), MODEL, *housekeeping,
    ]
    assert scenario.recorder.cache_at_submit == [(FIRST, keep)]
    confirmation = out.rsplit("Confirmation:", 1)[-1]
    assert confirmation.startswith(" mutating")
    assert (confirm.SUDO_WARNING in confirmation) is keep
    assert scenario.unexpected == []


@pytest.mark.parametrize("keep", [False, True])
def test_privileged_step_clears_cache_or_warns_before_next_mutating_step(monkeypatch, keep):
    scenario = Scenario(
        monkeypatch, [command(PRIVILEGED), command(SECOND), STOP],
        ("@@goal", (TYPED, "yes"), (SIMPLE, "y")),
    )
    scenario.repl._keep_credentials = keep
    scenario.recorder.decisions.update({PRIVILEGED: "privileged", SECOND: "mutating"})
    out = scenario.run()
    snapshot = next(event[4] for event in scenario.trace if event[:3] == ("gate", SECOND, "proposal"))
    housekeeping = [] if keep else [CLEANUP]
    assert scenario.trace == [
        *housekeeping, MODEL, *scenario.approved_trace(PRIVILEGED, TYPED, TERMINAL),
        *housekeeping, MODEL, *scenario.approved_trace(SECOND, SIMPLE, snapshot=snapshot),
        MODEL, *housekeeping,
    ]
    assert scenario.recorder.cache_at_submit[-1] == (SECOND, keep)
    confirmation = out.rsplit("Confirmation:", 1)[-1]
    assert confirmation.startswith(" mutating")
    assert (confirm.SUDO_WARNING in confirmation) is keep
    assert scenario.unexpected == []


def test_nonzero_privileged_run_still_requests_step_cleanup(monkeypatch):
    scenario = Scenario(monkeypatch, [command(PRIVILEGED)], ("@@goal", (TYPED, "yes")))
    scenario.recorder.decisions[PRIVILEGED] = "privileged"
    scenario.recorder.outcomes[PRIVILEGED] = (True, 17)
    assert "Command exited with status 17." in scenario.run()
    assert scenario.trace == [
        CLEANUP, MODEL, *scenario.approved_trace(PRIVILEGED, TYPED, TERMINAL), CLEANUP, CLEANUP,
    ]
    assert scenario.unexpected == []


@pytest.mark.parametrize("phase", ["entry", "step", "exit"])
def test_cleanup_failure_preserves_final_message_and_terminates_without_fallback(monkeypatch, phase):
    turns = [("@@goal", (TYPED, "yes"))] if phase == "step" else [("@@goal",)]
    response = command(PRIVILEGED) if phase == "step" else STOP
    scenario = Scenario(monkeypatch, [response, command()], *turns, ("\\echo must not run",))
    scenario.recorder.decisions[PRIVILEGED] = "privileged"
    scenario.cleanup.fail_on = {1} if phase == "entry" else {2}
    expected = {
        "entry": ([CLEANUP, CLEANUP], FAILED),
        "step": (
            [CLEANUP, MODEL, *scenario.approved_trace(PRIVILEGED, TYPED, TERMINAL), CLEANUP, CLEANUP],
            "Command exited with status 0.",
        ),
        "exit": ([CLEANUP, MODEL, CLEANUP], "Agent loop stopped."),
    }
    out = scenario.run(status=1)
    trace, reason = expected[phase]
    assert scenario.trace == trace
    assert out.splitlines()[-2:] == [reason, CLEANUP_FAILED]
    assert scenario.turns_read == ["@@goal"] and scenario.unexpected == []


@pytest.mark.parametrize("missing", [
    "authority", "session", "cleanup", "foreign-cleanup", "degraded", "snapshot", "dead",
    "backend", "prompts", "opt-out-without-cleanup", "legacy-session",
])
def test_not_admitted_does_not_request_model_or_cleanup(monkeypatch, missing):
    scenario = Scenario(monkeypatch, [command()], ("@@goal",))
    other = Recorder()
    if missing == "foreign-cleanup":
        scenario.repl._agent_cleanup = Cleanup(other)
    elif missing == "degraded":
        scenario.recorder.degraded = True
    elif missing == "snapshot":
        scenario.recorder.snapshot = None
    elif missing == "dead":
        scenario.recorder.pid = None
    elif missing == "legacy-session":
        scenario.repl._session = SimpleNamespace()
        scenario.repl._agent_cleanup = None
    elif missing == "opt-out-without-cleanup":
        scenario.repl._keep_credentials = True
        scenario.repl._agent_cleanup = None
    else:
        setattr(scenario.repl, f"_agent_{missing}" if missing == "cleanup" else f"_{missing}", None)
    assert scenario.run() == UNAVAILABLE + "\n"
    assert not scenario.trace and not other.trace and scenario.unexpected == []


def test_shipped_cli_agent_is_unavailable_without_session_or_model(monkeypatch, tmp_path):
    release = tmp_path / "os-release"
    release.write_text('ID=ubuntu\nVERSION_ID="26.04"\n')
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    trace = []
    recorder = Recorder()
    backend = TraceBackend(trace, [command()])
    out = io.StringIO()
    lines = iter(["@@goal", "@@", ":quit"])

    def start(**kwargs):
        trace.append(("start",))
        return recorder

    def interactive(cls, status_lines=(), **kwargs):
        return cls(lambda prompt: next(lines), out, status_lines, **kwargs)

    monkeypatch.setattr(Session, "start", start)
    monkeypatch.setattr(cli.teacher_client, "TeacherClient", lambda *args, **kwargs: backend)
    monkeypatch.setattr(Repl, "interactive", classmethod(interactive))
    assert cli.main([], targets_root=targets.TARGETS_ROOT, os_release_paths=[release]) == 0
    assert out.getvalue().splitlines() == [UNAVAILABLE, "Usage: @@<goal> hands a goal to the agent loop."]
    assert trace == [] and backend.inputs == [] and recorder.trace == []
