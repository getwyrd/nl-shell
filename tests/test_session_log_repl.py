"""The REPL hands every turn to the session log, so a session writes a v2 log (issue #18,
second slice; spec ``session-log/v2`` §2, §5 and Conformance; ADR-0030 §4).

Each test drives the production REPL with scripted input and the recording stub backend,
and reads the session file back from the test's temporary ``XDG_STATE_HOME`` with
``session_log.parse_line``. Most sessions are a fake at the paste boundary, as in
``tests/test_state_block.py``: its working directory is a ``proc`` tree under ``tmp_path``
and no command runs. Three tests use a real bash on a PTY, because the record must equal
what bash reported: the exit status and sequence number of the done record, also of a
command that degrades the session, and a sudo turn through the fake sudo of
``tests/fakes/sudo``.

The writer is set on the REPL instance after it is built, so every test also runs on a
tree without the production change. There the REPL writes no file and says nothing about
the log, and each test fails on that: no test fails on a missing name.
"""

from __future__ import annotations

import io
import json
import os
import re
import stat
import time
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from nl_shell import cli, confirm, gate, prompts, secret_filter, session_log, targets
from nl_shell.backend import RecordingStub
from nl_shell.repl import Repl
from nl_shell.session import (
    CommandRefused, CommandResult, Session, SessionDegraded, SessionError, Snapshot,
)

TARGET_ID = "ubuntu-26.04"
SNAPSHOT = Snapshot(0, (), "", "", "", "", "/usr/bin", 0, "hook", "")
HOME = "/home/example"
CWD = "/home/example/proj"
PID = 4242
VISIBLE = "harmless-visible-line"

PROMPT = "nl> "
STAGE = "Run this proposal with y [No]: "
SIMPLE = "Approve with y [No]: "
YES = "Type yes to approve [No]: "
EDIT = "Edit command: "
STOPPED = "This session is no longer logged"
NOTHING = object()  # an outcome of the fake session: bash read the text and ran nothing

OMITTED_KEYS = {"v", "seq", "ts", "tainted", "secret_output", "passthrough", "omitted"}
FILE_NAME = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{8}\.jsonl")

# The spawn environment of the fake session. PGPASSWORD seeds the secret filter.
ENV = {
    "HOME": HOME,
    "LANG": "en_US.UTF-8",
    "TERM": "xterm-256color",
    "PGPASSWORD": "invented-db-password",
}
INVENTORY = SimpleNamespace(
    locales=frozenset({"C", "en_US.utf8"}), terminals=frozenset({"xterm-256color"})
)
ENV_ITEMS = [
    {"kind": "env", "label": "trusted", "value": "Environment: LANG=en_US.UTF-8"},
    {"kind": "env", "label": "trusted", "value": "Environment: TERM=xterm-256color"},
]
CWD_ITEM = {"kind": "cwd", "label": "trusted", "value": "Working directory: " + CWD}


def command(source, risk="read-only"):
    return json.dumps({"kind": "command", "command": source, "risk": risk})


CLARIFY = json.dumps({"kind": "clarify", "reason": "missing-information"})
STOP = '{"kind":"stop"}'


class FakeSession:
    """One fake Session at the paste boundary. Nothing here can execute shell text.

    ``outcomes`` maps a command to what running it reports: ``(status, output)``, an
    exception to raise, or ``NOTHING``. Each done record gets the next sequence number."""

    degraded = False
    background_waiting = False

    def __init__(self, tmp_path, env=ENV, cwd=CWD):
        self.snapshot = SNAPSHOT
        self.pid = PID
        self.proc_root = str(tmp_path / "proc")
        self.spawn_env = env
        self.outcomes = {}
        self.submissions = []
        self.results = []
        self.chdir(cwd)

    def chdir(self, cwd):
        link = Path(self.proc_root) / str(self.pid) / "cwd"
        link.parent.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(link):
            link.unlink()
        os.symlink(cwd, link)

    def run(self, source, *, terminal=None, approval=None):
        self.submissions.append(source)
        outcome = self.outcomes.get(source, (0, b""))
        if isinstance(outcome, BaseException):
            if isinstance(outcome, SessionDegraded):
                self.degraded = True  # as the real session is from then on
            raise outcome
        ran = outcome is not NOTHING
        status, output = outcome if ran else (0, b"")
        result = CommandResult(
            len(self.results) + 1, ran, status, (status,), output, False,
            self.snapshot, False, self.snapshot,
        )
        self.results.append(result)
        return result

    def take_background_output(self):
        return b""

    def close(self):
        pass


def scripted(turns):
    """A ``read`` for the REPL. A turn is a line, or ``(line, (prompt, reply), ...)`` with
    the answers to the prompts that turn shows; a reply may be a function. A prompt no
    reply is given for ends with EOF, as Ctrl-D would."""
    lines = iter(turns)
    pending = iter(())

    def read(prompt):
        nonlocal pending
        if prompt == PROMPT:
            turn = next(lines, None)
            if turn is None:
                raise EOFError
            line, *replies = (turn,) if isinstance(turn, str) else turn
            pending = iter(replies)
            return line
        expected, reply = next(pending, (None, None))
        if expected != prompt:
            raise EOFError
        return reply() if callable(reply) else reply

    return read


def fixture_authority(verdicts=None):
    """Classes every command read-only unless ``verdicts`` names a gate result for it."""
    verdicts = verdicts or {}

    def authority(source, *, origin, session, snapshot):
        verdict = verdicts.get(source, gate.Result("read-only", (), False))
        return SimpleNamespace(assessment=confirm.Assessment(verdict), terminal=None)

    return authority


def build(monkeypatch, session, turns, *, responses=(), verdicts=None, log=None, **options):
    """The production REPL over ``turns``, with the session log switched on. Everything
    this slice adds is set on the instance, so the REPL is also built on a tree without
    it. Returns the REPL, the stub backend and the stream it prints to."""
    stub = RecordingStub(responses)
    out = io.StringIO()
    loaded = prompts.Prompts("fixture", (), "State={state}\nRequest={request}", ())
    repl = Repl(scripted(turns), out, target_id=TARGET_ID, backend=stub, prompts=loaded,
                **options)
    monkeypatch.setattr(repl, "_session", session, raising=False)
    monkeypatch.setattr(repl, "_authority", fixture_authority(verdicts), raising=False)
    monkeypatch.setattr(repl, "_inventory", lambda: INVENTORY, raising=False)
    monkeypatch.setattr(repl, "_open_log", log or session_log.SessionLog, raising=False)
    return repl, stub, out


def drive(monkeypatch, session, turns, **options):
    """Run the REPL to the end of ``turns``. Returns what it printed."""
    repl, _, out = build(monkeypatch, session, turns, **options)
    assert repl.run() == 0
    return out.getvalue()


def sessions_dir() -> Path:
    return Path(os.environ["XDG_STATE_HOME"]) / "nl-shell" / "sessions"


def log_files() -> list[Path]:
    directory = sessions_dir()
    return sorted(directory.iterdir()) if directory.is_dir() else []


def read_log() -> tuple[str, list[dict]]:
    """The text of the session's one file and its records. Every line must be a record."""
    files = log_files()
    assert len(files) == 1, f"the REPL wrote {len(files)} session files, not one"
    raw = files[0].read_bytes()
    assert raw.endswith(b"\n")
    records = [session_log.parse_line(line) for line in raw.split(b"\n")[:-1]]
    assert all(record is not None for record in records), raw
    return raw.decode("utf-8"), records


def assert_omitted(record, **facts):
    assert set(record) == OMITTED_KEYS and record["omitted"] is True, record
    for key, value in facts.items():
        assert record[key] == value, (key, record)


def summary(record):
    """The fields of a full record that say what the turn was and how it ended."""
    assert record["omitted"] is False, record
    gated = record["gate"]
    return (
        record["input"]["mode"], record["input"]["text"], record["decision"], record["final"],
        record["final_by_user"], None if gated is None else gated["class"], record["seq"],
    )


# --- one record per turn -----------------------------------------------------------------


def test_every_turn_gets_one_record_of_its_kind(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    session.outcomes = {"du -sh .": (3, b"")}
    verdicts = {
        "rm-everything": gate.Result("destructive", ("fixture: not allowed",), True),
        "touch marker": gate.Result("mutating", ("fixture: writes a file",), False),
        "touch a": gate.Result("mutating", (), False),
        "touch b": gate.Result("mutating", (), False),
    }
    turns = [
        "echo plain-turn",
        "  \\frobnicate raw-turn ",  # the record keeps the line as typed, blanks included
        "?what is a symlink",
        ("@list the files", (STAGE, "y")),
        "what is the size of the folder",
        "",
        "@@tidy up",
        ":status",
        "\\",
        "\\rm-everything",
        ("\\touch marker", (SIMPLE, "n")),
        ("@make the file", (SIMPLE, "edit"), (EDIT, "touch b"), (SIMPLE, "y")),
        "@something unclear",
        "   ",
        ":quit",
        "echo never-read",
    ]
    out = drive(
        monkeypatch, session, turns, verdicts=verdicts,
        responses=[command("ls -la"), command("du -sh ."), command("touch a", "mutating"), CLARIFY],
    )
    assert STOPPED not in out
    text, records = read_log()
    # One record for each line that is neither blank nor an exit command (spec §5.1).
    assert [summary(record) for record in records] == [
        ("plain", "echo plain-turn", "ran", "echo plain-turn", True, "read-only", 1),
        ("raw", "  \\frobnicate raw-turn ", "ran", "frobnicate raw-turn", True, "read-only", 2),
        ("ask", "?what is a symlink", "none", None, False, None, None),
        ("one", "@list the files", "ran", "ls -la", False, "read-only", 3),
        ("plain", "what is the size of the folder", "ran", "du -sh .", False, "read-only", 4),
        ("agent", "@@tidy up", "none", None, False, None, None),
        ("meta", ":status", "none", None, False, None, None),
        ("raw", "\\", "none", None, False, None, None),
        ("raw", "\\rm-everything", "rejected", None, False, "destructive", None),
        ("raw", "\\touch marker", "declined", None, False, "mutating", None),
        ("one", "@make the file", "edited", "touch b", True, "mutating", 5),
        ("one", "@something unclear", "none", None, False, None, None),
    ]
    assert session.submissions == ["echo plain-turn", "frobnicate raw-turn", "ls -la", "du -sh .",
                                   "touch b"]
    assert "never-read" not in text

    by_text = {record["input"]["text"]: record for record in records}
    # The sequence number, exit status and pipe statuses are the fake session's.
    sized = by_text["what is the size of the folder"]
    assert (sized["seq"], sized["exit"], sized["pipestatus"]) == (4, 3, [3])
    assert session.results[3].status == 3
    unrun = by_text["?what is a symlink"]
    assert (unrun["seq"], unrun["exit"], unrun["pipestatus"]) == (None, None, [])
    # The proposal is the parsed one, also when the user edited it or no command came.
    assert by_text["@list the files"]["proposal"] == {
        "kind": "command", "command": "ls -la", "risk": "read-only"}
    assert by_text["@make the file"]["proposal"] == {
        "kind": "command", "command": "touch a", "risk": "mutating"}
    assert by_text["@something unclear"]["proposal"] == {
        "kind": "clarify", "reason": "missing-information"}
    assert by_text["echo plain-turn"]["proposal"] is None
    # The gate object is the gate's own result for the command the turn ended on.
    assert by_text["\\rm-everything"]["gate"] == {
        "class": "destructive", "reasons": ["fixture: not allowed"], "rejected": True}
    assert by_text["\\touch marker"]["gate"]["reasons"] == ["fixture: writes a file"]
    # The context is the state block of the turn's request, item by item with its label.
    assert by_text["echo plain-turn"]["context"] == []
    assert by_text["@list the files"]["context"] == [
        CWD_ITEM,
        {"kind": "command", "label": "trusted", "value": "Last command: frobnicate raw-turn"},
        {"kind": "exit", "label": "trusted", "value": "Last command exit status: 0"},
        *ENV_ITEMS,
    ]
    assert by_text["@list the files"]["tainted"] is False
    # A command the model proposed is untrusted text in the next request.
    assert by_text["@make the file"]["context"] == [
        CWD_ITEM,
        {"kind": "command", "label": "untrusted", "value": "Last command: du -sh ."},
        {"kind": "exit", "label": "trusted", "value": "Last command exit status: 3"},
        *ENV_ITEMS,
    ]
    assert by_text["@make the file"]["tainted"] is True
    for record in records:
        assert record["v"] == 2 and record["clean_room"] is False
        assert (record["passthrough"], record["secret_output"], record["sudo_cache_warm"]) == (
            False, False, False)
        assert datetime.fromisoformat(record["ts"]).utcoffset() is not None
    assert [record["ts"] for record in records] == sorted(record["ts"] for record in records)


def test_an_agent_goal_gets_one_record_for_each_model_request(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    cleanup = SimpleNamespace(session=session, invalidate=lambda: None)
    verdicts = {"touch second": gate.Result("mutating", (), False)}
    turns = [("@@tidy the place", (STAGE, "y"), (SIMPLE, "y")), "echo after"]
    out = drive(
        monkeypatch, session, turns, verdicts=verdicts,
        responses=[command("echo first"), command("touch second", "mutating"), STOP],
        agent_cleanup=cleanup, keep_credentials=True,
    )
    assert STOPPED not in out and "Agent loop stopped." in out
    _, records = read_log()
    assert [summary(record) for record in records] == [
        ("agent", "@@tidy the place", "ran", "echo first", False, "read-only", 1),
        ("agent", "@@tidy the place", "ran", "touch second", False, "mutating", 2),
        ("agent", "@@tidy the place", "none", None, False, None, None),
        ("plain", "echo after", "ran", "echo after", True, "read-only", 3),
    ]
    first, second, stop, _ = records
    # Each record holds the state of its own request: the exit status of the step before.
    status = {"kind": "exit", "label": "trusted", "value": "Last command exit status: 0"}
    assert [first["context"], second["context"], stop["context"]] == [[], [status], [status]]
    assert stop["proposal"] is None and second["proposal"]["command"] == "touch second"
    # Both steps asked: the first with the stage prompt, the second with a confirm. Only
    # a confirm has a cache state, and it is the one the loop handed to it.
    assert first["confirm_ms"] is not None and second["confirm_ms"] is not None
    assert stop["confirm_ms"] is None
    assert [record["sudo_cache_warm"] for record in records] == [False, True, False, False]


def test_a_clean_room_turn_logs_the_clean_request(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    session.outcomes = {"cat notes": (0, VISIBLE.encode() + b"\r\n")}
    verdicts = {"sudo example-task": gate.Result("privileged", (), False)}
    out = drive(
        monkeypatch, session, ["\\cat notes", ("@do what the notes say", (STAGE, "y"))],
        verdicts=verdicts,
        responses=[command("sudo example-task", "privileged"), command("echo clean")],
    )
    assert STOPPED not in out
    text, records = read_log()
    assert len(records) == 2
    record = records[1]
    # The record holds the second request: its clean items, its proposal, its verdict.
    assert summary(record) == (
        "one", "@do what the notes say", "ran", "echo clean", False, "read-only", 2)
    assert record["clean_room"] is True and record["tainted"] is False
    assert [item["label"] for item in record["context"]] == ["trusted"] * 5
    assert all(item["kind"] != "output" for item in record["context"])
    assert record["proposal"]["command"] == "echo clean"
    assert "sudo example-task" not in text and VISIBLE not in text


# --- the real done record ----------------------------------------------------------------


def test_exit_and_seq_are_those_of_the_real_done_record(monkeypatch, tmp_path):
    monkeypatch.delenv("VTE_VERSION", raising=False)
    control: list[bytes] = []
    session = Session.start(timeout=5.0, cwd=str(tmp_path), on_record=control.append)
    results = []
    real_run = session.run

    def run(source, **kwargs):
        results.append(real_run(source, timeout=20.0, **kwargs))
        return results[-1]

    monkeypatch.setattr(session, "run", run)
    try:
        out = drive(monkeypatch, session,
                    ["\\(exit 37)", "\\true | (exit 5) | false", ":status", "\\true"])
    finally:
        session.close()
    assert STOPPED not in out and "Command exited with status 37." in out
    _, records = read_log()
    assert [record["input"]["text"] for record in records] == [
        "\\(exit 37)", "\\true | (exit 5) | false", ":status", "\\true"]
    ran = [record for record in records if record["decision"] == "ran"]
    assert len(ran) == len(results) == 3
    # What bash wrote on the control channel: `D <seq> <status> <pipe statuses>`.
    done = [tuple(int(field) for field in line.split()[1:])
            for line in control if line.startswith(b"D ")]
    done = [entry for entry in done if entry[0] in {result.seq for result in results}]
    assert [(r["seq"], r["exit"], *r["pipestatus"]) for r in ran] == done
    assert [(r["exit"], r["pipestatus"]) for r in ran] == [(37, [37]), (1, [0, 5, 1]), (0, [0])]
    assert [r["seq"] for r in ran] == [result.seq for result in results]
    assert len({r["seq"] for r in ran}) == 3
    assert (records[2]["seq"], records[2]["exit"], records[2]["pipestatus"]) == (None, None, [])
    assert all(record["final"] == record["input"]["text"][1:] for record in ran)


def test_a_command_without_a_done_record_keeps_its_text_and_no_status(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    session.outcomes = {
        "echo lost": SessionError("the shell went away"),
        "echo unread": NOTHING,
        "echo refused": CommandRefused("not sent"),
    }
    out = drive(monkeypatch, session, ["\\echo lost", "\\echo unread", "\\echo refused"])
    assert STOPPED not in out
    assert out.count("Command submission did not complete.") == 2 and "No command ran." in out
    _, records = read_log()
    # Submitted, and no done record came: the text and the decision of a command that
    # was sent, without a sequence number. A done record that says nothing ran is not
    # `ran`. A text the session refused was never submitted.
    assert [summary(record) for record in records] == [
        ("raw", "\\echo lost", "ran", "echo lost", True, "read-only", None),
        ("raw", "\\echo unread", "none", "echo unread", True, "read-only", None),
        ("raw", "\\echo refused", "none", None, False, "read-only", None),
    ]
    assert all((r["exit"], r["pipestatus"]) == (None, []) for r in records)


def test_a_command_the_session_never_wrote_is_not_recorded_as_run(monkeypatch, tmp_path):
    # `Session.run` can fail before the paste: the session was degraded already, or the
    # prompt check before the paste failed. `Session.submitted` says which it was.
    class Unwritten(FakeSession):
        submitted = True

        def run(self, source, **kwargs):
            self.submitted = source not in self.unwritten
            return super().run(source, **kwargs)

    for make in (lambda: SessionDegraded("H differs"), lambda: SessionError("the shell went away"),
                 lambda: OSError("no PTY"), KeyboardInterrupt):
        held = []
        for source in ("echo early", "echo late"):
            for old in log_files():
                old.unlink()
            session = Unwritten(tmp_path)
            session.unwritten = {"echo early"}
            session.outcomes = {source: make()}
            out = drive(monkeypatch, session, ["\\" + source])
            assert STOPPED not in out and "Command submission did not complete." in out
            _, (record,) = read_log()
            assert record["secret_output"] is False and record["seq"] is None
            held.append(summary(record))
        assert held == [
            # Not written: no `final`, so history retrieval cannot take it (spec §7.2).
            ("raw", "\\echo early", "none", None, False, "read-only", None),
            # Written, and no done record came: the text of a command that was sent.
            ("raw", "\\echo late", "ran", "echo late", True, "read-only", None),
        ], make


def test_a_command_that_degrades_the_session_keeps_its_own_done_record(monkeypatch, tmp_path):
    # Two real sessions side by side. In the first the command runs to its done record and
    # the snapshot after it degrades the session (`shopt -u promptvars`, as in
    # `tests/test_session.py`): the session raises with the command's result. In the
    # second the shell is gone before a done record: the session raises without one.
    monkeypatch.delenv("VTE_VERSION", raising=False)
    for source, done_record in (
        ("shopt -u promptvars; true | (exit 5) | (exit 7)", True),
        ("kill -KILL $$", False),
    ):
        for old in log_files():
            old.unlink()
        control: list[bytes] = []
        session = Session.start(timeout=5.0, cwd=str(tmp_path), on_record=control.append)
        outcomes = []
        real_run = session.run

        def run(text, **kwargs):
            try:
                outcomes.append(real_run(text, timeout=20.0, **kwargs))
            except SessionError as exc:
                outcomes.append(exc)
                raise
            return outcomes[-1]

        monkeypatch.setattr(session, "run", run)
        try:
            out = drive(monkeypatch, session, ["\\true", "\\" + source, "\\echo after"])
        finally:
            session.close()
        # The session raised for the second command, and the third was never handed to it.
        assert len(outcomes) == 2, (source, outcomes)
        raised = outcomes[1]
        assert isinstance(raised, SessionDegraded), (source, raised)
        assert (raised.result is not None) == done_record, source
        # What the user is told is the same in both cases.
        assert STOPPED not in out
        assert out.splitlines() == [
            "Command exited with status 0.",
            "Command submission did not complete.",
            "Command not submitted: execution authority unavailable.",
        ], source
        _, records = read_log()
        first, degrading, after = records
        assert summary(degrading)[:6] == (
            "raw", "\\" + source, "ran", source, True, "read-only"), source
        done = [tuple(int(field) for field in line.split()[1:])
                for line in control if line.startswith(b"D ")]
        if done_record:
            # What bash wrote on the control channel for this command.
            result = raised.result
            assert (result.seq, result.status, *result.pipestatus) in done
            assert (degrading["seq"], degrading["exit"], degrading["pipestatus"]) == (
                result.seq, 7, [0, 5, 7])
            assert degrading["seq"] not in (None, first["seq"])
            assert summary(after) == (
                "raw", "\\echo after", "none", None, False, "read-only", None)
            assert (after["exit"], after["pipestatus"]) == (None, [])
        else:
            # Spec §2.4: submitted, and no `D` record.
            assert max(entry[0] for entry in done) == first["seq"]
            assert (degrading["seq"], degrading["exit"], degrading["pipestatus"]) == (
                None, None, [])
            # The shell is gone and its cwd with it: the later turn cannot be checked.
            assert_omitted(after, seq=None)


def test_a_degraded_turn_takes_its_flags_from_the_result_and_keeps_no_output(
    monkeypatch, tmp_path
):
    def result(seq, ran, status, output, passthrough):
        return CommandResult(seq, ran, status, (status,) if ran else (), output, False,
                             SNAPSHOT, False, SNAPSHOT, passthrough=passthrough)

    secret = gate.Result("read-only", (), False, output_label="secret")
    rows = (
        # typed text, the result the session raised with, the verdict for the text,
        # then what the record holds: decision, seq, exit, passthrough, secret_output
        ("sudo true", result(4, True, 3, b"degraded-canary\r\n", True), None,
         ("ran", 4, 3, True, False)),
        ("env", result(6, True, 0, b"degraded-canary\r\n", False), secret,
         ("ran", 6, 0, False, True)),
        # A done record that came without a start: nothing ran, so there was no output.
        ("printenv", result(8, False, 0, b"", False), secret,
         ("none", None, None, False, False)),
        # No done record at all: the flags of a command that may have run.
        ("env", None, secret, ("ran", None, None, False, True)),
    )
    for source, raised_with, verdict, held in rows:
        for old in log_files():
            old.unlink()
        session = FakeSession(tmp_path)
        session.outcomes = {
            "echo earlier": (0, VISIBLE.encode() + b"\r\n"),
            source: SessionDegraded("H differs", raised_with),
        }
        out = drive(
            monkeypatch, session,
            ["\\echo earlier", "\\" + source, "@what happened", "\\echo after"],
            verdicts={source: verdict} if verdict else None, responses=[CLARIFY],
        )
        assert STOPPED not in out and "Command submission did not complete." in out
        assert session.submissions == ["echo earlier", source], source
        text, records = read_log()
        _, degrading, asked, after = records
        assert degrading["final"] == source and degrading["final_by_user"] is True
        assert (degrading["decision"], degrading["seq"], degrading["exit"],
                degrading["passthrough"], degrading["secret_output"]) == held, source
        assert degrading["pipestatus"] == ([] if held[2] is None else [held[2]])
        # As before this slice, the request after it is not shown the degrading command
        # or its output: the last command is still the one that ran before it.
        assert asked["context"] == [
            CWD_ITEM,
            {"kind": "command", "label": "trusted", "value": "Last command: echo earlier"},
            {"kind": "exit", "label": "trusted", "value": "Last command exit status: 0"},
            {"kind": "output", "label": "untrusted",
             "value": "Last command output:\n" + VISIBLE + "\n"},
            *ENV_ITEMS,
        ], source
        assert "degraded-canary" not in text
        assert summary(after)[2:4] == ("none", None) and after["seq"] is None


def test_the_output_of_a_degrading_command_is_scrubbed_before_its_record_is_checked(
    monkeypatch, tmp_path
):
    def degraded(output):
        return SessionDegraded("H differs", CommandResult(
            1, True, 0, (0,), output, False, SNAPSHOT, False, SNAPSHOT))

    # The typed text holds a bare value that nothing marks as a secret. The output of the
    # same command names it as one. As for a command that comes back whole, the scrub of
    # the output makes it a seed before the record is checked.
    source = "./login.sh invented-key"
    for output, why in (
        (b'api_key = "invented-key"\r\n', "a seed from the output"),
        (b"bad\x0ebyte\r\n", "a scrub that failed"),
    ):
        for old in log_files():
            old.unlink()
        whole = FakeSession(tmp_path)
        whole.outcomes = {source: (0, output)}
        out = drive(monkeypatch, whole, ["\\" + source])
        assert STOPPED not in out
        text, (record,) = read_log()
        assert_omitted(record, seq=1)
        assert "invented-key" not in text, why

        for old in log_files():
            old.unlink()
        session = FakeSession(tmp_path)
        session.outcomes = {source: degraded(output)}
        # The seed stays for the session: the line typed after it is not stored either.
        later = ["\\echo invented-key"] if why == "a seed from the output" else []
        out = drive(monkeypatch, session, ["\\" + source, *later])
        assert STOPPED not in out and "Command submission did not complete." in out
        text, records = read_log()
        assert len(records) == 1 + len(later)
        for record in records:
            assert record["omitted"] is True, why
        assert_omitted(records[0], seq=1)
        assert "invented-key" not in text, why


# --- what must not be in the file ----------------------------------------------------------


def test_a_secret_in_output_is_logged_only_in_its_scrubbed_form(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    lines = ['api_key = "invented-key"', "auth failed for invented-db-password", VISIBLE]
    session.outcomes = {"./deploy.sh": (1, "".join(line + "\r\n" for line in lines).encode())}
    out = drive(
        monkeypatch, session,
        ["\\./deploy.sh", "@why did that fail", "\\echo invented-key", "\\echo " + VISIBLE],
        responses=[CLARIFY],
    )
    assert STOPPED not in out
    text, records = read_log()
    ran, asked, copied, control = records
    assert summary(ran)[:4] == ("raw", "\\./deploy.sh", "ran", "./deploy.sh")
    assert (ran["exit"], ran["context"]) == (1, [])
    # The request after it is a full record. Its context is what the model was sent: the
    # scrubbed output, untrusted.
    assert asked["omitted"] is False and asked["tainted"] is True
    assert asked["context"] == [
        CWD_ITEM,
        {"kind": "command", "label": "trusted", "value": "Last command: ./deploy.sh"},
        {"kind": "exit", "label": "trusted", "value": "Last command exit status: 1"},
        {"kind": "output", "label": "untrusted", "value": (
            'Last command output:\napi_key = "[REDACTED]"\nauth failed for [REDACTED]\n'
            + VISIBLE + "\n")},
        *ENV_ITEMS,
    ]
    # A payload the scrub found is a seed of the session: typed later, it is not stored.
    assert_omitted(copied, seq=2, tainted=False)
    assert summary(control)[:4] == ("raw", "\\echo " + VISIBLE, "ran", "echo " + VISIBLE)
    for secret in ("invented-key", "invented-db-password"):
        assert secret not in text
    assert text.count(VISIBLE) == 3 and text.count("[REDACTED]") == 2


def test_a_request_after_a_command_with_a_variable_reference_keeps_its_record(
    monkeypatch, tmp_path
):
    # #273 item 4: `--token "$GH_TOKEN"` and `< token.txt` name where a secret is, they are
    # not the secret. The request after such a command holds the command as context and
    # still gets a full record. After a literal token the state block sends a fixed
    # placeholder for the command, so the record is full and holds only that.
    for earlier, full in (
        ('tool --token "$GH_TOKEN"', True),
        ("gh auth login --with-token < token.txt", True),
        ("tool --token abcdef0123456789abcdef", False),
    ):
        for old in log_files():
            old.unlink()
        session = FakeSession(tmp_path)
        out = drive(monkeypatch, session, ["\\" + earlier, "@what did that do"],
                    responses=[CLARIFY])
        assert STOPPED not in out
        text, (ran, asked) = read_log()
        if full:
            assert ran["final"] == earlier
            item = {"kind": "command", "label": "trusted", "value": "Last command: " + earlier}
            assert asked["omitted"] is False and item in asked["context"], asked
        else:
            assert_omitted(ran)
            assert asked["omitted"] is False, asked
            held = [entry["value"] for entry in asked["context"] if entry["kind"] == "command"]
            assert len(held) == 1 and "withheld" in held[0] and "token" not in held[0], held
            assert "abcdef0123456789abcdef" not in text


def test_a_secret_in_the_typed_text_gives_the_omitted_record(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    turns = ["\\export API_KEY=invented-typed-key", "?is invented-db-password still valid",
             "\\echo " + VISIBLE]
    out = drive(monkeypatch, session, turns)
    assert STOPPED not in out
    text, records = read_log()
    typed, seeded, control = records
    # Seven generated values and no text. The command ran, so its sequence number stays.
    assert_omitted(typed, seq=1, tainted=False, secret_output=False, passthrough=False)
    assert datetime.fromisoformat(typed["ts"]).utcoffset() is not None
    # A value of the spawn environment, typed on a line that runs nothing.
    assert_omitted(seeded, seq=None)
    assert control["input"]["text"] == "\\echo " + VISIBLE and control["seq"] == 2
    for secret in ("invented-typed-key", "invented-db-password", "API_KEY"):
        assert secret not in text
    assert session.submissions[0] == "export API_KEY=invented-typed-key"


def test_a_secret_labelled_command_sets_the_flag_and_logs_no_output(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    session.outcomes = {
        "env": (0, b"secret-canary-line\r\n"),
        "echo plain": (0, VISIBLE.encode() + b"\r\n"),
    }
    verdicts = {
        "env": gate.Result("read-only", (), False, output_label="secret"),
        "printenv": gate.Result("mutating", (), False, output_label="secret"),
    }
    out = drive(
        monkeypatch, session,
        ["\\env", "@what is set", "\\echo plain", "@and now", ("\\printenv", (SIMPLE, "n"))],
        verdicts=verdicts, responses=[CLARIFY, CLARIFY],
    )
    assert STOPPED not in out
    text, records = read_log()
    dumped, asked, plain, after, declined = records
    # The flag alone does not make the record an omitted one (spec §4.4).
    assert summary(dumped)[:4] == ("raw", "\\env", "ran", "env")
    assert dumped["secret_output"] is True
    # The next request got a fixed placeholder in the place of the output.
    assert {"kind": "output", "label": "trusted", "value": (
        "[Last command output withheld: it is labelled secret and stays on screen]"
    )} in asked["context"]
    assert asked["secret_output"] is False and asked["tainted"] is False
    assert plain["secret_output"] is False
    assert {"kind": "output", "label": "untrusted",
            "value": "Last command output:\n" + VISIBLE + "\n"} in after["context"]
    # A command that did not run had no output: the flag stays false.
    assert declined["decision"] == "declined" and declined["secret_output"] is False
    assert "secret-canary" not in text and VISIBLE in text


def test_a_scrub_failure_gives_the_omitted_record_for_that_turn(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    # SO (0x0e) is a control the filter cannot render: the scrub of this capture fails.
    session.outcomes = {"cat odd": (0, b"first-canary\r\nbad\x0ebyte\r\n")}
    out = drive(monkeypatch, session, ["\\cat odd", "@after the odd output", "\\echo plain"],
                responses=[CLARIFY])
    assert STOPPED not in out
    text, records = read_log()
    failed, asked, plain = records
    assert_omitted(failed, seq=1)
    assert asked["omitted"] is False and {"kind": "output", "label": "trusted", "value": (
        "[Last command output withheld: the secret filter did not clear it]"
    )} in asked["context"]
    assert plain["omitted"] is False and plain["final"] == "echo plain"
    assert "canary" not in text and "cat odd" in text  # the later request names the command


def test_a_filter_failure_while_the_state_is_built_gives_the_omitted_record(
        monkeypatch, tmp_path):
    """The state block leaves the same placeholder for a text the filter found covered and
    for one it could not check. Only the second is a filter failure in the turn, and the
    record of that turn must then be the omitted one, although every text it would hold is
    clean (spec §4.3)."""
    real = secret_filter.check

    def check(text, kind, *, context, seeds):
        if "odd-marker" in text:
            return secret_filter.Verdict.FAILURE
        return real(text, kind, context=context, seeds=seeds)

    monkeypatch.setattr(secret_filter, "check", check)
    session = FakeSession(tmp_path)
    out = drive(
        monkeypatch, session,
        ["\\echo odd-marker", "@after the odd command",
         "\\export API_KEY=invented-typed-key", "@after a covered command",
         "\\echo plain", "@after a plain command"],
        responses=[CLARIFY, CLARIFY, CLARIFY],
    )
    assert STOPPED not in out
    text, records = read_log()
    odd, after_odd, covered, after_covered, plain, after_plain = records
    withheld = {"kind": "command", "label": "trusted", "value": (
        "[Last command withheld: the secret filter did not clear it]")}
    assert_omitted(odd, seq=1)
    # The request after it held only the placeholder, and the filter had failed for the
    # command behind it: no full record.
    assert_omitted(after_odd, seq=None)
    # A covered command leaves the same placeholder and is no failure.
    assert_omitted(covered, seq=2)
    assert after_covered["omitted"] is False and withheld in after_covered["context"]
    assert plain["omitted"] is False and after_plain["omitted"] is False
    assert "odd-marker" not in text and "invented-typed-key" not in text


def test_a_turn_that_cannot_be_checked_gives_the_omitted_record(monkeypatch, tmp_path):
    from nl_shell.reader import StateItem

    # Without a readable working directory the filter has no context: nothing is stored.
    session = FakeSession(tmp_path)
    (Path(session.proc_root) / str(PID) / "cwd").unlink()
    assert STOPPED not in drive(monkeypatch, session, ["\\echo " + VISIBLE])
    text, records = read_log()
    assert_omitted(records[0], seq=1)
    assert VISIBLE not in text
    log_files()[0].unlink()

    # A state item the state block did not make has no kind the log knows.
    session = FakeSession(tmp_path)
    repl, _, out = build(monkeypatch, session, ["@summarise it", "\\echo " + VISIBLE],
                         responses=[CLARIFY])
    foreign = (StateItem("untrusted", "free text from elsewhere"),)
    monkeypatch.setattr(repl, "_state_items", lambda: foreign)
    assert repl.run() == 0 and STOPPED not in out.getvalue()
    text, records = read_log()
    assert_omitted(records[0], seq=None, tainted=True)
    assert records[1]["omitted"] is False and "free text" not in text


@pytest.mark.parametrize("degrades", [False, True], ids=["healthy", "degrades"])
def test_a_sudo_turn_sets_passthrough_and_holds_nothing_of_the_password_line(
        request, monkeypatch, tmp_path, degrades):
    import fake_sudo
    import test_sudo_passthrough as sudo_tests

    # The session of tests/test_sudo_passthrough.py: a real bash whose `sudo` is the fake,
    # a stand-in terminal, and a sentinel password made for this test.
    monkeypatch.delenv("VTE_VERSION", raising=False)
    password = "Qz4-" + os.urandom(6).hex()
    env = fake_sudo.environment(tmp_path / "fake-bin", password=password,
                                prompt=sudo_tests.TEST_ONLY)
    session = Session.start(timeout=sudo_tests.START_TIMEOUT, cwd=str(tmp_path), env=env,
                            sudo_implementation=sudo_tests._implementation())
    request.addfinalizer(session.close)
    screen = sudo_tests._peer()._StandIn()
    request.addfinalizer(screen.close)
    terminal = sudo_tests._terminal_module().Terminal(screen.fd)
    world = sudo_tests._World(session, screen, terminal, password, [])

    # In the second row the command also degrades the session at its own snapshot: the
    # session raises with the command's result, and the flag comes from that result.
    change = "shopt -u promptvars; " if degrades else ""
    source = f"printf 'BE%s\\n' FORE; sudo printf 'AF%s\\n' TER; {change}(exit 37)"
    results = []
    real_run = session.run

    def run(text, **kwargs):
        typed = world.type_when(world.asked, world.keys)
        try:
            results.append(real_run(text, timeout=sudo_tests.RUN_TIMEOUT, **kwargs))
        except SessionDegraded as exc:
            results.append(exc.result)
            raise
        finally:
            typed.join(sudo_tests.RUN_TIMEOUT)
        return results[-1]

    monkeypatch.setattr(session, "run", run)

    def authority(text, *, origin, session, snapshot):
        verdict = gate.classify(text, origin=origin, target_id=TARGET_ID)
        return SimpleNamespace(
            assessment=confirm.Assessment(verdict, confirm.Operand.ABSENT),
            terminal=terminal if verdict.cls == "privileged" else None,
        )

    repl, stub, out = build(
        monkeypatch, session, [("\\" + source, (YES, "yes")), "@what did that print"],
        responses=[json.dumps({"kind": "refuse", "reason": "unsafe-request"})],
    )
    monkeypatch.setattr(repl, "_authority", authority, raising=False)
    assert repl.run() == 0
    assert STOPPED not in out.getvalue()

    # The password line was on the terminal, and the command reached its done record.
    shown = screen.wait_for_screen(sudo_tests.AFTER)
    assert world.asked + sudo_tests._feedback(len(password)) in shown
    assert len(results) == 1 and results[0].passthrough is True and results[0].status == 37
    assert session.degraded is degrades

    text, records = read_log()
    ran, asked = records
    assert summary(ran) == ("raw", "\\" + source, "ran", source, True, "privileged",
                            results[0].seq)
    assert ran["passthrough"] is True and ran["exit"] == 37
    assert ran["confirm_ms"] is not None and ran["sudo_cache_warm"] is False
    assert asked["passthrough"] is False
    # The request after it holds what the command printed outside the password line. The
    # output of a command that degraded the session is not kept for a request.
    printed = [item["value"] for item in asked["context"] if item["kind"] == "output"]
    assert printed == ([] if degrades else ["Last command output:\nBEFORE\nAFTER\n"])
    # Nothing of the password line is in the file: not the password, not the session's
    # prompt value, not sudo's text around it, and no feedback byte in any spelling.
    for what in (password, world.value, "Password", "[sudo:", "*", "\\b", "\\u0008", "\x08"):
        assert what not in text, what
    assert ("BEFORE" in text, "AFTER" in text) == (not degrades, not degrades)


# --- confirm_ms ------------------------------------------------------------------------------


def test_confirm_ms_is_there_only_when_the_user_was_asked(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    verdicts = {
        "touch marker": gate.Result("mutating", (), False),
        "touch other": gate.Result("mutating", (), False),
        "touch edited": gate.Result("mutating", (), False),
        "rm-everything": gate.Result("destructive", (), True),
    }

    def after(seconds, reply):
        def answer():
            time.sleep(seconds)
            return reply
        return answer

    turns = [
        "\\echo no-prompt",
        ("\\touch marker", (SIMPLE, after(0.06, "y"))),
        ("@stage it", (STAGE, after(0.06, "n"))),
        ("\\touch other", (SIMPLE, after(0.03, "edit")), (EDIT, after(0.03, "touch edited")),
         (SIMPLE, after(0.03, "y"))),
        ":status",
        "\\touch marker",  # the confirm is left with Ctrl-D
        ("\\touch other", (SIMPLE, "edit"), (EDIT, "rm-everything")),
    ]
    out = drive(monkeypatch, session, turns, verdicts=verdicts, responses=[command("ls")])
    assert STOPPED not in out
    _, records = read_log()
    quick, confirmed, staged, edited, meta, left, refused = records
    assert [record["decision"] for record in records] == [
        "ran", "ran", "declined", "edited", "none", "declined", "rejected"]
    # No prompt, no time: a read-only command runs at once, and a meta-command asks nothing.
    assert quick["confirm_ms"] is None and meta["confirm_ms"] is None
    # From the prompt to the answer, in milliseconds: the answer came after 60 ms. The
    # upper bound is loose on purpose.
    assert 55 <= confirmed["confirm_ms"] < 20_000
    assert 55 <= staged["confirm_ms"] < 20_000
    # Two confirms and an edit between them, 30 ms each: from the first prompt to the
    # last answer.
    assert 85 <= edited["confirm_ms"] < 20_000
    assert type(left["confirm_ms"]) is int and 0 <= left["confirm_ms"] < 20_000
    # The user edited the text at the confirm and the gate rejected what came of it: the
    # record holds that verdict, nothing was submitted, and the confirm was still timed.
    assert refused["gate"] == {"class": "destructive", "reasons": [], "rejected": True}
    assert refused["final"] is None and type(refused["confirm_ms"]) is int
    assert all(record["sudo_cache_warm"] is False for record in records)


# --- the file, and a log that cannot be written ---------------------------------------------


def test_the_file_and_directory_are_private_after_a_repl_run(monkeypatch, tmp_path):
    made = []

    def make():
        made.append(session_log.SessionLog())
        return made[-1]

    previous = os.umask(0)
    try:
        # A session without a turn writes nothing: the first record creates the file.
        assert STOPPED not in drive(monkeypatch, FakeSession(tmp_path), ["", ":quit"], log=make)
        assert not (Path(os.environ["XDG_STATE_HOME"]) / "nl-shell").exists()
        out = drive(monkeypatch, FakeSession(tmp_path), ["\\echo one", ":status"], log=make)
    finally:
        os.umask(previous)
    assert STOPPED not in out
    _, records = read_log()
    assert len(records) == 2
    directory, file = sessions_dir(), log_files()[0]
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(directory.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(file.stat().st_mode) == 0o600
    assert file.is_file() and not file.is_symlink() and FILE_NAME.fullmatch(file.name)
    # The REPL made one writer for each run and closed it on the way out.
    assert len(made) == 2 and made[1].path == file
    assert not made[0].usable and not made[1].usable

    # A second run is a second session: its own file.
    assert STOPPED not in drive(monkeypatch, FakeSession(tmp_path), ["\\echo two"], log=make)
    assert len(log_files()) == 2 and made[2].path != file


def test_the_log_is_closed_when_the_loop_ends_in_an_exception(monkeypatch, tmp_path):
    made = []

    def make():
        made.append(session_log.SessionLog())
        return made[-1]

    class Broken(Exception):
        pass

    reads = []

    def read(prompt):
        reads.append(prompt)
        if len(reads) > 1:
            raise Broken
        return "\\echo one"

    repl, _, _ = build(monkeypatch, FakeSession(tmp_path), [], log=make)
    monkeypatch.setattr(repl, "_read", read)
    with pytest.raises(Broken):
        repl.run()
    _, records = read_log()
    assert len(records) == 1 and records[0]["final"] == "echo one"
    assert len(made) == 1 and not made[0].usable


def test_an_unusable_directory_is_said_once_and_the_session_goes_on(monkeypatch, tmp_path):
    # `sessions` is a symbolic link, which the writer refuses. The state directory has an
    # escape character and a long name, to show how the line is written.
    base = tmp_path / ("st\x1bate-" + "x" * 230)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (base / "nl-shell").mkdir(parents=True)
    (base / "nl-shell" / "sessions").symlink_to(elsewhere)
    monkeypatch.setenv("XDG_STATE_HOME", str(base))
    session = FakeSession(tmp_path)
    out = drive(monkeypatch, session, ["\\echo one", ":status", "\\echo two", "\\echo three"])
    # Told once, in one line, and never again.
    assert out.count(STOPPED) == 1
    notice = [line for line in out.splitlines() if STOPPED in line]
    assert len(notice) == 1 and notice[0].startswith(STOPPED + " (")
    assert "\x1b" not in out and "\\x1b" in notice[0]
    assert len(notice[0]) < 260
    # The session worked as before: every command ran and was answered.
    assert session.submissions == ["echo one", "echo two", "echo three"]
    assert out.count("Command exited with status 0.") == 3 and "nl-shell " in out
    assert list(elsewhere.iterdir()) == []


def test_a_record_the_writer_refuses_stops_the_log_and_not_the_session(monkeypatch, tmp_path):
    calls = []
    real_write = session_log.SessionLog.write

    def write(self, turn, **kwargs):
        calls.append(turn.text)
        if len(calls) == 2:
            raise ValueError("session log: the turn's `decision` is not valid")
        return real_write(self, turn, **kwargs)

    monkeypatch.setattr(session_log.SessionLog, "write", write)
    session = FakeSession(tmp_path)
    out = drive(monkeypatch, session, ["\\echo one", "\\echo two", "\\echo three", ":status"])
    # A mistake in the facts is said the same way, once, and the log stops there.
    assert out.count(STOPPED) == 1 and calls == ["\\echo one", "\\echo two"]
    assert session.submissions == ["echo one", "echo two", "echo three"]
    assert out.count("Command exited with status 0.") == 3
    _, records = read_log()
    assert [record["final"] for record in records] == ["echo one"]


# --- the shipped CLI ---------------------------------------------------------------------------


def test_the_shipped_cli_writes_the_log(monkeypatch, tmp_path):
    release = tmp_path / "os-release"
    release.write_text('ID=ubuntu\nVERSION_ID="26.04"\n', encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    out = io.StringIO()
    stub = RecordingStub([CLARIFY])
    monkeypatch.setattr(cli.teacher_client, "TeacherClient", lambda *args, **kwargs: stub)

    def interactive(cls, status_lines=(), **kwargs):
        read = scripted([":status", "what is the size of the folder", "\\echo " + VISIBLE])
        return cls(read, out, status_lines, **kwargs)

    monkeypatch.setattr(Repl, "interactive", classmethod(interactive))
    assert cli.main([], targets_root=targets.TARGETS_ROOT, os_release_paths=[release]) == 0
    assert STOPPED not in out.getvalue() and "target: ubuntu-26.04" in out.getvalue()
    text, records = read_log()
    assert stat.S_IMODE(sessions_dir().stat().st_mode) == 0o700
    assert stat.S_IMODE(log_files()[0].stat().st_mode) == 0o600
    # As shipped the CLI starts no bash (no execution authority, #266). Without a session
    # there is no home and no cwd to check a text against, so each turn's record holds
    # metadata only.
    assert len(records) == 3
    for record in records:
        assert_omitted(record, seq=None, tainted=False, secret_output=False, passthrough=False)
    assert VISIBLE not in text and "folder" not in text
