"""Sudo passthrough in the persistent session (#13, second slice; ADR-0015 points 1 to 4,
pty-protocol v1 §1.2 and §6.1).

A real bash (>= 5.1) runs the commands on a PTY. `sudo` is the fake of tests/fakes/sudo,
put on PATH by tests/fake_sudo.py: it writes the recorded sudo-rs prompt and feedback
bytes, reads a password with echo off and elevates nothing. An ``os.openpty()`` pair
stands in for the user's terminal, as in tests/test_session_terminal.py. The password is a
sentinel made for each test.

What the tests hold the session to:

- with the gate's ``privileged`` result handed in for exactly the command text, the
  session's own sudo prompt is recognised, the password reaches sudo with echo off and the
  command reaches its done record; the terminal shows the prompt and the feedback; the
  password, the prompt line and the feedback are in no captured output, state item,
  ``:context`` text, bash history or recorded backend message, each of which also holds a
  harmless text that proves it was looked at with data in it;
- without that result (no approval, another class, a prompt that is not the session's)
  nothing printed starts passthrough, and the rule for every command holds: capture stops
  at the first forwarded key;
- an approval the gate rejected, or one for other text, refuses the command.

Every test that starts a session works on the tree without the production change too
(the session is then started and run through the signature it had, with a test-only
``SUDO_PROMPT`` in its environment), so the tests of the new behaviour fail there on what
the session does, not on an import or a signature. The tests of
``nl_shell.sudo_prompt.Passthrough`` alone import it inside the test.

Nothing here reaches a real privilege program: ``fake_sudo.environment`` refuses to work
unless the suite's guard scripts (tests/conftest.py) are in force.
"""

from __future__ import annotations

import dataclasses
import functools
import gc
import importlib
import inspect
import io
import json
import logging
import os
import re
import signal
import termios
import time
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

from suite_home import write_bashrc as _write_bashrc

REPO_ROOT = Path(__file__).resolve().parents[1]
TARGET = REPO_ROOT / "targets" / "ubuntu-26.04"
CORPUS = TARGET / "sudo-pty-vectors.toml"
TARGET_ID = "ubuntu-26.04"

# The SUDO_PROMPT value the `sudo-env` capture used, and the one every session here gets
# in its environment. The rcfile replaces the second with the session's own; on a tree
# whose rcfile exports nothing it is what the fake sudo prints.
SAMPLE = "[nl-shell sudo 0123456789abcdef] password: "
TEST_ONLY = "[nl-shell sudo 7e577e577e577e57] password: "
OTHER_SESSION = "[nl-shell sudo fedcba9876543210] password: "
CAPTURE_PASSWORD_LENGTH = 11
ENTER = b"\r"

START_TIMEOUT = 5.0
RUN_TIMEOUT = 20.0

# The words the commands print are never in their own text (`printf 'BE%s\n' FORE`), so a
# word in the output or on the screen was printed, not echoed.
BEFORE, AFTER, TAIL = b"BEFORE\r\n", b"AFTER\r\n", b"TAIL\r\n"
PRIVILEGED = "printf 'BE%s\\n' FORE; sudo printf 'AF%s\\n' TER; printf 'TA%s\\n' IL"

YES_PROMPT = "Type yes to approve [No]: "


def _session_module():
    return importlib.import_module("nl_shell.session")


def _terminal_module():
    return importlib.import_module("nl_shell.session_terminal")


def _prompt_module():
    return importlib.import_module("nl_shell.sudo_prompt")


def _peer():
    """The stand-in terminal and the helper thread of tests/test_session_terminal.py."""
    return importlib.import_module("test_session_terminal")


def _gate():
    return importlib.import_module("nl_shell.gate")


# ---- the recorded bytes --


@functools.cache
def _corpus() -> dict[str, bytes]:
    with CORPUS.open("rb") as stream:
        cases = tomllib.load(stream)["case"]
    return {case["id"]: bytes.fromhex(case["pty_hex"]) for case in cases if "pty_hex" in case}


@functools.cache
def _implementation() -> str:
    with (TARGET / "target.toml").open("rb") as stream:
        return tomllib.load(stream)["sudo"]["implementation"]


def _asked(value: str) -> bytes:
    """The prompt sudo-rs writes for the SUDO_PROMPT ``value``, up to the first feedback
    byte: the `sudo-env` capture with its sample value replaced."""
    recorded = _corpus()["sudo-env"]
    prompt = recorded[: recorded.index(b"*")]
    assert prompt.count(SAMPLE.encode()) == 1
    return prompt.replace(SAMPLE.encode(), value.encode())


def _stock_prompt() -> bytes:
    recorded = _corpus()["sudo-default"]
    return recorded[: recorded.index(b"*")]


def _feedback(length: int) -> bytes:
    """What sudo-rs writes after the prompt for a password of ``length`` characters: one
    mark each, one erase sequence each, the line end. Cut out of the `sudo-env` capture."""
    recorded = _corpus()["sudo-env"]
    feedback = recorded[recorded.index(b"*") :]
    count = CAPTURE_PASSWORD_LENGTH
    mark, rest = feedback[:1], feedback[count:]
    assert feedback[:count] == mark * count
    size = (len(rest) - 2) // count
    erase, line_end = rest[:size], rest[size * count :]
    assert rest == erase * count + line_end and line_end.endswith(b"\n") and size > 0
    return mark * length + erase * length + line_end


def _pam_prompt() -> bytes:
    """`su`'s recorded prompt, without its line end."""
    recorded = _corpus()["su-baseline"]
    return recorded[: recorded.index(b"\r")]


# ---- a session with the fake sudo, and a stand-in terminal --


def _accepts(function, name: str) -> bool:
    return name in inspect.signature(function).parameters


def _approval(command, verdict, *, pam_prompt: bool = False):
    """The approval to hand ``Session.run``; None on a tree that has no such thing."""
    made = getattr(_session_module(), "Approval", None)
    return None if made is None else made(command, verdict, pam_prompt=pam_prompt)


def _gate_result(command: str):
    """The real gate's result for ``command`` as typed input, which must be privileged."""
    result = _gate().classify(command, origin="typed", target_id=TARGET_ID)
    assert result.cls == "privileged" and not result.rejected, result
    return result


def _fixture_result(cls: str, rejected: bool = False):
    return _gate().Result(cls, ("fixture",), rejected)


@dataclasses.dataclass
class _World:
    session: object
    screen: object
    terminal: object
    password: str
    records: list

    @property
    def value(self) -> str:
        """The SUDO_PROMPT value the session's commands see."""
        return getattr(self.session, "sudo_prompt", None) or TEST_ONLY

    @property
    def asked(self) -> bytes:
        return _asked(self.value)

    @property
    def keys(self) -> bytes:
        return self.password.encode() + ENTER

    def type_when(self, shown: bytes, keys: bytes):
        """Type ``keys`` on the terminal once ``shown`` is on its screen."""

        def body() -> None:
            self.screen.wait_for_screen(shown, limit=RUN_TIMEOUT / 2)
            self.screen.type(keys)

        return _peer()._Later(0.0, body)

    def run(self, command, approval=None, *, timeout: float = RUN_TIMEOUT, terminal=True):
        """``Session.run`` with the terminal. The approval is handed in only where
        there is one, so the call is the old one on a tree without the handoff."""
        kwargs = {"timeout": timeout, "terminal": self.terminal if terminal else None}
        if approval is not None:
            kwargs["approval"] = approval
        return self.session.run(command, **kwargs)

    def privileged(self, command: str, keys: bytes | None = None, *, shown: bytes | None = None):
        """Run ``command`` under the real gate's privileged result for it, typing the
        password (or ``keys``) once the session's prompt is on the screen."""
        typed = self.type_when(self.asked if shown is None else shown,
                               self.keys if keys is None else keys)
        result = self.run(command, _approval(command, _gate_result(command)))
        typed.join(RUN_TIMEOUT)
        return result

    def blobs(self, result) -> dict[str, bytes]:
        """What a later consumer of this run could be given, as bytes."""
        return {
            "output": result.output,
            "result without snapshots": repr(
                dataclasses.replace(result, snapshot=None, before=None)).encode(),
            "background": self.session.take_background_output(),
            "degraded reason": (self.session.degraded_reason or "").encode(),
            SNAPSHOT_TEXT + "result": repr(result).encode(),
            SNAPSHOT_TEXT + "control records": b"".join(self.records),
        }


# Blobs under a name that starts with this hold snapshot text (key bindings and the like),
# which has asterisks and backspaces of its own; they are not searched for feedback bytes.
SNAPSHOT_TEXT = "snapshot text: "


def _assert_no_password_line(world: _World, blobs: dict[str, bytes]) -> None:
    """None of ``blobs`` holds the password, the session's prompt value, the text sudo
    puts after it, or a feedback byte."""
    needles = {"password": world.password.encode(), "prompt value": world.value.encode(),
               "PAM's text": b"Password: "}
    feedback = {"asterisk": b"*", "backspace": b"\x08"}
    for where, blob in blobs.items():
        searched = needles if where.startswith(SNAPSHOT_TEXT) else needles | feedback
        for what, needle in searched.items():
            assert needle not in blob, (where, what, blob)


@pytest.fixture
def world(tmp_path, monkeypatch):
    """``world(**session_options)`` starts a session whose PATH has the fake sudo first,
    and gives it a stand-in terminal. The fake accepts the test's sentinel password."""
    monkeypatch.delenv("VTE_VERSION", raising=False)
    session_mod = _session_module()
    peer = _peer()
    made: list[_World] = []

    def make(**options) -> _World:
        password = "Qz4-" + os.urandom(6).hex()
        env = importlib.import_module("fake_sudo").environment(
            tmp_path / "fake-bin", password=password, prompt=TEST_ONLY)
        records: list[bytes] = []
        options.setdefault("cwd", str(tmp_path))
        options.setdefault("env", env)
        options.setdefault("on_record", records.append)
        if _accepts(session_mod.Session.__init__, "sudo_implementation"):
            options.setdefault("sudo_implementation", _implementation())
        session = session_mod.Session.start(timeout=START_TIMEOUT, **options)
        # Made after bash was started: the stand-in reads in a thread.
        screen = peer._StandIn()
        made.append(_World(session, screen, _terminal_module().Terminal(screen.fd),
                           password, records))
        return made[-1]

    yield make
    for one in made:
        one.session.close()
        one.screen.close()


# ---- the password line: on the terminal, in no captured output --


def test_the_password_line_is_on_the_terminal_and_in_no_captured_output(world, monkeypatch,
                                                                        caplog):
    caplog.set_level(logging.DEBUG)
    terminal_mod = _terminal_module()
    owners: list[object] = []
    real_own = terminal_mod.Terminal.own

    def own(self, master_fd):
        owner = real_own(self, master_fd)
        owners.append(owner)
        return owner

    monkeypatch.setattr(terminal_mod.Terminal, "own", own)
    w = world()
    echo_at_the_prompt: list[bool] = []

    def type_the_password() -> None:
        w.screen.wait_for_screen(w.asked, limit=RUN_TIMEOUT / 2)
        settings = termios.tcgetattr(w.session._proc.fd)
        echo_at_the_prompt.append(bool(settings[3] & termios.ECHO))
        w.screen.type(w.keys)

    typed = _peer()._Later(0.0, type_the_password)
    result = w.run(PRIVILEGED, _approval(PRIVILEGED, _gate_result(PRIVILEGED)))
    typed.join(RUN_TIMEOUT)

    # The command reached its done record: sudo took the password, typed with echo off.
    assert result.ran and result.status == 0 and result.pipestatus == (0,), result
    assert b"D %d 0 0\n" % result.seq in w.records
    assert not w.session.degraded
    assert echo_at_the_prompt == [False]
    assert result.input_forwarded

    # The terminal shows the prompt and the feedback, as without nl-shell.
    shown = w.screen.wait_for_screen(TAIL)
    line = w.asked + _feedback(len(w.password))
    assert BEFORE + line + AFTER + TAIL in shown
    assert w.password.encode() not in shown

    # The captured output holds what came before the prompt and from the next line on,
    # and nothing of the prompt line.
    assert result.output == BEFORE + AFTER + TAIL, result.output
    assert getattr(result, "passthrough", False) is True
    blobs = w.blobs(result)
    assert blobs["background"] == b""
    _assert_no_password_line(w, blobs)

    # Nothing nl-shell holds has the password: the result, the session, the terminal side.
    needles = (w.password.encode(), w.password)
    roots = {
        "result": result,
        "session": w.session,
        "terminal": w.terminal,
        "owners": owners,
        "live objects": [
            obj for obj in gc.get_objects()
            if type(obj).__module__ in ("nl_shell.session_terminal", "nl_shell.sudo_prompt")
        ],
        "nl_shell.session globals": vars(_session_module()),
        "nl_shell.session_terminal globals": vars(terminal_mod),
        "nl_shell.sudo_prompt globals": vars(_prompt_module()),
    }
    assert owners and roots["live objects"]
    found: list[str] = []
    for name, root in roots.items():
        _peer()._holds(root, needles, set(), name, found)
    assert found == [], found
    for record in caplog.records:
        assert w.password not in record.getMessage() + repr(record.args) + repr(vars(record))

    # A following ordinary command is captured as always, and is not in passthrough.
    after = w.run("printf 'NE%s\\n' XT")
    assert after.output == b"NEXT\r\n" and not after.input_forwarded
    assert getattr(after, "passthrough", False) is False


def test_a_second_prompt_is_protected_too_and_capture_does_not_come_back(world):
    w = world()
    # The text printed between the two is what a done record looks like: it must not end
    # the passthrough the first prompt started.
    command = ("sudo printf 'ON%s\\n' E; printf 'D 1 0 0\\n'; sudo printf 'TW%s\\n' O;"
               " printf 'TA%s\\n' IL")
    first = w.asked + _feedback(len(w.password)) + b"ONE\r\nD 1 0 0\r\n"

    def type_twice() -> None:
        w.screen.wait_for_screen(w.asked, limit=RUN_TIMEOUT / 2)
        w.screen.type(w.keys)
        w.screen.wait_for_screen(first + w.asked, limit=RUN_TIMEOUT / 2)
        w.screen.type(w.keys)

    typed = _peer()._Later(0.0, type_twice)
    result = w.run(command, _approval(command, _gate_result(command)))
    typed.join(RUN_TIMEOUT)
    assert result.ran and result.status == 0, result
    shown = w.screen.wait_for_screen(TAIL)
    assert shown.count(w.asked) == 2 and b"TWO\r\n" in shown

    # Capture went on after the first password line and ended for good at the second.
    assert result.output == b"ONE\r\nD 1 0 0\r\n", result.output
    assert getattr(result, "passthrough", False) is True
    _assert_no_password_line(w, w.blobs(result))


def test_a_key_typed_outside_the_prompt_stops_capture_for_the_whole_command(world):
    w = world()
    command = "printf 'BE%s\\n' FORE; read -r -s word; sudo printf 'AF%s\\n' TER"

    def type_a_line_then_the_password() -> None:
        w.screen.wait_for_screen(BEFORE, limit=RUN_TIMEOUT / 2)
        w.screen.type(b"k\r")
        w.screen.wait_for_screen(w.asked, limit=RUN_TIMEOUT / 2)
        w.screen.type(w.keys)

    typed = _peer()._Later(0.3, type_a_line_then_the_password)
    result = w.run(command, _approval(command, _gate_result(command)))
    typed.join(RUN_TIMEOUT)
    assert result.ran and result.status == 0, result
    w.screen.wait_for_screen(AFTER)
    # The key at `read` was not typed at a prompt, so the rule for every command applies
    # from there on, also after the password line. The prompt is recognised all the same.
    assert result.output == BEFORE, result.output
    assert getattr(result, "passthrough", False) is True
    _assert_no_password_line(w, w.blobs(result))


# ---- what could later be given on: state, :context, the backend, history --


def test_nothing_of_the_password_line_reaches_state_context_history_or_the_backend(
        world, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    repl_mod = importlib.import_module("nl_shell.repl")
    confirm = importlib.import_module("nl_shell.confirm")
    prompts = importlib.import_module("nl_shell.prompts")
    backend = importlib.import_module("nl_shell.backend")
    reader = importlib.import_module("nl_shell.reader")
    gate = _gate()
    w = world()
    command = "printf 'BE%s\\n' FORE; sudo printf 'AF%s\\n' TER; (exit 37)"
    gated = _gate_result(command)
    runs: list[tuple[str, dict, object]] = []
    real_run = w.session.run

    def run(source, **kwargs):
        typed = w.type_when(w.asked, w.keys)
        result = real_run(source, timeout=RUN_TIMEOUT, **kwargs)
        typed.join(RUN_TIMEOUT)
        runs.append((source, kwargs, result))
        return result

    monkeypatch.setattr(w.session, "run", run)

    def authority(source, *, origin, session, snapshot):
        assert session is w.session
        verdict = gate.classify(source, origin=origin, target_id=TARGET_ID)
        return SimpleNamespace(
            assessment=confirm.Assessment(verdict, confirm.Operand.ABSENT),
            terminal=w.terminal if verdict.cls == "privileged" else None,
        )

    out = io.StringIO()
    marks: dict[str, int] = {}
    turns = iter(["\\" + command, "@what did that print", ":context"])

    def read(prompt):
        if prompt == YES_PROMPT:
            return "yes"
        assert prompt == "nl> ", prompt
        line = next(turns, None)
        if line is None:
            raise EOFError
        marks[line] = len(out.getvalue())
        return line

    stub = backend.RecordingStub([json.dumps({"kind": "refuse", "reason": "unsafe-request"})])
    loaded = prompts.Prompts("fixture", (), "State={state}\nRequest={request}", ())
    repl = repl_mod.Repl(read, out, target_id=TARGET_ID, backend=stub, prompts=loaded,
                         session=w.session, authority=authority)
    status_items = repl._state_items

    def state_items():
        # The exit status, as the REPL gives it today, and the captured output as a later
        # state block would hold it: command output is untrusted text.
        return (*status_items(), reader.StateItem("untrusted", runs[-1][2].text))

    monkeypatch.setattr(repl, "_state_items", state_items)
    assert repl.run() == 0

    # The command ran once, through the session, with the terminal the authority gave.
    assert [source for source, _, _ in runs] == [command]
    _, handed, result = runs[0]
    assert handed["terminal"] is w.terminal
    assert result.ran and result.status == 37, result
    shown = w.screen.wait_for_screen(AFTER)
    assert w.asked + _feedback(len(w.password)) in shown

    def clean(where: str, text: str) -> None:
        for what in (w.password, w.value, "Password", "[sudo:", "*", "\\b", "\\u0008", "\x08"):
            assert what not in text, (where, what, text)

    # State items: the status is there, and so is the harmless output.
    # Other items may stand beside them (the state block of #11 adds the cwd and more).
    items = state_items()
    texts = [item.text for item in items]
    assert "Last command exit status: 37" in texts and "BEFORE\nAFTER\n" in texts, texts
    for item in items:
        clean("state item", item.text)

    # The one recorded backend request holds both, and nothing of the password line.
    assert len(stub.inputs) == 1
    for message in stub.inputs[0]:
        clean("backend message", message.content)
    request = stub.inputs[0][-1].content
    assert "Last command exit status: 37" in request
    assert "BEFORE" in request and "AFTER" in request

    # `:context` prints that request.
    context = out.getvalue()[marks[":context"] :]
    assert "Last command exit status: 37" in context
    assert "BEFORE" in context and "AFTER" in context
    clean(":context", context)
    for what in (w.password, w.value, "Password: "):
        assert what not in out.getvalue(), what

    # The session was told why this command may enter passthrough: the gate's own result,
    # for exactly the text that ran.
    approval = handed.get("approval")
    assert approval is not None and approval.command == command
    assert approval.verdict == gated and approval.pam_prompt is False
    assert result.passthrough is True

    # bash's own history, written to the isolated home: the command is in it, no password.
    history = Path(os.environ["HOME"]) / ".bash_history"
    assert not history.exists()
    saved = real_run('history -w "$HOME/.bash_history"', timeout=RUN_TIMEOUT)
    assert saved.ran and saved.status == 0
    text = history.read_text(encoding="utf-8")
    assert command in text
    for what in (w.password, w.value):
        assert what not in text
    for record in caplog.records:
        assert w.password not in record.getMessage() + repr(record.args) + repr(vars(record))


# ---- nothing printed starts passthrough without the gate's privileged result --


# Prints the session's own prompt, byte for byte as sudo-rs would, and reads a line with
# echo off. Not a privileged command.
SPOOF = ("printf 'BE%s\\n' FORE; printf '[sudo: %s] Pass%s: ' \"$SUDO_PROMPT\" word;"
         " read -r -s line; printf '\\nAF%s\\n' TER")


@pytest.mark.parametrize("cls", [None, "read-only", "mutating", "session-altering",
                                 "destructive"])
def test_a_spoofed_prompt_from_a_command_of_another_class_is_ordinary_output(world, cls):
    w = world()
    approval = None if cls is None else _approval(SPOOF, _fixture_result(cls))
    typed = w.type_when(w.asked, w.keys)
    result = w.run(SPOOF, approval)
    typed.join(RUN_TIMEOUT)
    assert result.ran and result.status == 0, result
    w.screen.wait_for_screen(AFTER)
    # The prompt is the session's, to the byte, and it is captured like any text. Capture
    # stopped at the first key, as for every command.
    assert result.output == BEFORE + w.asked, result.output
    assert result.input_forwarded
    assert getattr(result, "passthrough", False) is False
    assert w.password.encode() not in result.output


def test_the_same_text_from_a_privileged_command_is_a_password_line(world):
    """The other half of the two conditions: what decides is the gate's class."""
    w = world()
    typed = w.type_when(w.asked, w.keys)
    result = w.run(SPOOF, _approval(SPOOF, _fixture_result("privileged")))
    typed.join(RUN_TIMEOUT)
    assert result.ran and result.status == 0, result
    assert result.output == BEFORE + AFTER, result.output
    assert getattr(result, "passthrough", False) is True


def test_keys_typed_at_a_prompt_while_echo_is_on_end_capture(world):
    """Nothing reads this prompt with echo off, as after sudo gave up waiting. The line
    typed at it is echoed; it stays out of the capture, and capture does not come back."""
    w = world()
    command = SPOOF.replace("read -r -s line", "read -r line; printf 'ne%s' xt")
    assert command != SPOOF
    typed = w.type_when(w.asked, w.keys)
    result = w.run(command, _approval(command, _fixture_result("privileged")))
    typed.join(RUN_TIMEOUT)
    assert result.ran and result.status == 0, result
    shown = w.screen.wait_for_screen(AFTER)
    assert w.asked + w.password.encode() + b"\r\nnext\r\n" + AFTER in shown
    assert result.output == BEFORE, result.output
    assert getattr(result, "passthrough", False) is True
    _assert_no_password_line(w, w.blobs(result))


@pytest.mark.parametrize("prefix, prompt", [
    ("env -u SUDO_PROMPT ", _stock_prompt),
    (f"SUDO_PROMPT='{OTHER_SESSION}' ", lambda: _asked(OTHER_SESSION)),
], ids=["stock-prompt", "another-sessions-value"])
def test_a_prompt_that_is_not_the_sessions_does_not_start_passthrough(world, prefix, prompt):
    w = world()
    command = f"printf 'BE%s\\n' FORE; {prefix}sudo printf 'AF%s\\n' TER"
    typed = w.type_when(prompt(), w.keys)
    result = w.run(command, _approval(command, _fixture_result("privileged")))
    typed.join(RUN_TIMEOUT)
    assert result.ran and result.status == 0, result
    w.screen.wait_for_screen(AFTER)
    assert result.output == BEFORE + prompt(), result.output
    assert getattr(result, "passthrough", False) is False
    assert w.password.encode() not in result.output


def test_a_generic_command_still_stops_capture_at_the_first_key(world):
    w = world()
    command = "printf 'BE%s\\n' FORE; read -r line; printf 'AF%s\\n' TER"
    typed = _peer()._Later(0.3, lambda: w.screen.type(b"k\r"))
    result = w.run(command)
    typed.join(RUN_TIMEOUT)
    assert result.ran and result.status == 0, result
    w.screen.wait_for_screen(AFTER)
    assert result.output == BEFORE, result.output
    assert result.input_forwarded
    assert getattr(result, "passthrough", False) is False


def test_the_pam_prompt_counts_only_when_the_caller_says_the_command_asks_with_it(world):
    w = world()
    prompt = _pam_prompt()
    command = ("printf 'BE%s\\n' FORE; printf 'Pass%s: ' word; read -r -s line;"
               " printf '\\nAF%s\\n' TER")
    assert prompt == b"Password: "

    typed = w.type_when(BEFORE + prompt, w.keys)
    plain = w.run(command, _approval(command, _fixture_result("privileged")))
    typed.join(RUN_TIMEOUT)
    assert plain.output == BEFORE + prompt, plain.output
    assert getattr(plain, "passthrough", False) is False

    shown = len(w.screen.screen())
    typed = _peer()._Later(0.0, lambda: (
        _wait_past(w.screen, shown, BEFORE + prompt), w.screen.type(w.keys)))
    allowed = w.run(command, _approval(command, _fixture_result("privileged"), pam_prompt=True))
    typed.join(RUN_TIMEOUT)
    assert allowed.ran and allowed.status == 0, allowed
    # The prompt line is left out, and capture does not come back after a PAM prompt.
    assert allowed.output == BEFORE, allowed.output
    assert getattr(allowed, "passthrough", False) is True


def _wait_past(screen, start: int, text: bytes) -> None:
    """Wait until ``text`` is on the screen after its first ``start`` bytes."""
    deadline = time.monotonic() + RUN_TIMEOUT / 2
    while text not in screen.screen()[start:]:
        assert time.monotonic() < deadline, text
        time.sleep(0.01)


# ---- an approval that does not fit refuses the command --


def _refused(w: _World, command: str, approval, marker: Path) -> None:
    session_mod = _session_module()
    seq = w.session.snapshot.seq
    with pytest.raises(session_mod.CommandRefused):
        w.run(command, approval)
    assert not marker.exists()
    assert not w.session.degraded and w.session.snapshot.seq == seq
    assert w.screen.screen() == b""


def test_a_rejected_result_refuses_the_command(world, tmp_path):
    w = world()
    marker = tmp_path / "ran"
    command = f"touch {marker}; sudo true"
    for cls in ("privileged", "mutating", "read-only"):
        _refused(w, command, _approval(command, _fixture_result(cls, rejected=True)), marker)
    # The session still runs what it is properly given.
    assert w.run("printf 'O%s\\n' K").output == b"OK\r\n"


def test_an_approval_for_other_text_refuses_the_command(world, tmp_path):
    w = world()
    marker = tmp_path / "ran"
    command = f"touch {marker}; sudo true"
    verdict = _fixture_result("privileged")
    for other in (command + " ", " " + command, command.replace("true", "true "),
                  "sudo true", "", command.encode() + b"\n"):
        _refused(w, command, _approval(other, verdict), marker)
    # The same bytes are the same text, whether given as str or bytes.
    typed = w.type_when(w.asked, w.keys)
    result = w.run(command, _approval(command.encode(), verdict))
    typed.join(RUN_TIMEOUT)
    assert result.ran and result.status == 0 and marker.exists()


def test_only_a_gate_result_in_an_approval_counts(world, tmp_path):
    session_mod = _session_module()
    w = world()
    marker = tmp_path / "ran"
    command = f"touch {marker}; sudo true"
    look_alike = SimpleNamespace(cls="privileged", reasons=(), rejected=False)
    for approval in (
        _approval(command, look_alike),
        _approval(command, "privileged"),
        _approval(command, None),
        SimpleNamespace(command=command, verdict=_fixture_result("privileged"),
                        pam_prompt=False),
        _fixture_result("privileged"),
    ):
        assert approval is not None
        _refused(w, command, approval, marker)
    assert session_mod.Approval(command, _fixture_result("privileged")).pam_prompt is False


# ---- the terminal is the user's again on every way out of passthrough --


def _at_the_prompt(w: _World, action):
    def body() -> None:
        w.screen.wait_for_screen(w.asked, limit=RUN_TIMEOUT / 2)
        action()

    return _peer()._Later(0.0, body)


def test_ctrl_c_at_the_prompt_ends_the_command_and_restores_the_terminal(world):
    w = world()
    command = "printf 'BE%s\\n' FORE; sudo printf 'AF%s\\n' TER"
    before = termios.tcgetattr(w.screen.fd)
    typed = _at_the_prompt(w, lambda: w.screen.type(b"\x03"))
    result = w.run(command, _approval(command, _gate_result(command)))
    typed.join(RUN_TIMEOUT)
    assert result.ran and result.status == 128 + signal.SIGINT, result
    assert termios.tcgetattr(w.screen.fd) == before
    assert not w.session.degraded
    # The prompt line never ended with an Enter, so capture did not come back.
    assert result.output == BEFORE, result.output
    assert getattr(result, "passthrough", False) is True
    assert b"AFTER" not in w.screen.screen()
    assert w.run("printf 'NE%s\\n' XT").output == b"NEXT\r\n"


def test_a_timeout_at_the_prompt_restores_the_terminal(world):
    session_mod = _session_module()
    w = world()
    command = "sudo printf 'AF%s\\n' TER"
    before = termios.tcgetattr(w.screen.fd)
    with pytest.raises(session_mod.SessionTimeout):
        w.run(command, _approval(command, _gate_result(command)), timeout=1.5)
    assert termios.tcgetattr(w.screen.fd) == before
    assert w.session.degraded
    assert w.asked in w.screen.screen()
    # What is typed now goes nowhere: the session forwards only while a command runs.
    w.screen.type(w.keys)
    assert b"AFTER" not in w.screen.screen()


def test_the_shell_going_away_at_the_prompt_restores_the_terminal(world):
    session_mod = _session_module()
    w = world()
    command = "sudo printf 'AF%s\\n' TER"
    before = termios.tcgetattr(w.screen.fd)
    killed = _at_the_prompt(w, lambda: os.kill(w.session.pid, signal.SIGKILL))
    with pytest.raises(session_mod.SessionDegraded) as caught:
        w.run(command, _approval(command, _gate_result(command)))
    killed.join(RUN_TIMEOUT)
    assert termios.tcgetattr(w.screen.fd) == before
    assert caught.value.result is None
    assert w.session.degraded


# ---- the rcfile exports the session's prompt value (ADR-0015 point 2) --


def test_the_rcfile_exports_a_value_of_its_own_for_each_start(world):
    _write_bashrc("export SUDO_PROMPT='from bashrc: '\n")
    w = world()
    session = w.session
    value = session.sudo_prompt
    assert re.fullmatch(r"\[nl-shell sudo [0-9a-f]{16}\] password: ", value)
    assert value not in (TEST_ONLY, SAMPLE)
    # The shell variable and the environment of a child both hold it, in place of the
    # value from the environment and of the one ~/.bashrc set.
    assert w.run('printf "%s" "$SUDO_PROMPT"', terminal=False).text == value
    assert w.run("env | grep ^SUDO_PROMPT=", terminal=False).text == f"SUDO_PROMPT={value}\n"
    # It is not hook state: the snapshots do not carry it, and the session stays healthy.
    assert "SUDO_PROMPT" not in session.baseline.hooks
    assert "SUDO_PROMPT" not in session.snapshot.hooks + session.snapshot.variables
    assert not session.degraded

    session.restart(timeout=START_TIMEOUT)
    again = session.sudo_prompt
    assert re.fullmatch(r"\[nl-shell sudo [0-9a-f]{16}\] password: ", again) and again != value
    assert w.run('printf "%s" "$SUDO_PROMPT"', terminal=False).text == again
    session.close()
    assert session.sudo_prompt is None


def test_a_session_that_could_not_export_its_value_keeps_the_rule_for_every_command(world):
    _write_bashrc("readonly SUDO_PROMPT='mine: '\n")
    w = world()
    assert not w.session.degraded
    assert w.run('printf "%s" "$SUDO_PROMPT"', terminal=False).text == "mine: "
    prompt = _asked("mine: ")
    typed = w.type_when(prompt, w.keys)
    result = w.run(PRIVILEGED, _approval(PRIVILEGED, _gate_result(PRIVILEGED)))
    typed.join(RUN_TIMEOUT)
    assert result.ran and result.status == 0, result
    # sudo asked with a prompt the session does not know: no passthrough, and capture
    # stopped at the first key.
    assert result.output == BEFORE + prompt, result.output
    assert result.passthrough is False
    assert w.password.encode() not in result.output
    assert not w.session.degraded


def test_a_session_without_a_known_sudo_recognises_no_sudo_prompt(world):
    w = world(sudo_implementation=None)
    typed = w.type_when(w.asked, w.keys)
    result = w.run(PRIVILEGED, _approval(PRIVILEGED, _gate_result(PRIVILEGED)))
    typed.join(RUN_TIMEOUT)
    assert result.output == BEFORE + w.asked, result.output
    assert result.passthrough is False


# ---- the state machine alone (nl_shell.sudo_prompt.Passthrough) --


def _machine(*, allow_pam: bool = False):
    return _prompt_module().Passthrough(
        SAMPLE, sudo_implementation=_implementation(), allow_pam=allow_pam)


def _play(steps, **options) -> tuple[bytes, bool]:
    """Run ``steps`` through a new machine: bytes are output, a tuple is one write of
    forwarded keys as ``(count, index of the first line end)``, made with echo off; a
    third item says echo was on. Returns what may be captured and whether a prompt was
    recognised."""
    machine = _machine(**options)
    kept = bytearray()
    for step in steps:
        if isinstance(step, bytes):
            kept += machine.output(step)
        else:
            count, line_end, *echo = step
            machine.forwarded(count, line_end, echo_off=not echo)
    kept += machine.end_of_output()
    return bytes(kept), machine.happened


def _cuts(data: bytes):
    """``data`` whole, cut in two at every byte, and a byte at a time."""
    yield [data]
    for cut in range(1, len(data)):
        yield [data[:cut], data[cut:]]
    yield [data[i : i + 1] for i in range(len(data))]


PASSWORD_AND_ENTER = (CAPTURE_PASSWORD_LENGTH + 1, CAPTURE_PASSWORD_LENGTH)
A_KEY = (1, -1)
AN_ENTER = (1, 0)


def _line_end() -> bytes:
    return _feedback(CAPTURE_PASSWORD_LENGTH)


def test_capture_goes_on_after_the_password_and_enter_however_the_output_is_cut():
    prompt, rest = _asked(SAMPLE), _line_end()
    for head in _cuts(BEFORE + prompt):
        for tail in _cuts(rest + AFTER):
            assert _play([*head, PASSWORD_AND_ENTER, *tail]) == (BEFORE + AFTER, True)
    # The same when the keys went in several writes, the Enter last and alone.
    steps = [BEFORE + prompt, A_KEY, (5, -1), AN_ENTER, rest + AFTER]
    assert _play(steps) == (BEFORE + AFTER, True)


@pytest.mark.parametrize("keys", [
    [A_KEY],  # the line ended without an Enter (Ctrl-C)
    [PASSWORD_AND_ENTER, A_KEY],  # a key after the Enter, before the line end was read
    [(CAPTURE_PASSWORD_LENGTH + 2, CAPTURE_PASSWORD_LENGTH)],  # the same, in one write
    [AN_ENTER, AN_ENTER],
    [(2, 0)],
    [PASSWORD_AND_ENTER, AN_ENTER],
    # The prompt's program stopped reading (a timeout) and echo is back on, but its line
    # end has not been read yet: what is typed now is echoed after that line end.
    [(*PASSWORD_AND_ENTER, "echo on")],
    [A_KEY, (*PASSWORD_AND_ENTER, "echo on")],
    [(*A_KEY, "echo on"), PASSWORD_AND_ENTER],
], ids=["no-enter", "key-after-enter", "key-after-enter-one-write", "two-enters",
        "enter-then-key", "second-enter", "echo-on", "echo-on-later", "echo-on-first"])
def test_capture_stays_stopped_when_the_typed_line_is_not_one_entered_line(keys):
    steps = [BEFORE + _asked(SAMPLE), *keys, _line_end() + AFTER, TAIL]
    assert _play(steps) == (BEFORE, True)


def test_a_key_before_the_prompt_or_after_its_line_stops_capture():
    prompt, rest = _asked(SAMPLE), _line_end()
    early = [BEFORE, A_KEY, b"echo\r\n" + prompt, PASSWORD_AND_ENTER, rest + AFTER]
    assert _play(early) == (BEFORE, True)
    # Also when only part of the prompt has been read: it is not a prompt yet.
    partial = [BEFORE + prompt[:9], A_KEY, prompt[9:], PASSWORD_AND_ENTER, rest + AFTER]
    assert _play(partial) == (BEFORE, True)
    late = [BEFORE + prompt, PASSWORD_AND_ENTER, rest + AFTER, A_KEY, TAIL]
    assert _play(late) == (BEFORE + AFTER, True)


def test_a_second_prompt_ends_capture_and_what_lies_before_it_is_kept():
    prompt, rest = _asked(SAMPLE), _line_end()
    steps = [BEFORE + prompt, PASSWORD_AND_ENTER, rest + AFTER + b"again: " + prompt,
             PASSWORD_AND_ENTER, rest + TAIL]
    assert _play(steps) == (BEFORE + AFTER + b"again: ", True)
    # However the stream is cut, with no key at all (a file that holds two such lines).
    stream = BEFORE + prompt + rest + AFTER + prompt + rest + TAIL
    for pieces in _cuts(stream):
        assert _play(pieces) == (BEFORE + AFTER, True)


def test_a_prompt_line_nobody_typed_at_is_left_out_and_capture_goes_on():
    stream = BEFORE + _asked(SAMPLE) + _line_end() + AFTER
    for pieces in _cuts(stream):
        assert _play(pieces) == (BEFORE + AFTER, True)


def test_a_pam_prompt_is_a_span_only_when_allowed_and_capture_never_comes_back():
    prompt = _corpus()["su-baseline"]  # `Password: ` and its line end
    assert prompt.endswith(b"\n")
    steps = [BEFORE + prompt[:-2], PASSWORD_AND_ENTER, prompt[-2:] + AFTER]
    assert _play(steps, allow_pam=True) == (BEFORE, True)
    assert _play(steps) == (BEFORE + prompt[:-2], False)
    for pieces in _cuts(BEFORE + prompt + AFTER):
        assert _play(pieces, allow_pam=True) == (BEFORE, True)
        assert _play(pieces) == (BEFORE + prompt + AFTER, False)


def test_a_span_that_is_open_at_the_end_gives_nothing_back():
    stream = BEFORE + _asked(SAMPLE) + _line_end()[:-1]
    for pieces in _cuts(stream):
        assert _play(pieces) == (BEFORE, True)
    # The unfinished start of a prompt is output once the output has ended.
    start = _asked(SAMPLE)[:12]
    assert _play([BEFORE + start]) == (BEFORE + start, False)
    assert _play([BEFORE, A_KEY, start]) == (BEFORE, False)


def test_a_prompt_after_capture_stopped_is_still_reported():
    prompt, rest = _asked(SAMPLE), _line_end()
    machine = _machine()
    assert machine.output(BEFORE) == BEFORE
    machine.forwarded(*A_KEY, echo_off=True)
    assert not machine.happened
    assert machine.output(b"x" + prompt) == b"" and machine.happened and machine.open
    assert machine.output(rest + AFTER) == b"" and not machine.open


def test_a_large_piece_without_a_prompt_comes_back_unchanged():
    lines = b"".join(b"line %d [sudo: not it] Password: no\r\n" % i for i in range(20000))
    machine = _machine(allow_pam=True)
    assert machine.output(lines) == lines and not machine.happened
    prompt = _asked(SAMPLE)
    both = lines + prompt + _line_end() + lines
    assert _machine().output(both) == lines + lines


# ---- the REPL hands the gate's result to the session (the execution seam) --


class _Paste:
    """A session at the paste boundary: it records what ``run`` was handed and runs
    nothing."""

    degraded = False
    background_waiting = False

    def __init__(self):
        session_mod = _session_module()
        self.snapshot = session_mod.Snapshot(0, (), "", "", "", "", "/usr/bin", 0, "hook", "")
        self.calls: list[tuple[str, dict]] = []

    def run(self, source, **kwargs):
        session_mod = _session_module()
        self.calls.append((source, kwargs))
        return session_mod.CommandResult(1, True, 0, (0,), b"", False, self.snapshot, False,
                                         self.snapshot)


TERMINAL = object()


def _seam(decisions: dict, turns, responses=(), **authorization):
    """Drive the real REPL over a `_Paste` session. ``decisions`` maps a source to the
    gate result the fixture authority gives for it."""
    repl_mod = importlib.import_module("nl_shell.repl")
    confirm = importlib.import_module("nl_shell.confirm")
    prompts = importlib.import_module("nl_shell.prompts")
    backend = importlib.import_module("nl_shell.backend")
    paste = _Paste()
    lines = iter(turns)
    replies: list[str] = []

    def read(prompt):
        if prompt == "nl> ":
            step = next(lines, None)
            if step is None:
                raise EOFError
            line, *rest = (step,) if isinstance(step, str) else step
            replies[:] = rest
            return line
        if not replies:
            raise EOFError
        return replies.pop(0)

    def authority(source, *, origin, session, snapshot):
        return SimpleNamespace(
            assessment=confirm.Assessment(decisions[source], confirm.Operand.ABSENT),
            terminal=TERMINAL, **authorization)

    out = io.StringIO()
    repl = repl_mod.Repl(
        read, out, target_id=TARGET_ID, backend=backend.RecordingStub(responses),
        prompts=prompts.Prompts("fixture", (), "{state}{request}", ()),
        session=paste, authority=authority)
    assert repl.run() == 0
    return paste.calls, out.getvalue()


def _proposed(source: str, risk: str) -> str:
    return json.dumps({"kind": "command", "command": source, "risk": risk})


def test_the_repl_hands_over_the_gates_privileged_result_for_the_exact_text():
    source = "sudo apt  update"
    verdict = _gate().Result("privileged", ("requests elevation",), False)
    calls, _ = _seam({source: verdict}, [("\\" + source, "yes")])
    assert [text for text, _ in calls] == [source]
    handed = calls[0][1]
    assert handed["terminal"] is TERMINAL
    approval = handed["approval"]
    assert isinstance(approval, _session_module().Approval)
    assert approval.command == source and approval.verdict is verdict
    assert approval.pam_prompt is False


def test_an_edited_command_is_handed_over_with_its_own_result():
    original, edited = "sudo apt update", "sudo apt upgrade"
    first = _gate().Result("privileged", ("the original",), False)
    second = _gate().Result("privileged", ("the edit",), False)
    calls, _ = _seam(
        {original: first, edited: second},
        [("@update the system", "edit", edited, "yes")],
        [_proposed(original, "privileged")])
    assert [text for text, _ in calls] == [edited]
    approval = calls[0][1]["approval"]
    assert approval.command == edited and approval.verdict is second


def test_the_models_label_raises_the_confirm_but_gives_no_passthrough_authority():
    source = "printf '[sudo: x] Password: '; cat"
    verdict = _gate().Result("mutating", ("not allowlisted",), False)
    calls, out = _seam(
        {source: verdict}, [("@say something", "yes")], [_proposed(source, "privileged")])
    assert "Confirmation: privileged" in out  # the label raised the class the user sees
    assert [text for text, _ in calls] == [source]
    assert "approval" not in calls[0][1]


@pytest.mark.parametrize("cls", ["read-only", "mutating", "session-altering", "destructive"])
def test_no_other_class_hands_anything_over(cls):
    source = "printf ok"
    replies = {"read-only": (), "destructive": ("yes",)}.get(cls, ("y",))
    calls, _ = _seam({source: _gate().Result(cls, (), False)}, [("\\" + source, *replies)])
    assert [text for text, _ in calls] == [source]
    assert "approval" not in calls[0][1]


def test_the_authority_says_when_the_command_asks_with_the_pam_prompt():
    source = "su -c true"
    verdict = _gate().Result("privileged", ("requests elevation",), False)
    calls, _ = _seam({source: verdict}, [("\\" + source, "yes")], pam_prompt=True)
    assert calls[0][1]["approval"].pam_prompt is True
    # Anything but True is no.
    calls, _ = _seam({source: verdict}, [("\\" + source, "yes")], pam_prompt="yes")
    assert calls[0][1]["approval"].pam_prompt is False


def test_the_cli_starts_the_session_for_the_targets_sudo_and_ships_no_authority(
        monkeypatch, tmp_path):
    cli = importlib.import_module("nl_shell.cli")
    targets = importlib.import_module("nl_shell.targets")
    session_mod = _session_module()
    release = tmp_path / "os-release"
    release.write_text('ID=ubuntu\nVERSION_ID="26.04"\n', encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    started: list[dict] = []

    def start(**kwargs):
        started.append(kwargs)
        return SimpleNamespace(close=lambda: None)

    monkeypatch.setattr(session_mod.Session, "start", start)
    monkeypatch.setattr(cli.Repl, "interactive",
                        classmethod(lambda cls, *a, **k: SimpleNamespace(run=lambda: 0)))

    def main() -> int:
        return cli.main([], targets_root=targets.TARGETS_ROOT, os_release_paths=[release])

    # As shipped there is no execution authority, and no bash is started.
    assert main() == 0 and started == []
    monkeypatch.setattr(cli, "_execution_authority", lambda _target: object())
    assert main() == 0
    assert started == [{"sudo_implementation": _implementation()}]
