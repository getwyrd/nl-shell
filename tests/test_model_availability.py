"""The REPL's "model unavailable" state (#119; ADR-0018 point 7).

A model request that ends in a timeout or a connection error marks the model unavailable.
The prompt comes back within the request deadline, natural-language lines get
"Model unavailable" without a new request, typed commands still go through gate, confirm
and session, ``:status`` shows the state, and a background ``GET /health`` finds the model
again and says so once.

Every test talks to a fake model server built on the standard library (``socketserver`` +
``http.server``), on a Unix socket in a short temporary directory or on ``127.0.0.1``
port 0: no network, model or GPU. The fake is scripted per method and path and a test can
change the script while the REPL runs. The REPL reads scripted lines; a line may be a
function, which is called while the REPL waits at its ``nl> `` prompt, so what it sees was
written with the read still pending and no key pressed. Every wait has a bound.

Only modules that exist without this change are imported at module level; what the change
adds (``nl_shell.model_state``, ``TeacherClient.healthy``) is imported or called inside the
tests, so on a tree without it the tests fail instead of the file failing to load.
"""

from __future__ import annotations

import http
import http.server
import io
import json
import os
import shutil
import socket
import socketserver
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest

import nl_shell

TARGET = "ubuntu-26.04"
PROMPT = "nl> "
APPROVE = "Approve with y [No]: "
DF = '{"kind": "command", "command": "df -h", "risk": "read-only"}'
MKDIR = '{"kind": "command", "command": "mkdir reports", "risk": "mutating"}'
DF_ASSESSMENT_ONLY = (
    "Proposed command (model risk: read-only, 1 line):\n"
    "  | df -h\n"
    "Command not submitted: execution authority unavailable.\n"
)
BACK = "Model is back.\n"
NOT_CONTACTED = "model: not contacted yet"
AVAILABLE = "model: available"
# The client's one deadline, the interval between recovery checks (5 s in the shipped
# CLI), and the bound on every wait for something that has to happen.
TIMEOUT_S = 0.5
RETRY_S = 0.1
WAIT_S = 5.0
# How long a stalled fake holds its connection; far over every bound above.
STALL_S = 30.0
# The names of the threads nl-shell starts for the model: requests, checks, the watcher.
THREAD_PREFIX = "nl-shell-model"


# --- the fake server ------------------------------------------------------------------


@dataclass
class Fake:
    """One fake server: how it answers now, and every request it has seen."""

    post: object
    get: dict = field(default_factory=dict)
    requests: list = field(default_factory=list)
    stop: threading.Event = field(default_factory=threading.Event)
    path: str = ""
    url: str = ""

    def posts(self) -> int:
        return sum(1 for method, _ in self.requests if method == "POST")

    def gets(self) -> list:
        return [path for method, path in self.requests if method == "GET"]


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 10  # the server side never waits on a client forever

    def do_POST(self) -> None:
        self._answer()

    def do_GET(self) -> None:
        self._answer()

    def _answer(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        fake: Fake = self.server.fake  # type: ignore[attr-defined]
        fake.requests.append((self.command, self.path))
        # A GET is answered with the status scripted for its path; 404 for any other.
        script = fake.post if self.command == "POST" else fake.get.get(self.path, 404)
        try:
            if callable(script):
                script(self.wfile, fake)
            else:
                self.wfile.write(response(script, b'{"status": "scripted"}'))
        except OSError:
            pass  # the client hung up, as it should on a stall
        self.close_connection = True

    def log_message(self, *args) -> None:
        pass


class _Quiet:
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = True

    def handle_error(self, request, client_address) -> None:
        pass


class _TcpServer(_Quiet, socketserver.ThreadingMixIn, socketserver.TCPServer):
    pass


class _UnixServer(_Quiet, socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    pass


def response(status: int = 200, body: bytes = b"", headers=()) -> bytes:
    head = [
        f"HTTP/1.1 {status} {http.HTTPStatus(status).phrase}",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    head += [f"{name}: {value}" for name, value in headers]
    return ("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body


def answer(content: str = DF):
    """A full chat-completions answer."""
    doc = {"choices": [{"index": 0, "message": {"role": "assistant", "content": content}}]}

    def script(out, fake):
        out.write(response(200, json.dumps(doc).encode("utf-8")))

    return script


def stall(out, fake):
    """Part of a response, then nothing: the server hangs in mid-request."""
    out.write(b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{")
    fake.stop.wait(STALL_S)


def silent(out, fake):
    """No byte of an answer: the server hangs before it says anything."""
    fake.stop.wait(STALL_S)


def hang_up(out, fake):
    """The connection closes with no answer at all: the server died on the request."""


def cut_off(out, fake):
    """The connection closes in the middle of a chunked body."""
    out.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1f4\r\n{")


@pytest.fixture
def socket_dir():
    """A short directory for Unix sockets (their paths are limited to ~108 bytes)."""
    directory = tempfile.mkdtemp(prefix="nls-")
    yield directory
    shutil.rmtree(directory, ignore_errors=True)


@pytest.fixture
def serve(socket_dir):
    """``serve(post, get, unix=...)`` starts a fake server, shut down in teardown.

    ``unix`` is True (a socket in ``socket_dir``), a socket path, or False (TCP on
    ``127.0.0.1`` port 0).
    """
    started = []

    def start(post, get=None, *, unix=True) -> Fake:
        fake = Fake(post, dict(get or {}))
        if unix:
            fake.path = unix if isinstance(unix, str) else os.path.join(socket_dir, "s")
            os.makedirs(os.path.dirname(fake.path), exist_ok=True)
            server = _UnixServer(fake.path, _Handler)
        else:
            server = _TcpServer(("127.0.0.1", 0), _Handler)
            fake.url = f"http://127.0.0.1:{server.server_address[1]}"
        server.fake = fake  # type: ignore[attr-defined]
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        started.append((fake, server, thread))
        return fake

    yield start
    for fake, server, thread in started:
        fake.stop.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# --- the REPL under test --------------------------------------------------------------


def client(fake_or_address, *, kind=None):
    """The model client for a fake (or for an address nothing listens on)."""
    from nl_shell import teacher_client

    if isinstance(fake_or_address, Fake):
        kind = "unix" if fake_or_address.path else "http"
        address = fake_or_address.path or fake_or_address.url
    else:
        address = fake_or_address
    return teacher_client.TeacherClient(
        teacher_client.Endpoint(kind, address), timeout_s=TIMEOUT_S
    )


@pytest.fixture
def loaded_prompts(tmp_path):
    from nl_shell import prompts

    folder = tmp_path / "target"
    (folder / "prompts").mkdir(parents=True)
    (folder / "prompts" / "prompts.yaml").write_text(
        "system: You turn one request into one bash command.\n"
        "examples: []\n"
        "request_template: |-\n"
        "  State:\n"
        "  {state}\n"
        "  Request: {request}\n",
        encoding="utf-8",
    )
    return prompts.load(folder)


class Turns:
    """Scripted reads for one REPL, and what the REPL wrote in each turn.

    A turn is the line for one ``nl> `` prompt, or a tuple of that line and the
    ``(prompt, reply)`` pairs for the confirm prompts it leads to. A line or a reply may
    be a function: it is called when the REPL asks for it, so it runs with that read
    pending. After the last turn the read raises EOFError. ``state`` is the session's
    model state once ``build`` has made it.
    """

    def __init__(self, *turns) -> None:
        self.out = io.StringIO()
        self.state = None
        self._turns = list(turns)
        self._replies = iter(())
        self._starts: list[int] = []  # the length of the output at each `nl> ` read
        self._asked: list[float] = []  # when each `nl> ` read began
        self._given: list[float] = []  # when its line was handed over

    def read(self, prompt: str) -> str:
        if prompt != PROMPT:
            expected = next(self._replies, None)
            if expected is None or expected[0] != prompt:
                raise EOFError
            reply = expected[1]
            return reply() if callable(reply) else reply
        self._starts.append(len(self.out.getvalue()))
        self._asked.append(time.monotonic())
        if not self._turns:
            raise EOFError
        turn = self._turns.pop(0)
        line, *replies = turn if isinstance(turn, tuple) else (turn,)
        self._replies = iter(replies)
        if callable(line):
            line = line()
        self._given.append(time.monotonic())
        return line

    def reply(self, index: int) -> str:
        """What was written from the ``nl> `` read of turn ``index`` to the next one."""
        return self.out.getvalue()[self._starts[index] : self._starts[index + 1]]

    def seconds(self, index: int) -> float:
        """From handing over the line of turn ``index`` to the next ``nl> `` read."""
        return self._asked[index + 1] - self._given[index]

    def wait_for(self, text: str) -> bool:
        """Wait (bounded) until ``text`` is in the output. For use inside a line."""
        return wait_for(lambda: text in self.out.getvalue())


def wait_for(condition, limit: float = WAIT_S) -> bool:
    """Poll ``condition`` until it holds or ``limit`` seconds have passed."""
    end = time.monotonic() + limit
    while not condition():
        if time.monotonic() >= end:
            return False
        time.sleep(0.01)
    return True


def build(turns: Turns, backend, prompts, **kwargs):
    """A Repl as tests/test_teacher_client.py builds one, plus the session's model state
    with a short retry interval and its ``:status`` line."""
    from nl_shell.repl import Repl

    try:
        from nl_shell import model_state
    except ImportError:  # a tree without the state has nothing more to pass
        return Repl(
            turns.read, turns.out, target_id=TARGET, backend=backend, prompts=prompts, **kwargs
        )
    state = turns.state = model_state.ModelState.for_backend(backend, retry_s=RETRY_S)
    return Repl(
        turns.read,
        turns.out,
        (state.status_line,),
        target_id=TARGET,
        backend=backend,
        prompts=prompts,
        model_state=state,
        **kwargs,
    )


def run(turns: Turns, backend, prompts, **kwargs) -> None:
    assert build(turns, backend, prompts, **kwargs).run() == 0


def model_threads(before) -> list:
    """The model threads nl-shell started since ``before`` that are still alive."""
    return [
        thread
        for thread in threading.enumerate()
        if thread not in before and thread.name.startswith(THREAD_PREFIX)
    ]


def status(reply: str) -> str:
    """The model line of a ``:status`` reply: its last line."""
    return reply.splitlines()[-1]


def unavailable(reply: str) -> str:
    """The reason in a "Model unavailable" reply, which must be that one line."""
    assert reply.startswith("Model unavailable: ") and reply.endswith(".\n"), reply
    assert reply.count("\n") == 1
    return reply[len("Model unavailable: ") : -len(".\n")]


class Recorder:
    """A fake Session at the paste boundary, and an authority that asks the real gate."""

    pid = 4242
    degraded = False
    background_waiting = False

    def __init__(self) -> None:
        from nl_shell.session import Snapshot

        self.snapshot = Snapshot(0, (), "", "", "", "", "/usr/bin", 0, "hook", "")
        self.assessed: list = []
        self.submissions: list = []
        self.cleanups = 0

    # the session
    def run(self, source, *, terminal=None):
        from nl_shell.session import CommandResult

        self.submissions.append(source)
        return CommandResult(
            1, True, 0, (0,), b"", False, self.snapshot, False, self.snapshot
        )

    # the authority
    def authorize(self, source, *, origin, session, snapshot):
        from nl_shell import confirm, gate

        assert session is self and snapshot is self.snapshot
        verdict = gate.classify(source, origin=origin, label=None, target_id=TARGET)
        self.assessed.append((source, origin, verdict.cls, verdict.rejected))
        return SimpleNamespace(assessment=confirm.Assessment(verdict), terminal=None)

    # the `@@` loop's credential cleanup
    @property
    def session(self):
        return self

    def invalidate(self) -> None:
        self.cleanups += 1


# --- the criterion: a stalled server on the local socket ------------------------------


def test_a_stalled_server_leaves_the_shell_working_until_the_model_is_back(
    serve, loaded_prompts
):
    fake = serve(stall, {"/health": 503})
    recorder = Recorder()
    before = set(threading.enumerate())
    seen: dict = {}

    def first_line():
        time.sleep(3 * RETRY_S)
        seen["before the first failure"] = list(fake.requests)
        return ":status"

    def after_failed_checks():
        seen["checks failed"] = wait_for(lambda: len(fake.gets()) >= 2)
        return "show disk usage again"

    def the_server_comes_back():
        seen["posts before the recovery"] = fake.posts()
        fake.post = answer(MKDIR)
        fake.get["/health"] = 200
        seen["back"] = turns.wait_for(BACK)
        # Written with this read still pending: no key was pressed, no request sent.
        seen["output at the prompt"] = turns.out.getvalue()
        seen["posts at the prompt"] = fake.posts()
        time.sleep(3 * RETRY_S)
        seen["gets after the recovery"] = len(fake.gets())
        return ":status"

    turns = Turns(
        first_line,  # 0
        "show disk usage",  # 1: the request stalls
        ":status",  # 2
        after_failed_checks,  # 3: needs the model again
        "@show disk usage",  # 4
        "@@free some disk space",  # 5
        ":context",  # 6
        ("mkdir demo", (APPROVE, "y")),  # 7: typed, confirmed
        "sudo -S true",  # 8: typed, rejected
        the_server_comes_back,  # 9
        ("show disk usage", (APPROVE, "n")),  # 10: the model answers again
    )
    run(
        turns,
        client(fake),
        loaded_prompts,
        session=recorder,
        authority=recorder.authorize,
        agent_cleanup=recorder,
    )
    ended = time.monotonic()

    # Nothing is asked of the server before the first failure.
    assert seen["before the first failure"] == []
    assert status(turns.reply(0)) == NOT_CONTACTED

    # The stalled request: the reply, and the prompt back within the deadline.
    reason = f"no full answer within {TIMEOUT_S:g} s"
    assert turns.reply(1) == f"Model unavailable: {reason}.\n"
    assert turns.seconds(1) < TIMEOUT_S + 1.0, f"{turns.seconds(1):.2f} s to the next prompt"
    assert status(turns.reply(2)) == f"model: unavailable ({reason})"

    # While /health says 503: the same reply for every line that needs the model, and
    # no second request.
    assert seen["checks failed"], "no GET /health was sent while the model was unavailable"
    for index in (3, 4, 5):
        assert turns.reply(index) == turns.reply(1)
    assert seen["posts before the recovery"] == 1
    # `@@` kept its credential cleanup, before and after.
    assert recorder.cleanups == 2
    # `:context` still shows the one input that was really sent.
    assert turns.reply(6).rstrip("\n").endswith("Request: show disk usage")

    # Typed commands never ask about the model: real gate, confirm, session.
    assert "Confirmation: mutating (1 command)" in turns.reply(7)
    assert turns.reply(7).endswith("Command exited with status 0.\n")
    assert turns.reply(8) == "Command rejected.\n"
    assert recorder.assessed[:2] == [
        ("mkdir demo", "typed", "mutating", False),
        ("sudo -S true", "typed", "privileged", True),
    ]
    assert recorder.submissions == ["mkdir demo"]

    # The recovery: one line, at the pending prompt, then the state and a new request.
    assert seen["back"], "the recovery line never appeared at the pending prompt"
    assert seen["output at the prompt"].endswith(turns.reply(8) + BACK)
    assert seen["posts at the prompt"] == 1
    assert turns.reply(9).startswith(BACK) and status(turns.reply(9)) == AVAILABLE
    assert "  | mkdir reports\n" in turns.reply(10)
    assert fake.posts() == 2
    assert turns.out.getvalue().count(BACK) == 1

    # The checks: /health only, none after the recovery, none after the REPL.
    assert set(fake.gets()) == {"/health"}
    assert wait_for(lambda: not model_threads(before), TIMEOUT_S + 1.0), (
        f"still alive {time.monotonic() - ended:.2f} s after run(): {model_threads(before)}"
    )
    time.sleep(3 * RETRY_S)
    assert len(fake.gets()) == seen["gets after the recovery"]


# --- the same state for the other failures --------------------------------------------


def outage_and_recovery(seen: dict, backend, prompts, fake_now, come_back):
    """The turns every outage shares: fail, show the state, recover, ask again.

    ``fake_now()`` is the fake server, or None while there is none (``come_back`` may be
    what starts it). Returns the Turns; ``seen`` gets what the scripted lines saw.
    """

    def after_a_check():
        fake = fake_now()
        if fake is not None:
            seen["checked"] = wait_for(lambda: len(fake.gets()) >= 1)
            seen["posts"] = fake.posts()
        else:
            time.sleep(3 * RETRY_S)
        return "show disk usage again"

    def the_server_comes_back():
        come_back()
        seen["back"] = turns.wait_for(BACK)
        seen["posts at the prompt"] = fake_now().posts()
        return ":status"

    turns = Turns(
        "show disk usage", ":status", after_a_check, the_server_comes_back, "show disk usage"
    )
    run(turns, backend, prompts)
    return turns


@pytest.mark.parametrize(
    "script, unix, names",
    [
        (hang_up, True, "RemoteDisconnected"),
        (cut_off, True, "IncompleteRead"),
        (stall, False, "no full answer within"),
    ],
    ids=["closed-with-no-answer", "closed-in-mid-response", "stalled-over-tcp"],
)
def test_other_failures_give_the_same_state_and_recovery(
    serve, loaded_prompts, script, unix, names
):
    fake = serve(script, {"/health": 503}, unix=unix)
    seen: dict = {}

    def come_back():
        fake.post = answer()
        fake.get["/health"] = 200

    turns = outage_and_recovery(seen, client(fake), loaded_prompts, lambda: fake, come_back)

    reason = unavailable(turns.reply(0))
    assert names in reason
    assert turns.seconds(0) < TIMEOUT_S + 1.0
    assert status(turns.reply(1)) == f"model: unavailable ({reason})"
    assert seen["checked"], "no GET /health was sent while the model was unavailable"
    assert turns.reply(2) == turns.reply(0)
    assert seen["posts"] == 1
    assert seen["back"], "the recovery line never appeared at the pending prompt"
    assert seen["posts at the prompt"] == 1
    assert turns.reply(3).startswith(BACK) and status(turns.reply(3)) == AVAILABLE
    assert turns.reply(4) == DF_ASSESSMENT_ONLY
    assert fake.posts() == 2
    assert set(fake.gets()) == {"/health"}
    assert turns.out.getvalue().count(BACK) == 1


def test_a_socket_nothing_listens_on_and_a_server_started_later(
    serve, socket_dir, loaded_prompts
):
    path = os.path.join(socket_dir, "model.sock")
    started: list = []
    seen: dict = {}

    def come_back():
        started.append(serve(answer(), {"/health": 200}, unix=path))

    turns = outage_and_recovery(
        seen,
        client(path, kind="unix"),
        loaded_prompts,
        lambda: started[0] if started else None,
        come_back,
    )

    assert turns.reply(0) == f"Model unavailable: no answer at {path}.\n"
    assert status(turns.reply(1)) == f"model: unavailable (no answer at {path})"
    assert turns.reply(2) == turns.reply(0)
    assert seen["back"], "the recovery line never appeared at the pending prompt"
    assert seen["posts at the prompt"] == 0
    assert turns.reply(3).startswith(BACK) and status(turns.reply(3)) == AVAILABLE
    assert turns.reply(4) == DF_ASSESSMENT_ONLY
    assert started[0].posts() == 1
    assert turns.out.getvalue().count(BACK) == 1


def test_an_error_status_leaves_the_state_alone(serve, loaded_prompts):
    """Only a timeout or a connection error marks the model unavailable."""

    def overloaded(out, fake):
        out.write(response(503, b"loading model"))

    fake = serve(overloaded, {"/health": 200})

    def later():
        time.sleep(3 * RETRY_S)
        return "show disk usage again"

    turns = Turns("show disk usage", ":status", later)
    run(turns, client(fake), loaded_prompts)

    assert turns.reply(0).startswith("The model server could not be used: the server answered 503")
    assert status(turns.reply(1)) == NOT_CONTACTED
    assert turns.reply(2) == turns.reply(0)
    assert fake.posts() == 2
    assert fake.gets() == []
    assert BACK not in turns.out.getvalue()


# --- when the background work ends ----------------------------------------------------


def test_the_recovery_line_waits_for_the_prompt_while_a_confirm_is_open(
    serve, loaded_prompts
):
    fake = serve(stall, {"/health": 503})
    recorder = Recorder()
    seen: dict = {}

    def approve_once_the_model_is_found():
        fake.get["/health"] = 200
        state = turns.state
        seen["found"] = state is not None and wait_for(
            lambda: state.status_line() == AVAILABLE
        )
        time.sleep(3 * RETRY_S)
        seen["output in the confirm"] = turns.out.getvalue()
        return "y"

    turns = Turns(
        "show disk usage",
        ("mkdir demo", (APPROVE, approve_once_the_model_is_found)),
        ":status",
    )
    run(turns, client(fake), loaded_prompts, session=recorder, authority=recorder.authorize)

    assert seen["found"], "the background check did not find the model during the confirm"
    assert BACK not in seen["output in the confirm"]
    assert recorder.submissions == ["mkdir demo"]
    # The command's reply first, then the line, then the next prompt.
    assert turns.reply(1).endswith("Command exited with status 0.\n" + BACK)
    assert status(turns.reply(2)) == AVAILABLE
    assert turns.out.getvalue().count(BACK) == 1


def test_nothing_is_checked_or_written_after_the_repl_has_ended(serve, loaded_prompts):
    fake = serve(stall, {"/health": 503})
    before = set(threading.enumerate())
    seen: dict = {}

    def after_a_check():
        seen["checked"] = wait_for(lambda: len(fake.gets()) >= 1)
        return ":status"

    turns = Turns("show disk usage", after_a_check)
    repl = build(turns, client(fake), loaded_prompts)
    assert repl.run() == 0
    ended = time.monotonic()
    output = turns.out.getvalue()
    # A check sent from here on would find the model and report it.
    fake.get["/health"] = 200

    assert seen["checked"], "no GET /health was sent while the model was unavailable"
    assert wait_for(lambda: not model_threads(before), TIMEOUT_S + 1.0), (
        f"still alive {time.monotonic() - ended:.2f} s after run(): {model_threads(before)}"
    )
    settled = len(fake.gets())
    time.sleep(5 * RETRY_S)
    assert len(fake.gets()) == settled
    assert turns.out.getvalue() == output
    assert BACK not in output


def test_a_check_in_flight_when_the_repl_ends_changes_nothing(serve, loaded_prompts):
    asked = threading.Event()
    release = threading.Event()

    def held(out, fake):
        asked.set()
        release.wait(STALL_S)
        out.write(response(200))

    fake = serve(stall, {"/health": held})
    before = set(threading.enumerate())
    seen: dict = {}

    def while_a_check_runs():
        seen["asked"] = asked.wait(WAIT_S)
        return ":quit"

    turns = Turns("show disk usage", while_a_check_runs)
    repl = build(turns, client(fake), loaded_prompts)
    try:
        assert repl.run() == 0
        output = turns.out.getvalue()
        release.set()  # the check gets its 200 after the REPL has ended
        assert seen["asked"], "no GET /health was sent while the model was unavailable"
        assert wait_for(lambda: not model_threads(before), TIMEOUT_S + 1.0)
        time.sleep(5 * RETRY_S)
        assert fake.gets() == ["/health"]
        assert turns.out.getvalue() == output
        assert BACK not in output
    finally:
        release.set()


def test_no_check_starts_while_an_earlier_one_is_stuck(monkeypatch):
    """A name lookup has no timeout: its thread outlives the check, and blocks the next."""
    from nl_shell import teacher_client

    lookups = []
    release = threading.Event()

    def stuck_lookup(*args, **kwargs):
        lookups.append(args[:2])
        release.wait(STALL_S)
        raise socket.gaierror(socket.EAI_AGAIN, "too slow")

    monkeypatch.setattr(socket, "getaddrinfo", stuck_lookup)
    backend = teacher_client.TeacherClient(
        teacher_client.Endpoint("http", "http://model.invalid:8080"), timeout_s=TIMEOUT_S
    )
    before = set(threading.enumerate())
    try:
        began = time.monotonic()
        assert backend.healthy() is False
        assert time.monotonic() - began < TIMEOUT_S + 1.0
        assert len(model_threads(before)) == 1, "the stuck check's thread is what blocks"
        began = time.monotonic()
        assert backend.healthy() is False
        assert time.monotonic() - began < TIMEOUT_S / 2, "the second check waited"
        assert len(lookups) == 1 and len(model_threads(before)) == 1
    finally:
        release.set()
    assert wait_for(lambda: not model_threads(before))
    assert backend.healthy() is False
    assert len(lookups) == 2, "a check may start again once the stuck one has ended"


# --- the recovery check on a development teacher ---------------------------------------


def test_a_dev_teacher_without_health_is_found_through_v1_models(serve, loaded_prompts):
    """A server of a kind that has no /health (it answers 404) but lists its models."""
    fake = serve(stall, {"/v1/models": 503}, unix=False)
    seen: dict = {}

    def after_two_checks():
        # The first check asks both paths, the second one only /v1/models.
        seen["checked"] = wait_for(lambda: len(fake.gets()) >= 3)
        seen["gets"] = fake.gets()
        return "show disk usage again"

    def the_server_comes_back():
        fake.post = answer()
        fake.get["/v1/models"] = 200
        seen["back"] = turns.wait_for(BACK)
        return ":status"

    turns = Turns("show disk usage", after_two_checks, the_server_comes_back, "show disk usage")
    run(turns, client(fake), loaded_prompts)

    unavailable(turns.reply(0))
    assert seen["checked"], f"too few checks: {fake.gets()}"
    assert seen["gets"][:3] == ["/health", "/v1/models", "/v1/models"]
    assert turns.reply(1) == turns.reply(0)
    assert seen["back"], "the recovery line never appeared at the pending prompt"
    assert turns.reply(2).startswith(BACK) and status(turns.reply(2)) == AVAILABLE
    assert turns.reply(3) == DF_ASSESSMENT_ONLY
    # The 404 is remembered for the session's endpoint: /health was asked once.
    assert fake.gets().count("/health") == 1
    assert set(fake.gets()) == {"/health", "/v1/models"}
    assert fake.posts() == 2


def stays_unavailable(fake, prompts, checks: int) -> Turns:
    """An outage in which ``checks`` GETs arrive and none of them counts as recovered."""
    seen: dict = {}

    def after_the_checks():
        seen["checked"] = wait_for(lambda: len(fake.gets()) >= checks)
        return ":status"

    turns = Turns("show disk usage", after_the_checks, "show disk usage again")
    run(turns, client(fake), prompts)

    reason = unavailable(turns.reply(0))
    assert seen["checked"], f"too few checks: {fake.gets()}"
    assert status(turns.reply(1)) == f"model: unavailable ({reason})"
    assert turns.reply(2) == turns.reply(0)
    assert fake.posts() == 1
    assert BACK not in turns.out.getvalue()
    return turns


def test_a_dev_teacher_with_neither_path_stays_unavailable(serve, loaded_prompts):
    fake = serve(stall, {}, unix=False)  # every GET is answered 404
    stays_unavailable(fake, loaded_prompts, checks=4)
    assert fake.gets()[:2] == ["/health", "/v1/models"]
    assert fake.gets().count("/health") == 1


def test_the_local_socket_never_falls_back_to_v1_models(serve, loaded_prompts):
    """llama.cpp's server has /health; a 404 there is not a reason to ask elsewhere."""
    fake = serve(stall, {"/health": 404, "/v1/models": 200})
    stays_unavailable(fake, loaded_prompts, checks=3)
    assert set(fake.gets()) == {"/health"}


@pytest.mark.parametrize("status", [503, 500, 204, 401], ids=str)
def test_only_a_404_from_health_sends_a_dev_teacher_to_v1_models(serve, status):
    fake = serve(answer(), {"/health": status, "/v1/models": 200}, unix=False)
    backend = client(fake)
    assert backend.healthy() is False
    assert backend.healthy() is False
    assert fake.gets() == ["/health", "/health"]
    assert fake.posts() == 0


def test_a_redirect_from_health_is_not_followed(serve):
    elsewhere = serve(answer(), {"/health": 200, "/v1/models": 200}, unix=False)

    def redirect(out, fake):
        out.write(response(307, b"", [("Location", elsewhere.url + "/health")]))

    fake = serve(answer(), {"/health": redirect, "/v1/models": 200}, unix=False)
    assert client(fake).healthy() is False
    assert fake.gets() == ["/health"]
    assert elsewhere.requests == []


def test_the_check_paths_are_under_the_same_base_as_the_chat_path(serve):
    from nl_shell import teacher_client

    fake = serve(answer(), {"/api/v1/models": 200}, unix=False)
    backend = teacher_client.TeacherClient(
        teacher_client.Endpoint("http", fake.url + "/api/v1"), timeout_s=TIMEOUT_S
    )
    assert backend.healthy() is True
    assert backend.healthy() is True
    assert fake.gets() == ["/api/health", "/api/v1/models", "/api/v1/models"]


def test_a_stopped_check_sends_nothing_more(serve):
    """What ``Repl.run()`` relies on when it ends: the event it sets stops the requests."""
    stop = threading.Event()

    def stop_then_404(out, fake):
        stop.set()  # the REPL ends while /health is being answered
        out.write(response(404))

    fake = serve(answer(), {"/health": stop_then_404, "/v1/models": 200}, unix=False)
    backend = client(fake)
    assert backend.healthy(stop) is False
    assert fake.gets() == ["/health"], "the check went on to /v1/models after the stop"
    assert backend.healthy(stop) is False
    assert fake.gets() == ["/health"], "a check was sent after the stop"


@pytest.mark.parametrize("unix", [True, False])
def test_a_check_stopped_while_it_connects_sends_no_request(serve, monkeypatch, unix):
    """The REPL ends while the check is still connecting (a slow name lookup, a TLS
    handshake): the connection may open, and no request goes over it."""
    stop = threading.Event()
    fake = serve(answer(), {"/health": 200, "/v1/models": 200}, unix=unix)
    backend = client(fake)
    real_connection = backend._connection
    connected = []

    def connection(exchange):
        conn, base = real_connection(exchange)
        real_connect = conn.connect

        def connect():
            real_connect()
            connected.append(True)
            stop.set()  # the REPL ends right after the connection is up

        monkeypatch.setattr(conn, "connect", connect)
        return conn, base

    monkeypatch.setattr(backend, "_connection", connection)
    assert backend.healthy(stop) is False
    assert connected == [True]
    time.sleep(0.05)  # a request that was sent would have reached the fake by now
    assert fake.gets() == [], "a request was sent after the stop"


def test_a_check_that_stalls_ends_at_the_deadline(serve):
    fake = serve(answer(), {"/health": silent})
    began = time.monotonic()
    assert client(fake).healthy() is False
    assert time.monotonic() - began < TIMEOUT_S + 1.0


# --- through cli.main -----------------------------------------------------------------


def test_the_shipped_cli_shows_the_model_line(serve, socket_dir, tmp_path, monkeypatch):
    from nl_shell import cli, config, targets
    from nl_shell.repl import Repl

    monkeypatch.setenv("XDG_RUNTIME_DIR", socket_dir)
    fake = serve(stall, {"/health": 503}, unix=os.path.join(socket_dir, "nl-shell", "model.sock"))
    config_file = config.config_path()
    config_file.parent.mkdir(parents=True, exist_ok=True)
    config_file.write_text(f"[model]\ntimeout_s = {TIMEOUT_S}\n", encoding="utf-8")
    release = tmp_path / "os-release"
    release.write_text('ID=ubuntu\nVERSION_ID="26.04"\n', encoding="utf-8")
    turns = Turns(":status", "show disk usage", ":status", "show disk usage again")

    def interactive(cls, status_lines=(), **kwargs):
        return Repl(turns.read, turns.out, status_lines, **kwargs)

    monkeypatch.setattr(Repl, "interactive", classmethod(interactive))
    assert cli.main([], targets_root=targets.TARGETS_ROOT, os_release_paths=[release]) == 0

    reason = f"no full answer within {TIMEOUT_S:g} s"
    assert turns.reply(0).splitlines()[-2:] == [
        "model backend: local model server (chat-completions over the socket)",
        NOT_CONTACTED,
    ]
    assert turns.reply(1) == f"Model unavailable: {reason}.\n"
    assert turns.seconds(1) < TIMEOUT_S + 1.0
    assert status(turns.reply(2)) == f"model: unavailable ({reason})"
    assert turns.reply(3) == turns.reply(1)
    assert fake.posts() == 1


# --- at a prompt_toolkit prompt -------------------------------------------------------


def test_the_interactive_prompt_gets_the_line_and_keeps_what_was_typed(monkeypatch):
    """``Repl.interactive`` on a pipe: the line arrives during the prompt, with half a
    line typed, and the typed text is still there afterwards."""
    from prompt_toolkit.application import create_app_session
    from prompt_toolkit.input import create_pipe_input
    from prompt_toolkit.output import DummyOutput

    from nl_shell import model_state, prompts, teacher_client
    from nl_shell.repl import Repl

    ready = threading.Event()

    class Backend:
        def complete(self, messages, *, schema=None):
            raise teacher_client.DeadlineExceeded("no full answer within 9 s")

        def healthy(self, stop):
            return ready.is_set()

    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    seen: dict = {}

    def typist(keys) -> None:
        try:
            keys.send_text("show disk usage\r")
            seen["unavailable"] = wait_for(lambda: "Model unavailable" in out.getvalue())
            keys.send_text(":sta")
            time.sleep(3 * RETRY_S)
            ready.set()
            seen["back"] = wait_for(lambda: BACK in out.getvalue())
            seen["output at the prompt"] = out.getvalue()
        finally:
            keys.send_text("tus\r")
            wait_for(lambda: "model: " in out.getvalue())
            keys.send_text(":quit\r")

    with create_pipe_input() as keys, create_app_session(input=keys, output=DummyOutput()):
        backend = Backend()
        state = model_state.ModelState.for_backend(backend, retry_s=RETRY_S)
        repl = Repl.interactive(
            (state.status_line,),
            backend=backend,
            prompts=prompts.Prompts("fixture", (), "{state}{request}", ()),
            model_state=state,
        )
        thread = threading.Thread(target=typist, args=(keys,), daemon=True)
        thread.start()
        assert repl.run() == 0
        thread.join(timeout=WAIT_S)

    assert seen["unavailable"] and seen["back"]
    assert seen["output at the prompt"] == "Model unavailable: no full answer within 9 s.\n" + BACK
    # `:sta` typed before the line and `tus` after it made one `:status`.
    assert out.getvalue().splitlines()[2:] == [f"nl-shell {nl_shell.__version__}", AVAILABLE]
