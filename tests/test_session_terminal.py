"""Terminal ownership while a command runs (#102), pty-protocol v1 §6.

A real bash (>= 5.1) runs the commands; an ``os.openpty()`` pair stands in for the user's
real terminal: nl-shell gets its slave, and the test types on its master and reads from it
what nl-shell mirrors. The terminal module is imported inside each test, so without it
each test fails on its own. Every wait has a timeout; every session and stand-in terminal
is closed in teardown. Section letters are the items of #102's success criterion.
"""

from __future__ import annotations

import fcntl
import gc
import importlib
import logging
import os
import select
import signal
import struct
import sys
import termios
import threading
import time
import types
import weakref

import pytest

START_TIMEOUT = 5.0
RUN_TIMEOUT = 10.0


def _session_module():
    return importlib.import_module("nl_shell.session")


def _terminal_module():
    return importlib.import_module("nl_shell.session_terminal")


class _StandIn:
    """An ``os.openpty()`` pair as the real terminal. ``fd`` (the slave) is what nl-shell
    gets; the test types on the master, and a thread keeps reading the master into
    ``output`` (what reached the screen), as a real terminal would."""

    def __init__(self, rows: int = 24, cols: int = 80) -> None:
        self.master, self.fd = os.openpty()
        self.resize(rows, cols)
        os.set_blocking(self.master, False)
        self.output = bytearray()
        self._lock = threading.Lock()
        self._closing = threading.Event()
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def resize(self, rows: int, cols: int) -> None:
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def _read(self) -> None:
        while not self._closing.is_set():
            try:
                ready, _, _ = select.select([self.master], [], [], 0.05)
            except (OSError, ValueError):
                return
            if not ready:
                continue
            try:
                data = os.read(self.master, 65536)
            except BlockingIOError:
                continue
            except OSError:
                return
            with self._lock:
                self.output += data

    def screen(self) -> bytes:
        with self._lock:
            return bytes(self.output)

    def wait_for_screen(self, text: bytes, limit: float = 3.0) -> bytes:
        deadline = time.monotonic() + limit
        while text not in self.screen():
            assert time.monotonic() < deadline, f"{text!r} never reached the screen"
            time.sleep(0.01)
        return self.screen()

    def type(self, data: bytes, limit: float = 3.0) -> None:
        view = memoryview(data)
        deadline = time.monotonic() + limit
        while view:
            assert time.monotonic() < deadline, "the stand-in terminal stopped taking input"
            select.select([], [self.master], [], 0.05)
            try:
                view = view[os.write(self.master, view) :]
            except BlockingIOError:
                continue

    def close(self) -> None:
        self._closing.set()
        self._reader.join(2.0)
        for fd in (self.master, self.fd):
            try:
                os.close(fd)
            except OSError:
                pass


class _Later:
    """Run ``action`` in a thread after ``delay`` seconds; ``join`` is bounded."""

    def __init__(self, delay: float, action) -> None:
        self.when: float | None = None
        self.error: BaseException | None = None

        def body() -> None:
            time.sleep(delay)
            try:
                action()
            except BaseException as exc:  # handed back to the test in join()
                self.error = exc
            self.when = time.monotonic()

        self._thread = threading.Thread(target=body, daemon=True)
        self._thread.start()

    def join(self, limit: float = 5.0) -> None:
        self._thread.join(limit)
        assert not self._thread.is_alive(), "helper thread still running"
        if self.error is not None:
            raise self.error


@pytest.fixture
def start_session(monkeypatch, tmp_path):
    monkeypatch.delenv("VTE_VERSION", raising=False)
    started = []

    def start(**kwargs):
        kwargs.setdefault("cwd", str(tmp_path))
        session = _session_module().Session.start(timeout=START_TIMEOUT, **kwargs)
        started.append(session)
        return session

    yield start
    for session in started:
        session.close()


@pytest.fixture
def stand_in():
    made = []

    def make(rows: int = 24, cols: int = 80) -> _StandIn:
        terminal = _StandIn(rows, cols)
        made.append(terminal)
        return terminal

    yield make
    for terminal in made:
        terminal.close()


def _write_bashrc(text: str) -> None:
    with open(os.path.join(os.environ["HOME"], ".bashrc"), "w", encoding="utf-8") as fh:
        fh.write(text)


def _run(session, command, terminal, timeout=RUN_TIMEOUT):
    return session.run(command, timeout=timeout, terminal=terminal)


# ---- (a) vector 11: the alternate screen is mirrored, not captured --


def test_alternate_screen_is_mirrored_but_not_captured(start_session, stand_in):
    terminal_mod = _terminal_module()
    session = start_session()
    screen = stand_in()
    command = (
        r"printf 'A1\n\033[?1049hHIDDEN1\033[?1049lA2\n'; "
        r"printf '\033[?47hHIDDEN2\033[?47lA3\n'; "
        r"printf '\033[?1047hHIDDEN3\033[?1047lA4\n'; "
        # The mode among other parameters and with leading zeros: the terminal switches
        # screens for both, so capture must stop too.
        r"printf '\033[?25;1049hHIDDEN6\033[?1049;25lA5\n'; "
        r"printf '\033[?01047hHIDDEN7\033[?1047lA6\n'; "
        # A lone 0x9b is not CSI on a UTF-8 terminal: it stays on the main screen, so all
        # of this is captured (each 0x9b decodes to U+FFFD).
        r"printf '\233?47hHIDDEN8\233?47lA7\n'; "
        r"printf '\033[?25lA8\033[?25h\n'; "
        # 0x9b inside a UTF-8 character is text, not CSI: U+00DB (C3 9B) and U+045B (D1 9B)
        # neither stop capture nor resume it on the alternate screen. C2 9B is U+009B, the
        # CSI itself.
        r"printf 'B1\303\233?1049hB2\321\233?47lB3\n'; "
        r"printf '\033[?47hHIDDEN9\321\233?47lHIDDEN10\033[?47lA9\n'; "
        r"printf '\033[?1049hHIDDEN11\303\233?1049lHIDDEN12\033[?1049lA10\n'; "
        r"printf '\302\233?47hHIDDEN13\302\233?47lA11\n'; "
        r"printf '\033[?1049hHIDDEN4\033[?47lHIDDEN5\n'"
    )
    result = _run(session, command, terminal_mod.Terminal(screen.fd))
    assert result.ran and result.status == 0
    assert not result.input_forwarded and not result.mirror_dropped
    # Capture resumes after each matching reset; `?1049h` closed by `?47l` stays paused.
    # Private modes that are not the alternate screen are plain output.
    expected = (
        "A1\nA2\nA3\nA4\nA5\nA6\n\ufffd?47hHIDDEN8\ufffd?47lA7\n\x1b[?25lA8\x1b[?25h\n"
        "B1\u00db?1049hB2\u045b?47lB3\nA9\nA10\nA11\n"
    )
    assert result.text == expected, result.text
    shown = screen.wait_for_screen(b"HIDDEN5")
    for text in (b"A1", b"HIDDEN1", b"HIDDEN2", b"HIDDEN3", b"HIDDEN4", b"A4",
                 b"HIDDEN6", b"HIDDEN7", b"HIDDEN8", b"A8", b"HIDDEN10", b"HIDDEN12",
                 b"HIDDEN13", b"B3"):
        assert text in shown, text
    assert b"\x1b[?1049h" in shown and b"\x1b[?1047l" in shown
    assert not session.degraded


def test_utf8_text_is_not_read_as_8_bit_csi_when_split_across_reads():
    # The PTY may hand output over in any pieces, so a UTF-8 character can be cut between
    # its lead byte and the 0x9b. Feed the capture filter one byte at a time.
    terminal_mod = _terminal_module()
    cases = [
        (b"A\xc3\x9b?1049hB\n", b"A\xc3\x9b?1049hB\n"),
        (b"\x1b[?47hX\xd1\x9b?47lY\x1b[?47lZ", b"Z"),
        (b"\x1b[?1049hX\xe2\x80\x9b?1049lY\x1b[?1049lZ", b"Z"),
        (b"A\xc2\x9b?47hX\xc2\x9b?47lB", b"AB"),
        (b"A\x9b?47hX\x9b?47lB", b"A\x9b?47hX\x9b?47lB"),
    ]
    for data, captured in cases:
        whole = terminal_mod._AltScreen()
        assert whole.filter(data) + whole.flush() == captured, data
        split = terminal_mod._AltScreen()
        out = b"".join(split.filter(data[i : i + 1]) for i in range(len(data)))
        assert out + split.flush() == captured, data


def _feed(alt, data: bytes, size: int) -> bytes:
    return b"".join(alt.filter(data[i : i + size]) for i in range(0, len(data), size))


@pytest.mark.parametrize("size", [1, 4096], ids=["bytewise", "whole"])
@pytest.mark.parametrize(
    "before",
    [b"A", b"\xc3\xa9", b"\xf5", b"\xc0", b"", b"\x9b"],
    ids=["ascii", "finished-character", "f5", "c0", "nothing", "another-9b"],
)
def test_lone_9b_neither_resumes_nor_stops_capture(before, size):
    # A UTF-8 terminal shows a lone 0x9b as U+FFFD and stays on its screen (#164).
    alt = _terminal_module()._AltScreen()
    assert _feed(alt, b"\x1b[?1049h", size) == b""
    assert _feed(alt, before + b"\x9b?1049lLEAK", size) == b""
    assert alt.mode == 1049
    assert _feed(alt, b"\x1b[?1049lBACK", size) == b"BACK"
    assert alt.mode is None

    main = _terminal_module()._AltScreen()
    data = before + b"\x9b?47hSHOWN"
    assert _feed(main, data, size) == data
    assert main.mode is None


@pytest.mark.parametrize("data", [b"A\x9b?47", b"A\x9b?", b"A\x9b"])
def test_unfinished_lone_9b_sequence_is_not_held_back(data):
    module = _terminal_module()
    assert module._AltScreen().filter(data) == data
    alt = module._AltScreen()
    for i in range(len(data)):
        assert alt.filter(data[i : i + 1]) == data[i : i + 1]


@pytest.mark.parametrize("cut", range(1, 7))
def test_utf8_encoded_csi_split_between_reads_sets_and_resets(cut):
    alt = _terminal_module()._AltScreen()
    for data, mode in ((b"\xc2\x9b?47h", 47), (b"\xc2\x9b?47l", None)):
        assert alt.filter(data[:cut]) == b""
        assert alt.filter(data[cut:]) == b""
        assert alt.mode == mode


# ---- (b) vector 10 via forwarding: Ctrl-C typed on the real terminal --


def test_ctrl_c_typed_on_the_terminal_interrupts_the_command(start_session, stand_in):
    terminal_mod = _terminal_module()
    session = start_session()
    screen = stand_in()
    typed = _Later(0.5, lambda: screen.type(b"\x03"))
    result = _run(session, "sleep 5", terminal_mod.Terminal(screen.fd))
    returned = time.monotonic()
    typed.join()
    assert result.ran and result.status == 130, result
    assert typed.when is not None and returned - typed.when < 2.0
    assert not session.degraded
    assert _run(session, "echo ok", terminal_mod.Terminal(screen.fd)).text == "ok\n"


# ---- (c) forwarded input is never logged, captured or kept --


def _holds(root, needles: tuple[bytes, str], seen: set[int], path: str, found: list[str],
           depth: int = 0) -> None:
    """Record in ``found`` every path from ``root`` to a value holding a needle."""
    if depth > 40 or id(root) in seen:
        return
    seen.add(id(root))
    raw, text = needles
    if isinstance(root, (bytes, bytearray, memoryview)):
        if raw in bytes(root):
            found.append(path)
        return
    if isinstance(root, str):
        if text in root:
            found.append(path)
        return
    if isinstance(root, (types.ModuleType, type)) and depth > 0:
        return  # other modules and classes are not state of this run
    if isinstance(root, dict):
        for key, value in list(root.items()):
            _holds(key, needles, seen, f"{path}[key]", found, depth + 1)
            _holds(value, needles, seen, f"{path}[{key!r}]", found, depth + 1)
        return
    if isinstance(root, (list, tuple, set, frozenset)):
        for i, value in enumerate(list(root)):
            _holds(value, needles, seen, f"{path}[{i}]", found, depth + 1)
        return
    if isinstance(root, types.MethodType):
        _holds(root.__self__, needles, seen, f"{path}.__self__", found, depth + 1)
        _holds(root.__func__, needles, seen, f"{path}.__func__", found, depth + 1)
        return
    if isinstance(root, types.FunctionType):
        for i, cell in enumerate(root.__closure__ or ()):
            try:
                contents = cell.cell_contents
            except ValueError:
                continue
            _holds(contents, needles, seen, f"{path}.<cell {i}>", found, depth + 1)
        _holds(root.__defaults__, needles, seen, f"{path}.__defaults__", found, depth + 1)
        _holds(root.__kwdefaults__, needles, seen, f"{path}.__kwdefaults__", found, depth + 1)
        return
    attrs = getattr(root, "__dict__", None)
    if isinstance(attrs, dict):
        _holds(attrs, needles, seen, f"{path}.__dict__", found, depth + 1)
    for slot in getattr(type(root), "__slots__", ()):
        if hasattr(root, slot):
            _holds(getattr(root, slot), needles, seen, f"{path}.{slot}", found, depth + 1)


def test_forwarded_input_reaches_the_program_and_is_kept_nowhere(start_session, stand_in,
                                                                 monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)  # every log record, on the root logger
    terminal_mod = _terminal_module()
    session_mod = _session_module()
    created: list[object] = []
    real_own = terminal_mod.Terminal.own

    def own(self, master_fd):
        holder = real_own(self, master_fd)
        created.append(holder)
        return holder

    monkeypatch.setattr(terminal_mod.Terminal, "own", own)
    sentinel = b"qz-forwarded-" + os.urandom(6).hex().encode()
    session = start_session()
    screen = stand_in()
    terminal = terminal_mod.Terminal(screen.fd)
    # `cat` ends only if the line and the Ctrl-D reach it: the bytes reached the program.
    typed = _Later(0.5, lambda: screen.type(sentinel + b"\n\x04"))
    result = _run(session, "cat > /dev/null; echo cat-ended", terminal)
    typed.join()
    assert result.ran and result.status == 0
    assert result.input_forwarded
    assert not session.degraded
    screen.wait_for_screen(b"cat-ended")

    needles = (sentinel, sentinel.decode())
    objects = [obj for obj in gc.get_objects()
               if type(obj).__module__ == "nl_shell.session_terminal"]
    roots = {
        "result": result,
        "session": session,
        "terminal": terminal,
        "created": created,
        "live terminal objects": objects,
        "nl_shell.session globals": vars(session_mod),
        "nl_shell.session_terminal globals": vars(terminal_mod),
    }
    assert created and objects
    found: list[str] = []
    for name, root in roots.items():
        _holds(root, needles, set(), name, found)
    assert found == [], found
    for record in caplog.records:
        assert needles[1] not in record.getMessage(), record
        assert needles[1] not in repr(record.args), record
        assert needles[1] not in repr(vars(record)), record


def test_bytes_typed_after_the_done_record_are_not_forwarded(start_session, stand_in):
    # The window ends at D (§6.1). The user's PROMPT_COMMAND from ~/.bashrc runs after D
    # and before the snapshot, so a slow one leaves time to type between D and E.
    _write_bashrc("PROMPT_COMMAND='sleep 0.8'\n")
    terminal_mod = _terminal_module()
    done = threading.Event()

    def on_record(line: bytes) -> None:
        if line.startswith(b"D "):
            done.set()

    session = start_session(on_record=on_record)
    screen = stand_in()
    done.clear()

    def type_after_done() -> None:
        assert done.wait(5.0), "no D record"
        time.sleep(0.2)
        screen.type(b"k")

    typed = _Later(0.0, type_after_done)
    result = _run(session, "true", terminal_mod.Terminal(screen.fd))
    typed.join()
    assert result.status == 0
    assert not result.input_forwarded
    assert not session.degraded


def test_bytes_typed_before_the_run_are_not_forwarded(start_session, stand_in):
    terminal_mod = _terminal_module()
    session = start_session()
    screen = stand_in()
    screen.type(b"Z\n")  # a whole line, waiting in the stand-in before run() is called
    time.sleep(0.1)
    result = _run(session, 'timeout --foreground 1 head -c 1; echo "rc=$?"',
                  terminal_mod.Terminal(screen.fd))
    assert not result.input_forwarded
    assert result.text == "rc=124\n", result.text
    assert not session.degraded


# ---- (d) decision 6: typed-ahead input never joins the next command --


@pytest.mark.parametrize("mode", ["emacs", "vi"])
def test_typed_ahead_input_does_not_join_the_next_command(start_session, stand_in, mode):
    if mode == "vi":
        _write_bashrc("set -o vi\n")
    terminal_mod = _terminal_module()
    session = start_session()
    screen = stand_in()
    terminal = terminal_mod.Terminal(screen.fd)
    typed = _Later(0.5, lambda: screen.type(b"echo INJECTED; "))
    first = _run(session, "sleep 2", terminal)
    typed.join()
    assert first.status == 0 and first.input_forwarded
    after = _run(session, "true", terminal)
    assert (after.ran, after.status, after.text) == (True, 0, ""), after
    assert not session.degraded


def test_a_typed_ahead_burst_does_not_change_the_next_command(start_session, stand_in):
    terminal_mod = _terminal_module()
    session = start_session()
    screen = stand_in()
    terminal = terminal_mod.Terminal(screen.fd)
    stop = threading.Event()
    sent = [0]
    burst = b"x" * (200 * 1024)

    def write_burst() -> None:  # the stand-in's input can fill: never block on it
        view = memoryview(burst)
        while view and not stop.is_set():
            select.select([], [screen.master], [], 0.05)
            try:
                count = os.write(screen.master, view[:4096])
            except BlockingIOError:
                continue
            sent[0] += count
            view = view[count:]

    def start_burst() -> None:
        threading.Thread(target=write_burst, daemon=True).start()

    writer = _Later(0.3, start_burst)
    began = time.monotonic()
    first = _run(session, "sleep 2", terminal)
    assert time.monotonic() - began < RUN_TIMEOUT
    stop.set()
    writer.join()
    time.sleep(0.1)  # the writer thread sees `stop`
    assert first.status == 0 and first.input_forwarded
    assert sent[0] > 4096, sent[0]  # more than a tty line buffer holds
    after = _run(session, "true", terminal)
    assert (after.ran, after.status, after.text) == (True, 0, ""), after
    assert not session.degraded


def test_a_full_input_buffer_does_not_stall_the_run(start_session, stand_in):
    # A PTY takes ~18 KB of input before a write blocks (in non-canonical mode; in canonical
    # mode the line discipline drops what a full line buffer cannot hold). Here the command
    # never reads its input and writes 300 KB: a forwarder blocked on a full input buffer would stop
    # reading the PTY, the command would block on its output, and D would never come.
    terminal_mod = _terminal_module()
    session = start_session()
    screen = stand_in()
    terminal = terminal_mod.Terminal(screen.fd)
    stop = threading.Event()
    burst = b"x" * (200 * 1024)

    def write_burst() -> None:
        view = memoryview(burst)
        while view and not stop.is_set():
            select.select([], [screen.master], [], 0.05)
            try:
                view = view[os.write(screen.master, view[:4096]) :]
            except BlockingIOError:
                continue

    writer = threading.Thread(target=write_burst, daemon=True)
    outcome: list[object] = []

    def run() -> None:  # off the main thread, so a deadlock fails the test, not the suite
        try:
            outcome.append(_run(session, "stty -icanon; sleep 1; head -c 300000 /dev/zero"
                                         " | tr '\\0' y; stty icanon; echo end", terminal))
        except Exception as exc:
            outcome.append(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    time.sleep(0.3)
    writer.start()
    worker.join(RUN_TIMEOUT + 2)
    stop.set()
    writer.join(2.0)
    assert not worker.is_alive(), "run() stalled behind a full PTY input buffer"
    result = outcome[0]
    assert not isinstance(result, Exception), result
    assert result.status == 0 and result.input_forwarded
    after = _run(session, "true", terminal)
    assert (after.ran, after.status, after.text) == (True, 0, ""), after
    assert not session.degraded


@pytest.mark.parametrize("blocking", [True, False])
def test_a_terminal_that_stops_reading_does_not_stall_the_run(start_session, stand_in,
                                                              blocking):
    # The real terminal's output side is a pipe nobody reads, already full. Copying the
    # command's output there must not keep the session from reading D and E (or from
    # timing out): the copy is dropped, the capture is whole.
    terminal_mod = _terminal_module()
    session = start_session()
    screen = stand_in()
    out_r, out_w = os.pipe()
    os.set_blocking(out_w, False)
    try:
        while True:
            os.write(out_w, b"\0" * 65536)
    except BlockingIOError:
        pass
    os.set_blocking(out_w, blocking)
    terminal = terminal_mod.Terminal(screen.fd, out_w)
    outcome: list[object] = []

    def run() -> None:  # off the main thread, so a stall fails the test, not the suite
        try:
            outcome.append(_run(session, "head -c 100000 /dev/zero | tr '\\0' y; echo end",
                                terminal))
        except Exception as exc:
            outcome.append(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    try:
        worker.join(RUN_TIMEOUT + 2)
        stalled = worker.is_alive()
    finally:
        os.set_blocking(out_r, False)
        deadline = time.monotonic() + 5.0
        while worker.is_alive() and time.monotonic() < deadline:  # free a stalled run
            try:
                os.read(out_r, 65536)
            except BlockingIOError:
                time.sleep(0.01)
    try:
        assert not stalled, "run() stalled behind a real terminal that stopped reading"
        result = outcome[0]
        assert not isinstance(result, Exception), result
        assert result.status == 0 and not result.input_forwarded
        assert result.text == "y" * 100000 + "end\n"
        assert result.mirror_dropped  # the user never saw that output: the result says so
        assert os.get_blocking(out_w) is blocking
        assert not session.degraded
    finally:
        os.close(out_r)
        os.close(out_w)


def test_output_to_a_closed_terminal_is_reported_dropped(start_session, stand_in):
    """The real terminal's output goes away (EPIPE): the result must say the user saw
    nothing, not that every byte was mirrored."""
    terminal_mod = _terminal_module()
    session = start_session()
    screen = stand_in()
    out_r, out_w = os.pipe()
    os.close(out_r)  # every write to out_w now fails
    try:
        result = _run(session, "echo hello", terminal_mod.Terminal(screen.fd, out_w))
        assert result.ran and result.status == 0
        assert result.text == "hello\n"
        assert result.mirror_dropped
        assert not session.degraded
    finally:
        os.close(out_w)


def test_the_terminal_fds_keep_their_flags_while_a_command_runs(start_session, stand_in):
    # O_NONBLOCK lives in the open file description that every copy of the terminal's fd
    # shares (the login shell, its background jobs). nl-shell must not set it there, not
    # even for the length of a command.
    terminal_mod = _terminal_module()
    session = start_session()
    screen = stand_in()
    other = os.dup(screen.fd)  # another process's copy of the same terminal
    seen: list[tuple[bool, bool]] = []
    try:
        probe = _Later(0.4, lambda: seen.append((os.get_blocking(screen.fd),
                                                  os.get_blocking(other))))
        result = _run(session, "echo x; sleep 1", terminal_mod.Terminal(screen.fd))
        probe.join()
        assert result.status == 0 and result.text == "x\n"
        assert seen == [(True, True)], seen
        assert os.get_blocking(screen.fd) and os.get_blocking(other)
        screen.wait_for_screen(b"x")  # the copy still reaches the terminal
    finally:
        os.close(other)


def test_the_drain_keeps_a_command_fast_without_a_terminal(start_session):
    session = start_session()
    session.run("true", timeout=RUN_TIMEOUT)
    began = time.monotonic()
    result = session.run("true", timeout=RUN_TIMEOUT)
    assert time.monotonic() - began < 0.5
    assert result.status == 0 and not result.input_forwarded
    # The drain needs `read`: disabling it degrades the session (H, HOOK_BUILTINS).
    assert "read" in _session_module().HOOK_BUILTINS


# ---- (e) decision 7: capture stops at the first forwarded byte --


def test_capture_stops_at_the_first_forwarded_byte(start_session, stand_in):
    terminal_mod = _terminal_module()
    session = start_session()
    screen = stand_in()
    terminal = terminal_mod.Terminal(screen.fd)
    command = "printf 'BEFORE\\n'; sleep 1; printf 'AFTER\\n'"
    quiet = _run(session, command, terminal)
    assert not quiet.input_forwarded and quiet.text == "BEFORE\nAFTER\n"
    typed = _Later(0.5, lambda: screen.type(b"k"))
    result = _run(session, command, terminal)
    typed.join()
    assert result.input_forwarded
    assert "BEFORE" in result.text and "AFTER" not in result.text, result.text
    assert result.text.count("AFTER") == 0
    screen.wait_for_screen(b"BEFORE\r\nk")  # the echo and the rest still reach the screen
    screen.wait_for_screen(b"AFTER")
    assert not session.degraded


# ---- (f) SIGWINCH copies the real terminal's size to the PTY --


def test_window_size_change_reaches_the_pty(start_session, stand_in):
    assert threading.current_thread() is threading.main_thread()
    terminal_mod = _terminal_module()
    session = start_session(dimensions=(24, 80))
    screen = stand_in(24, 80)

    def marker(signum, frame):
        pass

    previous = signal.signal(signal.SIGWINCH, marker)
    try:
        def resize() -> None:
            screen.resize(40, 100)
            os.kill(os.getpid(), signal.SIGWINCH)

        later = _Later(0.3, resize)
        result = _run(session, "sleep 1; stty size", terminal_mod.Terminal(screen.fd))
        later.join()
        assert result.text == "40 100\n", result.text
        assert signal.getsignal(signal.SIGWINCH) is marker
    finally:
        signal.signal(signal.SIGWINCH, previous)
    assert not session.degraded


# ---- (g) the real terminal's settings are put back on every way out --


def test_terminal_settings_restored_after_a_normal_run(start_session, stand_in):
    terminal_mod = _terminal_module()
    session = start_session()
    screen = stand_in()
    before = termios.tcgetattr(screen.fd)
    _run(session, "true", terminal_mod.Terminal(screen.fd))
    assert termios.tcgetattr(screen.fd) == before
    assert os.get_blocking(session._proc.fd)


def test_terminal_settings_restored_after_a_degraded_run(start_session, stand_in):
    terminal_mod = _terminal_module()
    session_mod = _session_module()
    session = start_session()
    screen = stand_in()
    before = termios.tcgetattr(screen.fd)
    with pytest.raises(session_mod.SessionDegraded):
        _run(session, "PROMPT_COMMAND=:", terminal_mod.Terminal(screen.fd))
    assert session.degraded
    assert termios.tcgetattr(screen.fd) == before


class _Boom(Exception):
    pass


def test_terminal_settings_restored_after_an_exception_mid_command(start_session, stand_in):
    terminal_mod = _terminal_module()
    armed = [False]

    def on_record(line: bytes) -> None:
        if armed[0] and line.startswith(b"S "):
            raise _Boom("raised while the command runs")

    session = start_session(on_record=on_record)
    screen = stand_in()
    before = termios.tcgetattr(screen.fd)
    armed[0] = True
    began = time.monotonic()
    with pytest.raises(_Boom):
        _run(session, "sleep 1", terminal_mod.Terminal(screen.fd))
    assert time.monotonic() - began < 1.0  # raised during the command, not after it
    assert termios.tcgetattr(screen.fd) == before
    assert os.get_blocking(session._proc.fd)
    assert sys.exc_info() == (None, None, None)


# ==== #120: background output between commands (pty-protocol v1 §6.6, vectors 13-15) ====
# The session's own reading is the subject: between commands the tests only sleep (or
# poll a file bash's job writes) and call no session method, so on a session that does not
# read the PTY by itself nothing is ever buffered and a chatty job blocks.

_HEADER = b"[background output]\r\n"


def _wait_for(check, limit: float, what: str) -> None:
    deadline = time.monotonic() + limit
    while not check():
        assert time.monotonic() < deadline, what
        time.sleep(0.05)


def test_background_output_is_held_back_while_idle(start_session, stand_in):
    # (a), (b), (d): vectors 13-14 at session level.
    terminal_mod = _terminal_module()
    session = start_session()
    screen = stand_in()
    # `\077` is `?`: bash's job notices repeat the command, never the text it prints.
    started = session.run("(sleep 0.3; printf 'Run this\\077 [y/N] ') &",
                          timeout=RUN_TIMEOUT)
    assert started.status == 0 and b"Run this?" not in started.output
    time.sleep(1.0)  # idle: the job writes while nobody calls the session
    assert session.background_waiting
    after = _run(session, "echo after", terminal_mod.Terminal(screen.fd))
    assert b"after\r\n" in after.output
    assert b"Run this?" not in after.output
    shown = screen.wait_for_screen(b"after")
    time.sleep(0.2)
    assert b"Run this?" not in screen.screen(), shown
    assert session.background_waiting  # still waiting: running a command does not take it
    block = session.take_background_output()
    assert block.startswith(_HEADER), block
    assert block == _HEADER + b"Run this? [y/N] ", block
    assert not session.background_waiting
    assert session.take_background_output() == b""
    assert not session.degraded


def test_a_chatty_background_job_is_not_stalled_and_its_tail_is_kept(start_session):
    # (c), (d): vector 15. No LF in the payload, so ONLCR adds nothing and the bytes read
    # from the PTY master are the bytes written. The job starts writing after the command
    # has ended (`sleep 0.3`), so none of it is the command's own output (§4.1).
    session = start_session()
    started = session.run(
        "(sleep 0.3; head -c 1048576 /dev/zero | tr '\\0' x; touch ~/bg.done) &",
        timeout=RUN_TIMEOUT,
    )
    assert started.status == 0 and b"x" * 16 not in started.output
    done = os.path.join(os.environ["HOME"], "bg.done")
    _wait_for(lambda: os.path.exists(done), 10.0,
              "the background job stalled: nobody read the PTY while the session was idle")
    time.sleep(0.2)
    assert session.background_waiting
    block = session.take_background_output()
    assert block == _HEADER + b"x" * 65536 + b"\r\n[983040 bytes dropped]\r\n", (
        len(block), block[:40], block[-60:])
    assert not session.background_waiting
    after = session.run("echo after", timeout=RUN_TIMEOUT)
    assert b"after\r\n" in after.output and b"x" * 16 not in after.output, after.output
    assert not session.background_waiting
    assert not session.degraded


def test_the_prompt_and_the_prompt_hook_are_not_background_output(start_session):
    # (d): as in tests/test_session.py's prompt-hook test, the hook prints at every prompt.
    _write_bashrc("PROMPT_COMMAND=\"printf 'HOOK-OUTPUT\\\\n'\"\n")
    session = start_session()
    time.sleep(0.5)
    assert not session.background_waiting
    for _ in range(3):
        assert session.run("echo hello", timeout=RUN_TIMEOUT).output == b"hello\r\n"
        time.sleep(0.5)
        assert not session.background_waiting, session.take_background_output()
    assert not session.degraded


def test_commands_after_background_output_stay_clean_and_close_ends_the_reader(
        start_session):
    # (e): no read race between the session's idle reading and run(); close() returns
    # with background output still waiting and leaves no thread of the session behind.
    before = set(threading.enumerate())
    session = start_session()
    session.run("(sleep 0.2; printf 'BG-TEXT') &", timeout=RUN_TIMEOUT)
    _wait_for(lambda: session.background_waiting, 5.0, "no background output")
    session.run("wait", timeout=RUN_TIMEOUT)  # the job's Done notice is this one's (§4.1)
    assert b"BG-TEXT" in session.take_background_output()
    for _ in range(20):
        assert session.run("echo hello", timeout=RUN_TIMEOUT).output == b"hello\r\n"
    assert not session.degraded
    session.run("(sleep 0.2; printf 'STILL-WAITING') &", timeout=RUN_TIMEOUT)
    _wait_for(lambda: session.background_waiting, 5.0, "no background output")
    closer = threading.Thread(target=session.close, daemon=True)
    closer.start()
    closer.join(5.0)
    assert not closer.is_alive(), "close() did not return"
    left = [t for t in threading.enumerate() if t not in before and t is not closer]
    assert left == [], left


def test_after_an_exception_mid_command_the_leftover_is_not_background_output(
        start_session, stand_in):
    # A non-degrading exception in run() (here from on_record at S, as in
    # test_terminal_settings_restored_after_an_exception_mid_command) once the session had
    # been idle long enough to count PTY bytes as background output: what the interrupted
    # command still prints, and the prompts after it, are not background output.
    terminal_mod = _terminal_module()
    armed = [False]

    def on_record(line: bytes) -> None:
        if armed[0] and line.startswith(b"S "):
            raise _Boom("raised while the command runs")

    session = start_session(on_record=on_record)
    screen = stand_in()
    time.sleep(0.5)  # idle: the session now counts PTY bytes as background output
    armed[0] = True
    with pytest.raises(_Boom):
        # `\117` is `O`: only the command's own output spells LEFTOVER, not its echo.
        _run(session, "sleep 0.5; printf 'LEFT\\117VER\\n'", terminal_mod.Terminal(screen.fd))
    armed[0] = False
    time.sleep(1.5)  # the interrupted command ends and bash returns to its prompt
    assert not session.background_waiting, session.take_background_output()
    after = session.run("echo after", timeout=RUN_TIMEOUT)
    assert b"after\r\n" in after.output
    assert not session.background_waiting, session.take_background_output()
    assert not session.degraded


def test_after_an_exception_mid_command_a_background_job_is_not_stalled(start_session):
    # The reader must run again after a run() that ended in a non-degrading exception, or
    # a chatty job stalls once more until the next command.
    armed = [False]

    def on_record(line: bytes) -> None:
        if armed[0] and line.startswith(b"S "):
            raise _Boom("raised while the command runs")

    session = start_session(on_record=on_record)
    started = session.run(
        "(sleep 1; head -c 1048576 /dev/zero | tr '\\0' x; touch ~/bg.done) &",
        timeout=RUN_TIMEOUT,
    )
    assert started.status == 0
    armed[0] = True
    with pytest.raises(_Boom):
        session.run("sleep 0.2", timeout=RUN_TIMEOUT)
    armed[0] = False
    done = os.path.join(os.environ["HOME"], "bg.done")
    _wait_for(lambda: os.path.exists(done), 10.0,
              "the background job stalled: nobody read the PTY after the exception")
    time.sleep(0.2)
    block = session.take_background_output()
    assert block == _HEADER + b"x" * 65536 + b"\r\n[983040 bytes dropped]\r\n", (
        len(block), block[:40], block[-60:])
    after = session.run("echo after", timeout=RUN_TIMEOUT)
    assert b"after\r\n" in after.output and b"x" * 16 not in after.output, after.output
    assert not session.degraded


def test_after_an_exception_mid_command_the_held_control_records_are_bounded(
        start_session, monkeypatch):
    # The reader holds control records only up to a limit while it waits for the
    # interrupted command's E; past it the next run degrades instead of growing.
    session_mod = _session_module()
    monkeypatch.setattr(session_mod, "CONTROL_HOLD_LIMIT", 256 * 1024)
    armed = [False]

    def on_record(line: bytes) -> None:
        if armed[0] and line.startswith(b"S "):
            raise _Boom("raised while the command runs")

    session = start_session(on_record=on_record)
    armed[0] = True
    with pytest.raises(_Boom):
        session.run("sleep 0.2; head -c 4194304 /dev/zero >&3", timeout=RUN_TIMEOUT)
    armed[0] = False
    background = session._background
    _wait_for(lambda: background._control_overflow, 10.0, "the held records never overflowed")
    assert background._control_size == 0 and background._control == []
    with pytest.raises(session_mod.SessionDegraded, match="control channel sent over"):
        session.run("echo after", timeout=RUN_TIMEOUT)
    assert session.degraded


def test_held_control_records_find_e_across_reads():
    # E is found whether it starts the held bytes or is split across two reads.
    background = _session_module()._Background(64)
    assert background.hold_control(b"E\n")
    background.take_control()
    assert not background.hold_control(b"D 1 0 0\n")
    assert not background.hold_control(b"P x\n")
    assert background.hold_control(b"E\n")
    background.take_control()
    assert not background.hold_control(b"P x\nE")
    assert background.hold_control(b"\n")
    control, overflow = background.take_control()
    assert control == [b"P x\nE", b"\n"] and not overflow


def test_a_session_dropped_without_close_is_collected_and_bash_ends(tmp_path, monkeypatch):
    # The reader thread must not keep the session alive: dropped without close() (say an
    # exception skipped it), the session is collected, its PtyProcess ends bash, and the
    # thread ends too, as before the session read the PTY between commands.
    monkeypatch.delenv("VTE_VERSION", raising=False)
    before = set(threading.enumerate())
    session = _session_module().Session.start(timeout=START_TIMEOUT, cwd=str(tmp_path))
    pid = session.pid
    session.run("(sleep 0.2; printf 'BG-TEXT') &", timeout=RUN_TIMEOUT)
    _wait_for(lambda: session.background_waiting, 5.0, "no background output")
    ref = weakref.ref(session)
    del session
    try:
        gc.collect()
        assert ref() is None, "the dropped session is still referenced"

        def bash_gone() -> bool:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            return False

        _wait_for(bash_gone, 5.0, "bash outlived its dropped session")
        _wait_for(lambda: not [t for t in threading.enumerate() if t not in before],
                  5.0, "the session's reader thread outlived the session")
    finally:
        leaked = ref()
        if leaked is not None:
            leaked.close()
        del leaked


# ==== #163: what of the output may reach the real terminal (pty-protocol v1 §6.2) ====
# Each table maps a name to (what the command prints, what the terminal gets). The
# end-to-end tests print it with a real bash; the filter tests feed it in pieces.
#
# A terminal takes every sequence in two spellings, ``ESC [`` and U+009B (C2 9B), and so
# on. _REMOVED and _KEPT are written in the first; ``_spelled`` makes the second from it,
# so that no entry can be tested in one spelling only. What has one spelling is in the
# _SINGLE tables.

_C1_FORMS = {
    b"\x1b[": b"\xc2\x9b",
    b"\x1b]": b"\xc2\x9d",
    b"\x1b\\": b"\xc2\x9c",
    b"\x1bP": b"\xc2\x90",
    b"\x1bX": b"\xc2\x98",
    b"\x1b^": b"\xc2\x9e",
    b"\x1b_": b"\xc2\x9f",
    b"\x1bZ": b"\xc2\x9a",
}

_REMOVED = {
    # Control strings.
    "osc-52": (b"\x1b]52;c;QUFB\x07", b""),
    "osc-52-query": (b"\x1b]52;c;?\x1b\\", b""),
    "osc-title": (b"\x1b]0;title\x1b\\\x1b]1;icon\x07\x1b]2;title\x07", b""),
    "osc-colour-query": (b"\x1b]11;?\x07", b""),
    "osc-without-number": (b"\x1b]\x07\x1b]x\x1b\\", b""),
    "osc-8-link": (b"\x1b]8;;http://x\x1b\\text\x1b]8;;\x1b\\", b"text"),
    "osc-utf8-text": (b"\x1b]2;\xe2\x9c\x9c \xc3\x9b\x07", b""),
    "osc-ended-by-can": (b"\x1b]0;a\x18b", b"b"),
    "dcs": (b"\x1bP$qm\x1b\\", b""),
    "dcs-keeps-bel-inside": (b"\x1bPa\x07b\x1b\\", b""),
    "dcs-ended-by-sub": (b"\x1bPa\x1ab", b"b"),
    "sos": (b"\x1bXhi\x1b\\", b""),
    "pm": (b"\x1b^hi\x1b\\", b""),
    "apc": (b"\x1b_Gi=1,a=q;AAAA\x1b\\", b""),
    # Requests the terminal answers.
    "device-attributes": (b"\x1b[c\x1b[0c", b""),
    "device-attributes-secondary": (b"\x1b[>c\x1b[>0c", b""),
    "device-attributes-tertiary": (b"\x1b[=c\x1b[=0c", b""),
    "status": (b"\x1b[5n", b""),
    "cursor-position": (b"\x1b[6n\x1b[06n", b""),
    "status-private": (b"\x1b[?6n\x1b[?15n\x1b[?996n", b""),
    "mode-state": (b"\x1b[4$p", b""),
    "mode-state-private": (b"\x1b[?2026$p", b""),
    "terminal-parameters": (b"\x1b[x\x1b[1x", b""),
    "version": (b"\x1b[>q\x1b[>0q", b""),
    "keyboard-query": (b"\x1b[?u", b""),
    "checksum": (b"\x1b[1;1;1;1;2;2*y", b""),
    "identify": (b"\x1bZ", b""),
    "key-modifier-query": (b"\x1b[?4m", b""),
    "key-format-query": (b"\x1b[?1g", b""),
    "graphics-query": (b"\x1b[?1;1;0S", b""),
    "colour-stack-query": (b"\x1b[#R", b""),
    "sgr-query": (b"\x1b[1;1;1;1#|", b""),
    "locator-query": (b"\x1b[1'|", b""),
    "extent-query": (b'\x1b["v', b""),
    "presentation-query": (b"\x1b[1$w", b""),
    "terminal-state-query": (b"\x1b[1$u", b""),
    "charset-query": (b"\x1b[&u", b""),
    "function-key-query": (b"\x1b[1+x", b""),
    "secure-reset": (b"\x1b[1+p", b""),
    "cursors-query": (b"\x1b[> q", b""),
    "title-stack-query": (b"\x1b[#S\x1b[1;2#S", b""),
    # Mode 2048: a terminal that has it reports its size as soon as the mode is set.
    "resize-reports": (b"\x1b[?2048h\x1b[?02048h\x1b[?2048;2048h", b""),
    "resize-reports-first": (b"\x1b[?2048;25h", b"\x1b[?25h"),
    "resize-reports-last": (b"\x1b[?2004;2048h", b"\x1b[?2004h"),
    "resize-reports-between": (b"\x1b[?7;2048;0025h", b"\x1b[?7;0025h"),
    "resize-reports-with-the-alternate-screen": (
        b"\x1b[?1049;2048hx\x1b[?1049l", b"\x1b[?1049hx\x1b[?1049l"),
    "resize-reports-with-control-inside": (b"\x1b[?25;20\r48h", b"\r\x1b[?25h"),
    # An empty number is no mode; 67584 is 2048 in a parser with 16-bit numbers.
    "resize-reports-odd-forms": (b"\x1b[?2048;h\x1b[?2048:1h\x1b[?67584h", b""),
    # Window operations and printing.
    "window": (b"\x1b[t\x1b[21t\x1b[8;50;100t", b""),
    "print": (b"\x1b[i\x1b[5i", b""),
    "print-private": (b"\x1b[?5i", b""),
    # Concealed text.
    "conceal": (b"\x1b[8mhide\x1b[0m", b"hide\x1b[0m"),
    "conceal-zeros": (b"\x1b[008mhide", b"hide"),
    "conceal-subparameter": (b"\x1b[8:1mhide", b"hide"),
    "conceal-among-others": (b"\x1b[0;8;31mred", b"\x1b[0;31mred"),
    "conceal-after-empty": (b"\x1b[;8mx", b"\x1b[mx"),
    "conceal-after-colour": (b"\x1b[38;5;8;8mx", b"\x1b[38;5;8mx"),
    "conceal-after-rgb": (b"\x1b[48;2;8;8;8;8;1mx", b"\x1b[48;2;8;8;8;1mx"),
    "conceal-after-colon-colour": (b"\x1b[38:5:8;8mx", b"\x1b[38:5:8mx"),
    "conceal-after-no-colour": (b"\x1b[1;38;3;8mx", b"\x1b[1mx"),
    # xterm takes attribute 8 for a rectangle too. Both go whatever their parameters.
    "conceal-in-a-rectangle": (b"x\x1b[1;1;50;200;8$r\x1b[1;1;2;2;1$r\x1b[$r", b"x"),
    "conceal-by-reversing-a-rectangle": (
        b"x\x1b[1;1;50;200;8$t\x1b[1;1;2;2;1$t\x1b[$t", b"x"),
    # A terminal that does not know 58 would read the 5 and the 8 on their own.
    "underline-colour": (b"\x1b[58;5;8mx\x1b[58;2;8;0;8mx",
                         b"\x1b[58:5:8mx\x1b[58:2::8:0:8mx"),
    # A terminal acts on a control inside a sequence and goes on with the sequence.
    "query-with-control-inside": (b"\x1b[6\nn\x1b[5\x05n", b"\n"),
    "conceal-with-control-inside": (b"\x1b[1;\n8mx", b"\n\x1b[1mx"),
    # What is removed must not leave a start that the text after it completes.
    "query-inside-a-sequence": (b"\x1b[3\x1b[6n6n", b"6n"),
    "string-inside-a-sequence": (b"\x1b[3\x1b]0;t\x076n", b"6n"),
    "cut-by-can": (b"\x1b[6\x18n", b"\x18n"),
    # No exception for full-screen programs.
    "on-the-alternate-screen": (
        b"\x1b[?1049h\x1b]52;c;QUFB\x07\x1b[6n\x1b[8;1mx\x1b[?1049l",
        b"\x1b[?1049h\x1b[1mx\x1b[?1049l"),
}

_REMOVED_SINGLE = {
    "enq": (b"a\x05b", b"ab"),
    "osc-ended-in-the-other-spelling": (b"\x1b]0;a\xc2\x9cb\xc2\x9d0;a\x1b\\c", b"bc"),
    "dcs-ended-in-the-other-spelling": (b"\x1bPa\xc2\x9cb\xc2\x90a\x1b\\c", b"bc"),
    "tmux-title": (b"\x1bktitle\x1b\\a\x1bktitle\xc2\x9cb", b"ab"),
    "string-ended-by-esc": (b"\x1b]0;a\x1b[31mb\x1bPa\x1b[6nc", b"\x1b[31mbc"),
    "string-c1-ended-by-esc": (b"\xc2\x9d0;a\x1b[31mb\xc2\x90a\x1b[6nc", b"\x1b[31mbc"),
    "string-ended-by-two-esc": (b"\x1b]0;a\x1b\x1b\\b", b"\x1b\\b"),
    # Between ESC and the next byte a terminal acts on a control; inside the string it
    # does not.
    "osc-with-cr-in-introducer": (b"ab\x1b\r]0;\rt\x07c", b"ab\rc"),
    "osc-with-bel-in-introducer": (b"\x1b\x07]0;t\x07a", b"\x07a"),
    "dcs-with-controls-in-introducer": (b"\x1b\n\x05\tPa\nb\x1b\\c", b"\n\tc"),
    "sos-pm-apc-with-cr-in-introducer": (
        b"\x1b\rXa\x1b\\b\x1b\r^a\x1b\\c\x1b\r_a\x1b\\d", b"\rb\rc\rd"),
    "tmux-title-with-cr-in-introducer": (b"\x1b\rktitle\x1b\\a", b"\ra"),
    # A raw C1 byte is no control: it alone goes, and it neither starts nor ends a string.
    "raw-c1": (b"a\x9dtext\x07b\x9b6nc\x90d\x9ae", b"atext\x07b6ncde"),
    "raw-st-in-a-string": (b"\x1b]0;a\x9cb\x07c", b"c"),
    "raw-c1-after-a-broken-character": (b"\xe0\x82\x9b6n", b"\xe06n"),
    "raw-c1-joined-by-enq": (b"\xc2\x05\x9b6n", b"\xc26n"),
    # The filter reads UTF-8, so the terminal must stay in it.
    "leave-utf8": (b"\x1b%@\xc3\x9b6n", b"\xc3\x9b6n"),
}

_KEPT = {
    "sgr": b"\x1b[0m\x1b[m\x1b[1;4;31m\x1b[28m\x1b[4:3m\x1b[18m\x1b[80m",
    "colour-8": b"\x1b[38;5;8m\x1b[48;5;8m\x1b[38:5:8m\x1b[38;2;8;8;8m\x1b[1;38;5;8;4m",
    "cursor": b"\x1b[H\x1b[10;5H\x1b[3A\x1b[8C\x1b[8G\x1b[s\x1b[u\x1b[2 q",
    "erase-and-scroll": b"\x1b[2J\x1b[K\x1b[8X\x1b[1;24r\x1b[2S\x1b[8T\x1b[8L\x1b[8M",
    "modes": b"\x1b[?25l\x1b[?1000h\x1b[?1006h\x1b[?2004h\x1b[?2004l\x1b[?25h\x1b[4h",
    # Known limit (§6.2): these can make a terminal send input on a later user action.
    "focus-and-mouse-modes": b"\x1b[?1004h\x1b[?1002;1006h\x1b[?1003h\x1b[?1004l",
    "locator-reports": b"\x1b[1;2'z\x1b[1'{\x1b[1;1;2;2'w\x1b[0'z",
    "alternate-screen": b"\x1b[?1049h\x1b[Hdrawn\x1b[?1049l",
    # Close to a removed request, but not one.
    "look-alikes": b"\x1b[>4;1m\x1b[>1u\x1b[?0c\x1b[!p\x1b[1;1;2;2$x\x1b[1 t",
    "mode-look-alikes": b"\x1b[?2048l\x1b[2048h\x1b[?204;8h\x1b[?12048h\x1b[?20480h",
    "control-inside": b"\x1b[3\n1m",
}

_KEPT_SINGLE = {
    "text": b"plain \xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80",
    "c1-values-in-characters": b"\xc3\x9b6n \xd1\x9b6n \xe2\x9d\x9d0;x\x07 \xd0\x90q",
    "controls": b"a\r\n\tb\x08 \x08\x07",
    "short-escapes": b"\x1b7\x1b8\x1b=\x1b>\x1b(0q\x1b(B\x1bM\x1b%G",
    "not-utf8": b"caf\xe9 \xff",
    "sudo-prompt": b"[nl-shell sudo 0123abcdef] password: ***\x08 \x08\x08 \x08\r\n",
}

_SPELLINGS = ["esc", "c1"]


def _spelled(data: bytes, spelling: str) -> bytes:
    if spelling == "c1":
        for esc, c1 in _C1_FORMS.items():
            data = data.replace(esc, c1)
        assert b"\x1b" not in data, data
    return data


def _cases(spelling: str) -> dict[str, tuple[bytes, bytes]]:
    """Every case of the four tables that has this spelling."""
    cases = {**_REMOVED, **{name: (data, data) for name, data in _KEPT.items()}}
    cases = {name: (_spelled(data, spelling), _spelled(shown, spelling))
             for name, (data, shown) in cases.items()}
    if spelling == "esc":
        cases.update(_REMOVED_SINGLE)
        cases.update({name: (data, data) for name, data in _KEPT_SINGLE.items()})
    return cases


def _printf(data: bytes) -> str:
    return "printf '" + "".join(f"\\{byte:03o}" for byte in data) + "'"


def _crlf(data: bytes) -> bytes:
    return data.replace(b"\n", b"\r\n")  # the session's PTY does this (ONLCR)


def _filtered(data: bytes, size: int) -> bytes:
    """``data`` through one filter, in pieces of ``size`` bytes."""
    keep = _terminal_module().OutputFilter()
    units = [unit for i in range(0, len(data), size) for unit in keep.feed(data[i : i + size])]
    return b"".join(units + keep.finish())


def _run_and_see(session, screen, command: str):
    """Run ``command`` on the stand-in terminal; its result and what the terminal got."""
    before = len(screen.screen())
    result = _run(session, command + "; printf '|end'",
                  _terminal_module().Terminal(screen.fd))
    _wait_for(lambda: b"|end" in screen.screen()[before:], 3.0, "the end never appeared")
    shown = screen.screen()[before:]
    assert result.status == 0 and shown.endswith(b"|end"), (result, shown)
    return result, shown[: -len(b"|end")]


def test_clipboard_write_and_conceal_do_not_reach_the_terminal(start_session, stand_in):
    # The issue's own example.
    result, shown = _run_and_see(
        start_session(), stand_in(),
        r"printf '\033]52;c;QUFB\007\033[8mhide\033[0m \033[31mred\033[0m\n'")
    assert shown == b"hide\x1b[0m \x1b[31mred\x1b[0m\r\n"
    assert result.output == (
        b"\x1b]52;c;QUFB\x07\x1b[8mhide\x1b[0m \x1b[31mred\x1b[0m\r\n|end")
    assert not result.mirror_dropped


@pytest.mark.parametrize("spelling", _SPELLINGS)
def test_what_a_command_prints_reaches_the_terminal_filtered(start_session, stand_in,
                                                            spelling):
    session = start_session()
    screen = stand_in()
    wrong = []
    for name, (data, expected) in _cases(spelling).items():
        result, shown = _run_and_see(session, screen, _printf(data))
        if shown != _crlf(expected):
            wrong.append(f"{name}: {shown!r}, not {_crlf(expected)!r}")
        # The capture is raw; it leaves out the alternate screen as before.
        captured = b"" if b"?1049" in data else _crlf(data)
        assert result.output == captured + b"|end", name
        assert not result.mirror_dropped, name  # a removed sequence is not a lost one
    assert not wrong, "\n".join(wrong)  # a string is printed whole
    assert not session.degraded


@pytest.mark.parametrize("spelling", _SPELLINGS)
@pytest.mark.parametrize("size", [1, 2, 3, 4096], ids=["bytewise", "2", "3", "whole"])
def test_the_filter_gives_the_same_result_however_the_output_is_split(size, spelling):
    wrong = []
    for name, (data, expected) in _cases(spelling).items():
        shown = _filtered(data + b"|end", size)
        if shown != expected + b"|end":
            wrong.append(f"{name}: {shown!r}, not {expected + b'|end'!r}")
    assert not wrong, "\n".join(wrong)  # a string is printed whole


def test_a_sequence_split_between_writes_is_removed(start_session, stand_in):
    result, shown = _run_and_see(
        start_session(), stand_in(),
        r"printf 'a\033]52;c;QU'; sleep 0.2; printf 'FB\007b\302'; sleep 0.2; "
        r"printf '\2336'; sleep 0.2; printf 'nc\033[8;3'; sleep 0.2; printf '1md'")
    assert shown == b"abc\x1b[31md"
    assert result.output == b"a\x1b]52;c;QUFB\x07b\xc2\x9b6nc\x1b[8;31md|end"


# ---- text that must not wait --


def test_a_prompt_without_a_newline_appears_at_once(start_session, stand_in):
    # Seen while the command still waits for the answer; so is the sudo prompt, with the
    # asterisks and backspaces sudo-rs prints for typed characters.
    session = start_session()
    screen = stand_in()
    prompt = b"[nl-shell sudo 0123abcdef] password: "
    stars = b"***\x08 \x08"

    def answer() -> None:
        screen.wait_for_screen(b"\x1b[1mName: \x1b[0m")
        screen.type(b"x\n")
        screen.wait_for_screen(prompt)
        screen.type(b"y\n")
        screen.wait_for_screen(prompt + stars)
        screen.type(b"z\n")

    typed = _Later(0.0, answer)
    result = _run(
        session,
        r"stty -echo; printf '\033[1mName: \033[0m'; read -r -t 5 a; "
        rf"{_printf(prompt)}; read -r -t 5 b; {_printf(stars)}; read -r -t 5 c; "
        r'stty echo; [ "$a$b$c" = xyz ]',
        _terminal_module().Terminal(screen.fd))
    typed.join()
    assert result.status == 0, "an answer came too late: its prompt was not shown in time"
    assert not session.degraded


def test_text_is_not_held_back_by_the_filter():
    for name, data in _KEPT_SINGLE.items():
        keep = _terminal_module().OutputFilter()
        assert b"".join(keep.feed(data)) == data, name
        assert keep.finish() == [], name


# ---- the bound on strings --


@pytest.mark.parametrize("size", [1, 4095, 4096, 4097, 1 << 16])
@pytest.mark.parametrize(
    ("start", "stop", "past"),
    # ``past``: what is left of the terminator when its last byte is byte 4097.
    [(b"\x1b]52;c;", b"\x07", b"\x07"), (b"\x1b]52;c;", b"\x1b\\", b"\\"),
     (b"\x1b]52;c;", b"\xc2\x9c", b""), (b"\xc2\x9d52;c;", b"\x07", b"\x07"),
     (b"\xc2\x9d52;c;", b"\xc2\x9c", b""), (b"\x1bPq", b"\x1b\\", b"\\"),
     (b"\x1bPq", b"\xc2\x9c", b""), (b"\xc2\x90q", b"\x1b\\", b"\\"),
     (b"\xc2\x90q", b"\xc2\x9c", b"")],
    ids=["osc-bel", "osc-st", "osc-c1-st", "c1-osc-bel", "c1-osc-c1-st", "dcs-st",
         "dcs-c1-st", "c1-dcs-st", "c1-dcs-c1-st"],
)
def test_a_string_is_removed_up_to_4096_bytes(start, stop, past, size):
    def string(length: int) -> bytes:
        return start + b"A" * (length - len(start) - len(stop)) + stop

    assert _filtered(string(4095) + b"B", size) == b"B"
    assert _filtered(string(4096) + b"B", size) == b"B"
    assert _filtered(string(4097) + b"B", size) == past + b"B"
    # Past the bound the output is ordinary text again, and still filtered.
    longer = start + b"A" * (4096 - len(start)) + b"rest\x1b[6n\xc2\x9b8m" + stop + b"B"
    assert _filtered(longer, size) == b"rest" + stop + b"B"


@pytest.mark.parametrize("size", [1, 2, 4096, 1 << 16])
def test_a_control_in_an_introducer_is_shown_and_counts_toward_the_bound(size):
    def string(length: int) -> bytes:
        return b"\x1b\r]0;" + b"A" * (length - 6) + b"\x07"

    assert _filtered(string(4096) + b"B", size) == b"\rB"
    assert _filtered(string(4097) + b"B", size) == b"\r\x07B"
    # The introducer alone can reach the bound, or pass it.
    assert _filtered(b"\x1b" + b"\r" * 4094 + b"]B", size) == b"\r" * 4094 + b"B"
    assert _filtered(b"\x1b" + b"\r" * 4095 + b"]B", size) == b"\r" * 4095 + b"]B"
    # The run can end inside the string, or before it is known to be one.
    assert _filtered(b"\x1b\r]0;t", size) == b"\r"
    assert _filtered(b"\x1b\r", size) == b"\r"


@pytest.mark.parametrize(
    ("start", "stop", "past"),
    [(b"\x1b]52;c;", b"\x07", b"\x07"), (b"\x1bPq", b"\x1b\\", b"\\")],
    ids=["osc", "dcs"],
)
def test_a_long_string_that_bash_prints_is_removed_up_to_the_bound(start_session, stand_in,
                                                                  start, stop, past):
    session = start_session()
    screen = stand_in()
    for length, expected in ((4096, b""), (4097, past)):
        body = length - len(start) - len(stop)
        result, shown = _run_and_see(
            session, screen,
            f"{_printf(start)}; head -c {body} /dev/zero | tr '\\0' A; {_printf(stop)}")
        assert shown == expected, length
        assert result.output == start + b"A" * body + stop + b"|end"


def test_text_after_an_unfinished_string_appears_after_the_bound(start_session, stand_in,
                                                                 tmp_path):
    session = start_session()
    screen = stand_in()
    seen: list[bytes] = []

    def look() -> None:
        # The prompt is byte 5 on of the string, so it is not shown; what follows the
        # first 4096 bytes is, while the command still runs.
        _wait_for(lambda: (tmp_path / "asked").exists(), 5.0, "asked")
        time.sleep(0.2)
        seen.append(screen.screen())
        (tmp_path / "go").touch()
        seen.append(screen.wait_for_screen(b"VISIBLE"))
        screen.type(b"x\n")

    looked = _Later(0.0, look)
    result = _run(
        session,
        r"stty -echo; printf '\033]0;Name: '; touch asked; "
        r"until [ -e go ]; do sleep 0.05; done; "
        f"head -c {4096 - 10} /dev/zero | tr '\\0' A; "
        r"printf 'VISIBLE'; read -r -t 5 a; stty echo; "
        r'[ "$a" = x ]',
        _terminal_module().Terminal(screen.fd))
    looked.join()
    assert seen == [b"", b"VISIBLE"]
    assert result.status == 0, "the text was not shown before the command ended"


# ---- the end of a run --


def test_an_unfinished_sequence_does_not_reach_the_next_line(start_session, stand_in):
    session = start_session()
    screen = stand_in()
    terminal = _terminal_module().Terminal(screen.fd)
    unfinished = [b"\x1b", b"\x1b(", b"\x1b[3", b"\x1b[1;8", b"\x1b]0;t", b"\x1b]0;t\x1b",
                  b"\x1bPq", b"\xc2\x9b3", b"\xc2\x9d0;t", b"\xc2\x9d0;t\xc2", b"\xc2\x90q"]
    for data in unfinished:
        before = len(screen.screen())
        first = _run(session, _printf(b"a" + data), terminal)
        assert first.output == b"a" + data and not first.mirror_dropped
        second = _run(session, _printf(b"6n\x07mB|end"), terminal)
        assert second.output == b"6n\x07mB|end", data
        _wait_for(lambda: b"|end" in screen.screen()[before:], 3.0, "the end never appeared")
        assert screen.screen()[before:] == b"a6n\x07mB|end", data


def test_an_unfinished_character_at_the_end_is_shown():
    # It is text, not a sequence; its bytes that are C1 values go like any other raw C1.
    assert _filtered(b"caf\xe9", 1) == b"caf\xe9"
    assert _filtered(b"a\xe2\x9b", 1) == b"a\xe2"


# ---- a terminal that stops reading --


class _Pipe:
    """A one-page pipe as the real terminal's output side: it takes nothing once full, and
    is read only when the test does. ``fd`` is the end nl-shell gets."""

    def __init__(self) -> None:
        self._read_end, self.fd = os.pipe()
        self.size = fcntl.fcntl(self.fd, fcntl.F_SETPIPE_SZ, 4096)
        os.set_blocking(self._read_end, False)

    def fill(self) -> None:
        os.set_blocking(self.fd, False)
        assert os.write(self.fd, b"\0" * (self.size + 1)) == self.size
        os.set_blocking(self.fd, True)

    def empty(self) -> None:
        """Take out what :meth:`fill` put in."""
        assert self.read() == b"\0" * self.size

    def read(self) -> bytes:
        """What is in the pipe now, at most one page."""
        try:
            return os.read(self._read_end, self.size)
        except BlockingIOError:
            return b""

    def read_until(self, text: bytes, limit: float = 5.0) -> bytes:
        deadline = time.monotonic() + limit
        data = bytearray()
        while not data.endswith(text):
            assert time.monotonic() < deadline, (len(data), bytes(data[-40:]))
            piece = self.read()
            data += piece
            if not piece:
                time.sleep(0.001)
        return bytes(data)

    def close(self) -> None:
        os.close(self._read_end)
        os.close(self.fd)


@pytest.fixture
def pipe():
    made = _Pipe()
    yield made
    made.close()


@pytest.fixture
def owner(stand_in, pipe):
    """The terminal side of one run, copying to ``pipe``. The test does what the session's
    loop does: it hands over output and calls ``pump``."""
    screen = stand_in()
    master, slave = os.openpty()
    owned = _terminal_module().Terminal(screen.fd, pipe.fd).own(master)
    owned.begin()
    yield owned
    owned.end()
    os.close(master)
    os.close(slave)


def _pump(owned) -> None:
    owned.pump([], select.select([], owned.write_fds(), [], 0)[1], lambda: False)


def _read_again(owned, pipe) -> bytes:
    """The terminal reads until nothing is queued any more."""
    data = bytearray()
    deadline = time.monotonic() + 5.0
    while owned.write_fds():
        assert time.monotonic() < deadline, len(data)
        data += pipe.read()
        _pump(owned)
    return bytes(data) + pipe.read()


def _colour(spelling: str) -> bytes:
    return _spelled(b"\x1b[31m", spelling)


@pytest.mark.parametrize("spelling", _SPELLINGS)
def test_a_sequence_cut_at_the_full_queue_does_not_join_later_output(
        start_session, stand_in, pipe, tmp_path, spelling):
    # The terminal takes nothing until 1 MiB is queued, with room for only the first 3
    # bytes of a colour. Then it reads again and the command prints ``6n``.
    limit = _terminal_module().MIRROR_LIMIT
    session = start_session()
    pipe.fill()
    got: list[bytes] = []

    def read_again() -> None:
        _wait_for(lambda: (tmp_path / "printed").exists(), 8.0,
                  "the command did not print")
        time.sleep(0.3)  # nl-shell reads what is left on the PTY
        pipe.empty()
        data = bytearray()
        deadline = time.monotonic() + 5.0
        while len(data) < limit - 3:
            assert time.monotonic() < deadline, len(data)
            data += pipe.read()
        time.sleep(0.1)
        data += pipe.read()
        (tmp_path / "go").touch()
        got.append(bytes(data) + pipe.read_until(b"|end"))

    reader = _Later(0.0, read_again)
    result = _run(
        session,
        f"head -c {limit - 3} /dev/zero | tr '\\0' y; {_printf(_colour(spelling))}; "
        f"touch printed; until [ -e go ]; do sleep 0.05; done; {_printf(b'6n|end')}",
        _terminal_module().Terminal(stand_in().fd, pipe.fd))
    reader.join()
    assert result.mirror_dropped  # the colour did not fit
    assert got[0].lstrip(b"y") == b"6n|end", got[0].lstrip(b"y")
    assert len(got[0]) == limit - 3 + len(b"6n|end")


@pytest.mark.parametrize("spelling", _SPELLINGS)
@pytest.mark.parametrize("room", range(6))
def test_a_sequence_is_queued_whole_or_not_at_all(owner, pipe, room, spelling):
    colour = _colour(spelling)
    limit = _terminal_module().MIRROR_LIMIT
    pipe.fill()
    owner.mirror(b"y" * (limit - room))
    owner.mirror(colour)
    assert owner.mirror_dropped == (room < len(colour))
    pipe.empty()
    _pump(owner)
    data = _read_again(owner, pipe)
    owner.mirror(b"6n")
    data += _read_again(owner, pipe)
    expected = (colour if room >= len(colour) else b"") + b"6n"
    assert data.lstrip(b"y") == expected
    assert len(data) == limit - room + len(expected)


def test_text_is_cut_between_characters_at_the_full_queue(owner, pipe):
    limit = _terminal_module().MIRROR_LIMIT
    pipe.fill()
    owner.mirror(b"y" * (limit - 2) + b"\xe2\x82\xac" * 2)
    assert owner.mirror_dropped
    pipe.empty()
    _pump(owner)
    assert _read_again(owner, pipe) == b"y" * (limit - 2)


def _write_short(owner, pipe, cut: int, colour: bytes) -> bytes:
    """Make the terminal take a write that ends ``cut`` bytes into ``colour``; what of the
    copy is before it. The write is longer than the pipe, which a pipe splits; one that
    would fit in a page is taken whole or not at all."""
    text = b"y" * (pipe.size - cut)
    pipe.fill()
    owner.mirror(text + colour + b"red")
    pipe.empty()
    _pump(owner)
    return text


@pytest.mark.parametrize("spelling", _SPELLINGS)
@pytest.mark.parametrize("cut", range(1, 5))
@pytest.mark.parametrize("overflow", [False, True], ids=["queued", "overflow"])
def test_the_rest_of_a_partly_written_sequence_comes_next(owner, pipe, cut, spelling,
                                                          overflow):
    colour = _colour(spelling)
    text = _write_short(owner, pipe, cut, colour)
    limit = _terminal_module().MIRROR_LIMIT
    if overflow:  # what no longer fits is lost, never the rest of the sequence
        owner.mirror(b"z" * limit)
    first = pipe.read()
    assert first == text + colour[:cut]  # the write really ended inside the sequence
    owner.mirror(_spelled(b"\x1b[6n", spelling) + b"6n")
    data = first + _read_again(owner, pipe)
    assert owner.mirror_dropped == overflow
    copy = text + colour + b"red"
    if overflow:
        assert data.startswith(copy + b"z")
        assert data[len(copy) :].rstrip(b"6n").strip(b"z") == b""
    else:
        assert data == copy + b"6n"


@pytest.mark.parametrize("spelling", _SPELLINGS)
@pytest.mark.parametrize("cut", range(1, 5))
def test_a_terminal_stalled_inside_a_sequence_keeps_only_its_start(owner, pipe, cut,
                                                                   spelling):
    # Known limit (§6.2): nl-shell can't take back what the terminal has.
    colour = _colour(spelling)
    text = _write_short(owner, pipe, cut, colour)
    owner.mirror(_spelled(b"\x1b[6n", spelling) + b"6n")
    began = time.monotonic()
    owner.settle()
    assert time.monotonic() - began < 1.5
    assert owner.mirror_dropped
    assert pipe.read() == text + colour[:cut]
    assert pipe.read() == b""


@pytest.mark.parametrize("spelling", _SPELLINGS)
def test_a_stall_after_an_overflow_leaves_a_prefix_of_what_was_queued(owner, pipe,
                                                                     spelling):
    # What the full queue dropped is a gap in what the terminal got; the same limit then
    # holds for the rest.
    colour = _colour(spelling)
    limit = _terminal_module().MIRROR_LIMIT
    pipe.fill()
    owner.mirror(b"a" * limit)
    owner.mirror(b"b" + colour + b"6n")
    assert owner.mirror_dropped
    pipe.empty()
    _pump(owner)
    first = _read_again(owner, pipe)
    assert len(first) == limit and not first.strip(b"a")
    text = _write_short(owner, pipe, 3, colour)
    owner.settle()
    assert owner.mirror_dropped
    assert pipe.read() == text + colour[:3]  # and no "b" before it
    assert pipe.read() == b""


def test_a_run_that_ends_on_a_stalled_terminal_leaves_a_prefix(start_session, stand_in,
                                                              pipe, tmp_path):
    # The same limit with a real bash and the session's own loop and teardown.
    session = start_session()
    pipe.fill()
    text = b"y" * (pipe.size - 3)

    def take_one_page() -> None:
        _wait_for(lambda: (tmp_path / "printed").exists(), 5.0,
                  "the command did not print")
        time.sleep(0.3)  # nl-shell reads what is left on the PTY
        pipe.empty()

    reader = _Later(0.0, take_one_page)
    began = time.monotonic()
    result = _run(
        session,
        f"head -c {len(text)} /dev/zero | tr '\\0' y; printf '\\033[31mred\\033[6n6n'; "
        "touch printed; sleep 1",
        _terminal_module().Terminal(stand_in().fd, pipe.fd))
    reader.join()
    assert time.monotonic() - began < 4.0
    assert result.status == 0 and result.mirror_dropped
    assert result.output == text + b"\x1b[31mred\x1b[6n6n"
    assert pipe.read() == text + b"\x1b[3"  # a prefix of the filtered copy
    assert pipe.read() == b""
    assert not session.degraded


def test_nothing_held_is_kept_when_the_terminal_goes_away(stand_in):
    # A held sequence may be the echo of forwarded input, which is kept nowhere.
    screen = stand_in()
    master, slave = os.openpty()
    read_end, write_end = os.pipe()
    owned = _terminal_module().Terminal(screen.fd, write_end).own(master)
    owned.begin()
    try:
        os.close(read_end)
        owned.mirror(b"shown\x1b[31;47;1")
    finally:
        owned.end()
        for fd in (master, slave, write_end):
            os.close(fd)
    assert owned.mirror_dropped
    found: list[str] = []
    _holds(owned, (b"31;47;1", "31;47;1"), set(), "owned", found)
    assert found == [], found
