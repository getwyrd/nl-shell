"""The privilege prompt detector and the fake `sudo` (#13, first slice; ADR-0015).

The prompts are the bytes recorded on the reference VM for #24
(`targets/ubuntu-26.04/sudo-pty-vectors.toml`); none is retyped here. The detector must
give the same result however the PTY hands those bytes over, so every case runs on the
whole stream, on every split in two, one byte at a time and in a few fixed sizes.

The detector module is imported inside each test, so without it each test fails on its
own. The tests of the fake alone do not need it: they hold the fake to the recorded bytes.

Nothing here reaches a real privilege program. The fake is started by the path of its
launcher, or by bash through a PATH on which the suite's guard scripts (tests/conftest.py)
come right after it; `fake_sudo.environment` refuses to work without those guards.
"""

from __future__ import annotations

import dataclasses
import functools
import importlib
import os
import re
import select
import shutil
import subprocess
import sys
import termios
import time
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
TARGET = REPO_ROOT / "targets" / "ubuntu-26.04"
CORPUS = TARGET / "sudo-pty-vectors.toml"
FAKE = REPO_ROOT / "tests" / "fakes" / "sudo"

# The SUDO_PROMPT value the `sudo-env` capture used (docs/research/sudo-rs-ubuntu-26.04.md,
# finding 1), and a value another session could have.
SAMPLE = "[nl-shell sudo 0123456789abcdef] password: "
OTHER = "[nl-shell sudo fedcba9876543210] password: "

# Every `pty-prompt` case of the corpus, with what the detector must find in it when it
# holds SAMPLE and the caller allows a PAM prompt. Listed on purpose, never derived from
# the corpus: test_every_recorded_prompt_is_used compares the two.
RECORDED = {
    "sudo-default": None,
    "sudo-env": "SESSION_SUDO",
    "sudo-option": None,
    "sudo-option-over-env": None,
    "sudo-pwfeedback": None,
    "sudo-cache-cold": None,
    "sudo-cache-after-invalidation": None,
    "su-baseline": "PAM",
    "pkexec-baseline": "PAM",
}

# The captures were made with a password of this length (the corpus says so at its top).
PASSWORD = "Kq7-tz4.Wm2"
ERASE_KEY, KILL_KEY, ENTER = b"\x7f", b"\x15", b"\r"

START_TIMEOUT = 5.0
RUN_TIMEOUT = 20.0
PTY_TIMEOUT = 20.0


def _detector_module():
    return importlib.import_module("nl_shell.sudo_prompt")


def _fake_sudo():
    return importlib.import_module("fake_sudo")


def _corpus() -> dict[str, dict]:
    with CORPUS.open("rb") as stream:
        return {case["id"]: case for case in tomllib.load(stream)["case"]}


def _case(name: str) -> bytes:
    return bytes.fromhex(_corpus()[name]["pty_hex"])


@functools.cache
def _implementation() -> str:
    with (TARGET / "target.toml").open("rb") as stream:
        return tomllib.load(stream)["sudo"]["implementation"]


def _prompt_part(data: bytes) -> bytes:
    """A recorded sudo case up to its first feedback asterisk."""
    assert b"*" in data
    return data[: data.index(b"*")]


def _feedback_part(data: bytes) -> bytes:
    return data[len(_prompt_part(data)) :]


def _match_end() -> int:
    """Where the match ends in the prompt part of `sudo-env`: after the wrapper's closing
    bracket and space that follow the session value. The text after it is PAM's."""
    prompt = _prompt_part(_case("sudo-env"))
    end = prompt.index(SAMPLE.encode()) + len(SAMPLE) + 2
    assert end < len(prompt)
    return end


def _splits(data: bytes):
    """``data`` whole, split in two at every byte boundary, byte by byte, and in pieces of
    2, 3 and 7 bytes."""
    yield [data]
    for cut in range(1, len(data)):
        yield [data[:cut], data[cut:]]
    for size in (1, 2, 3, 7):
        yield [data[i : i + size] for i in range(0, len(data), size)]


@dataclasses.dataclass(frozen=True)
class _Seen:
    released: bytes
    opened: dict[str, int]  # by kind name, kinds that never opened left out
    closed: int
    open: str | None  # the span still open when the stream ended


def _replay(pieces, *, prompt: str = SAMPLE, implementation: str | None = None,
            allow_pam: bool = False) -> _Seen:
    module = _detector_module()
    detector = module.PromptDetector(
        prompt, sudo_implementation=_implementation() if implementation is None else implementation,
        allow_pam=allow_pam)
    released = b"".join([detector.feed(piece) for piece in pieces])
    released += detector.flush()
    return _Seen(released,
                 {kind.name: count for kind, count in detector.opened.items() if count},
                 detector.closed, detector.open.name if detector.open else None)


def _expect(data: bytes, seen: _Seen, **options) -> None:
    """The detector sees ``seen`` in ``data`` however the stream is split."""
    for pieces in _splits(data):
        got = _replay(pieces, **options)
        assert got == seen, [len(piece) for piece in pieces]


def _unchanged(data: bytes) -> _Seen:
    return _Seen(data, {}, 0, None)


def _one_span(kind: str, released: bytes = b"") -> _Seen:
    return _Seen(released, {kind: 1}, 1, None)


# ---- the recorded prompts --


def test_every_recorded_prompt_is_used():
    recorded = {name for name, case in _corpus().items() if case["outcome"] == "pty-prompt"}
    assert recorded == set(RECORDED)
    assert SAMPLE.encode() in _case("sudo-env")


@pytest.mark.parametrize("name", RECORDED)
def test_a_recorded_prompt_is_recognised_only_if_it_is_the_sessions_or_pam(name):
    data, kind = _case(name), RECORDED[name]
    around = b"BEFORE\r\n" + data + b"AFTER\r\n"
    if kind is None:
        _expect(data, _unchanged(data), allow_pam=True)
        _expect(around, _unchanged(around), allow_pam=True)
    else:
        # No byte of the prompt line is released: not the prompt, the asterisks, the erase
        # sequences or the line end.
        _expect(data, _one_span(kind), allow_pam=True)
        _expect(around, _one_span(kind, b"BEFORE\r\nAFTER\r\n"), allow_pam=True)


def test_the_sessions_prompt_does_not_need_the_pam_permission():
    data = _case("sudo-env")
    _expect(data, _one_span("SESSION_SUDO"), allow_pam=False)


@pytest.mark.parametrize("name", ["su-baseline", "pkexec-baseline"])
def test_a_pam_prompt_the_caller_did_not_allow_is_output(name):
    data = _case(name)
    _expect(data, _unchanged(data), allow_pam=False)
    around = b"BEFORE\r\n" + data + b"AFTER\r\n"
    _expect(around, _unchanged(around), allow_pam=False)


def test_the_sessions_prompt_with_a_correction_is_one_span():
    # Recorded bytes only: the prompt of sudo-env, then the feedback of sudo-pwfeedback
    # (four asterisks, four erases, then the feedback for the password).
    feedback = _feedback_part(_case("sudo-pwfeedback"))
    assert feedback != _feedback_part(_case("sudo-env"))
    data = _prompt_part(_case("sudo-env")) + feedback
    _expect(data, _one_span("SESSION_SUDO"))
    _expect(b"one\r\n" + data + b"two\r\n", _one_span("SESSION_SUDO", b"one\r\ntwo\r\n"))


# ---- what is not the session's prompt --


def _bare_value() -> bytes:
    return SAMPLE.encode() + _feedback_part(_case("sudo-env"))


def _another_sessions_value() -> bytes:
    return _case("sudo-env").replace(SAMPLE.encode(), OTHER.encode())


def _password_inside_a_line() -> bytes:
    return b"x" + _case("su-baseline")


def _password_after_a_carriage_return() -> bytes:
    # A line starts after a line feed only. What a terminal shows is not what counts.
    return b"x\r" + _case("su-baseline")


def _legacy_prompt() -> bytes:
    return b"[sudo] password for user: " + _feedback_part(_case("sudo-default"))


def _wrapper_without_its_end() -> bytes:
    prompt = _prompt_part(_case("sudo-env"))
    return prompt[: _match_end() - 1] + _feedback_part(_case("sudo-env"))


NOT_A_PROMPT = {
    "bare-value": _bare_value,
    "another-sessions-value": _another_sessions_value,
    "password-inside-a-line": _password_inside_a_line,
    "password-after-a-carriage-return": _password_after_a_carriage_return,
    "legacy-prompt": _legacy_prompt,
    "wrapper-without-its-end": _wrapper_without_its_end,
}


@pytest.mark.parametrize("name", NOT_A_PROMPT)
def test_prompt_like_text_is_released_unchanged(name):
    data = NOT_A_PROMPT[name]()
    _expect(data, _unchanged(data), allow_pam=True)
    around = b"BEFORE\r\n" + data + b"AFTER\r\n"
    _expect(around, _unchanged(around), allow_pam=True)


def test_the_wrapper_around_this_sessions_value_is_not_another_sessions_prompt():
    data = _case("sudo-env")
    _expect(data, _unchanged(data), prompt=OTHER)
    _expect(_another_sessions_value(), _one_span("SESSION_SUDO"), prompt=OTHER)


@pytest.mark.parametrize("implementation", ["sudo", "doas", "", "SUDO-RS", "sudo-rs "])
def test_another_sudo_implementation_has_no_known_prompt(implementation):
    data = _case("sudo-env")
    _expect(data, _unchanged(data), implementation=implementation)
    # The PAM prompt does not depend on the sudo implementation.
    _expect(_case("su-baseline"), _one_span("PAM"), implementation=implementation,
            allow_pam=True)


def test_every_byte_of_the_wrapped_value_must_match_and_no_byte_after_it():
    data = _case("sudo-env")
    end = _match_end()
    prompt_length = len(_prompt_part(data))
    for index in range(prompt_length):
        changed = bytearray(data)
        changed[index] ^= 0x01
        changed = bytes(changed)
        assert b"\n" not in changed[:prompt_length]
        expected = _unchanged(changed) if index < end else _one_span("SESSION_SUDO")
        for pieces in ([changed], [changed[i : i + 1] for i in range(len(changed))]):
            assert _replay(pieces) == expected, index


# ---- position, line ends and bounds --


def test_text_before_the_sessions_prompt_on_its_line_is_released():
    data = b"\x1b[?2004l\rtext " + _case("sudo-env") + b"next\r\n"
    _expect(data, _one_span("SESSION_SUDO", b"\x1b[?2004l\rtext next\r\n"), allow_pam=True)


def test_a_false_start_does_not_hide_the_prompt():
    data = _case("sudo-env")
    for size in range(1, _match_end()):
        start = data[:size]
        _expect(start + data, _one_span("SESSION_SUDO", start))


def test_a_bare_line_feed_ends_the_span_and_a_carriage_return_does_not():
    without_end = _case("sudo-env")[:-2]
    assert _case("sudo-env")[-2:] == b"\r\n"
    _expect(without_end + b"\nAFTER\n", _one_span("SESSION_SUDO", b"AFTER\n"))
    hidden = without_end + b"\rSTILL ON THE PROMPT LINE"
    _expect(hidden, _Seen(b"", {"SESSION_SUDO": 1}, 0, "SESSION_SUDO"))
    _expect(hidden + b"\nAFTER\n", _one_span("SESSION_SUDO", b"AFTER\n"))


def test_each_prompt_in_a_stream_is_its_own_span():
    sudo, su = _case("sudo-env"), _case("su-baseline")
    _expect(sudo + sudo, _Seen(b"", {"SESSION_SUDO": 2}, 2, None))
    _expect(b"a\r\n" + sudo + b"b\r\n" + sudo + b"c\r\n",
            _Seen(b"a\r\nb\r\nc\r\n", {"SESSION_SUDO": 2}, 2, None))
    # The line after a span starts a line: a PAM prompt there counts.
    _expect(sudo + su, _Seen(b"", {"SESSION_SUDO": 1, "PAM": 1}, 2, None), allow_pam=True)
    _expect(su + b"failed\r\n" + su,
            _Seen(b"failed\r\n", {"PAM": 2}, 2, None), allow_pam=True)
    # Inside a span nothing else is looked for: it ends at its line end.
    prompt = _prompt_part(sudo)
    _expect(prompt + prompt + _feedback_part(sudo), _one_span("SESSION_SUDO"))


@pytest.mark.parametrize("name", ["sudo-env", "su-baseline"])
def test_a_stream_that_ends_inside_a_span_releases_nothing_of_it(name):
    data, kind = _case(name), RECORDED[name]
    first = _match_end() if name == "sudo-env" else len(data) - 2
    # Every end between the matched prompt and the line feed: inside the feedback, inside
    # an erase sequence, and between the carriage return and the line feed.
    for length in range(first, len(data)):
        cut = b"BEFORE\r\n" + data[:length]
        seen = _Seen(b"BEFORE\r\n", {kind: 1}, 0, kind)
        for pieces in ([cut], [cut[i : i + 1] for i in range(len(cut))], [cut[:9], cut[9:]]):
            assert _replay(pieces, allow_pam=True) == seen, length


def test_an_unfinished_prompt_at_the_end_of_the_stream_is_output():
    data = _case("sudo-env")
    for length in range(1, _match_end()):
        _expect(data[:length], _unchanged(data[:length]))
    su = _case("su-baseline")[:-2]
    for length in range(1, len(su)):
        _expect(su[:length], _unchanged(su[:length]), allow_pam=True)


def _detector(**options):
    module = _detector_module()
    return module.PromptDetector(SAMPLE, sudo_implementation=_implementation(), **options)


def test_a_line_that_is_not_a_prompt_is_released_before_its_end():
    detector = _detector(allow_pam=True)
    assert detector.feed(b"hello wor") == b"hello wor"
    assert detector.feed(b"ld\r\n") == b"ld\r\n"
    # The stock prompt stops being a possible session prompt at its first own byte.
    stock = _prompt_part(_case("sudo-default"))
    assert detector.feed(stock) == stock
    assert detector.feed(b"\r\nPassing by") == b"\r\nPassing by"
    assert detector.opened == {kind: 0 for kind in _detector_module().PromptKind}


def test_only_a_possible_prompt_start_is_held_back():
    prompt = _prompt_part(_case("sudo-env"))
    end = _match_end()
    detector = _detector()
    assert detector.feed(b"out " + prompt[: end - 1]) == b"out "
    assert detector.open is None and detector.opened == {
        kind: 0 for kind in _detector_module().PromptKind}
    assert detector.feed(b"!") == prompt[: end - 1] + b"!"

    # Text made of prompt starts: what is held stays shorter than the prompt looked for.
    data = prompt[: end - 1] * 50
    detector = _detector()
    released = 0
    for index in range(len(data)):
        released += len(detector.feed(data[index : index + 1]))
        assert index + 1 - released < end
    assert released + len(detector.flush()) == len(data)
    _expect(data, _unchanged(data))

    pam = _case("su-baseline")[:-2]
    detector = _detector(allow_pam=True)
    assert detector.feed(pam[:-1]) == b""
    assert detector.feed(b"s") == pam[:-1] + b"s"


def _values_kept(root, seen: set[int] | None = None) -> list[bytes]:
    """Every bytes or text value reachable from ``root``'s attributes."""
    seen = set() if seen is None else seen
    if id(root) in seen or isinstance(root, type):
        return []
    seen.add(id(root))
    if isinstance(root, (bytes, bytearray, memoryview)):
        return [bytes(root)]
    if isinstance(root, str):
        return [root.encode()]
    found: list[bytes] = []
    if isinstance(root, dict):
        children = [*root.keys(), *root.values()]
    elif isinstance(root, (list, tuple, set, frozenset)):
        children = list(root)
    else:
        children = list(getattr(root, "__dict__", {}).values())
        children += [getattr(root, slot) for slot in getattr(type(root), "__slots__", ())
                     if hasattr(root, slot)]
    for child in children:
        found += _values_kept(child, seen)
    return found


def test_no_byte_of_a_span_is_kept_in_the_detector():
    data = _prompt_part(_case("sudo-env")) + _feedback_part(_case("sudo-pwfeedback"))
    inside = len(_prompt_part(data)) + 6  # four asterisks and most of an erase sequence
    assert data[inside - 2 : inside] == b"\x08 "
    for size in (1, 4, inside):
        detector = _detector()
        assert _values_kept(detector), "the walk found nothing to check"
        for start in range(0, inside, size):
            assert detector.feed(data[start : min(start + size, inside)]) == b""
        assert detector.open is not None
        for value in _values_kept(detector):
            assert b"*" not in value and b"\x08" not in value, value
        assert detector.feed(data[inside:]) == b""
        assert detector.open is None and detector.closed == 1
        for value in _values_kept(detector):
            assert b"*" not in value and b"\x08" not in value, value


# ---- the session prompt value --


def test_a_made_session_value_has_the_adr_form_and_is_new_each_time():
    module = _detector_module()
    values = [module.make_session_prompt() for _ in range(50)]
    for value in values:
        assert re.fullmatch(r"\[nl-shell sudo [0-9a-f]{16}\] password: ", value), value
    assert len(set(values)) == len(values)
    wrapped = _case("sudo-env").replace(SAMPLE.encode(), values[0].encode())
    assert _replay([wrapped], prompt=values[0]) == _one_span("SESSION_SUDO")


@pytest.mark.parametrize("value", [
    "",
    "Password: ",
    "[sudo: authenticate] Password: ",
    "[nl-shell sudo 0123456789abcde] password: ",
    "[nl-shell sudo 0123456789abcdef0] password: ",
    "[nl-shell sudo 0123456789ABCDEF] password: ",
    "[nl-shell sudo 0123456789abcdeg] password: ",
    "[nl-shell sudo 0123456789abcdef] password:",
    "[nl-shell sudo 0123456789abcdef] password: \n",
    " [nl-shell sudo 0123456789abcdef] password: ",
    SAMPLE.encode(),
    None,
])
def test_the_detector_refuses_a_value_of_another_form(value):
    module = _detector_module()
    with pytest.raises(ValueError):
        module.PromptDetector(value, sudo_implementation=_implementation())
    module.PromptDetector(SAMPLE, sudo_implementation=_implementation())  # the form is accepted


# ---- the fake sudo on a bare PTY --


@dataclasses.dataclass(frozen=True)
class _Ran:
    status: int | None
    output: bytes  # every byte that reached the PTY master
    asking: list | None  # the terminal settings while the fake waited for the password
    after: list  # and after it ended


def _on_a_pty(argv, env, cwd, *, wait_for: bytes = b"", keys: bytes = b"") -> _Ran:
    """Run ``argv`` with a new PTY as its controlling terminal. Echo is on, as on a
    terminal a shell left. ``keys`` are typed once ``wait_for`` has been written."""
    import ptyprocess

    process = ptyprocess.PtyProcess.spawn([str(arg) for arg in argv], env=env, cwd=str(cwd))
    output = bytearray()
    deadline = time.monotonic() + PTY_TIMEOUT

    def read_until(done) -> bool:
        """False: the PTY reached its end before ``done()`` held."""
        while not done():
            assert time.monotonic() < deadline, f"timed out after {bytes(output)!r}"
            ready, _, _ = select.select([process.fd], [], [], 0.05)
            if not ready:
                continue
            try:
                data = os.read(process.fd, 4096)
            except OSError:  # EIO: the last program on the PTY closed it
                return False
            if not data:
                return False
            output.extend(data)
        return True

    try:
        asking = None
        if wait_for:
            assert read_until(lambda: wait_for in output), f"never asked: {bytes(output)!r}"
            asking = termios.tcgetattr(process.fd)
            os.write(process.fd, keys)
        read_until(lambda: False)
        process.wait()
        return _Ran(process.exitstatus, bytes(output), asking, termios.tcgetattr(process.fd))
    finally:
        process.close(force=True)


def _echo_and_line_mode(settings: list) -> tuple[bool, bool, bool]:
    return (bool(settings[3] & termios.ECHO), bool(settings[3] & termios.ICANON),
            bool(settings[1] & termios.OPOST))


@pytest.fixture
def fake(tmp_path):
    """``fake(argv, keys=..., prompt=..., password=..., warm=...)`` runs the fake sudo on
    a PTY by the path of its launcher. ``keys`` are typed once the prompt is complete."""
    bin_dir = tmp_path / "fake-bin"

    def run(argv, *, keys: bytes = b"", prompt: str | None = None,
            password: str | None = PASSWORD, warm: bool = False) -> _Ran:
        env = _fake_sudo().environment(bin_dir, password=password, prompt=prompt, warm=warm)
        wait_for = b""
        if keys:
            wait_for = _prompt_part(_case("sudo-env" if prompt else "sudo-default"))
            if prompt:
                wait_for = wait_for.replace(SAMPLE.encode(), prompt.encode())
        return _on_a_pty([bin_dir / "sudo", *argv], env, tmp_path, wait_for=wait_for, keys=keys)

    return run


RECORDED_KEYS = {
    "sudo-default": (None, PASSWORD.encode() + ENTER),
    "sudo-env": (SAMPLE, PASSWORD.encode() + ENTER),
    # Four wrong characters erased with Backspace twice, then Ctrl-U, then the password.
    "sudo-pwfeedback": (None, b"wxyz" + ERASE_KEY * 2 + KILL_KEY + PASSWORD.encode() + ENTER),
}


@pytest.mark.parametrize("name", RECORDED_KEYS)
def test_the_fake_writes_the_recorded_bytes(fake, name):
    assert len(PASSWORD) == 11  # the length the captures were made with
    prompt, keys = RECORDED_KEYS[name]
    ran = fake(["true"], keys=keys, prompt=prompt)
    assert ran.output == _case(name)
    assert ran.status == 0
    # Echo was on when it started: had it read with echo on, the keys would be in the
    # output. It was off while it asked, and the settings are back afterwards.
    assert _echo_and_line_mode(ran.asking)[:2] == (False, False)
    assert _echo_and_line_mode(ran.after) == (True, True, True)


def test_the_fake_writes_the_sessions_value_in_the_recorded_wrapper(fake):
    ran = fake(["true"], keys=PASSWORD.encode() + ENTER, prompt=OTHER)
    assert ran.output == _case("sudo-env").replace(SAMPLE.encode(), OTHER.encode())
    assert ran.status == 0


def test_the_fake_feedback_follows_the_password_length(fake):
    # One asterisk and one erase sequence per character, as the corpus says for 11.
    password = "abc"
    recorded = _feedback_part(_case("sudo-default"))
    erase = recorded[11:-2][:3]
    assert recorded == b"*" * 11 + erase * 11 + b"\r\n"
    ran = fake(["true"], keys=password.encode() + ENTER, password=password)
    assert ran.output == _prompt_part(_case("sudo-default")) + b"***" + erase * 3 + b"\r\n"
    assert ran.status == 0


def test_the_fake_runs_the_command_after_the_password_and_passes_its_status_on(fake):
    ran = fake(["sh", "-c", "printf ran; exit 7"], keys=PASSWORD.encode() + ENTER)
    assert ran.output == _case("sudo-default") + b"ran"
    assert ran.status == 7


def test_the_fake_asks_nothing_with_a_warm_cache(fake):
    assert _corpus()["sudo-cache-warm"]["outcome"] == "no-pty-prompt"
    ran = fake(["true"], warm=True, password=None)
    assert ran.output == b"" and ran.status == 0
    ran = fake(["printf", "ran"], warm=True, password=None)
    assert ran.output == b"ran" and ran.status == 0


def test_a_wrong_password_does_not_run_the_command(fake, tmp_path):
    marker = tmp_path / "ran"
    ran = fake(["touch", marker], keys=b"not-the-password" + ENTER)
    assert ran.status not in (0, None)
    assert not marker.exists()
    # sudo-rs's own text for this was not recorded: the message names the fake.
    assert b"fake sudo" in ran.output and b"wrong password" in ran.output
    assert _echo_and_line_mode(ran.after) == (True, True, True)

    assert fake(["touch", marker], keys=PASSWORD.encode() + ENTER).status == 0
    assert marker.exists()


def test_ctrl_c_at_the_prompt_puts_the_terminal_settings_back(fake, tmp_path):
    marker = tmp_path / "ran"
    ran = fake(["touch", marker], keys=b"ab\x03")
    assert _echo_and_line_mode(ran.asking)[:2] == (False, False)
    assert _echo_and_line_mode(ran.after) == (True, True, True)
    assert ran.status not in (0, None)
    assert not marker.exists()


@pytest.mark.parametrize("argv", [[], ["-k"], ["-S", "true"], ["-p", "x: ", "true"],
                                  ["--", "true"], ["su"], ["sudo", "true"],
                                  ["bin/pkexec", "true"], ["bin/doas", "true"]],
                         ids=lambda argv: " ".join(argv) or "no-command")
def test_the_fake_refuses_options_and_privilege_programs_before_it_asks(fake, argv):
    # Were one of these to get through, it would reach a guard script or a missing file,
    # never a real program: PATH has the guards and the paths are relative.
    ran = fake(argv, warm=True, password=None)
    assert ran.status not in (0, None)
    assert b"fake sudo" in ran.output
    ran = fake(argv)
    assert ran.status not in (0, None)
    assert _prompt_part(_case("sudo-default")) not in ran.output


def test_the_fake_needs_a_controlling_terminal(tmp_path):
    env = _fake_sudo().environment(tmp_path / "fake-bin", password=PASSWORD)
    marker = tmp_path / "ran"
    done = subprocess.run([tmp_path / "fake-bin" / "sudo", "touch", marker], env=env,
                          stdin=subprocess.DEVNULL, capture_output=True,
                          start_new_session=True, timeout=PTY_TIMEOUT)
    assert done.returncode != 0 and b"fake sudo" in done.stderr
    assert done.stdout == b"" and not marker.exists()


def test_the_fake_holds_no_prompt_or_feedback_text_of_its_own():
    source = FAKE.read_bytes() + (REPO_ROOT / "tests" / "fake_sudo.py").read_bytes()
    stock = _prompt_part(_case("sudo-default"))
    wrapped = _prompt_part(_case("sudo-env"))
    prefix, suffix = wrapped.split(SAMPLE.encode())
    for text in (stock, prefix.strip(), suffix.strip(), b"authenticate", b"Password"):
        assert len(text) > 4 and text not in source, text
    # No asterisk or backspace as a byte or as an escape in a literal.
    for spelling in (b'"*"', b"'*'", b"\\b", b"\\x08", b"\x08", b"\\r\\n"):
        assert spelling not in source, spelling


def _corpus_text(cases: list[dict]) -> str:
    lines = ["schema_version = 1", ""]
    for case in cases:
        lines.append("[[case]]")
        lines += [f'{key} = "{value}"' for key, value in case.items()]
        lines.append("")
    return "\n".join(lines)


def _drop(name):
    return lambda cases: cases.pop(name)


def _use_another_capture(name, other):
    return lambda cases: cases[name].update(pty_hex=cases[other]["pty_hex"])


def _cut_the_feedback(cases):
    recorded = bytes.fromhex(cases["sudo-env"]["pty_hex"])
    cases["sudo-env"]["pty_hex"] = (_prompt_part(recorded) + recorded[-2:]).hex()


DAMAGE = {
    "nothing": None,
    "no-sudo-env": _drop("sudo-env"),
    "no-sudo-default": _drop("sudo-default"),
    "sudo-env-without-its-value": _use_another_capture("sudo-env", "sudo-option"),
    "sudo-env-without-feedback": _cut_the_feedback,
    "sudo-default-without-feedback": _use_another_capture("sudo-default", "su-baseline"),
}


@pytest.mark.parametrize("name", DAMAGE)
def test_the_fake_stops_when_the_corpus_lacks_what_it_needs(tmp_path, name):
    # A copy of the fake beside a corpus of its own, in the layout it looks the corpus up
    # by. It is run without a terminal, so it can only fail: at the corpus, or when it asks.
    damage = DAMAGE[name]
    cases = _corpus()
    if damage is not None:
        damage(cases)
    copy = tmp_path / "tree" / "tests" / "fakes" / "sudo"
    corpus = tmp_path / "tree" / CORPUS.relative_to(REPO_ROOT)
    copy.parent.mkdir(parents=True)
    corpus.parent.mkdir(parents=True)
    shutil.copy(FAKE, copy)
    corpus.write_text(_corpus_text(list(cases.values())), encoding="utf-8")

    env = _fake_sudo().environment(tmp_path / "fake-bin", password=PASSWORD)
    marker = tmp_path / "ran"
    done = subprocess.run([sys.executable, "-I", copy, "touch", marker], env=env,
                          stdin=subprocess.DEVNULL, capture_output=True,
                          start_new_session=True, timeout=PTY_TIMEOUT)
    assert done.returncode != 0 and not marker.exists()
    assert b"fake sudo" in done.stderr
    # With the whole corpus it gets as far as the terminal; without a piece it stops at
    # the corpus and names the case.
    assert (b"no controlling terminal" in done.stderr) == (damage is None), done.stderr
    if damage is not None:
        assert b"sudo-env" in done.stderr or b"sudo-default" in done.stderr, done.stderr


# ---- the helper that puts the fake on PATH --


def test_the_helper_puts_only_sudo_in_front_of_the_guards(tmp_path):
    import conftest

    before = os.environ["PATH"]
    env = _fake_sudo().environment(tmp_path / "fake-bin", password=PASSWORD)
    assert shutil.which("sudo", path=env["PATH"]) == str(tmp_path / "fake-bin" / "sudo")
    assert os.listdir(tmp_path / "fake-bin") == ["sudo"]
    for name in ("su", "pkexec", "doas"):
        found = shutil.which(name, path=env["PATH"])
        assert found is not None and Path(found).read_text() == conftest.GUARD_SCRIPT, name
    # The password is not in the environment, and the test's own PATH is as it was.
    assert not any(PASSWORD in value for value in env.values())
    assert os.environ["PATH"] == before
    assert Path(shutil.which("sudo")).read_text() == conftest.GUARD_SCRIPT


def _no_guards(tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))


def _one_name_is_not_a_guard(tmp_path, monkeypatch):
    other = tmp_path / "other"
    other.mkdir()
    (other / "su").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (other / "su").chmod(0o755)
    monkeypatch.setenv("PATH", f"{other}{os.pathsep}{os.environ['PATH']}")


@pytest.mark.parametrize("change", [_no_guards, _one_name_is_not_a_guard])
def test_the_helper_refuses_where_the_guards_are_not_in_force(tmp_path, monkeypatch, change):
    helper = _fake_sudo()
    assert helper.guards_in_force()
    change(tmp_path, monkeypatch)
    assert not helper.guards_in_force()
    with pytest.raises(RuntimeError, match="refused to put the fake sudo on PATH"):
        helper.environment(tmp_path / "fake-bin", password=PASSWORD)
    assert not (tmp_path / "fake-bin").exists()


# ---- the fake under a real bash session --


def test_what_the_fake_writes_under_a_session_is_recognised(tmp_path, monkeypatch):
    module = _detector_module()
    peer = importlib.import_module("test_session_terminal")
    session_mod = importlib.import_module("nl_shell.session")
    terminal_mod = importlib.import_module("nl_shell.session_terminal")
    monkeypatch.delenv("VTE_VERSION", raising=False)

    password = "pw-" + os.urandom(8).hex()
    env = _fake_sudo().environment(tmp_path / "fake-bin", password=password, prompt=OTHER)
    assert shutil.which("sudo", path=env["PATH"]) == str(tmp_path / "fake-bin" / "sudo")

    def type_the_password() -> None:
        stand_in.wait_for_screen(asked, limit=RUN_TIMEOUT / 2)
        stand_in.type(password.encode() + ENTER)

    session = session_mod.Session.start(timeout=START_TIMEOUT, cwd=str(tmp_path), env=env)
    # The session's rcfile exports a value of its own in place of the environment's
    # (second slice of #13); that is the one the fake writes.
    value = session.sudo_prompt
    assert value != OTHER
    asked = _prompt_part(_case("sudo-env")).replace(SAMPLE.encode(), value.encode())
    # The stand-in for the user's terminal of tests/test_session_terminal.py, made after
    # bash was started: it reads in a thread.
    stand_in = peer._StandIn()
    try:
        typed = peer._Later(0.0, type_the_password)
        # The words the command prints are not in its own text, so seeing them on the
        # screen means they were printed. AFTER is printed only if the password was taken.
        result = session.run("printf 'BE%s\\n' FORE; sudo printf 'AF%s\\n' TER",
                             timeout=RUN_TIMEOUT, terminal=terminal_mod.Terminal(stand_in.fd))
        typed.join(RUN_TIMEOUT)
        assert result.ran and result.status == 0, result
        assert result.input_forwarded
        assert not session.degraded
        shown = stand_in.wait_for_screen(b"AFTER\r\n")
    finally:
        session.close()
        stand_in.close()

    assert password.encode() not in result.output
    assert password.encode() not in shown
    assert asked in shown

    detector = module.PromptDetector(value, sudo_implementation=_implementation())
    released = detector.feed(shown) + detector.flush()
    assert detector.opened == {module.PromptKind.SESSION_SUDO: 1, module.PromptKind.PAM: 0}
    assert detector.closed == 1 and detector.open is None
    assert b"BEFORE\r\n" in released and b"AFTER\r\n" in released
    assert value.encode() not in released and b"*" not in released
    assert b"\x08" not in released
    # What it took out is the prompt line and nothing else.
    start = shown.index(asked)
    end = shown.index(b"\n", start) + 1
    assert released == shown[:start] + shown[end:]
