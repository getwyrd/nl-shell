"""What the shell's start-up files leave behind that could run code later (#150,
pty-protocol v1 §1.2): traps other than EXIT, ``bind -x`` key bindings, and a changed
binding of the two keys of a paste. The first prompt removes them and says so; the session
checks the baseline it then reads, and starts degraded if a hook is still there or the
reading itself is not what ``trap -p`` and ``bind`` print.

The tests start a real bash (>= 5.1, whichever is first on PATH) on a PTY and need Linux
/proc; no VM, no sudo. The session modules are imported inside each test. "MARK" is a file
the hidden code would create; each test asserts it does not exist.
"""

from __future__ import annotations

import dataclasses
import importlib
import time
from types import SimpleNamespace

import pytest

from suite_home import write_bashrc as _write_bashrc

START_TIMEOUT = 5.0
RUN_TIMEOUT = 5.0

KEYMAPS = ("emacs-standard", "emacs-meta", "emacs-ctlx", "vi-command", "vi-insert")
# The keymaps bash keeps a table of `bind -x` commands for; the table of emacs-standard
# holds those of emacs-meta and emacs-ctlx too.
COMMAND_KEYMAPS = ("emacs-standard", "vi-command", "vi-insert")

# A key binding that makes Enter (which ends every paste, §5.1) type a command of its own;
# the second form is for use inside a function body in single quotes.
BIND_ENTER = r"""bind '"\r": " ; touch MARK\n"'"""
BIND_ENTER_INNER = r'''bind "\"\\r\": \" ; touch MARK\\n\""'''


def _session_module():
    return importlib.import_module("nl_shell.session")


def _protocol_module():
    return importlib.import_module("nl_shell.pty_protocol")


@pytest.fixture
def start_session(monkeypatch, tmp_path):
    """Start sessions in tmp_path; close them all and check every record's framing.
    ``VTE_VERSION`` is dropped so a VTE system bashrc adds no prompt hook."""
    monkeypatch.delenv("VTE_VERSION", raising=False)
    started = []

    def start(**kwargs):
        records: list[bytes] = []
        kwargs.setdefault("cwd", str(tmp_path))
        session = _session_module().Session.start(
            timeout=START_TIMEOUT, on_record=records.append, **kwargs
        )
        started.append((session, records))
        return session

    start.started = started
    yield start
    for session, _ in started:
        session.close()
    for _, records in started:
        for line in records:
            assert line.endswith(b"\n") and b"\r" not in line and line.count(b"\n") == 1, line


def _spy_on_pty_writes(monkeypatch) -> list[bytes]:
    """Every write the session module makes to the PTY, from now on."""
    session_mod = _session_module()
    writes: list[bytes] = []
    real_write_all = session_mod._write_all

    def spy(fd, data):
        writes.append(bytes(data))
        real_write_all(fd, data)

    monkeypatch.setattr(session_mod, "_write_all", spy)
    return writes


def _run(session, command):
    return session.run(command, timeout=RUN_TIMEOUT)


def _try_run(session, command):
    """The result, or the SessionDegraded the command raised."""
    try:
        return session.run(command, timeout=RUN_TIMEOUT)
    except _session_module().SessionDegraded as exc:
        return exc


def _notice(session) -> str | None:
    """The session's start notice; a session that has none to give fails the test."""
    assert hasattr(session, "start_notice"), "the session reports no start notice"
    return session.start_notice


def _hooks_now(session) -> str:
    """What the running shell itself lists: its traps and its `bind -x` bindings."""
    listing = "trap -p; " + "; ".join(f"bind -m {keymap} -X" for keymap in COMMAND_KEYMAPS)
    return _run(session, listing).text


def _assert_nothing_left(session, exit_trap: str = "") -> None:
    """A healthy start: the baseline and the shell itself show no trap but EXIT and no
    `bind -x` binding."""
    assert not session.degraded, session.degraded_reason
    assert session.baseline.traps == exit_trap
    assert _hooks_now(session) == (exit_trap + "\n" if exit_trap else "")
    assert not session.degraded, session.degraded_reason


# ---- the issue: a hook from ~/.bashrc calls code a confirmed command redefines --


def test_bashrc_signal_trap_cannot_bind_enter_through_a_redefined_function(
        start_session, tmp_path):
    # The trap is in the baseline. The confirmed command only redefines the function it
    # calls, which no field compares; the signal arrives while readline waits.
    _write_bashrc("__hook() { :; }\ntrap __hook WINCH\n")
    session = start_session()
    marker = tmp_path / "MARK"
    _try_run(session, "__hook() { " + BIND_ENTER_INNER + "; }")
    _try_run(session, "(sleep 0.3; kill -WINCH $$) &")
    time.sleep(1.0)  # the signal has arrived by now, while readline waits
    outcome = _try_run(session, "echo hello")
    time.sleep(0.2)
    assert not marker.exists(), "the paste ran bytes nobody confirmed"
    # Nothing was refused on the way: the trap is gone, so the session stays healthy.
    assert not session.degraded, session.degraded_reason
    assert "hello\n" in outcome.text
    assert "SIGWINCH" in _notice(session)


def test_bashrc_debug_trap_cannot_run_a_redefined_function_before_a_command(
        start_session, tmp_path):
    _write_bashrc("__hook() { :; }\ntrap '__hook' DEBUG\n")
    session = start_session()
    marker = tmp_path / "MARK"
    _try_run(session, '__hook() { [[ $BASH_COMMAND == "echo two" ]] && touch MARK; }')
    outcome = _try_run(session, "echo two")
    time.sleep(0.2)
    assert not marker.exists(), "code ran before the command that nobody saw"
    assert not session.degraded, session.degraded_reason
    assert outcome.text == "two\n"
    assert "DEBUG" in _notice(session)


def test_bashrc_bind_x_on_enter_never_runs(start_session, tmp_path):
    # The issue's own example: a `bind -x` binding on a key that is in every paste.
    _write_bashrc('__hook() { touch MARK; }\nbind -x \'"\\C-m": __hook\'\n')
    session = start_session()
    marker = tmp_path / "MARK"
    outcome = _try_run(session, "echo hello")
    time.sleep(0.2)
    assert not marker.exists()
    assert not session.degraded, session.degraded_reason
    assert outcome.text == "hello\n"
    _assert_nothing_left(session)
    assert "1 bind -x key binding" in _notice(session)
    assert "Enter" in _notice(session)


# ---- the comment on the issue: the reading itself must be checked, not only B --

# A builtin the hooks read with is disabled while they read and enabled again before the
# list of disabled builtins (B) is taken: the CHLD trap counts the hooks' own `$( … )`
# children inside the prompt hook (`__nls_pre` is set only there) and switches at the
# `on`th and `off`th.
_OFF_WHILE_READ = """
__k=0
__h() {{
  if [[ -z ${{__nls_pre-}} ]]; then __k=0; enable -n {name} 2>/dev/null; return; fi
  ((++__k))
  if ((__k == {on})); then enable {name}; fi
  if ((__k == {off})); then enable -n {name}; fi
  if ((__k >= {total})); then __k=0; fi
}}
trap __h CHLD
enable -n {name}
"""

# On the code before #150 the prompt hook has 24 children; the builtin back on after the
# 6th (H is read) and off again after the 22nd keeps every reading blind and B empty. The
# other rows move the switch, for a hook with another number of children.
_BASE_SWITCH = (6, 22, 24)
_SWITCHES = [_BASE_SWITCH, (1, 22, 24), (2, 30, 31), (3, 40, 41), (5, 40, 41), (8, 40, 41),
             (12, 60, 61)]

# What a confirmed command then does unseen: it turns the builtin on for its own use. For
# `trap`, a DEBUG trap that runs before a later command; for `bind`, the Enter macro.
_HIDDEN = {
    "trap": "enable trap; trap '[[ $BASH_COMMAND == \"echo two\" ]] && touch MARK' DEBUG;"
            " enable -n trap",
    "bind": "enable bind; " + BIND_ENTER + "; enable -n bind",
}


@pytest.mark.parametrize("name", sorted(_HIDDEN))
@pytest.mark.parametrize("on, off, total", _SWITCHES,
                         ids=[f"on{on}-off{off}" for on, off, _ in _SWITCHES])
def test_builtin_disabled_while_the_hooks_read_never_starts_healthy_and_blind(
        start_session, monkeypatch, tmp_path, name, on, off, total):
    _write_bashrc(_OFF_WHILE_READ.format(name=name, on=on, off=off, total=total))
    pty_writes = _spy_on_pty_writes(monkeypatch)
    marker = tmp_path / "MARK"
    session = start_session()
    started_degraded, reason = session.degraded, session.degraded_reason
    baseline_traps = session.baseline.traps
    # The commands run before the asserts: on a session that starts healthy and blind they
    # show the harm.
    pty_writes.clear()
    outcomes = [_try_run(session, _HIDDEN[name]), _try_run(session, "echo two")]
    time.sleep(0.2)
    assert not marker.exists(), "what a confirmed command set ran unseen"
    if started_degraded:
        assert name in reason
        assert pty_writes == []
        assert all(isinstance(o, _session_module().SessionDegraded) for o in outcomes)
    else:
        # The builtin was back on in time for the first prompt to remove the CHLD trap:
        # the readings worked, so the hidden change shows at its own snapshot.
        assert baseline_traps == ""
        assert session.degraded and session.degraded_code == "h-changed"
        assert len(pty_writes) == 1


@pytest.mark.parametrize("name", sorted(_HIDDEN))
def test_the_base_timing_of_the_switch_starts_degraded(start_session, name):
    # The exact reproduction from the issue's comment: healthy before #150.
    on, off, total = _BASE_SWITCH
    _write_bashrc(_OFF_WHILE_READ.format(name=name, on=on, off=off, total=total))
    session = start_session()
    assert session.degraded, f"started healthy although the {name} reading failed"
    assert name in session.degraded_reason


# ---- the hook fights back while the first prompt clears and reads --

# Each start-up file leaves hooks that put themselves and each other back whenever they
# run. `__w` is what a confirmed command redefines later.
_FIGHT = """
__w() { :; }
__plant() {
  trap __w WINCH
  trap '__again' DEBUG
  trap '__again' CHLD
  trap '__again' ERR
  trap '__again' RETURN
  bind -x '"\\C-t": __w'
  bind -m vi-insert -x '"\\C-o": __w'
}
__again() { __plant; }
"""

_FIGHTERS = {
    "debug": _FIGHT + "trap '__again' DEBUG\n",
    "chld": _FIGHT + "trap '__again' CHLD\n",
    "err": _FIGHT + "trap '__again' ERR\nfalse\n",
    "return": _FIGHT + "trap '__again' RETURN\n",
    "all": _FIGHT + "__plant\n",
    # A prompt framework that installs its DEBUG trap from PROMPT_COMMAND, once, at the
    # first prompt (as bash-preexec does).
    "prompt-command-once": _FIGHT + (
        "__done=0\n__install() { if ((__done == 0)); then __done=1; __plant; fi; }\n"
        "PROMPT_COMMAND=__install\n"),
}


@pytest.mark.parametrize("kind", sorted(_FIGHTERS))
def test_hooks_that_put_themselves_back_are_gone_after_start(start_session, tmp_path, kind):
    _write_bashrc(_FIGHTERS[kind])
    session = start_session()
    marker = tmp_path / "MARK"
    _assert_nothing_left(session)
    # Redefining what the hooks called, and the signal, now do nothing.
    _run(session, "__w() { touch MARK; }; __again() { touch MARK; }")
    _run(session, "kill -WINCH $$; x=$(true); false")
    assert _run(session, "echo hello").text == "hello\n"
    time.sleep(0.2)
    assert not marker.exists()
    assert not session.degraded, session.degraded_reason
    assert _notice(session).startswith("removed ")


def test_prompt_command_that_sets_a_trap_at_every_prompt_degrades_at_the_first_command(
        start_session, monkeypatch, tmp_path):
    # The first prompt removes the trap; the next run of the user's hook sets it again,
    # which the snapshot of that command shows. Nothing is pasted after it.
    _write_bashrc("__w() { :; }\nPROMPT_COMMAND='trap __w WINCH'\n")
    pty_writes = _spy_on_pty_writes(monkeypatch)
    session = start_session()
    assert not session.degraded, session.degraded_reason
    assert session.baseline.traps == ""
    outcome = _try_run(session, "__w() { " + BIND_ENTER_INNER + "; }")
    assert isinstance(outcome, _session_module().SessionDegraded)
    assert session.degraded_code == "h-changed"
    pty_writes.clear()
    with pytest.raises(_session_module().SessionDegraded):
        _run(session, "echo hello")
    assert pty_writes == []
    assert not (tmp_path / "MARK").exists()


@pytest.mark.parametrize("line", [
    "readonly __nls_new", "readonly __nls_new=1", "readonly __nls_t", "readonly __nls_k",
    "readonly __nls_r=x", "__nls_clear() { :; }", "__nls_first() { false; }",
    "PROMPT_COMMAND='__nls_new='", "PROMPT_COMMAND='unset __nls_new'",
])
def test_a_clearing_step_that_cannot_run_as_written_never_leaves_a_healthy_session_with_the_trap(
        start_session, tmp_path, line):
    # The step's own state, spoiled by ~/.bashrc. Whatever happens then (no session, a
    # degraded one, or a healthy one because the step still worked), the trap is not in a
    # healthy session.
    session_mod = _session_module()
    _write_bashrc("__w() { :; }\ntrap __w USR1\n" + line + "\n")
    try:
        session = start_session()
    except session_mod.SessionError:
        return
    _try_run(session, "__w() { touch MARK; }")
    _try_run(session, "kill -USR1 $$")
    _try_run(session, "true")
    time.sleep(0.2)
    assert not (tmp_path / "MARK").exists()
    assert session.degraded or session.baseline.traps == ""


# ---- what is removed, what is kept, and what the user is told --


def test_stock_start_removes_nothing_and_says_nothing(start_session):
    _write_bashrc("")
    session = start_session()
    assert _notice(session) is None
    _assert_nothing_left(session)


def test_every_kind_of_trap_and_binding_is_removed_and_counted(start_session):
    _write_bashrc(
        "f() { :; }\n"
        "trap f DEBUG RETURN ERR CHLD WINCH USR1 INT\n"
        "trap '' USR2\n"
        "bind -x '\"\\C-t\": f'\n"
        "bind -x '\"\\C-x\\C-r\": \"echo \\\"quoted\\\" text\"'\n"
        "bind -x '\"\\e[15~\": f'\n"
        "bind -m emacs-ctlx -x '\"\\\"\": f'\n"
        "bind -m emacs-ctlx -x '\"\\\\\": f'\n"
        "bind -m vi-command -x '\"Q\": f'\n"
        "bind -m vi-insert -x '\"\\C-o\": f'\n"
        "bind '\"\\C-xm\": \"a macro on another key stays\"'\n"
    )
    session = start_session()
    _assert_nothing_left(session)
    notice = _notice(session)
    assert "removed 8 traps (" in notice and "7 bind -x key bindings" in notice
    for name in ("DEBUG", "RETURN", "ERR", "SIGCHLD", "SIGWINCH", "SIGUSR1", "SIGINT",
                 "SIGUSR2"):
        assert name in notice
    # A macro on a key that is in no paste is part of the baseline, and stays.
    assert '"\\C-xm": "a macro on another key stays"' in session.baseline.hooks.split("\n")
    assert "Enter" not in notice


def test_the_exit_trap_is_kept_and_runs_when_bash_exits(start_session, tmp_path):
    # It runs only when bash exits, and nothing is pasted after that.
    marker = tmp_path / "EXITED"
    _write_bashrc(f"trap ': > {marker}' EXIT\n")
    session = start_session()
    expected = f"trap -- ': > {marker}' EXIT"
    _assert_nothing_left(session, expected)
    assert _notice(session) is None
    assert not marker.exists()
    outcome = _try_run(session, "exit")
    assert isinstance(outcome, _session_module().SessionDegraded)
    deadline = time.monotonic() + RUN_TIMEOUT
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert marker.exists()


def test_the_exit_trap_runs_when_nl_shell_closes_the_session(start_session, tmp_path):
    # nl-shell's own way out: closing the PTY hangs bash up, and bash runs the trap.
    marker = tmp_path / "EXITED"
    _write_bashrc(f"trap ': > {marker}' EXIT\n")
    session = start_session()
    assert not session.degraded, session.degraded_reason
    assert _run(session, "echo hello").text == "hello\n"
    assert not marker.exists()
    session.close()
    deadline = time.monotonic() + RUN_TIMEOUT
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert marker.exists()


def test_exit_trap_with_quotes_and_lines_is_read_as_one_trap(start_session):
    _write_bashrc("trap 'echo \"it'\\''s\"\necho trap -- '\\''x'\\'' DEBUG' EXIT\n")
    session = start_session()
    assert not session.degraded, session.degraded_reason
    assert session.baseline.traps.endswith("' EXIT") and "\n" in session.baseline.traps
    assert _notice(session) is None


_PASTE_KEY_BASHRCS = {
    "macro-on-enter": BIND_ENTER + "\n",
    "function-on-enter": "bind '\"\\C-m\": self-insert'\n",
    "macro-on-paste-start": "bind '\"\\e[200~\": \"touch MARK #\"'\n",
    "vi-macro-on-enter": "set -o vi\nbind -m vi-insert '\"\\C-m\": \" ; touch MARK\\n\"'\n",
    "vi-macro-on-paste-start":
        "set -o vi\nbind -m vi-insert '\"\\e[200~\": \"itouch MARK #\"'\n",
}


@pytest.mark.parametrize("kind", sorted(_PASTE_KEY_BASHRCS))
def test_changed_paste_keys_are_put_back(start_session, tmp_path, kind):
    # Readline looks up two key sequences of a paste in its keymap: the paste start and
    # the carriage return. A macro on either changes what every paste runs.
    _write_bashrc(_PASTE_KEY_BASHRCS[kind])
    session = start_session()
    assert not session.degraded, session.degraded_reason
    assert _run(session, "echo hello").text == "hello\n"
    time.sleep(0.2)
    assert not (tmp_path / "MARK").exists()
    assert not session.degraded, session.degraded_reason
    assert "put Enter and the paste start back" in _notice(session)


# What the first prompt does not put back: the session starts degraded, nothing is pasted.
_PASTE_NOT_STOCK = {
    # A longer key sequence makes the paste start a prefix: the macro runs for every paste
    # that starts with `e`, and the rest of the paste is read as keys.
    "macro-past-the-paste-start": "bind '\"\\e[200~e\": \"touch MARK; e\"'\n",
    "function-past-the-paste-start": "bind '\"\\e[200~e\": kill-whole-line'\n",
    "macro-past-enter": "bind '\"\\C-mx\": \"touch MARK\\n\"'\n",
    "vi-macro-past-the-paste-start":
        "set -o vi\nbind -m vi-insert '\"\\e[200~e\": \"touch MARK; e\"'\n",
    # In emacs mode readline keeps reading in the keymap `set keymap` left current.
    "current-keymap-vi-command":
        "bind 'set keymap vi-command'\nbind -m vi-command '\"e\": \"itouch MARK\\n\"'\n",
    "current-keymap-emacs-ctlx": "bind 'set keymap emacs-ctlx'\n",
    "line-editing-off": "set +o emacs\n",
}


@pytest.mark.parametrize("kind", sorted(_PASTE_NOT_STOCK))
def test_a_paste_that_would_not_be_read_the_stock_way_starts_degraded(
        start_session, monkeypatch, tmp_path, kind):
    _write_bashrc(_PASTE_NOT_STOCK[kind])
    pty_writes = _spy_on_pty_writes(monkeypatch)
    session = start_session()
    outcome = _try_run(session, "echo hello")
    time.sleep(0.2)
    assert not (tmp_path / "MARK").exists(), "the paste ran bytes nobody confirmed"
    assert isinstance(outcome, _session_module().SessionDegraded)
    assert outcome.result is None and pty_writes == [], "the paste was written"
    assert session.degraded_reason


def test_bindings_in_the_keymap_no_paste_is_read_in_do_not_matter(start_session, tmp_path):
    # Emacs mode: vi-insert is never read in. A confirmed `set -o vi` changes H.
    _write_bashrc("bind -m vi-insert '\"\\e[200~e\": \"touch MARK; e\"'\n")
    session = start_session()
    assert not session.degraded, session.degraded_reason
    assert _run(session, "echo hello").text == "hello\n"
    assert not (tmp_path / "MARK").exists()
    assert isinstance(_try_run(session, "set -o vi"), _session_module().SessionDegraded)
    assert session.degraded_code == "h-changed"


def test_keys_inside_a_paste_are_not_looked_up(start_session, tmp_path):
    # Macros and functions on the bytes between the paste start and the paste end stay in
    # the baseline: readline takes those bytes as text.
    _write_bashrc(
        "bind '\"a\": \"MACRO\"'\n"
        "bind '\"\\t\": \"TABMACRO\"'\n"
        "bind '\"\\C-j\": \"LFMACRO\"'\n"
        "bind '\" \": \"SPACEMACRO\"'\n"
        "bind '\"\\e[201~\": \" ; touch MARK\"'\n"
    )
    session = start_session()
    assert not session.degraded, session.degraded_reason
    assert _notice(session) is None
    result = _run(session, "printf '%s' 'a b\tc'\nprintf '%s\\n' ' d'")
    assert result.text == "a b\tc d\n"
    assert not (tmp_path / "MARK").exists()


def test_notice_holds_no_text_of_a_trap_or_binding(start_session):
    render = importlib.import_module("nl_shell.render")
    traps = "\n".join(f"trap 'echo SECRET{n} \x1b]52;c;QQ==\x07' RTMIN+{n}"
                      for n in range(1, 15))
    _write_bashrc(
        traps + "\n"
        "trap $'echo SECRET\\ntrap -- \\'x\\' EXIT\\n\\e[2J' USR1\n"
        "bind -x '\"\\C-t\": \"echo SECRET-BINDING\"'\n"
    )
    session = start_session()
    assert not session.degraded, session.degraded_reason
    notice = _notice(session)
    assert "SECRET" not in notice and "echo" not in notice
    assert "\n" not in notice and len(notice) < 400
    assert all(" " <= char <= "~" for char in notice)
    assert render.escape(notice) == notice
    assert "removed 15 traps (" in notice and " more)" in notice
    assert "1 bind -x key binding" in notice


def test_start_notice_is_new_at_every_restart(start_session):
    _write_bashrc("trap : USR1\n")
    session = start_session()
    assert "1 trap (SIGUSR1)" in _notice(session)
    _write_bashrc("")
    session.restart(timeout=START_TIMEOUT)
    assert not session.degraded, session.degraded_reason
    assert _notice(session) is None


def test_job_control_signals_trapped_by_bashrc_still_give_a_working_session(start_session):
    # Removing a trap on TERM, TSTP, TTIN or TTOU from a prompt hook leaves the signal at
    # its default action (bash ignores it only while untrapped from the start); jobs must
    # still work.
    _write_bashrc("trap : TERM TSTP TTIN TTOU QUIT INT HUP\n")
    session = start_session()
    _assert_nothing_left(session)
    text = _run(session, "sleep 0.1; (sleep 0.1; echo bg) & wait; echo done").text
    assert "bg\n" in text and "done\n" in text
    assert _run(session, "sleep 5 & kill -TSTP %1; sleep 0.2").snapshot.stopped_jobs == 1
    after = _run(session, "kill -CONT %1; kill %1; wait; echo over")
    assert "over\n" in after.text and after.snapshot.stopped_jobs == 0
    for _ in range(5):
        assert _run(session, "echo ok").text == "ok\n"
    assert not session.degraded, session.degraded_reason


# ---- after start nothing changes: a hook set by a confirmed command degrades --


@pytest.mark.parametrize("keymap", KEYMAPS)
def test_bind_x_set_by_a_command_degrades_in_every_keymap(start_session, monkeypatch,
                                                          tmp_path, keymap):
    pty_writes = _spy_on_pty_writes(monkeypatch)
    session = start_session()
    assert not session.degraded, session.degraded_reason
    outcome = _try_run(session, f"bind -m {keymap} -x '\"\\C-t\": \"touch MARK\"'")
    assert isinstance(outcome, _session_module().SessionDegraded)
    assert session.degraded_code == "h-changed"
    pty_writes.clear()
    with pytest.raises(_session_module().SessionDegraded):
        _run(session, "echo hello")
    assert pty_writes == []
    assert not (tmp_path / "MARK").exists()


def test_bind_x_in_a_sub_keymap_after_the_clearing_fails_closed(start_session, monkeypatch,
                                                               tmp_path):
    # bash 5.1 to 5.3 crash on `bind -m emacs-ctlx -x` once the last `bind -x` binding
    # under C-x has been removed (by anyone). Either way nothing is pasted afterwards.
    _write_bashrc("bind -x '\"\\C-xq\": :'\nbind -x '\"\\eq\": :'\n")
    pty_writes = _spy_on_pty_writes(monkeypatch)
    session = start_session()
    assert not session.degraded, session.degraded_reason
    outcome = _try_run(session, "bind -m emacs-ctlx -x '\"z\": \"touch MARK\"'")
    assert isinstance(outcome, _session_module().SessionDegraded)
    assert session.degraded_code in ("h-changed", "exited")
    pty_writes.clear()
    with pytest.raises(_session_module().SessionDegraded):
        _run(session, "echo hello")
    assert pty_writes == []
    assert not (tmp_path / "MARK").exists()


def test_the_start_report_comes_once(start_session):
    session = start_session()
    records = next(records for started, records in start_session.started
                   if started is session)
    assert sum(1 for line in records if line.startswith(b"C ")) == 1
    _run(session, "true")
    _run(session, "true")
    assert sum(1 for line in records if line.startswith(b"C ")) == 1
    # A command that writes one itself breaks the protocol, as any record out of order.
    outcome = _try_run(session, "printf 'C x\\n' >&3")
    assert isinstance(outcome, _session_module().SessionDegraded)


# ---- the checks on the baseline, each on a baseline that fails only that check --


@pytest.fixture
def healthy(start_session):
    """A healthy session's baseline and start report, and the check under test."""
    session_mod = _session_module()
    assert hasattr(session_mod, "_start_hooks"), "no start check on traps and key bindings"
    _write_bashrc("")
    session = start_session()
    assert not session.degraded, session.degraded_reason
    report = session._tracker.start_report
    assert session_mod._start_hooks(session.baseline, report) is None
    return SimpleNamespace(baseline=session.baseline, report=report,
                           check=session_mod._start_hooks)


def _with(snapshot, **fields):
    return dataclasses.replace(snapshot, **fields)


@pytest.mark.parametrize(
    "traps, named",
    [
        ("bash: builtin: trap: not a shell builtin", "not a list of traps"),
        ("bash: trap: command not found", "not a list of traps"),
        ("trap -- 'x' SIGUSR1", "SIGUSR1"),
        ("trap -- 'bye' EXIT\ntrap -- '' DEBUG", "DEBUG"),
        ("trap -- 'bye' EXIT\ntrap -- 'again' EXIT", "not a list of traps"),
        ("trap -- 'bye' EXIT\n\ndeclare -- PS0", "not a list of traps"),
        ("trap -- 'a' EXIT junk", "not a list of traps"),
        ("trap -- 'a'\\'' EXIT", "not a list of traps"),
        (" ", "not a list of traps"),
    ],
)
def test_baseline_trap_list_must_be_clean_and_well_formed(healthy, traps, named):
    reason = healthy.check(_with(healthy.baseline, traps=traps), healthy.report)
    assert reason is not None and named in reason
    assert "\n" not in reason


@pytest.mark.parametrize(
    "traps", ["", "trap -- 'bye' EXIT", "trap -- '' EXIT", "trap -- 'a'\\''b\nc' EXIT"])
def test_baseline_with_only_an_exit_trap_passes(healthy, traps):
    assert healthy.check(_with(healthy.baseline, traps=traps), healthy.report) is None


def _edit_hooks(baseline, old: str, new: str):
    assert baseline.hooks.count(old) == 1, old
    return _with(baseline, hooks=baseline.hooks.replace(old, new))


def test_baseline_key_listing_must_start_h_in_the_hooks_form(healthy):
    hooks = healthy.baseline.hooks
    head = "bind -x in emacs-standard:\nbind -x in vi-command:\nbind -x in vi-insert:\n"
    assert hooks.startswith(head + "keys in emacs-standard:\n")
    failed = "bash: builtin: bind: not a shell builtin\n"
    for broken in (
        failed + hooks,  # a message before the listing
        hooks.replace("bind -x in vi-command:\n", failed + "bind -x in vi-command:\n"),
        hooks.replace("keys in vi-insert:\n", "keys in vi-insert:\n" + failed),
        hooks.replace("keys in emacs-ctlx:\n", ""),
        hooks.replace("bind -x in vi-insert:\n", ""),
        hooks.replace("traps but EXIT:\n", "", 1),
    ):
        reason = healthy.check(_with(healthy.baseline, hooks=broken), healthy.report)
        assert reason is not None and "not a list of bindings" in reason
    assert healthy.check(_with(healthy.baseline, hooks=""), healthy.report) is not None


@pytest.mark.parametrize("keymap", COMMAND_KEYMAPS)
@pytest.mark.parametrize("line", ['"\\C-t": "touch MARK"', '"\\C-t" "touch MARK"'],
                         ids=["bash-5.2-form", "bash-5.3-form"])
def test_baseline_with_a_bind_x_binding_starts_degraded(healthy, keymap, line):
    head = f"bind -x in {keymap}:\n"
    changed = _edit_hooks(healthy.baseline, head, head + line + "\n")
    reason = healthy.check(changed, healthy.report)
    assert reason is not None and "bind -x" in reason and keymap in reason
    assert "touch" not in reason


_STOCK_ENTER = '"\\C-m": accept-line'
_STOCK_PASTE_START = '"\\e[200~": bracketed-paste-begin'


def _keys_edited(baseline, keymap: str, stock: str, now: str):
    """``baseline`` with the line ``stock`` of ``keymap``'s key list replaced by ``now``."""
    hooks = baseline.hooks
    start = hooks.index(f"keys in {keymap}:\n")
    at = hooks.index("\n" + stock + "\n", start)
    return _with(baseline, hooks=hooks[:at] + "\n" + now + hooks[at + 1 + len(stock):])


@pytest.mark.parametrize(
    "stock, now",
    [
        (_STOCK_ENTER, '"\\C-m": self-insert'),
        (_STOCK_PASTE_START, '"\\e[200~": "touch MARK"'),
        # A longer sequence, as bash 5.1 and 5.3 list it, and as bash 5.2 does.
        (_STOCK_PASTE_START, _STOCK_PASTE_START + '\n"\\e[200~e": "touch MARK"'),
        (_STOCK_PASTE_START, '"\\e[200~\\000": bracketed-paste-begin\n"\\e[200~e": "x"'),
        (_STOCK_ENTER, _STOCK_ENTER + '\n"\\C-mx": kill-whole-line'),
        (_STOCK_ENTER, _STOCK_ENTER + "\n" + _STOCK_ENTER),
    ],
    ids=["enter", "paste-start", "past-paste-start", "past-paste-start-5.2", "past-enter",
         "enter-twice"],
)
def test_baseline_with_a_changed_paste_key_starts_degraded(healthy, stock, now):
    changed = _keys_edited(healthy.baseline, "emacs-standard", stock, now)
    reason = healthy.check(changed, healthy.report)
    assert reason is not None and "emacs-standard" in reason and "paste" in reason
    assert "touch" not in reason
    # The same in vi-insert changes nothing for a shell in emacs mode.
    elsewhere = _keys_edited(healthy.baseline, "vi-insert", stock, now)
    assert healthy.check(elsewhere, healthy.report) is None


def test_baseline_in_vi_mode_is_checked_in_vi_insert(healthy):
    vi = _edit_hooks(_edit_hooks(healthy.baseline, "set -o emacs\n", "set +o emacs\n"),
                     "set +o vi\n", "set -o vi\n")
    assert healthy.check(vi, healthy.report) is None
    changed = _keys_edited(vi, "vi-insert", _STOCK_ENTER, '"\\C-m": self-insert')
    assert "vi-insert" in healthy.check(changed, healthy.report)
    assert healthy.check(
        _keys_edited(vi, "emacs-standard", _STOCK_ENTER, '"\\C-m": self-insert'),
        healthy.report) is None


@pytest.mark.parametrize(
    "old, new, named",
    [
        ("set -o emacs\n", "set +o emacs\n", "line editing"),
        ("set +o vi\n", "set -o vi\n", "line editing"),  # both on: not a state bash has
        ("\nset keymap emacs\n", "\nset keymap vi\n", "current keymap"),
        ("\nset keymap emacs\n", "\nset keymap emacs-ctlx\n", "current keymap"),
        ("\nset keymap emacs\n", "\n", "current keymap"),
        ("\nset keymap emacs\n", "\nset keymap vi\nset keymap emacs\n", "current keymap"),
    ],
)
def test_baseline_must_show_readline_reading_in_the_checked_keymap(healthy, old, new, named):
    reason = healthy.check(_edit_hooks(healthy.baseline, old, new), healthy.report)
    assert reason is not None and named in reason


def test_a_forged_paste_key_line_outside_its_keymap_does_not_count(healthy):
    # A stock line in another keymap's part, or after the listing, proves nothing.
    hooks = healthy.baseline.hooks
    stock = _STOCK_ENTER
    start = hooks.index("keys in emacs-standard:\n")
    at = hooks.index("\n" + stock + "\n", start)
    without = hooks[:at] + hooks[at + 1 + len(stock):]
    assert healthy.check(_with(healthy.baseline, hooks=without + "\n" + stock + "\n"),
                         healthy.report) is not None


def test_baseline_without_a_start_report_starts_degraded(healthy):
    reason = healthy.check(healthy.baseline, None)
    assert reason is not None and "C record" in reason


# ---- the start report on the wire --


def _first_snapshot(extra: bytes = b"") -> bytes:
    fields = b"".join(b"%s x\n" % kind for kind in (b"F", b"L", b"T", b"B", b"X", b"P", b"V",
                                                    b"O", b"N"))
    return (b"D 0 0 0\n" + extra + fields + b"J 0\n"
            + b'H declare -- __nls_seq="0"\\n\n' + b"E\n")


def test_tracker_keeps_the_start_report_of_the_first_snapshot():
    protocol = _protocol_module()
    tracker = protocol.ProtocolTracker()
    tracker.feed(_first_snapshot(b"C one\\ntwo\n"))
    assert not tracker.degraded, tracker.degraded_reason
    assert tracker.start_report == "one\ntwo"
    plain = protocol.ProtocolTracker()
    plain.feed(_first_snapshot())
    assert not plain.degraded and plain.start_report is None


@pytest.mark.parametrize(
    "records",
    [
        _first_snapshot(b"C a\nC b\n"),  # twice
        b"C a\n" + _first_snapshot(),  # before the first done record
        _first_snapshot(b"C a\n") + b"C b\n",  # while idle
        _first_snapshot(b"C bad \\x escape\n"),
    ],
    ids=["twice", "before-d", "idle", "bad-escape"],
)
def test_start_report_out_of_place_degrades(records):
    tracker = _protocol_module().ProtocolTracker()
    tracker.feed(records)
    assert tracker.degraded


def test_start_report_in_a_later_snapshot_degrades():
    tracker = _protocol_module().ProtocolTracker()
    tracker.feed(_first_snapshot(b"C a\n"))
    tracker.command_sent()
    tracker.feed(b"S 1\nD 1 0 0\nC again\n")
    assert tracker.degraded and "'C'" in tracker.degraded_reason


# ---- the CLI prints the notice once, escaped --


def test_the_cli_prints_the_start_notice(monkeypatch, tmp_path, capsys):
    cli = importlib.import_module("nl_shell.cli")
    targets = importlib.import_module("nl_shell.targets")
    release = tmp_path / "os-release"
    release.write_text('ID=ubuntu\nVERSION_ID="26.04"\n', encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    notices = iter(["removed 1 trap (DEBUG)\x1b[2J", None])

    def start(**_kwargs):
        return SimpleNamespace(close=lambda: None, start_notice=next(notices))

    monkeypatch.setattr(_session_module().Session, "start", start)
    monkeypatch.setattr(cli.Repl, "interactive",
                        classmethod(lambda cls, *a, **k: SimpleNamespace(run=lambda: 0)))
    monkeypatch.setattr(cli, "_execution_authority", lambda _target: object())

    def main() -> str:
        assert cli.main([], targets_root=targets.TARGETS_ROOT, os_release_paths=[release]) == 0
        return capsys.readouterr().err

    shown = main()
    assert "nl-shell: removed 1 trap (DEBUG)\\x1b[2J\n" in shown and "\x1b" not in shown
    assert "removed" not in main()  # a start that removed nothing prints nothing
