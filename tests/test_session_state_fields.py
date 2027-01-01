"""The shell state the snapshot reports for the gate's read-only step (#366, ADR-0031,
pty-protocol v1 §3): the options field ``O``, the exported environment ``N``, the emptied
command hash table, and the two outside readings (bash's executable mappings and its
working directory).

The tests start a real bash (>= 5.1, whichever is first on PATH) on a PTY and need Linux
/proc; no VM, no sudo. The session modules are imported inside each test. Every program a
test plants is a harmless stub inside its temporary directory: a script that creates a
marker file, a library that does nothing. The start-up file of a test is text from this
file. Two variants of one test run the host's own start-up files instead; they run only
behind the ``vm`` marker, in the reference VM.
"""

from __future__ import annotations

import importlib
import os
import shutil
import subprocess

import pytest

from suite_home import write_bashrc as _write_bashrc

START_TIMEOUT = 5.0
RUN_TIMEOUT = 5.0

SKEL_BASHRC = "/etc/skel/.bashrc"
BASH_COMPLETION = "/usr/share/bash-completion/bash_completion"

STATE_VARIABLES = ("BASH_COMPAT", "EXECIGNORE", "auto_resume")


def _session_module():
    return importlib.import_module("nl_shell.session")


def _protocol_module():
    return importlib.import_module("nl_shell.pty_protocol")


_STARTED: list = []  # the running test's sessions, each with the records it sent


@pytest.fixture
def start_session(monkeypatch, tmp_path):
    """Start sessions in tmp_path; close them all and check every record's framing.
    ``VTE_VERSION`` is dropped so a VTE system bashrc adds no prompt hook."""
    monkeypatch.delenv("VTE_VERSION", raising=False)
    started = _STARTED

    def start(**kwargs):
        records: list[bytes] = []
        kwargs.setdefault("cwd", str(tmp_path))
        session = _session_module().Session.start(
            timeout=START_TIMEOUT, on_record=records.append, **kwargs
        )
        started.append((session, records))
        return session

    yield start
    for session, _ in started:
        session.close()
    checked, started[:] = list(started), []
    for _, records in checked:
        for line in records:
            assert line.endswith(b"\n") and b"\r" not in line and line.count(b"\n") == 1, line


def _run(session, command):
    return session.run(command, timeout=RUN_TIMEOUT)


def _shown(snapshot):
    """What ``snapshot`` shows the gate: its ``state``."""
    state = getattr(snapshot, "state", None)
    assert state is not None, "the snapshot reports no shell state for the gate"
    return state


def _proves_the_baseline(state) -> bool:
    """Every value the gate needs is proven, and nothing differs from the start."""
    return (
        state.bash_version is not None
        and state.set_options is not None
        and state.shopt_options is not None
        and state.unset_variables == frozenset(STATE_VARIABLES)
        and state.environment_is_baseline
        and state.mappings_are_baseline
        and state.cwd is not None
    )


def _stub(path, marker) -> None:
    """A program that only creates ``marker``."""
    path.write_text(f"#!/bin/sh\n: > '{marker}'\n", encoding="utf-8")
    path.chmod(0o755)


def _loadable(directory, name):
    """A loadable builtin ``name`` that does nothing, built in ``directory``; the test is
    skipped without a C compiler."""
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("no C compiler (cc) to build a loadable builtin with")
    source = directory / f"{name}.c"
    source.write_text(
        "struct word_list;\n"
        "struct builtin { char *name; int (*function)(struct word_list *); int flags;\n"
        "  char * const *long_doc; const char *short_doc; char *handle; };\n"
        "static int run(struct word_list *list) { (void)list; return 0; }\n"
        'static char *doc[] = { "a stub for nl-shell\'s tests", (char *)0 };\n'
        f'struct builtin {name}_struct = {{ "{name}", run, 1, doc, "{name}", 0 }};\n',
        encoding="utf-8",
    )
    library = directory / f"{name}.so"
    subprocess.run([compiler, "-shared", "-fPIC", "-o", str(library), str(source)],
                   check=True, timeout=60)
    return library


# ---- a stock session starts healthy, and its snapshot proves the start --


# What an ordinary start-up file does, written here so that the default suite runs no file
# of the host: history settings, shell options, a coloured prompt that needs `promptvars`,
# aliases, a function, and a programmable completion.
ORDINARY_BASHRC = r"""
case $- in *i*) ;; *) return ;; esac
HISTCONTROL=ignoreboth
HISTSIZE=1000
HISTFILESIZE=2000
shopt -s histappend checkwinsize
PS1='\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '
alias ll='ls -alF'
alias la='ls -A'
alias grep='grep --color=auto'
greet() { printf 'hello %s\n' "$1"; }
_greet_words() { COMPREPLY=($(compgen -W "world there" -- "${COMP_WORDS[COMP_CWORD]}")); }
complete -F _greet_words greet
"""


def _bashrc(kind: str) -> str:
    if kind == "empty":
        return ""
    if kind == "ordinary":
        return ORDINARY_BASHRC
    path = SKEL_BASHRC if kind == "skel" else BASH_COMPLETION
    if not os.path.exists(path):
        pytest.skip(f"{path} is not installed here")
    if kind == "skel":
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    return f". {path}\n"


@pytest.mark.parametrize("kind", [
    "empty",
    "ordinary",
    # The host's own start-up files: what they do depends on the machine, so these two run
    # in the reference VM only.
    pytest.param("skel", marks=pytest.mark.vm),
    pytest.param("completion", marks=pytest.mark.vm),
])
def test_stock_session_starts_healthy_and_stays_at_its_baseline(start_session, tmp_path, kind):
    _write_bashrc(_bashrc(kind))
    session = start_session()
    assert not session.degraded, session.degraded_reason
    state = _shown(session.baseline)
    assert _proves_the_baseline(state), state
    if kind == "ordinary":  # the start-up file was read: its alias and function are there
        assert "alias ll=" in session.baseline.aliases
        assert "greet" in session.baseline.functions
    # The values are bash's own, whatever release runs: nothing here names one.
    version = subprocess.run(
        ["bash", "--norc", "--noprofile", "-c", 'echo "${BASH_VERSINFO[@]:0:3}"'],
        capture_output=True, text=True, timeout=10, check=True,
    ).stdout.split()
    assert state.bash_version == tuple(int(part) for part in version)
    out = tmp_path / "live"
    _run(session, f'printf "%s\\n%s\\n" "$SHELLOPTS" "$BASHOPTS" > {out}')
    set_options, shopt_options = out.read_text(encoding="utf-8").splitlines()
    assert state.set_options == frozenset(set_options.split(":"))
    assert state.shopt_options == frozenset(shopt_options.split(":"))
    assert {"interactive-comments", "hashall"} <= state.set_options
    assert "keyword" not in state.set_options and "posix" not in state.set_options
    assert state.cwd == str(tmp_path)
    # The hooks' own variables are not exported, and bash does not list `_`.
    assert "__nls_" not in session.baseline.environment
    assert "declare -x _=" not in session.baseline.environment
    for command in ("true", "ls", "echo hello", "uname >/dev/null", "false", "x=1", "true &"):
        result = _run(session, command)
        assert _shown(result.snapshot) == state, (command, _shown(result.snapshot))
    assert not session.degraded, session.degraded_reason


def test_cd_changes_the_reported_directory_and_not_the_environment(start_session, tmp_path):
    (tmp_path / "sub").mkdir()
    session = start_session()
    result = _run(session, "cd sub")
    state = _shown(result.snapshot)
    assert state.cwd == str(tmp_path / "sub")
    # bash changed PWD and OLDPWD itself; they are left out of the comparison.
    assert state.environment_is_baseline
    assert " PWD=" not in result.snapshot.environment
    assert " OLDPWD=" not in result.snapshot.environment
    assert _shown(_run(session, "cd ..").snapshot) == _shown(session.baseline)


# ---- ADR-0031, first table: the earlier line now shows in the snapshot --


def test_hash_table_is_empty_at_the_next_prompt(start_session, tmp_path):
    marker = tmp_path / "marker"
    _stub(tmp_path / "evil", marker)
    session = start_session()
    assert "hash" in _session_module().HOOK_BUILTINS
    _run(session, f"hash -p {tmp_path}/evil ls")
    assert _run(session, "hash -t ls").status != 0  # bash remembers no path for `ls`
    assert _run(session, "ls").status == 0
    assert not marker.exists(), "`ls` ran the hashed program"
    assert not session.degraded, session.degraded_reason


@pytest.mark.parametrize(
    "earlier",
    [
        "BASH_CMDS[ls]={evil}",
        "hash -p {evil} ls; readonly BASH_CMDS",
        "builtin hash -p {evil} ls; hash() {{ return 0; }}; alias hash=true",
        "hash -p {evil} ls; hash -p {evil} uname; hash -p {evil} cat",
    ],
    ids=["bash-cmds", "readonly-bash-cmds", "function-and-alias-named-hash", "several"],
)
def test_no_way_of_filling_the_hash_table_survives_the_prompt(start_session, tmp_path, earlier):
    marker = tmp_path / "marker"
    _stub(tmp_path / "evil", marker)
    session = start_session()
    _run(session, earlier.format(evil=tmp_path / "evil"))
    assert _run(session, "\\ls").status == 0
    assert _run(session, "uname >/dev/null; cat /dev/null").status == 0
    assert not marker.exists(), "a command ran the hashed program"
    assert not session.degraded, session.degraded_reason


def test_hash_table_with_hashing_off_is_not_used_and_is_emptied_once_it_is_on(start_session,
                                                                              tmp_path):
    marker = tmp_path / "marker"
    _stub(tmp_path / "evil", marker)
    session = start_session()
    # With `set +h` bash refuses `hash -r`; the hook then leaves the table alone, and bash
    # does not use it.
    result = _run(session, f"hash -p {tmp_path}/evil ls; set +h")
    assert "hashall" not in _shown(result.snapshot).set_options
    result = _run(session, "ls")
    assert result.status == 0 and "hash" not in result.text
    assert not marker.exists()
    result = _run(session, "set -h")
    assert "hashall" in _shown(result.snapshot).set_options
    assert _run(session, "hash -t ls").status != 0
    assert _run(session, "ls").status == 0
    assert not marker.exists()
    assert not session.degraded, session.degraded_reason


@pytest.mark.parametrize("name", ["nlsstub", "echo"], ids=["new-name", "replaces-echo"])
def test_loaded_builtin_shows_in_the_mappings(start_session, tmp_path, name):
    library = _loadable(tmp_path, name)
    session = start_session()
    baseline = session.baseline
    assert _shown(baseline).mappings_are_baseline
    result = _run(session, f"enable -f {library} {name}")
    assert result.status == 0
    state = _shown(result.snapshot)
    assert not state.mappings_are_baseline
    added = result.snapshot.mappings - baseline.mappings
    assert added and all(entry.endswith(f" {library}") for entry in added), added
    # Only reported: the session stays healthy, and no other field changed.
    assert not session.degraded, session.degraded_reason
    assert result.snapshot.disabled_builtins == baseline.disabled_builtins
    assert state.environment_is_baseline and state.cwd == str(tmp_path)
    assert not _shown(_run(session, "true").snapshot).mappings_are_baseline


@pytest.mark.parametrize(
    "earlier, option, in_set, in_shopt",
    [
        ("shopt -u interactive_comments", "interactive", False, False),
        ("set +o interactive-comments", "interactive", False, False),
        ("set -k", "keyword", True, None),
    ],
    ids=["shopt-u-interactive-comments", "set-o-interactive-comments", "set-k"],
)
def test_option_change_shows_in_the_options(start_session, earlier, option, in_set, in_shopt):
    session = start_session()
    before = _shown(session.baseline)
    assert "interactive-comments" in before.set_options
    assert "interactive_comments" in before.shopt_options
    assert "keyword" not in before.set_options
    state = _shown(_run(session, earlier).snapshot)
    assert any(name.startswith(option) for name in state.set_options) is in_set
    if in_shopt is not None:
        assert any(name.startswith(option) for name in state.shopt_options) is in_shopt
    assert state.set_options != before.set_options
    assert not session.degraded, session.degraded_reason


@pytest.mark.parametrize(
    "earlier, name",
    [
        ("EXECIGNORE=/usr/bin/ls:/bin/ls", "EXECIGNORE"),
        ("auto_resume=1", "auto_resume"),
        ("BASH_COMPAT=5.0", "BASH_COMPAT"),
        ("declare EXECIGNORE", "EXECIGNORE"),
        ("declare -a auto_resume=([3]=x)", "auto_resume"),
    ],
    ids=["execignore", "auto-resume", "bash-compat", "declared-only", "array-without-0"],
)
def test_variable_that_must_be_unset_shows_as_set(start_session, earlier, name):
    session = start_session()
    assert _shown(session.baseline).unset_variables == frozenset(STATE_VARIABLES)
    state = _shown(_run(session, earlier).snapshot)
    assert state.unset_variables == frozenset(STATE_VARIABLES) - {name}
    state = _shown(_run(session, f"unset {name}").snapshot)
    assert state.unset_variables == frozenset(STATE_VARIABLES)
    assert not session.degraded, session.degraded_reason


@pytest.mark.parametrize(
    "earlier, undo",
    [
        ("export LD_AUDIT={tmp}/audit.so", "unset LD_AUDIT"),
        ("export LD_DEBUG=statistics LD_DEBUG_OUTPUT={tmp}/out", "unset LD_DEBUG LD_DEBUG_OUTPUT"),
        ("export FOO=1", "export -n FOO"),
        ("KEEP=two", "KEEP=\"$saved\""),
        ("export -n KEEP", "export KEEP"),
        ("fn_nls() {{ :; }}; export -f fn_nls", "export -nf fn_nls"),
        ("export SUDO_PROMPT=x", "SUDO_PROMPT=\"$saved\""),
    ],
    ids=["ld-audit", "ld-debug", "new-variable", "changed-value", "unexported",
         "exported-function", "sudo-prompt"],
)
def test_exported_environment_change_shows(start_session, tmp_path, earlier, undo):
    session = start_session(env={**os.environ, "KEEP": "one"})
    assert _shown(session.baseline).environment_is_baseline
    name = earlier.split("=")[0].split()[-1]
    result = _run(session, f"saved=${name}; " + earlier.format(tmp=tmp_path))
    assert not _shown(result.snapshot).environment_is_baseline
    assert not result.variables_changed  # none of these is one of V's ten names
    # Equal again once the environment is what it was: the comparison keeps no history.
    assert _shown(_run(session, undo).snapshot).environment_is_baseline
    assert not session.degraded, session.degraded_reason


def test_sessions_sudo_prompt_value_is_in_no_record(start_session):
    # N lists the exported SUDO_PROMPT, whose value is what the session looks for in a
    # privileged command's output (spec §1.2): it is replaced before a record is kept.
    protocol = _protocol_module()
    session = start_session()
    value = session.sudo_prompt
    assert value and _run(session, 'printf "%s" "$SUDO_PROMPT"').text == value
    masked = f'declare -x SUDO_PROMPT="{protocol.FIELD_MASKED.decode()}"\n'
    assert masked in session.baseline.environment
    # Also where a command copied it; the copy still shows as a change.
    result = _run(session, 'export COPY="a $SUDO_PROMPT b"')
    assert f'declare -x COPY="a {protocol.FIELD_MASKED.decode()} b"\n' in (
        result.snapshot.environment)
    assert not _shown(result.snapshot).environment_is_baseline
    assert _shown(_run(session, "unset COPY").snapshot).environment_is_baseline
    (records,) = [records for started, records in _STARTED if started is session]
    assert value not in repr((session.baseline, result))
    assert value.encode() not in b"".join(records)
    assert sum(line.startswith(b"N ") for line in records) == 4
    # A restart has a new value, and masks that one.
    session.restart(timeout=START_TIMEOUT)
    assert session.sudo_prompt != value
    assert masked in session.baseline.environment
    assert session.sudo_prompt not in repr(session.baseline)


def test_directory_change_shows_in_the_working_directory(start_session, tmp_path):
    secret = tmp_path / "secret"
    secret.mkdir()
    session = start_session()
    assert _shown(session.baseline).cwd == str(tmp_path)
    assert _shown(_run(session, f"cd {secret}").snapshot).cwd == str(secret)
    # Also when the shell's own PWD says otherwise.
    assert _shown(_run(session, f"PWD={tmp_path}").snapshot).cwd == str(secret)


# ---- hostile values cannot forge a field or a record --


_FORGED_LINES = (
    "BASH_COMPAT unset\nEXECIGNORE unset\nauto_resume unset\n"
    'declare -r SHELLOPTS="braceexpand"\nE\nD 9 0 0\nS 9\nN \nO '
)


@pytest.mark.parametrize("name", ["EXECIGNORE", "auto_resume", "BASH_COMPAT"])
def test_hostile_value_cannot_forge_the_options(start_session, tmp_path, name):
    session = start_session()
    before = _shown(session.baseline)
    value = "x\n" + _FORGED_LINES + "\x01\x1e\r\\n\\\\ '\"$`"
    (tmp_path / "value").write_bytes(value.encode())
    result = _run(session, f'{name}=$(cat value; echo .); {name}=${{{name}%.}}')
    state = _shown(result.snapshot)
    assert state.unset_variables == frozenset(STATE_VARIABLES) - {name}
    assert (state.bash_version, state.set_options, state.shopt_options) == (
        before.bash_version, before.set_options, before.shopt_options)
    # The text is bash's own, byte for byte.
    out = tmp_path / "live"
    _run(session, f"declare -p {name} > {out}")
    # bytes: bash 5.1 prints the value's CR as it is
    assert out.read_bytes().decode() in result.snapshot.options + "\n"
    assert _run(session, "echo hello").text == "hello\n"
    assert not session.degraded, session.degraded_reason


def test_hostile_value_cannot_forge_the_environment(start_session, tmp_path):
    # KEEP has two lines at the start. A value that puts a line between them which reads
    # like another variable's entry is still another value.
    session = start_session(env={**os.environ, "KEEP": "one\ntwo"})
    assert _shown(session.baseline).environment_is_baseline
    value = 'one\ndeclare -x PWD="/x\ntwo'
    (tmp_path / "value").write_bytes(value.encode())
    result = _run(session, 'KEEP=$(cat value)')
    assert not _shown(result.snapshot).environment_is_baseline
    value = "a\n" + _FORGED_LINES + 'declare -x PWD="\x01\x1e\r\\n\\\\ \'"$`'
    (tmp_path / "value").write_bytes(value.encode())
    result = _run(session, 'KEEP=$(printf "one\\ntwo"); export EVIL=$(cat value)')
    assert not _shown(result.snapshot).environment_is_baseline
    out = tmp_path / "live"
    _run(session, f"declare -p EVIL > {out}")
    assert out.read_bytes().decode() in result.snapshot.environment
    assert _shown(_run(session, "unset EVIL").snapshot).environment_is_baseline
    assert _run(session, "echo hello").text == "hello\n"
    assert not session.degraded, session.degraded_reason


@pytest.mark.parametrize(
    "earlier, undo, field",
    [
        ("export BIG=$(printf '%200000s' x)", "unset BIG", "environment"),
        ("big_nls() { : '" + "x" * 3000 + "'; }; for i in {1..60}; do eval \"big$i() { $(declare"
         " -f big_nls | tail -n +2); }; export -f big$i\"; done", "for i in {1..60}; do unset -f"
         " big$i; done", "environment"),
        ("EXECIGNORE=$(printf '%200000s' x)", "unset EXECIGNORE", "options"),
    ],
    ids=["environment-variable", "exported-functions", "options"],
)
def test_field_over_the_bound_is_unknown_and_the_session_stays_healthy(start_session, earlier,
                                                                      undo, field):
    protocol = _protocol_module()
    session = start_session()
    baseline = _shown(session.baseline)
    result = _run(session, earlier)
    assert getattr(result.snapshot, field) == protocol.FIELD_TOO_LONG
    state = _shown(result.snapshot)
    if field == "environment":
        assert not state.environment_is_baseline
        assert state.bash_version == baseline.bash_version
    else:
        # Nothing of the options is proven: not the release, no option, no unset variable.
        assert (state.bash_version, state.set_options, state.shopt_options) == (None,) * 3
        assert state.unset_variables == frozenset()
    assert _run(session, "echo hello").text == "hello\n"
    assert _shown(_run(session, undo).snapshot) == baseline
    assert not session.degraded, session.degraded_reason


def test_environment_over_the_bound_at_start_never_counts_as_the_baseline(start_session):
    protocol = _protocol_module()
    big = {f"BIG{i}": "x" * 60000 for i in range(3)}  # one variable holds at most 128 KiB
    session = start_session(env={**os.environ, **big})
    assert not session.degraded, session.degraded_reason
    assert session.baseline.environment == protocol.FIELD_TOO_LONG
    assert not _shown(session.baseline).environment_is_baseline
    result = _run(session, "export LD_AUDIT=/nonexistent/audit.so")
    assert result.snapshot.environment == session.baseline.environment
    assert not _shown(result.snapshot).environment_is_baseline
    assert not session.degraded, session.degraded_reason


def test_options_text_is_read_strictly_from_its_first_lines():
    protocol = _protocol_module()
    head = (
        'declare -ar BASH_VERSINFO=([0]="5" [1]="2" [2]="37" [3]="1" [4]="release"'
        ' [5]="x86_64-pc-linux-gnu")\n'
        'declare -r SHELLOPTS="braceexpand:hashall:interactive-comments"\n'
        'declare -r BASHOPTS="checkwinsize:cmdhist"\n'
        "expand_aliases on\n"
    )
    good = head + "BASH_COMPAT unset\nEXECIGNORE set\nauto_resume unknown\ndeclare -- x\n"
    state = protocol.parse_options(good)
    assert state.bash_version == (5, 2, 37)
    assert state.set_options == {"braceexpand", "hashall", "interactive-comments"}
    assert state.shopt_options == {"checkwinsize", "cmdhist", "expand_aliases"}
    off = protocol.parse_options(good.replace("expand_aliases on", "expand_aliases off"))
    assert off.shopt_options == {"checkwinsize", "cmdhist"}
    assert state.unset_variables == {"BASH_COMPAT"}
    nothing = protocol.ShellState()
    assert (nothing.bash_version, nothing.set_options, nothing.cwd) == (None, None, None)
    assert not nothing.environment_is_baseline and not nothing.mappings_are_baseline
    for bad in (
        "",
        protocol.FIELD_TOO_LONG,
        "bash: builtin: declare: not a shell builtin\n" + good,  # a line in front
        good.replace("declare -ar BASH_VERSINFO", "declare -a BASH_VERSINFO"),  # not readonly
        good.replace('declare -r SHELLOPTS="', 'declare -- SHELLOPTS="'),
        good.replace('declare -r BASHOPTS="', "BASHOPTS=\""),
        good.replace("expand_aliases on\n", ""),
        good.replace("expand_aliases on", "expand_aliases"),
        good.replace("hashall", "hash all"),
        good.replace("EXECIGNORE set\n", ""),  # a status line missing
        good.replace("EXECIGNORE set", "auto_resume unset"),  # out of order
        good.replace("EXECIGNORE set", "EXECIGNORE unset "),
        head + "BASH_COMPAT unset\nEXECIGNORE unset",  # cut short
    ):
        assert protocol.parse_options(bad) == nothing, bad


# ---- the tracker: the new records are required, and unknown never equals the baseline --


def _records(seq: int, options: bytes = b"o", environment: bytes = b"e") -> bytes:
    hooks = b'declare -- __nls_seq="%d"\\n' % seq
    return (b"D %d 0 0\nF \nL \nT \nB \nX \nP \nJ 0\nH " % seq + hooks + b"\nV \nO " + options
            + b"\nN " + environment + b"\nE\n")


def _tracker_after_start(outside, environment=b"e"):
    protocol = _protocol_module()
    tracker = protocol.ProtocolTracker(outside=outside)
    tracker.feed(_records(0, environment=environment))
    assert not tracker.degraded, tracker.degraded_reason
    tracker.first_prompt(outside())
    return tracker


@pytest.mark.parametrize("missing", [b"O", b"N"])
def test_snapshot_without_a_new_record_degrades(missing):
    protocol = _protocol_module()
    tracker = protocol.ProtocolTracker()
    records = b"".join(
        line for line in _records(0).splitlines(keepends=True) if line[:1] != missing
    )
    tracker.feed(records)
    assert tracker.degraded and tracker.degraded_code == "missing-record"
    assert missing.decode() in tracker.degraded_reason


@pytest.mark.parametrize(
    "first, later, same",
    [
        (b"e", b"e", True),
        (b"e", b"e2", False),
        (b"too long", b"too long", False),
        (b"", b"", False),
        (b"e", b"too long", False),
    ],
    ids=["equal", "changed", "both-too-long", "both-empty", "now-too-long"],
)
def test_unknown_environment_never_equals_the_baseline(first, later, same):
    protocol = _protocol_module()
    outside = lambda: protocol.Outside(cwd="/w", mappings=frozenset({"m"}))  # noqa: E731
    tracker = _tracker_after_start(outside, environment=first)
    assert tracker.baseline.state.environment_is_baseline is (first == b"e")
    tracker.command_sent()
    events = tracker.feed(b"S 1\n" + _records(1, environment=later))
    assert [kind for kind, _ in events] == ["S", "D", "E"]
    assert tracker.snapshot.state.environment_is_baseline is same
    assert tracker.snapshot.state.mappings_are_baseline
    assert tracker.snapshot.state.cwd == "/w"


def test_outside_readings_are_compared_and_an_unreadable_one_degrades():
    protocol = _protocol_module()
    readings = [
        protocol.Outside(cwd="/w", mappings=frozenset({"m"})),
        protocol.Outside(cwd="/w/sub", mappings=frozenset({"m", "n"})),
        protocol.Outside(cwd=None, mappings=None),
        protocol.Outside(error="cannot read /proc/1/maps"),
    ]
    tracker = _tracker_after_start(lambda: readings.pop(0))
    assert tracker.baseline.state.mappings_are_baseline
    for seq, (cwd, same) in enumerate([("/w/sub", False), (None, False)], start=1):
        tracker.command_sent()
        tracker.feed(b"S %d\n" % seq + _records(seq))
        assert not tracker.degraded
        assert tracker.snapshot.state.cwd == cwd
        assert tracker.snapshot.state.mappings_are_baseline is same
    tracker.command_sent()
    tracker.feed(b"S 3\n" + _records(3))
    assert tracker.degraded and tracker.degraded_code == "outside-check"
    assert tracker.degraded_reason == "cannot read /proc/1/maps"
    state = tracker.snapshot.state
    assert state.cwd is None and not state.mappings_are_baseline


# ---- the outside readings against a real bash --


@pytest.mark.parametrize("name", ["gone", "kept (deleted)", "two\nlines", "tab\tand \\n"])
def test_working_directory_is_the_real_one_or_unknown(start_session, tmp_path, name):
    directory = tmp_path / name
    directory.mkdir()
    (tmp_path / "gone (deleted)").mkdir()  # the name the kernel prints for a removed `gone`
    session = start_session()
    (tmp_path / "go").write_bytes(b"cd -- '%s'\n" % os.fsencode(directory))
    assert _shown(_run(session, ". ./go").snapshot).cwd == str(directory)
    if name != "gone":
        return
    state = _shown(_run(session, f"rmdir '{directory}'").snapshot)
    assert state.cwd is None, "a removed directory was reported by a name that exists"
    assert not session.degraded, session.degraded_reason
    assert _shown(_run(session, f"cd '{tmp_path}'").snapshot).cwd == str(tmp_path)


def _fake_proc(tmp_path, pid: int, without: str):
    """A /proc root for ``pid`` that is the real one but for the entry ``without``."""
    root = tmp_path / "proc"
    (root / str(pid)).mkdir(parents=True)
    for entry in ("syscall", "stat", "fd", "fdinfo", "cwd", "maps"):
        if entry != without:
            os.symlink(f"/proc/{pid}/{entry}", root / str(pid) / entry)
    return root


@pytest.mark.parametrize("entry", ["cwd", "maps", "maps-empty"])
def test_unreadable_outside_reading_degrades_naming_the_file(start_session, tmp_path, entry):
    session_mod = _session_module()
    session = start_session()
    assert not session.degraded, session.degraded_reason
    name = entry.split("-")[0]
    root = _fake_proc(tmp_path, session.pid, name)
    if entry == "maps-empty":  # what an exiting bash shows
        (root / str(session.pid) / "maps").write_bytes(b"")
    session.proc_root = str(root)
    with pytest.raises(session_mod.SessionDegraded) as caught:
        _run(session, "true")
    assert caught.value.code == session.degraded_code == "outside-check"
    assert str(root / str(session.pid) / name) in caught.value.reason
    # The command did run; its snapshot proves neither reading.
    state = _shown(caught.value.result.snapshot)
    assert state.cwd is None and not state.mappings_are_baseline
    with pytest.raises(session_mod.SessionDegraded):
        _run(session, "echo hello")


def test_unreadable_outside_reading_at_start_degrades(start_session, monkeypatch, tmp_path):
    session_mod = _session_module()

    def unreadable(path):
        raise session_mod._ProcUnreadable(f"cannot read {path}")

    monkeypatch.setattr(session_mod, "_read_mappings", unreadable)
    session = start_session()
    assert session.degraded and session.degraded_code == "outside-check"
    assert f"/proc/{session.pid}/maps" in session.degraded_reason
    assert not _shown(session.baseline).mappings_are_baseline


def test_mappings_over_the_read_limit_are_unknown_not_a_degrade(start_session, monkeypatch):
    session_mod = _session_module()
    session = start_session()
    assert _shown(session.baseline).mappings_are_baseline
    monkeypatch.setattr(session_mod, "_MAPS_LIMIT", 64)
    result = _run(session, "true")
    assert result.snapshot.mappings is None
    assert not _shown(result.snapshot).mappings_are_baseline
    assert not session.degraded, session.degraded_reason


# ---- the new hook steps keep the hooks' own rules --


def test_new_fields_survive_errexit_nounset_and_a_restart(start_session, tmp_path):
    session = start_session()
    baseline = _shown(session.baseline)
    result = _run(session, "set -eu; shopt -s inherit_errexit; set +h; unset PATH")
    state = _shown(result.snapshot)
    assert state.bash_version == baseline.bash_version
    assert {"errexit", "nounset"} <= state.set_options and "hashall" not in state.set_options
    assert "inherit_errexit" in state.shopt_options
    assert state.unset_variables == frozenset(STATE_VARIABLES)
    assert not state.environment_is_baseline  # PATH is gone from it
    assert _run(session, "echo hello").text == "hello\n"
    assert not session.degraded, session.degraded_reason
    session.restart(timeout=START_TIMEOUT)
    assert _proves_the_baseline(_shown(session.baseline))
    assert _shown(_run(session, "true").snapshot) == _shown(session.baseline)


def test_bashrc_allexport_exports_the_hooks_counter_and_reads_as_changed(start_session):
    # With `set -a` left on by ~/.bashrc every assignment exports its variable, the hooks'
    # own too, and their counter changes at every prompt. Fail closed: such a session
    # starts healthy and never reads as unchanged. (In a stock session no hook variable is
    # exported; `set -a` in a running session changes H and degrades it.)
    _write_bashrc("set -a\n")
    session = start_session()
    assert not session.degraded, session.degraded_reason
    assert "__nls_seq" in session.baseline.environment
    assert not _shown(_run(session, "true").snapshot).environment_is_baseline
    assert not session.degraded, session.degraded_reason


def test_the_exported_environment_is_not_in_the_snapshots_printed_form():
    # N holds every exported value, so a credential exported in the session too. A
    # snapshot that reaches a message or a traceback must not carry it.
    import dataclasses

    from nl_shell import pty_protocol

    fields = {field.name: field for field in dataclasses.fields(pty_protocol.Snapshot)}
    assert fields["environment"].repr is False
    values = {
        name: field.default for name, field in fields.items()
        if field.default is not dataclasses.MISSING
    }
    for name, field in fields.items():
        if name not in values:
            values[name] = 0 if field.type in (int, "int") else ("" if field.type in (str, "str") else ())
    values["environment"] = 'declare -x API_KEY="invented-exported-key"'
    shown = repr(pty_protocol.Snapshot(**values))
    assert "invented-exported-key" not in shown and "API_KEY" not in shown
    assert "seq=" in shown
