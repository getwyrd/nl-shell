"""Prompts YAML, `:context`, the strict proposal/v1 parser and the recording stub (#143).

Natural-language input and `@request` are driven through the real ``Repl`` with the
recording stub backend; start-up is driven through the real ``cli.main``. The modules this
issue adds are imported inside the tests, never at module level, so the file still loads
(and fails) on a tree without them. Reply texts are pinned as literals.

The `:context` text form is rebuilt here, independently of the module's serializer, from
the brief's Design: each message is ``"--- " + role + " ---\\n" + escape(content)``, joined
with LF, no trailing LF; ``escape`` writes hidden characters as ``\\xHH`` / ``\\uHHHH`` /
``\\UHHHHHHHH`` (lowercase) and a backslash as ``\\\\``.
"""

import io
import json
import os
import unicodedata
from pathlib import Path

import pytest

from nl_shell.repl import Repl

REPO = Path(__file__).resolve().parents[1]
DEFAULT_PROMPTS = REPO / "targets" / "ubuntu-26.04" / "prompts" / "prompts.yaml"
UBUNTU_RELEASE = 'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="26.04"\n'

NO_BACKEND = (
    "No model backend is configured, so nl-shell can't answer this yet: "
    "the model client arrives with #77."
)
NO_USABLE = "No usable proposal came back from the model."
NO_MODEL_INPUT_YET = (
    "No model input yet: :context shows the model input of the last request."
)
AUTHORITY_UNAVAILABLE = "Command not submitted: execution authority unavailable."
CLARIFY = (
    "The model needs more from you before it can propose a command: "
    "some information is missing."
)
REFUSE = "The model will not propose a command for this: this is not a shell task."

DF = '{"kind": "command", "command": "df -h", "risk": "read-only"}'
DF_SHOWN = (
    "Proposed command (model risk: read-only, 1 line):\n"
    "  | df -h\n"
    f"{AUTHORITY_UNAVAILABLE}"
)


# The test's own oracle for the `:context` text form (see the module docstring).
BIDI = {0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}


def oracle_hidden(char):
    code = ord(char)
    if char in "\n\t":
        return False
    return (
        code < 0x20
        or 0x7F <= code <= 0x9F
        or code in BIDI
        or code in (0x2028, 0x2029)
        or 0xE0000 <= code <= 0xE007F
        or 0xD800 <= code <= 0xDFFF
        or unicodedata.category(char) == "Cf"
    )


def oracle_escape(text):
    out = []
    for char in text:
        code = ord(char)
        if char == "\\":
            out.append("\\\\")
        elif not oracle_hidden(char):
            out.append(char)
        elif code <= 0xFF:
            out.append("\\x%02x" % code)
        elif code <= 0xFFFF:
            out.append("\\u%04x" % code)
        else:
            out.append("\\U%08x" % code)
    return "".join(out)


def expected_context(recorded):
    return "\n".join(
        "--- " + role + " ---\n" + oracle_escape(content) for role, content in recorded
    )


def scripted(*lines):
    """A read function that returns ``lines`` in order, then signals end of input."""
    it = iter(lines)

    def read(_prompt):
        try:
            return next(it)
        except StopIteration:
            raise EOFError from None

    return read


@pytest.fixture(autouse=True)
def no_commands_on_path(tmp_path, monkeypatch):
    """An empty ``$PATH``, so `show ...` routes as natural language on any host."""
    empty = tmp_path / "empty-bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))


def user_prompts_file():
    """The user's prompts.yaml under the suite's temporary XDG_CONFIG_HOME (conftest)."""
    path = Path(os.environ["XDG_CONFIG_HOME"]) / "nl-shell" / "prompts.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def loaded_prompts():
    """The real target's prompts, found through the target loader, plus any user file."""
    from nl_shell import prompts, targets

    target = targets.load("ubuntu-26.04")
    return prompts.load(target.folder, prompts.user_path())


def session(*lines, responses=(), out=None):
    """Run a Repl with the recording stub; returns (stub, printed text)."""
    from nl_shell.backend import RecordingStub

    stub = RecordingStub(responses)
    out = io.StringIO() if out is None else out
    repl = Repl(scripted(*lines), out, target_id="ubuntu-26.04", backend=stub, prompts=loaded_prompts())
    assert repl.run() == 0
    return stub, out.getvalue()


def file_examples():
    """The default file's few-shot examples, read by the test itself."""
    import yaml

    return yaml.safe_load(DEFAULT_PROMPTS.read_text(encoding="utf-8"))


# (a) the model input and `:context` -----------------------------------------------------


@pytest.mark.parametrize(
    ("line", "typed"),
    [("show disk usage", "show disk usage"), ("@show disk usage", "show disk usage")],
    ids=["natural-language", "at-request"],
)
def test_context_prints_exactly_the_recorded_model_input(line, typed):
    stub, out = session(line, ":context", responses=[DF])
    assert len(stub.inputs) == 1
    recorded = stub.inputs[0]
    doc = file_examples()
    # Stable part first: the system prompt, then each example in file order.
    assert recorded[0] == ("system", doc["system"])
    examples = doc["examples"]
    assert examples, "the default prompts need few-shot examples for this test"
    pairs = recorded[1:-1]
    assert len(pairs) == 2 * len(examples)
    for index, example in enumerate(examples):
        user, assistant = pairs[2 * index], pairs[2 * index + 1]
        assert user[0] == "user" and user[1].endswith(example["request"])
        assert assistant == ("assistant", example["response"])
    # Volatile part last: the user message, ending with the request.
    assert recorded[-1][0] == "user"
    assert recorded[-1][1].endswith(typed)
    assert out == DF_SHOWN + "\n" + expected_context(recorded) + "\n"


def test_context_before_any_request_has_a_fixed_reply():
    stub, out = session(":context")
    assert stub.inputs == []
    assert out == NO_MODEL_INPUT_YET + "\n"


# (b) the stub records every input; ESC and a typed backslash in `:context` --------------


def test_stub_records_one_input_per_request_in_order():
    stub, _ = session("show disk usage", "@list my files", responses=[DF, DF])
    assert len(stub.inputs) == 2
    assert stub.inputs[0][-1][1].endswith("show disk usage")
    assert stub.inputs[1][-1][1].endswith("list my files")


def test_real_esc_and_typed_backslash_text_print_differently():
    esc = "show \x1b[2J disk"
    typed = "show \\x1b disk"  # five characters: backslash, x, 1, b
    stub, out = session(esc, ":context", typed, ":context", responses=[DF, DF])
    first, second = stub.inputs
    assert first[-1][1].endswith(esc)  # the backend got the raw ESC
    assert second[-1][1].endswith(typed)
    assert out == (
        DF_SHOWN + "\n" + expected_context(first) + "\n"
        + DF_SHOWN + "\n" + expected_context(second) + "\n"
    )
    assert "\x1b" not in out
    lines = out.splitlines()
    # The real ESC prints as the four characters \x1b; the typed text as \\x1b.
    assert any(line.endswith("show \\x1b[2J disk") for line in lines)
    assert any(line.endswith("show \\\\x1b disk") for line in lines)
    assert not any(line.endswith("show \\x1b disk") for line in lines)


# (c) the user's prompts.yaml, and malformed files at start-up ---------------------------


class Started:
    def __init__(self):
        self.repl = False
        self.reads = 0


def start(monkeypatch, capsys, *lines, responses=(), targets_root=None, release=None):
    """Run the real ``cli.main`` with a matching os-release; the REPL it builds gets the
    recording stub and reads ``lines``. Returns (exit code, stdout of the REPL, stderr,
    Started, stub)."""
    from nl_shell import cli
    from nl_shell.backend import RecordingStub

    stub = RecordingStub(responses)
    out = io.StringIO()
    started = Started()

    def read(prompt):
        started.reads += 1
        return scripted_lines(prompt)

    scripted_lines = scripted(*lines)

    def interactive(cls, status_lines=(), *, backend=None, prompts=None, target_id=None,
                    log=None, **kwargs):
        # `log` is the session-log writer the CLI hands over (#18); this REPL writes none.
        # ``kwargs``: whatever else ``cli.main`` passes (the session's model state, #119).
        started.repl = True
        return Repl(
            read, out, status_lines, backend=stub, prompts=prompts, target_id=target_id, **kwargs
        )

    monkeypatch.setattr(cli.Repl, "interactive", classmethod(interactive))
    kwargs = {"os_release_paths": [release]}
    if targets_root is not None:
        kwargs["targets_root"] = targets_root
    code = cli.main([], **kwargs)
    err = capsys.readouterr().err
    return code, out.getvalue(), err, started, stub


@pytest.fixture
def ubuntu_release(tmp_path):
    path = tmp_path / "os-release"
    path.write_text(UBUNTU_RELEASE, encoding="utf-8")
    return path


def test_user_prompts_file_overrides_the_system_prompt(
    monkeypatch, capsys, ubuntu_release
):
    user_prompts_file().write_text(
        "system: |-\n  The user's own system prompt.\n", encoding="utf-8"
    )
    code, out, err, started, stub = start(
        monkeypatch, capsys, "show disk usage", ":context",
        responses=[DF], release=ubuntu_release,
    )
    assert (code, err) == (0, "")
    recorded = stub.inputs[0]
    assert recorded[0] == ("system", "The user's own system prompt.")
    # The keys the user did not set come from the default.
    assert recorded[-1][1].endswith("show disk usage")
    assert len(recorded) == 2 + 2 * len(file_examples()["examples"])
    assert out == DF_SHOWN + "\n" + expected_context(recorded) + "\n"
    assert "--- system ---\nThe user's own system prompt.\n" in out


MALFORMED = {
    "invalid-yaml": "system: [unclosed\n",
    "not-a-mapping": "- system\n- examples\n",
    "wrong-type": "system: 5\n",
    "unknown-key": "colour: blue\n",
    "sequence-key": "? [system, examples]\n: x\n",
    # Each few-shot `response` must itself be a valid proposal/v1 answer.
    "invalid-example-response": (
        "examples:\n  - request: show disk usage\n    response: 'df -h'\n"
    ),
    # The request goes last (ADR-0018 §4): {state} after {request} is refused.
    "state-after-request": "request_template: '{request}{state}'\n",
    "template-not-ending-in-request": "request_template: '{state}{request} please'\n",
    # The safe loader raises ValueError (int() over the digit limit) and RecursionError
    # (deep nesting), not YAMLError; both must still refuse start-up, naming the file.
    "huge-integer": "system: " + "9" * 5000 + "\n",
    "deep-nesting": "system: " + "[" * 5000 + "]" * 5000 + "\n",
    "bad-timestamp": "system: 2024-13-45\n",
}


@pytest.mark.parametrize("text", MALFORMED.values(), ids=MALFORMED.keys())
def test_malformed_user_prompts_refuse_start_up(monkeypatch, capsys, ubuntu_release, text):
    path = user_prompts_file()
    path.write_text(text, encoding="utf-8")
    code, out, err, started, stub = start(
        monkeypatch, capsys, "show disk usage", release=ubuntu_release
    )
    assert code != 0
    assert not started.repl and started.reads == 0
    assert str(path) in err
    assert "Traceback" not in err


def test_python_tag_in_user_prompts_is_not_run(
    monkeypatch, capsys, ubuntu_release, tmp_path
):
    pwned = tmp_path / "pwned"
    path = user_prompts_file()
    tag = f'!!python/object/apply:os.system ["touch {pwned}"]\n'
    path.write_text(tag, encoding="utf-8")
    code, out, err, started, stub = start(
        monkeypatch, capsys, "show disk usage", release=ubuntu_release
    )
    assert code != 0
    assert not started.repl and started.reads == 0
    assert str(path) in err
    assert not pwned.exists()


def test_bidi_control_in_a_broken_prompts_line_is_escaped(
    monkeypatch, capsys, ubuntu_release
):
    path = user_prompts_file()
    path.write_text("system: [broken ‮ here\n", encoding="utf-8")
    code, out, err, started, stub = start(monkeypatch, capsys, release=ubuntu_release)
    assert code != 0
    assert not started.repl
    assert str(path) in err
    assert "broken \\u202e here" in err  # the broken line is quoted, escaped
    assert "‮" not in err


@pytest.mark.parametrize(
    "shell_line",
    ['shell = "‮bash"', "shell = ‮bash"],
    ids=["bad-value", "bad-toml-syntax"],
)
def test_bidi_control_in_a_broken_target_toml_is_escaped(
    monkeypatch, capsys, tmp_path, shell_line
):
    # U+202E sits in the broken `shell` line: a value that fails validation, or a line
    # that is not valid TOML at all. The targets root's own name holds U+202E too: the
    # path is printed in the error, and neither the validator (it quotes with !r) nor
    # tomllib (it quotes no line text) puts a raw U+202E there, so the path is what makes
    # this fail unless the start-up error print escapes.
    root = tmp_path / "targets‮root"
    folder = root / "testos-1"
    (folder / "prompts").mkdir(parents=True)
    (folder / "prompts" / "prompts.yaml").write_text(
        DEFAULT_PROMPTS.read_text(encoding="utf-8"), encoding="utf-8"
    )
    (folder / "target.toml").write_text(
        'id = "testos-1"\n'
        'display_name = "Test OS 1"\n'
        f"{shell_line}\n"
        'package_owner_query = ["owner-of"]\n'
        '[os_release]\nID = "testos"\nVERSION_ID = "1"\n'
        '[sudo]\nimplementation = "test-sudo"\nversion = "1.0"\n',
        encoding="utf-8",
    )
    release = tmp_path / "os-release"
    release.write_text('ID=testos\nVERSION_ID="1"\n', encoding="utf-8")
    code, out, err, started, stub = start(
        monkeypatch, capsys, targets_root=root, release=release
    )
    assert code != 0
    assert not started.repl
    assert "\\u202e" in err
    assert "‮" not in err
    assert "targets\\u202eroot" in err


# (d) proposal/v1 §Conformance: accepted shapes and rejections ---------------------------

LONG = "a" * 2001

REJECTED = {
    "extra-property": '{"kind": "command", "command": "ls", "risk": "read-only", "x": 1}',
    "missing-kind": '{"command": "ls", "risk": "read-only"}',
    "unknown-kind": '{"kind": "explain", "reason": "unclear-request"}',
    "unknown-risk": '{"kind": "command", "command": "ls", "risk": "harmless"}',
    "unknown-reason": '{"kind": "refuse", "reason": "too-busy"}',
    "empty-command": '{"kind": "command", "command": "", "risk": "read-only"}',
    "clarify-with-command": (
        '{"kind": "clarify", "reason": "unclear-request", "command": "ls"}'
    ),
    "refuse-without-reason": '{"kind": "refuse"}',
    "missing-risk": '{"kind": "command", "command": "ls"}',
    "command-with-reason": (
        '{"kind": "command", "command": "ls", "risk": "read-only", '
        '"reason": "unclear-request"}'
    ),
    "over-long-command": json.dumps(
        {"kind": "command", "command": LONG, "risk": "read-only"}
    ),
    "invalid-json": '{"kind": "command", "command": "ls", ',
    "json-array": '[{"kind": "command", "command": "ls", "risk": "read-only"}]',
    "huge-integer": "9" * 4301,
    # Deep nesting makes the JSON decoder raise RecursionError, which must not escape.
    "deep-nesting": "[" * 100000 + "]" * 100000,
    # A repeated key is rejected, not read as last-key-wins (which would be a command).
    "duplicate-key": (
        '{"kind": "refuse", "kind": "command", "command": "ls", "risk": "read-only"}'
    ),
}


@pytest.mark.parametrize("raw", REJECTED.values(), ids=REJECTED.keys())
def test_non_conforming_response_is_rejected_and_the_repl_keeps_running(raw):
    stub, out = session("show disk usage", "@list files", responses=[raw, DF])
    assert out == NO_USABLE + "\n" + DF_SHOWN + "\n"
    assert len(stub.inputs) == 2


def test_lone_surrogate_command_is_rejected_on_a_utf8_stream():
    raw = '{"kind": "command", "command": "\\ud800", "risk": "read-only"}'
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    from nl_shell.backend import RecordingStub

    stub = RecordingStub([raw, DF])
    repl = Repl(
        scripted("show disk usage", "@list files"), out, target_id="ubuntu-26.04", backend=stub,
        prompts=loaded_prompts(),
    )
    assert repl.run() == 0
    out.flush()
    assert out.buffer.getvalue().decode("utf-8") == NO_USABLE + "\n" + DF_SHOWN + "\n"


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        (DF, DF_SHOWN),
        ('{"kind": "clarify", "reason": "missing-information"}', CLARIFY),
        ('{"kind": "refuse", "reason": "not-a-shell-task"}', REFUSE),
    ],
    ids=["command", "clarify", "refuse"],
)
def test_valid_shapes_are_accepted(raw, shown):
    _, out = session("show disk usage", responses=[raw])
    assert out == shown + "\n"


# (e) how a proposal is shown; hidden characters ----------------------------------------


def command_rows(out):
    return [line for line in out.splitlines() if line.startswith(("  | ", "  > ", "  * ", " *> "))]


@pytest.mark.parametrize("source", ["printf '" + "x" * 84 + "' final-label", "a" * 2000])
def test_long_proposal_wraps_without_losing_the_tail(monkeypatch, source):
    monkeypatch.setenv("COLUMNS", "80")
    raw = json.dumps({"kind": "command", "command": source, "risk": "mutating"})
    _, out = session("show disk usage", responses=[raw])
    rows = command_rows(out)
    assert rows and max(map(len, rows)) <= 80
    assert rows[0].startswith("  | ")
    assert rows[1:] and all(row.startswith("  > ") for row in rows[1:])
    assert "".join(row[4:] for row in rows) == source
    assert rows[-1].endswith(source.split()[-1][-24:])


def test_multi_line_command_is_shown_with_every_line_prefixed():
    raw = json.dumps({"kind": "command", "command": "cd /tmp\nls -la", "risk": "read-only"})
    _, out = session("show disk usage", responses=[raw])
    assert out == (
        "Proposed command (model risk: read-only, 2 lines):\n"
        "  | cd /tmp\n"
        "  | ls -la\n"
        f"{AUTHORITY_UNAVAILABLE}\n"
    )


def test_tab_in_a_command_is_shown_as_is():
    raw = json.dumps({"kind": "command", "command": "printf 'a\tb'", "risk": "read-only"})
    _, out = session("show disk usage", responses=[raw])
    assert out == (
        "Proposed command (model risk: read-only, 1 line):\n"
        "  | printf 'a\tb'\n"
        f"{AUTHORITY_UNAVAILABLE}\n"
    )


def test_a_command_line_cannot_pose_as_the_proposal_header():
    spoof = "Proposed command (model risk: read-only, 1 line):"
    command = f"cat <<'EOF'\n{spoof}\nEOF"
    raw = json.dumps({"kind": "command", "command": command, "risk": "destructive"})
    _, out = session("show disk usage", responses=[raw])
    lines = out.splitlines()
    assert spoof not in lines
    assert f"  | {spoof}" in lines
    assert lines[0] == "Proposed command (model risk: destructive, 3 lines):"


HIDDEN = {
    "esc": ("\x1b", "\\x1b"),
    "cr": ("\r", "\\x0d"),
    "del": ("\x7f", "\\x7f"),
    "c1-nel": ("\x85", "\\x85"),
    "rlo-u202e": ("‮", "\\u202e"),
    "zwsp-u200b": ("​", "\\u200b"),
    "bom-ufeff": ("﻿", "\\ufeff"),
    "line-separator-u2028": (" ", "\\u2028"),
    "tag-ue0041": ("\U000e0041", "\\U000e0041"),
    # Range boundaries, so narrowing a range in the predicate turns a vector red.
    "c0-first-u0000": ("\x00", "\\x00"),
    "c0-last-u001f": ("\x1f", "\\x1f"),
    "c1-csi-u009b": ("\x9b", "\\x9b"),
    "bidi-alm-u061c": ("؜", "\\u061c"),
    "paragraph-separator-u2029": (" ", "\\u2029"),
    "tag-last-ue007f": ("\U000e007f", "\\U000e007f"),
}


@pytest.mark.parametrize(("char", "escaped"), HIDDEN.values(), ids=HIDDEN.keys())
def test_command_with_a_hidden_character_is_rejected(char, escaped):
    for ensure_ascii in (True, False):
        raw = json.dumps(
            {"kind": "command", "command": f"ls{char} -la", "risk": "read-only"},
            ensure_ascii=ensure_ascii,
        )
        _, out = session("show disk usage", responses=[raw])
        assert out == NO_USABLE + "\n"


@pytest.mark.parametrize(("char", "escaped"), HIDDEN.values(), ids=HIDDEN.keys())
def test_hidden_character_in_a_request_is_escaped_in_context(char, escaped):
    typed = f"show{char}disk usage"
    stub, out = session(typed, ":context", responses=[DF])
    recorded = stub.inputs[0]
    assert recorded[-1][1].endswith(typed)  # sent raw
    assert out == DF_SHOWN + "\n" + expected_context(recorded) + "\n"
    assert out.splitlines()[-1].endswith(f"show{escaped}disk usage")
    assert char not in out


# (f) `:status` lists the loaded prompt files -------------------------------------------


@pytest.mark.parametrize("with_user_file", [False, True], ids=["default-only", "with-user"])
def test_status_lists_the_loaded_prompt_files(
    monkeypatch, capsys, ubuntu_release, with_user_file
):
    import nl_shell

    user = user_prompts_file()
    if with_user_file:
        user.write_text("system: Mine.\n", encoding="utf-8")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/nonexistent/nl-shell-test-run")
    code, out, err, started, stub = start(
        monkeypatch, capsys, ":status", release=ubuntu_release
    )
    assert (code, err) == (0, "")
    expected = [
        f"nl-shell {nl_shell.__version__}",
        "target: ubuntu-26.04 (Ubuntu 26.04 LTS)",
        "target matches this OS",
        f"prompts: {DEFAULT_PROMPTS}",
    ]
    if with_user_file:
        expected.append(f"prompts: {user}")
    expected += [
        "model endpoint: unix socket /nonexistent/nl-shell-test-run/nl-shell/model.sock",
        "model backend: local model server (chat-completions over the socket)",
        "model: not contacted yet",
    ]
    assert out.splitlines() == expected


# (g) no backend configured -------------------------------------------------------------


@pytest.mark.parametrize("line", ["show disk usage", "@show disk usage"])
def test_without_a_backend_requests_get_the_no_backend_reply(line):
    out = io.StringIO()
    assert Repl(scripted(line), out, target_id="ubuntu-26.04").run() == 0
    assert out.getvalue() == NO_BACKEND + "\n"


# Every REPL reply is escaped, not only proposals and `:context` -------------------------


def test_every_repl_reply_escapes_hidden_characters():
    # An unknown meta-command echoes what was typed; a raw U+202E or ESC there would
    # reach the terminal unless the REPL escapes every reply it prints.
    out = io.StringIO()
    assert Repl(scripted(":foo‮\x1b[2J"), out, target_id="ubuntu-26.04").run() == 0
    printed = out.getvalue()
    assert printed.startswith("Unknown meta-command :foo\\u202e\\x1b[2J. Known: :")
    assert printed.endswith(".\n") and printed.count("\n") == 1
    assert "‮" not in printed
    assert "\x1b" not in printed


# Confirmation records consent in process. Nothing here executes the approved source.


def confirmation(source, *answers, width=80, **options):
    from nl_shell.confirm import confirm

    read = scripted(*answers)
    out = io.StringIO()
    prompts = []

    def record(prompt):
        prompts.append(prompt)
        reply = read(prompt)
        if reply in (EOFError, KeyboardInterrupt):
            raise reply
        return reply

    approved = confirm(source, record, out, width=width, target_id="ubuntu-26.04", **options)
    return approved, out.getvalue(), prompts


@pytest.mark.parametrize("char", ["\x07", "\x85", "\u202e", "\u200b"])
@pytest.mark.parametrize("quoted", [False, True])
def test_confirmation_uses_the_gate_character_policy(char, quoted):
    from nl_shell import proposal

    source = f"printf 'a{char}b'" if quoted else f"printf a{char}b"
    raw = json.dumps({"kind": "command", "command": source, "risk": "mutating"})
    assert not isinstance(proposal.parse(raw), proposal.Command)
    assert confirmation(source, "y", origin="proposal", label="mutating") == (
        None,
        "Command rejected.\n",
        [],
    )
    approved, out, prompts = confirmation(source, "y")
    assert prompts == ["Approve with y [No]: "]
    assert approved == source
    assert char not in out
    assert f"\\u{{{ord(char):x}}}" in out


@pytest.mark.parametrize(
    ("source", "count", "display"),
    [
        ("printf 'one'; printf 'two'", "2 commands", "printf 'one'; printf 'two'"),
        ("printf 'one'\nprintf 'two'", "2 commands", r"printf 'one'\u{a}printf 'two'"),
        ("printf 'one\ntwo'", "1 command", r"printf 'one\u{a}two'"),
        ("printf\t'café \\u{e9}'  final-label", "1 command",
         r"printf\u{9}'caf\u{e9} \\u{e9}'  final-label"),
    ],
)
def test_confirmation_preserves_source_and_counts_parsed_invocations(source, count, display):
    approved, out, prompts = confirmation(source, "y", origin="proposal", label="mutating")
    assert f"Confirmation: mutating ({count})" in out
    assert command_rows(out) == ["  | " + display]
    assert prompts == ["Approve with y [No]: "]
    assert approved == source


def test_confirmation_wraps_whole_escapes_and_preserves_tail():
    source = "printf '" + "x" * 24 + "é" * 12 + "' final-label"
    approved, out, _ = confirmation(source, "y", width=30)
    rows = command_rows(out)
    assert len(rows) > 1 and all(row.startswith("  > ") for row in rows[1:])
    assert max(map(len, rows)) <= 30
    assert sum(row.count(r"\u{e9}") for row in rows) == 12
    assert "final-label" in rows[-1]
    assert approved == source


@pytest.mark.parametrize(
    ("separator", "width", "first_end", "next_start"),
    [("", 80, "~/p", "rojects"), (" ", 80, "~/", r"\u{20}projects"),
     (" ", 79, "~/", r"\u{20}projects")],
)
def test_confirmation_distinguishes_a_space_at_the_wrap_boundary(separator, width, first_end, next_start):
    source = "printf " + "a" * 65 + " ~/" + separator + "projects"
    approved, out, _ = confirmation(source, "y", width=width)
    first, following = command_rows(out)
    assert first.endswith(first_end)
    assert following == "  > " + next_start
    assert max(len(first), len(following)) <= width
    assert approved == source


def test_confirmation_rejects_an_unclassifiable_source_without_displaying_it():
    source = "printf '" + "a" * 20_000 + "'"
    assert confirmation(source, "y", width=40) == (None, "Command rejected.\n", [])


def test_confirmation_declines_when_a_complete_escape_cannot_fit():
    source = "printf '\U0010ffff'"
    assert confirmation(source, "y", width=12) == (
        None,
        "Terminal too narrow to display the command safely.\n",
        [],
    )
    approved, out, _ = confirmation(source, "y", width=14)
    assert any(r"\u{10ffff}" in row for row in command_rows(out))
    assert max(map(len, command_rows(out))) <= 14
    assert approved == source


def verdict_for(cls, **metadata):
    from nl_shell.confirm import Assessment
    from nl_shell.gate import Result

    return Assessment(Result(cls, (), False), **metadata)


@pytest.mark.parametrize("reply", ["y", "café"])
def test_confirmation_reclassifies_edits_and_replaces_prompt_metadata(reply):
    from nl_shell.confirm import Action

    original = "printf original"
    edited = "printf  café"
    calls = []

    def classify(source, *, origin, label):
        calls.append((source, origin, label))
        if source == original:
            return verdict_for("mutating", operand="original", sensitive_location="/old")
        return verdict_for("destructive", operand="café", sensitive_location="/new\u202e")

    def edit(source):
        assert source == original
        return edited

    approved, out, prompts = confirmation(
        original, Action.EDIT, reply, origin="proposal", label="mutating",
        classify=classify, edit=edit, sudo_warm=True,
    )
    assert calls == [(original, "proposal", "mutating"), (edited, "typed", None)]
    first, current = out.split("Confirmation: destructive")
    assert "Confirmation: mutating" in first and "/old" in first
    assert "/old" not in current and r"/new\u{202e}" in current
    assert "Type the literal operand to approve (escapes show characters):\n  | caf\\u{e9}\n" in current
    assert prompts == ["Approve with y [No]: ", "Approve [No]: "]
    assert approved == (edited if reply == "café" else None)


def test_confirmation_reclassifies_the_real_shell_level_after_an_edit():
    from nl_shell.confirm import Action

    edited = "PATH=/bin"
    approved, out, prompts = confirmation(
        "printf ordinary", Action.EDIT, "y", origin="proposal", label="mutating",
        edit=lambda _: edited,
    )
    assert "Confirmation: mutating (1 command)" in out
    assert "Confirmation: session-altering (0 commands)" in out
    warning = "This changes the shell session: later commands may be classed differently."
    first, current = out.split("Confirmation: session-altering")
    assert warning not in first
    assert warning in current
    assert prompts == ["Approve with y [No]: ", "Approve with y [No]: "]
    assert approved == edited


def test_confirmation_rejects_an_unclassifiable_edit():
    from nl_shell.confirm import Action

    approved, out, prompts = confirmation(
        "printf ordinary", Action.EDIT, "y", edit=lambda _: "a" * 20_000,
    )
    assert approved is None
    assert out.endswith("Command rejected.\n")
    assert prompts == ["Approve with y [No]: "]


@pytest.mark.parametrize("reply", ["", "\x1b", "\x03", "Y", " y", EOFError, KeyboardInterrupt])
def test_confirmation_cancellation_and_wrong_answers_do_not_approve(reply):
    assert confirmation("printf ordinary", reply)[0] is None


@pytest.mark.parametrize("cls", ["destructive", "privileged"])
def test_confirmation_requires_the_operand_or_an_explicit_absence(cls):
    from nl_shell.confirm import Operand

    source = "printf harmless"
    for operand, reply, expected in [
        ("harmless", "harmless", source),
        ("harmless", "harmless ", None),
        (Operand.ABSENT, "yes", source),
        (Operand.UNKNOWN, "yes", None),
    ]:
        approved, _, prompts = confirmation(
            source, reply, classify=lambda *_args, **_kw: verdict_for(cls, operand=operand)
        )
        assert approved == expected
        if operand is Operand.UNKNOWN:
            assert prompts == []


@pytest.mark.parametrize("cls", ["destructive", "privileged"])
@pytest.mark.parametrize(
    "operand", ["y", "", "no", "n", "N", "No", "Y", "yes", "YES", "  ", " No ", "\x1b", "\x03"]
)
def test_confirmation_declines_operands_that_collide_with_approval_controls(cls, operand):
    approved, out, prompts = confirmation(
        f"printf '{operand}'",
        operand,
        classify=lambda *_args, **_kw: verdict_for(cls, operand=operand),
    )
    assert approved is None
    assert "Command cannot be approved" in out
    assert prompts == []


def test_confirmation_frames_operand_text_and_privileged_span_boundaries():
    operand = "a] exactly to approve, or choose Edit [No]: x"
    source = f"printf 'before' '{operand}'"
    start, end = 6, 15
    approved, out, prompts = confirmation(
        source, operand,
        classify=lambda *_args, **_kw: verdict_for(
            "privileged", operand=operand, privileged_span=(start, end),
        ),
    )
    assert command_rows(out) == [
        "  | printf",
        r"  * \u{20}'before'",
        "  > " + r"\u{20}" + f"'{operand}'",
        "  | " + operand,
    ]
    assert "Privileged portion is marked with *." in out
    assert prompts == ["Approve [No]: "]
    assert approved == source


@pytest.mark.parametrize("warm", [False, True])
@pytest.mark.parametrize("cls", ["mutating", "session-altering", "destructive", "privileged", "read-only"])
def test_confirmation_sudo_warning_depends_on_class_and_cache(cls, warm):
    from nl_shell.confirm import Operand

    source = "printf harmless"
    approved, out, prompts = confirmation(
        source, "y" if cls in ("mutating", "session-altering") else "yes", sudo_warm=warm,
        classify=lambda *_args, **_kw: verdict_for(cls, operand=Operand.ABSENT),
    )
    warning = "sudo credentials are cached: this command can gain root without a password."
    assert out.splitlines().count(warning) == int(warm and cls in {
        "mutating", "session-altering", "destructive",
    })
    assert approved == (None if cls == "read-only" else source)
    assert bool(prompts) == (cls != "read-only")


@pytest.mark.parametrize("pending", [False, True])
def test_confirmation_names_current_sensitive_match_and_only_signals_background(pending):
    from nl_shell.confirm import Action

    source = "printf '%s' café"
    edited = "printf ordinary"
    buffered = b"untrusted PTY bytes \x1b[0m"

    def classify(current, *, origin, label):
        return verdict_for("mutating", sensitive_location="/private/café\x1b" if current == source else "")

    approved, out, _ = confirmation(
        source, Action.EDIT, "y", classify=classify, edit=lambda _: edited,
        background_waiting=pending and bool(buffered),
    )
    first, current = out.split("Confirmation: mutating", 2)[1:]
    assert "Matched sensitive location:\n  | /private/caf\\u{e9}\\u{1b}\n" in first
    assert "Matched sensitive location:" not in current
    assert ("background output waiting" in first) == pending
    assert ("background output waiting" in current) == pending
    assert "untrusted PTY bytes" not in out
    assert approved == edited
