"""The session log writer (spec ``docs/design/specs/session-log/v2.md``, ADR-0030 §4).

The REPL (``nl_shell.repl``) makes one ``SessionLog`` for each session and calls ``write``
once per turn, and once per model request of an ``@@`` goal.

One line of the log is one JSON object in one of two forms:

- the **full record**: every field of the spec, with the typed text (``input.text``) and the
  text submitted to the session (``final``) exactly as given;
- the **omitted record**: the seven metadata fields of ``OMITTED_KEYS`` and no text.

Which form a turn gets is decided by the whole-record check. ``build`` makes the full
record, walks it, and asks ``nl_shell.secret_filter.check`` about every string in it, keys
included. There is no list of safe fields. If one string is not clean, if the filter fails
on one, or if the caller says the turn had a filter failure, the turn gets the omitted
record. A field is never dropped or rewritten on its own.

The parts:

``Turn``, ``ContextItem``
    The facts of one turn, as the caller hands them over.

``build(turn, *, filter_context, seeds) -> dict``
    The record to write: full or omitted. Raises ``ValueError`` when the facts break the
    schema (an unknown mode, decision or label, a ``ts`` without an offset, a wrong type).
    That is a programming error, and nothing is written for it.

``encode(record) -> bytes`` and ``parse_line(line) -> dict | None``
    One record as one line ending in LF, and back. ``parse_line`` returns the record of a
    valid v2 line and ``None`` for every other line.

``SessionLog``
    The file. ``write`` appends one line. The directory is created with mode ``0700`` and
    the file with ``0600``, whatever the umask. When opening or writing fails, ``write``
    raises ``SessionLogError`` and the writer stays unusable.

``sessions_dir(env)`` and ``input_mode(prefix)``
    Where the files go (ADR-0020 point 1), and the ``input.mode`` name of a prefix mode.

``read_records(env) -> Iterator[dict]``
    The reader (spec §7.1): the records of the user's own session files, newest first. It
    only reads. A directory or file it may not trust, a line that is no record and
    everything past its budgets is skipped without an error. History retrieval
    (``nl_shell.history``, #79) is its caller.

The module reads ``seq``, ``ran``, ``status`` and ``pipestatus`` of a ``CommandResult`` and
nothing else of it: captured output gets no field.
"""

from __future__ import annotations

import errno
import json
import os
import secrets
import stat
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from nl_shell import input_modes, secret_filter
from nl_shell import proposal as proposal_format

if TYPE_CHECKING:
    from nl_shell.gate import Result as GateResult
    from nl_shell.session import CommandResult

__all__ = [
    "DECISIONS",
    "DERIVED_KINDS",
    "FULL_KEYS",
    "INPUT_MODES",
    "LABELS",
    "OMITTED_KEYS",
    "VERSION",
    "ContextItem",
    "SessionLog",
    "SessionLogError",
    "Turn",
    "build",
    "encode",
    "input_mode",
    "parse_line",
    "read_records",
    "sessions_dir",
]

VERSION = 2
INPUT_MODES = ("plain", "raw", "ask", "one", "agent", "meta")
DECISIONS = ("ran", "edited", "declined", "rejected", "none")
_SUBMITTED = ("ran", "edited")  # the decisions of a text that was submitted to the session
_NO_COMMAND_MODES = ("ask", "meta")  # the input modes whose turn holds no command
LABELS = ("trusted", "local-reference", "untrusted")
# The context kinds whose value came out of the secret filter's scrub: captured output and
# the collected environment. Their values are checked as "derived" text.
DERIVED_KINDS = ("output", "env")

# The full record's required fields, in the order they are written. `event` is optional and
# follows them.
FULL_KEYS = (
    "v", "omitted", "ts", "seq", "input", "context", "proposal", "clean_room", "gate",
    "decision", "final", "final_by_user", "exit", "pipestatus", "tainted", "passthrough",
    "sudo_cache_warm", "secret_output", "confirm_ms",
)
# The omitted record has exactly these fields (ADR-0030 §4). It never gains one.
OMITTED_KEYS = ("v", "seq", "ts", "tainted", "secret_output", "passthrough", "omitted")

DIRECTORY_MODE = 0o700
FILE_MODE = 0o600
_NAME_ATTEMPTS = 4  # new random suffixes tried when a file name is taken

_MODE_NAMES = {
    None: "plain",
    input_modes.Mode.COMMAND: "raw",
    input_modes.Mode.ASK: "ask",
    input_modes.Mode.PROPOSE: "one",
    input_modes.Mode.AGENT: "agent",
    input_modes.Mode.META: "meta",
}


class SessionLogError(Exception):
    """The log cannot be written. The message names the directory or file and the
    problem, never any text of a record."""


@dataclass(frozen=True)
class ContextItem:
    """One item of the state block that was sent to the model."""

    kind: str
    label: str  # one of LABELS
    value: str


@dataclass(frozen=True)
class Turn:
    """The facts of one turn. Only ``ts``, ``mode`` and ``text`` have no default."""

    ts: datetime  # when the turn started; must carry a UTC offset
    mode: str  # one of INPUT_MODES
    text: str  # what the user typed, exactly
    # The items of the request whose answer this record holds.
    context: Sequence[ContextItem] = ()
    proposal: proposal_format.Command | proposal_format.Answer | None = None
    clean_room: bool = False
    gate: GateResult | None = None  # None: no command was assessed in the turn
    decision: str = "none"  # one of DECISIONS
    final: str | None = None  # the exact text submitted to the session, if any
    final_by_user: bool = False
    result: CommandResult | None = None  # the D record of the command, if one was sent
    passthrough: bool = False
    sudo_cache_warm: bool = False
    secret_output: bool = False
    confirm_ms: int | None = None
    event: Mapping[str, Any] | None = None  # a session event; the key is left out when None
    # The secret filter failed somewhere in this turn: only the omitted record is written.
    filter_failed: bool = False


def input_mode(prefix: input_modes.Mode | None) -> str:
    """The ``input.mode`` of a line: ``None`` is a line without a prefix (``plain``)."""
    return _MODE_NAMES[prefix]


def sessions_dir(env: Mapping[str, str] | None = None) -> Path:
    """Where session files go, given the environment (``os.environ`` by default).

    As ``config.config_path`` does for ``XDG_CONFIG_HOME``: ``XDG_STATE_HOME`` counts only
    when it is set, not empty and absolute; otherwise the base is ``$HOME/.local/state``.
    """
    env = os.environ if env is None else env
    xdg = env.get("XDG_STATE_HOME", "")
    if xdg and os.path.isabs(xdg):
        base = Path(xdg)
    else:
        home = env.get("HOME") or str(Path.home())
        base = Path(home) / ".local" / "state"
    return base / "nl-shell" / "sessions"


# --- the record -------------------------------------------------------------------------


def build(turn: Turn, *, filter_context: secret_filter.Context,
          seeds: secret_filter.SeedSet) -> dict[str, Any]:
    """The record for ``turn``: the full record if every string in it is clean, else the
    omitted record. ``filter_context`` (home, turn cwd, the target's sensitive lists) and
    ``seeds`` (the turn's seed set) are what the secret filter needs.

    Raises ``ValueError`` when the facts break the schema. The message names the field.
    """
    record = _full(turn)
    fault = _fault(record)
    if fault is not None:
        raise ValueError(f"session log: the turn's `{fault}` is not valid")
    if not isinstance(turn.filter_failed, bool):
        raise ValueError("session log: the turn's `filter_failed` is not valid")
    if turn.result is not None and not turn.result.ran and turn.decision in _SUBMITTED:
        # A done record that says nothing ran: the record cannot say `ran`. It would have
        # no sequence number, and history retrieval would take its command all the same.
        raise ValueError("session log: the turn's `decision` is not valid")
    if turn.filter_failed or not _storable(record, filter_context, seeds):
        return {
            "v": VERSION,
            "seq": record["seq"],
            "ts": record["ts"],
            "tainted": record["tainted"],
            "secret_output": record["secret_output"],
            "passthrough": record["passthrough"],
            "omitted": True,
        }
    return record


def _full(turn: Turn) -> dict[str, Any]:
    """The candidate full record. ``_fault`` judges it afterwards, so a wrong value is
    copied here as it is."""
    try:
        context = [{"kind": item.kind, "label": item.label, "value": item.value}
                   for item in turn.context]
    except (AttributeError, TypeError):
        raise ValueError("session log: the turn's `context` is not valid") from None
    result = turn.result
    if result is not None and result.ran:
        seq, status, pipestatus = result.seq, result.status, list(result.pipestatus)
    else:  # nothing ran: also a D record that came without a start
        seq, status, pipestatus = None, None, []
    record = {
        "v": VERSION,
        "omitted": False,
        "ts": _timestamp(turn.ts),
        "seq": seq,
        "input": {"mode": turn.mode, "text": turn.text},
        "context": context,
        "proposal": _proposal(turn.proposal),
        "clean_room": turn.clean_room,
        # The gate owns this shape (`gate.Result.as_log`); it is not written a second time.
        "gate": None if turn.gate is None else turn.gate.as_log(),
        "decision": turn.decision,
        "final": turn.final,
        "final_by_user": turn.final_by_user,
        "exit": status,
        "pipestatus": pipestatus,
        # The writer sets this itself, from the labels.
        "tainted": any(item["label"] == "untrusted" for item in context),
        "passthrough": turn.passthrough,
        "sudo_cache_warm": turn.sudo_cache_warm,
        "secret_output": turn.secret_output,
        "confirm_ms": turn.confirm_ms,
    }
    if turn.event is not None:
        record["event"] = _plain(turn.event)
    return record


def _timestamp(moment: datetime) -> str:
    """``moment`` in the fixed shape ``YYYY-MM-DDTHH:MM:SS.mmm±HH:MM``."""
    if not isinstance(moment, datetime):
        raise ValueError("session log: the turn's `ts` is not a datetime")
    offset = moment.utcoffset()
    if offset is None:
        raise ValueError("session log: the turn's `ts` has no UTC offset")
    try:
        if offset % timedelta(minutes=1):
            # The shape has no place for the seconds of an offset: write the same moment
            # in UTC.
            moment = moment.astimezone(timezone.utc)
        return moment.isoformat(timespec="milliseconds")
    except (OverflowError, ValueError):
        raise ValueError("session log: the turn's `ts` cannot be written") from None


def _proposal(value: object) -> dict[str, str] | None:
    """The parsed proposal in the JSON shape of spec ``proposal/v1``."""
    if value is None:
        return None
    if isinstance(value, proposal_format.Command):
        return {"kind": "command", "command": value.command, "risk": value.risk}
    if isinstance(value, proposal_format.Answer):
        return {"kind": value.kind, "reason": value.reason}
    raise ValueError("session log: the turn's `proposal` is not a parsed proposal")


def _plain(value: object) -> Any:
    """A copy of ``value`` made of dicts, lists, strings, integers, booleans and None only.
    The copy is what gets checked and written, so a later change by the caller cannot slip
    past the check."""
    if value is None or isinstance(value, (str, bool)) or type(value) is int:
        return value
    if isinstance(value, Mapping) and all(isinstance(key, str) for key in value):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    raise ValueError("session log: the turn's `event` is not valid")


# --- the whole-record check (ADR-0030 §4) -----------------------------------------------

_ITEM = object()  # the path step into a list
# Text that bash reads or the user typed. Every other string is "other", or "derived" for
# the value of a context item of a derived kind, or "command" for the value of a context
# item of the kinds `command` and `history`. A `command` item is the text an earlier turn
# submitted, which that turn's record held as `final` under the same rules. A `history`
# item is made of the `input.text` and the `final` of an earlier record (#79), which that
# record held under the same rules too. The walk reaches every string whatever its place;
# these places only select the filter's rules for it.
_COMMAND_PLACES = frozenset({("input", "text"), ("final",), ("proposal", "command")})
COMMAND_KINDS = ("command", "history")


def _texts(value: object, place: tuple = ()) -> Iterator[tuple[str, str]]:
    """Every string in ``value``, keys included, with the filter kind for its place."""
    if isinstance(value, str):
        yield value, "command" if place in _COMMAND_PLACES else "other"
    elif isinstance(value, dict):
        rules = None
        if place == ("context", _ITEM):
            kind = value.get("kind")
            if isinstance(kind, str):
                rules = "derived" if kind in DERIVED_KINDS else (
                    "command" if kind in COMMAND_KINDS else None)
        for key, item in value.items():
            yield key, "other"
            if rules and key == "value" and isinstance(item, str):
                yield item, rules
            else:
                yield from _texts(item, place + (key,))
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item, place + (_ITEM,))
    elif not (value is None or isinstance(value, (bool, int))):
        raise ValueError("session log: the record holds a value that JSON cannot carry")


def _storable(record: dict[str, Any], filter_context: secret_filter.Context,
              seeds: secret_filter.SeedSet) -> bool:
    """Every string of ``record`` is clean. Anything else, a filter failure included, is
    not storable."""
    checked: set[tuple[str, str]] = set()
    for text, kind in _texts(record):
        if (text, kind) in checked:
            continue
        checked.add((text, kind))
        verdict = secret_filter.check(text, kind, context=filter_context, seeds=seeds)
        if verdict is not secret_filter.Verdict.CLEAN:
            return False
    return True


# --- the schema: one judgement for the writer and the reader ----------------------------

_TS_SHAPE = "0000-00-00T00:00:00.000+00:00"  # 0: a digit; +: a sign; the rest as written
_DIGITS = frozenset("0123456789")


def _is_int(value: object) -> bool:
    return type(value) is int  # not a bool, not a float


def _is_timestamp(value: object) -> bool:
    if not isinstance(value, str) or len(value) != len(_TS_SHAPE):
        return False
    for char, shape in zip(value, _TS_SHAPE):
        if shape == "0":
            if char not in _DIGITS:
                return False
        elif shape == "+":
            if char not in "+-":
                return False
        elif char != shape:
            return False
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def _fault(record: dict[str, Any]) -> str | None:
    """The name of the first field of ``record`` that breaks the v2 schema, or ``None``.
    ``build`` uses it on what it made and ``parse_line`` on what it read, so a line the
    writer wrote always parses back."""
    if not (_is_int(record.get("v")) and record["v"] == VERSION):
        return "v"
    omitted = record.get("omitted")
    if not isinstance(omitted, bool):
        return "omitted"
    if omitted:
        if set(record) != set(OMITTED_KEYS):
            return "omitted"
    else:
        for key in FULL_KEYS:
            if key not in record:
                return key
    if not _is_timestamp(record["ts"]):
        return "ts"
    seq = record["seq"]
    if seq is not None and not _is_int(seq):
        return "seq"
    for key in ("tainted", "secret_output", "passthrough"):
        if not isinstance(record[key], bool):
            return key
    return None if omitted else _full_fault(record)


def _full_fault(record: dict[str, Any]) -> str | None:
    entered = record["input"]
    if not (isinstance(entered, dict) and entered.get("mode") in INPUT_MODES
            and isinstance(entered["mode"], str) and isinstance(entered.get("text"), str)):
        return "input"
    context = record["context"]
    if not isinstance(context, list):
        return "context"
    for item in context:
        if not (isinstance(item, dict) and isinstance(item.get("kind"), str)
                and isinstance(item.get("label"), str) and item["label"] in LABELS
                and isinstance(item.get("value"), str)):
            return "context"
    if record["tainted"] != any(item["label"] == "untrusted" for item in context):
        return "tainted"
    if not _is_proposal(record["proposal"]):
        return "proposal"
    if not _is_gate(record["gate"]):
        return "gate"
    decision = record["decision"]
    if not (isinstance(decision, str) and decision in DECISIONS):
        return "decision"
    if record["final"] is not None and not isinstance(record["final"], str):
        return "final"
    # `ran` and `edited` say that a text was submitted: the record holds that text. And
    # a command that ran (it has a sequence number) was submitted (spec §2 rules 2 and 4).
    submitted = decision in _SUBMITTED
    if submitted and record["final"] is None:
        return "final"
    if record["seq"] is not None and not submitted:
        return "decision"
    if entered["mode"] in _NO_COMMAND_MODES and decision != "none":
        return "decision"  # a `?` line and a `:` line submit nothing (spec §5 rule 3)
    for key in ("clean_room", "final_by_user", "sudo_cache_warm"):
        if not isinstance(record[key], bool):
            return key
    # Nothing ran: no sequence number, no exit status, no pipe statuses.
    status, pipestatus = record["exit"], record["pipestatus"]
    if (status is None) != (record["seq"] is None) or not (status is None or _is_int(status)):
        return "exit"
    if not (isinstance(pipestatus, list) and all(_is_int(item) for item in pipestatus)
            and not (status is None and pipestatus)):
        return "pipestatus"
    confirm_ms = record["confirm_ms"]
    if confirm_ms is not None and not (_is_int(confirm_ms) and confirm_ms >= 0):
        return "confirm_ms"
    if "event" in record:
        event = record["event"]
        if not (isinstance(event, dict) and isinstance(event.get("type"), str)):
            return "event"
    return None


def _is_proposal(value: object) -> bool:
    """``None``, or a proposal as spec ``proposal/v1`` rule 2 shapes it."""
    if value is None:
        return True
    if not isinstance(value, dict) or not isinstance(value.get("kind"), str):
        return False
    if value["kind"] == "command":
        return isinstance(value.get("command"), str) and isinstance(value.get("risk"), str)
    return value["kind"] in proposal_format.KINDS and isinstance(value.get("reason"), str)


def _is_gate(value: object) -> bool:
    if value is None:
        return True
    return (isinstance(value, dict) and isinstance(value.get("class"), str)
            and isinstance(value.get("reasons"), list)
            and all(isinstance(reason, str) for reason in value["reasons"])
            and isinstance(value.get("rejected"), bool))


# --- one line ---------------------------------------------------------------------------


def encode(record: dict[str, Any]) -> bytes:
    """``record`` as one line: compact JSON in UTF-8, ending in LF. JSON writes every
    control character of a string as an escape, so the only LF is the one at the end."""
    text = json.dumps(record, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    return (text + "\n").encode("utf-8")


class _NotARecord(Exception):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise _NotARecord("duplicate key")
    return dict(pairs)


def _no_constant(name: str) -> Any:
    raise _NotARecord(f"non-JSON number {name}")


def parse_line(line: str | bytes) -> dict[str, Any] | None:
    """The record in one line of a session file, or ``None`` when the line is no record.

    No record: text that is not UTF-8 or not JSON, a value that is not an object, an
    object whose ``v`` is not 2, and a v2 object that is neither a valid full record nor a
    valid omitted record (an omitted record with an eighth key, a ``tainted`` that is not
    a boolean, an object that repeats a key). A full record may hold fields this version
    does not know; they are returned as they are.
    """
    if isinstance(line, (bytes, bytearray)):
        try:
            line = bytes(line).decode("utf-8")
        except UnicodeDecodeError:
            return None
    if not isinstance(line, str):
        return None
    line = line.removesuffix("\n")
    if "\n" in line:
        return None  # more than one line
    try:
        record = json.loads(line, object_pairs_hook=_no_duplicates,
                            parse_constant=_no_constant)
    except (ValueError, RecursionError, _NotARecord):
        return None
    if not isinstance(record, dict) or _fault(record) is not None:
        return None
    return record


# --- the file ---------------------------------------------------------------------------

_DIR_FLAGS = os.O_DIRECTORY | os.O_CLOEXEC
# For a directory above `sessions`: search permission is enough to pass through it.
_PASS_FLAGS = _DIR_FLAGS | getattr(os, "O_PATH", os.O_RDONLY)
_FILE_FLAGS = (os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
               | os.O_CLOEXEC)


class SessionLog:
    """The log file of one session.

    Creating a ``SessionLog`` touches nothing on disk. The first ``write`` creates the
    directories that are missing and the file. ``started`` (now, by default) names the
    file; it must carry a UTC offset.
    """

    def __init__(self, *, env: Mapping[str, str] | None = None,
                 started: datetime | None = None) -> None:
        started = datetime.now(timezone.utc) if started is None else started
        if not isinstance(started, datetime) or started.utcoffset() is None:
            raise ValueError("session log: `started` has no UTC offset")
        self._stamp = started.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self._fd: int | None = None
        self._size = 0  # bytes written so far; nothing else writes to the file
        self._failed: str | None = None
        self.directory: Path | None = None
        self.path: Path | None = None  # set when the file exists
        try:
            self.directory = sessions_dir(env)
        except (OSError, RuntimeError, KeyError):  # no HOME and no home directory entry
            self._failed = "session log: no home directory to put it under"

    @property
    def usable(self) -> bool:
        """False once opening or writing has failed, and after ``close``."""
        return self._failed is None

    def write(self, turn: Turn, *, filter_context: secret_filter.Context,
              seeds: secret_filter.SeedSet) -> dict[str, Any]:
        """Append the record of ``turn`` as one line and return it (see ``build``).

        Raises ``ValueError`` for facts that break the schema; nothing is written and the
        writer stays usable. Raises ``SessionLogError`` when the directory or the file
        cannot be used or the write fails; no partial line is left and every later call
        raises it again.
        """
        if self._failed is not None:
            raise SessionLogError(self._failed)
        record = build(turn, filter_context=filter_context, seeds=seeds)
        line = encode(record)
        if self._fd is None:
            self._open()
        self._append(line)
        return record

    def close(self) -> None:
        """Close the file. A later ``write`` raises ``SessionLogError``."""
        if self._failed is None:
            self._failed = "session log: the writer is closed"
        if self._fd is not None:
            fd, self._fd = self._fd, None
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> SessionLog:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _fail(self, what: str, exc: OSError | None = None) -> SessionLogError:
        """Mark the writer unusable and return the error to raise."""
        detail = f": {exc.strerror or exc}" if exc is not None else ""
        message = f"session log: {what}{detail}"
        self.close()
        self._failed = message
        return SessionLogError(message)

    def _open(self) -> None:
        directory = self.directory
        if directory is None or not directory.is_absolute():
            raise self._fail(f"{directory} is not an absolute path")
        try:
            dir_fd = _open_private_dir(directory)
        except _Refused as exc:
            raise self._fail(f"{directory}: {exc}") from None
        except OSError as exc:
            raise self._fail(f"cannot use {directory}", exc) from None
        try:
            for _ in range(_NAME_ATTEMPTS):
                name = f"{self._stamp}-{secrets.token_hex(4)}.jsonl"
                try:
                    # O_EXCL: the name must be new, so a file or link someone put there
                    # is never opened. The mode argument never exceeds 0600.
                    fd = os.open(name, _FILE_FLAGS, FILE_MODE, dir_fd=dir_fd)
                except FileExistsError:
                    continue
                except OSError as exc:
                    raise self._fail(f"cannot create a file in {directory}", exc) from None
                break
            else:
                raise self._fail(f"cannot create a file in {directory}: the name is taken")
        finally:
            os.close(dir_fd)
        self._fd = fd
        try:
            found = os.fstat(fd)
            if not stat.S_ISREG(found.st_mode) or found.st_uid != os.geteuid():
                raise self._fail(f"{directory / name} is not a plain file of this user")
            if stat.S_IMODE(found.st_mode) != FILE_MODE:
                # A umask that takes an owner bit away. The file was never wider than 0600.
                os.fchmod(fd, FILE_MODE)
        except OSError as exc:
            raise self._fail(f"cannot use {directory / name}", exc) from None
        self.path = directory / name

    def _append(self, line: bytes) -> None:
        assert self._fd is not None
        try:
            if os.write(self._fd, line) != len(line):
                raise OSError(errno.EIO, "the line was written only in part")
        except OSError as exc:
            # Take back what reached the file, so no partial line stays. If that fails
            # too, the part has no closing brace and no reader takes it for a record.
            try:
                os.ftruncate(self._fd, self._size)
            except OSError:
                pass
            raise self._fail(f"cannot write {self.path}", exc) from None
        self._size += len(line)


class _Refused(Exception):
    """The sessions directory is not one the writer may use."""


def _open_private_dir(directory: Path) -> int:
    """A descriptor of ``directory``, whose last component is ``sessions``.

    The path is walked from the root, one component at a time, each opened relative to the
    one before. A missing directory is created with mode 0700. The last one must be a
    real directory of this user, not a symbolic link, and loses its group and other bits;
    everything is checked on the open descriptor, so it cannot be swapped afterwards.
    """
    parts = directory.parts
    fd = os.open(parts[0], _PASS_FLAGS)
    try:
        for index, name in enumerate(parts[1:], start=2):
            child = _enter(fd, name, last=index == len(parts))
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def _enter(parent: int, name: str, *, last: bool, again: bool = False) -> int:
    """Open the directory ``name`` inside ``parent``, creating it if it is missing."""
    own_flags = _DIR_FLAGS | os.O_RDONLY | os.O_NOFOLLOW
    created = False
    try:
        # A directory above `sessions` is the user's: a link there is followed.
        fd = os.open(name, own_flags if last else _PASS_FLAGS, dir_fd=parent)
    except FileNotFoundError:
        try:
            os.mkdir(name, DIRECTORY_MODE, dir_fd=parent)  # never wider than 0700
        except FileExistsError:
            # Another session made it between the two calls. It is opened and checked
            # like a directory that was there before, once: a name that exists and
            # still cannot be opened (a dangling link) is an error.
            if again:
                raise
            return _enter(parent, name, last=last, again=True)
        created = True
        try:
            fd = os.open(name, own_flags, dir_fd=parent)
        except PermissionError:
            # A umask that takes the owner's read or search bit away. Python answers
            # ValueError where the platform cannot leave a link unfollowed.
            try:
                os.chmod(name, DIRECTORY_MODE, dir_fd=parent, follow_symlinks=False)
            except (ValueError, NotImplementedError):
                raise PermissionError(
                    errno.EACCES, "cannot set the mode of a new directory") from None
            fd = os.open(name, own_flags, dir_fd=parent)
    except OSError as exc:
        if last and exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise _Refused("not a real directory") from None
        raise
    if not (created or last):
        return fd
    try:
        found = os.fstat(fd)
        if not stat.S_ISDIR(found.st_mode) or found.st_uid != os.geteuid():
            raise _Refused("not a directory of this user")
        mode = stat.S_IMODE(found.st_mode)
        wanted = DIRECTORY_MODE if created else mode & DIRECTORY_MODE
        if mode != wanted:
            os.fchmod(fd, wanted)
    except BaseException:
        os.close(fd)
        raise
    return fd


# --- reading (spec §7.1) ----------------------------------------------------------------

# The budgets of one pass over the session files. Retrieval makes one pass for each model
# request, so together they bound the time a request waits for its history.
# - Files: the 16 newest sessions. The name starts with the session's start time, so the
#   newest are found without opening a file; older sessions are less likely to match what
#   the user does now.
# - Bytes of one file: 1 MiB, the secret filter's input bound. A record is rarely above
#   1 KiB (its largest part is an output tail of at most 4096 bytes), so this is a session
#   of a thousand turns or more. A larger file is skipped whole: reading a part of it
#   would need a rule for which part.
# - Bytes of one line: 64 KiB. The writer's largest line is a few times the output cap.
# - Lines in all: 4096, each handed to the JSON parser once.
# - Directory entries: the listing has to be read to its end to find the newest names. A
#   directory with more entries than this is not read at all.
READ_MAX_FILES = 16
READ_MAX_FILE_BYTES = 1 << 20
READ_MAX_LINE_BYTES = 1 << 16
READ_MAX_LINES = 4096
READ_MAX_ENTRIES = 1 << 16

_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY
# A mode with one of these bits lets someone other than the owner change the content.
_OTHERS_WRITE = stat.S_IWGRP | stat.S_IWOTH
_NAME_STAMP = "00000000T000000Z-"  # 0: a digit; the rest as written
_NAME_HEX = frozenset("0123456789abcdef")
_NAME_SUFFIX = ".jsonl"


def _is_session_name(name: object) -> bool:
    """``name`` has the shape the writer gives a session file (spec §6.4)."""
    if not isinstance(name, str) or len(name) != len(_NAME_STAMP) + 8 + len(_NAME_SUFFIX):
        return False
    for char, shape in zip(name, _NAME_STAMP):
        if (char not in _DIGITS) if shape == "0" else (char != shape):
            return False
    digits = name[len(_NAME_STAMP):-len(_NAME_SUFFIX)]
    return name.endswith(_NAME_SUFFIX) and all(char in _NAME_HEX for char in digits)


def _open_for_reading(directory: Path) -> int:
    """A descriptor of the ``sessions`` directory, for reading only.

    The walk is the writer's (``_open_private_dir``), without its changes: nothing is
    created and no mode is set. The last component must be a real directory of this user,
    not a symbolic link, and not writable by group or others: in such a directory another
    user could put or replace files. Raises ``OSError`` or ``_Refused``."""
    parts = directory.parts
    fd = os.open(parts[0], _PASS_FLAGS)
    try:
        for index, name in enumerate(parts[1:], start=2):
            last = index == len(parts)
            flags = _DIR_FLAGS | os.O_RDONLY | os.O_NOFOLLOW if last else _PASS_FLAGS
            child = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        found = os.fstat(fd)
        if (len(parts) < 2 or not stat.S_ISDIR(found.st_mode)
                or found.st_uid != os.geteuid() or found.st_mode & _OTHERS_WRITE):
            raise _Refused("not a private directory of this user")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _newest_names(dir_fd: int) -> list[str]:
    """The names of the newest session files in the directory, newest first, at most
    ``READ_MAX_FILES``. The order is that of the names, which start with the session's
    start time; no file is opened and no file time is read. An empty list when the
    directory has more than ``READ_MAX_ENTRIES`` entries."""
    names: list[str] = []
    with os.scandir(dir_fd) as entries:  # it reads through its own copy of the descriptor
        for count, entry in enumerate(entries, start=1):
            if count > READ_MAX_ENTRIES:
                return []
            if _is_session_name(entry.name):
                names.append(entry.name)
                if len(names) > 2 * READ_MAX_FILES:
                    names = sorted(names, reverse=True)[:READ_MAX_FILES]
    return sorted(names, reverse=True)[:READ_MAX_FILES]


def _read_file(dir_fd: int, name: str) -> bytes | None:
    """The bytes of the session file ``name``, or None when it is not a file the reader
    may use: it must be a regular file of this user, not a symbolic link, not writable by
    group or others, and at most ``READ_MAX_FILE_BYTES`` long. All of this is checked on
    the open descriptor."""
    try:
        fd = os.open(name, _READ_FLAGS, dir_fd=dir_fd)
    except OSError:  # a symbolic link gives ELOOP
        return None
    try:
        found = os.fstat(fd)
        if (not stat.S_ISREG(found.st_mode) or found.st_uid != os.geteuid()
                or found.st_mode & _OTHERS_WRITE or found.st_size > READ_MAX_FILE_BYTES):
            return None
        data = bytearray()
        while len(data) <= READ_MAX_FILE_BYTES:
            chunk = os.read(fd, READ_MAX_FILE_BYTES + 1 - len(data))
            if not chunk:
                return bytes(data)
            data += chunk
        return None  # the file grew past the budget while it was read
    except OSError:
        return None
    finally:
        os.close(fd)


def read_records(env: Mapping[str, str] | None = None) -> Iterator[dict[str, Any]]:
    """The records of the user's session files under ``sessions_dir(env)``, newest first:
    the newest file first, and in a file the last line first. Full and omitted records
    are both given, each as ``parse_line`` returned it.

    The reader never raises and never changes anything on disk. It gives nothing for a
    directory that is missing, is a symbolic link, belongs to another user or is writable
    by group or others. It skips a file that ``_read_file`` refuses, a line that is no
    record (spec §7.1), a line longer than ``READ_MAX_LINE_BYTES``, and bytes after the
    last LF of a file, which are no whole line. It stops at the budgets above.

    The file of a session that is still running is read like any other: its earlier turns
    are the newest history there is."""
    try:
        directory = sessions_dir(env)
        if not directory.is_absolute():
            return
        dir_fd = _open_for_reading(directory)
    except (OSError, RuntimeError, KeyError, ValueError, _Refused):
        return
    try:
        try:
            names = _newest_names(dir_fd)
        except OSError:
            return
        lines_left = READ_MAX_LINES
        for name in names:
            data = _read_file(dir_fd, name)
            if data is None:
                continue
            lines = data.split(b"\n")
            lines.pop()  # what follows the last LF: nothing, or a line that is not whole
            for line in reversed(lines):
                if lines_left <= 0:
                    return
                if len(line) > READ_MAX_LINE_BYTES:
                    continue
                lines_left -= 1
                record = parse_line(line)
                if record is not None:
                    yield record
    finally:
        os.close(dir_fd)
