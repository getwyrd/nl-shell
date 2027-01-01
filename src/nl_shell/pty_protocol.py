"""pty-protocol v1 (``docs/design/specs/pty-protocol/v1.md``): records (§2), the snapshot
(§3), sequencing and degraded mode (§4) and which commands may be sent (§5).

Pure logic with no I/O: ``session.py`` feeds it the bytes read from the control channel
(fd 3 in bash). Exit codes and completion come only from here, never from PTY text.
"""

from __future__ import annotations

import dataclasses
import enum
import re
from typing import Callable

PASTE_START = b"\x1b[200~"
PASTE_END = b"\x1b[201~"

# A record longer than this is malformed rather than buffered forever.
MAX_RECORD = 1 << 20

# Record types every snapshot carries (§3), in no required order.
SNAPSHOT_TYPES = ("F", "L", "T", "B", "X", "P", "J", "H", "V", "O", "N")

# O and N are bounded (§3): when bash's text for one is longer than FIELD_LIMIT (bytes, as
# the hook counts them under LC_ALL=C), the hook sends FIELD_TOO_LONG in its place. Encoded,
# such a record stays well under MAX_RECORD, so a large environment never degrades the
# session; it only leaves the field unknown.
FIELD_LIMIT = 128 * 1024
FIELD_TOO_LONG = "too long"

# What an N record holds in place of the text the session wants in no record
# (`ProtocolTracker.masked`: this start's SUDO_PROMPT value, which N would list).
FIELD_MASKED = b"<the session's sudo prompt>"

# The variables O reports as set or unset, in this order (policy-gate v1 §7.8 rows 30, 49
# and 56). Unset means `declare -p` finds no variable of that name at all.
STATE_VARIABLES = ("BASH_COMPAT", "EXECIGNORE", "auto_resume")

# The start report (§1.2, §2): written once, at the first prompt, before the first
# snapshot's records. It is not part of a snapshot.
START_REPORT = "C"
KNOWN_TYPES = frozenset(("S", "D", "E", START_REPORT) + SNAPSHOT_TYPES)

# At most 18 digits: int() raises past 4300, and a malformed record must degrade (§4.2).
_NUM = r"\d{1,18}"
_NUMERIC = {
    "S": re.compile(_NUM),
    "D": re.compile(rf"{_NUM} {_NUM}(?: {_NUM})*"),
    "J": re.compile(_NUM),
}
# The one reversible free-text encoding (§2).
_ESCAPES = {"\\": "\\", "n": "\n", "r": "\r"}


class ProtocolError(Exception):
    """A control-channel record that does not follow pty-protocol v1 §2."""


class CommandRefused(ValueError):
    """A command that pty-protocol v1 §5.2 forbids sending; nothing was written to the PTY."""


@dataclasses.dataclass(frozen=True)
class Record:
    type: str
    fields: str  # everything after "<type> ", "" when there is nothing


@dataclasses.dataclass(frozen=True)
class Done:
    """A ``D`` record: the command finished, or nothing ran (§2, §4.1)."""

    seq: int
    status: int
    pipestatus: tuple[int, ...]


@dataclasses.dataclass(frozen=True)
class Outside:
    """What nl-shell read about bash from outside it, for one snapshot (§3, outside
    readings). ``error`` says why a reading could not be taken; the session then degrades."""

    cwd: str | None = None  # /proc/<pid>/cwd, None when no path names that directory
    mappings: frozenset[str] | None = None  # the executable lines of /proc/<pid>/maps
    error: str | None = None


@dataclasses.dataclass(frozen=True)
class ShellState:
    """The session state that the gate's live-session step needs besides ``F``, ``L``,
    ``T``, ``B``, ``X``, ``P``, ``H`` and ``V`` (policy-gate v1 §7.8), as values a caller
    can read without knowing the wire format.

    Every attribute fails closed: ``None``, ``False`` or a name missing from
    ``unset_variables`` means "not proven", never "fine". The default instance proves
    nothing. ``cwd`` is untrusted text (a directory name can hold any byte but NUL)."""

    # BASH_VERSINFO's major, minor and patch level (row 1). bash keeps it readonly.
    bash_version: tuple[int, int, int] | None = None
    # The `set -o` options that are on (SHELLOPTS) and the `shopt` options that are on
    # (BASHOPTS), by bash's own names (rows 17-20, 25, 26, 28, 30, 40). Both are readonly.
    set_options: frozenset[str] | None = None
    shopt_options: frozenset[str] | None = None
    # Which of STATE_VARIABLES do not exist (rows 30, 49, 56).
    unset_variables: frozenset[str] = frozenset()
    # The exported environment is known and equals the baseline's, PWD and OLDPWD aside
    # (row 58).
    environment_is_baseline: bool = False
    # bash's executable mappings are known and are those of the first prompt: no builtin
    # was loaded with `enable -f` and is still mapped (row 51).
    mappings_are_baseline: bool = False
    # bash's working directory, for `gate.classify(cwd=…)` (row 46).
    cwd: str | None = None


@dataclasses.dataclass(frozen=True)
class Snapshot:
    """The session state reported before a prompt (§3). Text fields are decoded."""

    seq: int
    functions: tuple[str, ...]  # F: `compgen -A function`, one name per line
    aliases: str  # L: `alias -p`
    traps: str  # T: `trap -p`
    disabled_builtins: str  # B: `enable -n`
    extdebug: str  # X: `shopt -p extdebug`
    path: str  # P: `$PATH`
    stopped_jobs: int  # J: number of stopped jobs
    hooks: str  # H: `declare -p` / `declare -f` text of nl-shell's hooks and their state
    variables: str  # V: `declare -p` text of the pager and loader variables
    # O: bash's release, its options and whether each of STATE_VARIABLES is set, then
    # their `declare -p` text. N: `declare -px` without PWD and OLDPWD, then the exported
    # functions. Either is FIELD_TOO_LONG when bash's text was over FIELD_LIMIT. Both are
    # raw text; ``state`` holds what they prove. ``environment`` holds the value of every
    # exported variable, credentials included, so it stays out of the snapshot's ``repr``:
    # a snapshot that ends up in a message or a traceback must not carry them.
    options: str = ""
    environment: str = dataclasses.field(default="", repr=False)
    mappings: frozenset[str] | None = None  # the outside reading, None when not taken
    state: ShellState = ShellState()


class Phase(enum.Enum):
    BASELINE = "waiting for the first snapshot"
    IDLE = "idle"
    SENT = "waiting for the start record"
    RUNNING = "waiting for the done record"
    SNAPSHOT = "reading the snapshot"
    DEGRADED = "degraded"


def decode_field(text: str) -> str:
    """Undo the §2 free-text encoding. Raises :class:`ProtocolError` on a bad escape."""
    if "\\" not in text:
        return text
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        nxt = text[i + 1 : i + 2]
        if nxt not in _ESCAPES:
            raise ProtocolError(f"bad escape {text[i:i + 2]!r} in a free-text field")
        out.append(_ESCAPES[nxt])
        i += 2
    return "".join(out)


def parse_record(line: bytes) -> Record:
    """Parse one record, without its trailing ``\\n``. Raises :class:`ProtocolError`."""
    if b"\r" in line:
        raise ProtocolError("record contains a carriage return")
    if len(line) > MAX_RECORD:
        raise ProtocolError("record is too long")
    text = line.decode("utf-8", "surrogateescape")
    if not text or not ("A" <= text[0] <= "Z"):
        raise ProtocolError(f"record does not start with a one-letter type: {text[:40]!r}")
    if len(text) > 1 and text[1] != " ":
        raise ProtocolError(f"record type is longer than one letter: {text[:40]!r}")
    rtype, fields = text[0], text[2:]
    if rtype == "E" and len(text) != 1:
        raise ProtocolError("E record has fields")
    pattern = _NUMERIC.get(rtype)
    if pattern is not None and not pattern.fullmatch(fields):
        raise ProtocolError(f"malformed {rtype} record: {text[:80]!r}")
    if rtype == START_REPORT or (rtype in SNAPSHOT_TYPES and rtype != "J"):
        decode_field(fields)  # validates the escapes
    return Record(rtype, fields)


# The first lines of O, which hold no text a command can choose: the `declare -p` lines of
# BASH_VERSINFO, SHELLOPTS and BASHOPTS, which bash keeps readonly; whether the hook turns
# `expand_aliases` back on when it ends (it turns the option off while it runs, so BASHOPTS
# never lists it there); then one line per name in STATE_VARIABLES.
_O_VERSION = re.compile(
    r'declare -[A-Za-z]*r[A-Za-z]* BASH_VERSINFO=\(\[0\]="(\d{1,4})" \[1\]="(\d{1,4})"'
    r' \[2\]="(\d{1,6})"(?: \[\d\]="[^"\\]*")*\)'
)
_O_NAMES = r'declare -[A-Za-z]*r[A-Za-z]* %s="((?:[a-z0-9_-]+(?::[a-z0-9_-]+)*)?)"'
_O_SHELLOPTS = re.compile(_O_NAMES % "SHELLOPTS")
_O_BASHOPTS = re.compile(_O_NAMES % "BASHOPTS")
_O_ALIASES = {"expand_aliases on": {"expand_aliases"}, "expand_aliases off": set()}
_O_HEAD = 4  # the lines before the STATE_VARIABLES lines


def parse_options(text: str) -> ShellState:
    """What the ``O`` text proves (§3): bash's release, the options as they are when the
    next line starts, and which of ``STATE_VARIABLES`` are unset. Only the first lines are
    read, in their fixed order, and each must have exactly the form the hook writes; the
    rest of the text is the variables' ``declare -p`` output, which a command can fill
    with anything. Text in any other form proves nothing."""
    lines = text.split("\n")
    if len(lines) < _O_HEAD + len(STATE_VARIABLES):
        return ShellState()
    version = _O_VERSION.fullmatch(lines[0])
    set_options = _O_SHELLOPTS.fullmatch(lines[1])
    shopt_options = _O_BASHOPTS.fullmatch(lines[2])
    aliases = _O_ALIASES.get(lines[3])
    if version is None or set_options is None or shopt_options is None or aliases is None:
        return ShellState()
    unset = set()
    for name, line in zip(STATE_VARIABLES, lines[_O_HEAD:]):
        if line == f"{name} unset":
            unset.add(name)
        elif line not in (f"{name} set", f"{name} unknown"):
            return ShellState()
    return ShellState(
        bash_version=(int(version[1]), int(version[2]), int(version[3])),
        set_options=frozenset(filter(None, set_options[1].split(":"))),
        shopt_options=frozenset(filter(None, shopt_options[1].split(":"))) | aliases,
        unset_variables=frozenset(unset),
    )


def _known(text: str) -> bool:
    """A bounded field's text is bash's own: not empty (a hook whose builtins all failed)
    and not the text sent for one over the bound."""
    return text not in ("", FIELD_TOO_LONG)


def _seq_line(seq: int) -> str:
    """The end of the ``declare -p __nls_seq`` line in ``H`` when the counter is ``seq``."""
    return f' __nls_seq="{seq}"\n'


def expected_hooks(baseline: Snapshot, seq: int) -> str:
    """The ``H`` a healthy session reports at ``seq``: the baseline's, byte for byte, with
    the sequence counter's value set to ``seq`` (§3, §4.2)."""
    return baseline.hooks.replace(
        _seq_line(baseline.seq), _seq_line(seq), 1
    )


def check_command(command: str | bytes) -> bytes:
    """The bytes to paste for ``command``, or :class:`CommandRefused` (§5.2): no paste
    end, ESC or other C0 control except TAB and LF. An empty command is allowed (§4.1)."""
    data = command.encode("utf-8") if isinstance(command, str) else bytes(command)
    if PASTE_END in data:
        raise CommandRefused("command contains the paste-end sequence ESC [201~")
    for byte in data:
        if byte < 0x20 and byte not in (0x09, 0x0A):
            raise CommandRefused(f"command contains the control character 0x{byte:02x}")
    return data


class ProtocolTracker:
    """The §4 state machine. ``feed`` takes raw pipe bytes and returns the events they
    completed: ``("S", n)``, ``("D", Done)``, ``("E", Snapshot)``. Degraded mode is sticky
    and keeps the first reason and its code (``degraded_code``, spec §4.2: which check
    fired). Unknown record types are ignored (§Versioning).

    Each snapshot carries ``state`` (:class:`ShellState`): what ``O`` proves, whether ``N``
    equals the baseline's, and the outside readings, compared with the baseline's.

    ``start_report`` is the text of the ``C`` record (§1.2, §2): what the first prompt
    found before it removed the start-up files' traps and ``bind -x`` bindings. It is
    accepted once, among the records of the first snapshot; anywhere else it is a record
    out of order. The tracker does not require it: the session does (``_start_hooks``).

    ``command_over`` answers what §6.2 asks about the command in flight: its ``D`` came, or
    the channel broke (closed, or a malformed or out-of-order record), so that a ``D`` can no
    longer be recognised. It is kept up to date in degraded mode too, as a session can
    degrade for a reason outside the channel while the command still runs."""

    def __init__(
        self,
        on_record: Callable[[bytes], None] | None = None,
        outside: Callable[[], Outside] | None = None,
    ):
        """``outside`` takes the outside readings (§3) for a snapshot; it is called at the
        ``E`` of every snapshot but the first, whose readings the session takes at the
        first prompt and hands to :meth:`first_prompt`."""
        self._outside = outside
        # Text to replace by FIELD_MASKED in every N record before the record is kept or
        # handed to ``on_record`` (§3); None: nothing. The session sets it at each start.
        self.masked: bytes | None = None
        self.phase = Phase.BASELINE
        self.seq = 0  # sequence number of the last finished command
        self.baseline: Snapshot | None = None
        self.snapshot: Snapshot | None = None
        # The text of the start report (`C`), None if bash sent none.
        self.start_report: str | None = None
        self.done: Done | None = None
        self.started = False  # an `S` came for the command in flight
        self.command_over = False
        self.degraded_reason: str | None = None
        self.degraded_code: str | None = None
        self._on_record = on_record
        self._buf = bytearray()
        self._fields: dict[str, str] = {}
        self._degraded_in = self.phase  # the phase it degraded in: _watch goes on from there

    @property
    def degraded(self) -> bool:
        return self.phase is Phase.DEGRADED

    def degrade(self, reason: str, code: str = "other") -> None:
        if self.phase is not Phase.DEGRADED:
            self._degraded_in = self.phase
            self.phase = Phase.DEGRADED
            self.degraded_reason = reason
            self.degraded_code = code

    def command_sent(self) -> None:
        if self.phase is not Phase.IDLE:
            raise RuntimeError(f"cannot send a command while {self.phase.value}")
        self.done = None
        self.started = False
        self.command_over = False
        self.phase = Phase.SENT

    def eof(self) -> None:
        self.command_over = True
        self.degrade("the control channel closed")

    def feed(self, data: bytes) -> list[tuple[str, object]]:
        events: list[tuple[str, object]] = []
        if self.degraded:
            if not self.command_over:
                self._watch(data)
            return events
        self._buf += data
        while not self.degraded:
            end = self._buf.find(b"\n")
            if end < 0:
                if len(self._buf) > MAX_RECORD:
                    self.degrade("malformed control record: record is too long")
                break
            line = bytes(self._buf[: end + 1])
            del self._buf[: end + 1]
            if self.masked and line.startswith(b"N "):
                line = line.replace(self.masked, FIELD_MASKED)
            if self._on_record is not None:
                self._on_record(line)
            event = self._handle(line[:-1])
            if event is not None:
                events.append(event)
        if self.degraded:
            self.command_over = True  # by a record: the channel can't be followed any more
        return events

    def _watch(self, data: bytes) -> None:
        """The session degraded for a reason outside the channel. Follow the records on, by
        the same rules, only to learn whether the command is over."""
        rest = ProtocolTracker()
        rest.seq, rest.phase, rest._buf = self.seq, self._degraded_in, self._buf
        rest.feed(data)
        self._degraded_in, self.done, self.command_over = rest.phase, rest.done, rest.command_over

    def _handle(self, line: bytes) -> tuple[str, object] | None:
        try:
            return self._sequence(parse_record(line))
        except (ProtocolError, ValueError) as exc:
            self.degrade(f"malformed control record: {exc}")
            return None

    def _sequence(self, record: Record) -> tuple[str, object] | None:
        rtype = record.type
        if rtype not in KNOWN_TYPES:
            return None
        phase = self.phase
        nxt = self.seq + 1
        if phase is Phase.BASELINE:
            if rtype == "D" and self._done(record).seq == 0:
                self.phase = Phase.SNAPSHOT
                return None
            return self._out_of_order(rtype, "before the first snapshot")
        if phase is Phase.IDLE:
            return self._out_of_order(rtype, "while no command was running")
        if phase is Phase.SENT:
            if rtype == "S" and int(record.fields) == nxt:
                self.started = True
                self.phase = Phase.RUNNING
                return ("S", nxt)
            if rtype == "D":
                # §4.1: `D n+1` without `S n+1`: nothing ran.
                return self._finish(record, nxt)
            return self._out_of_order(rtype, f"while waiting for 'S {nxt}'")
        if phase is Phase.RUNNING:
            if rtype == "D":
                return self._finish(record, nxt)
            if rtype == "S" and int(record.fields) == nxt:
                return None  # the next line of the same multi-line command
            return self._out_of_order(rtype, f"while waiting for 'D {nxt}'")
        # Phase.SNAPSHOT
        if rtype == START_REPORT:
            # Only in the first snapshot, and once: later it is a record out of order.
            if self.baseline is not None:
                return self._out_of_order(rtype, "after the first snapshot")
            if self.start_report is not None:
                return self._out_of_order(rtype, "twice")
            self.start_report = decode_field(record.fields)
            return None
        if rtype in SNAPSHOT_TYPES:
            if rtype in self._fields:
                return self._out_of_order(rtype, "twice in one snapshot")
            self._fields[rtype] = record.fields
            return None
        if rtype == "E":
            return self._end_snapshot()
        return self._out_of_order(rtype, "inside a snapshot")

    def first_prompt(self, outside: Outside) -> None:
        """Complete the baseline with the outside readings taken at the first prompt (§3).
        Later snapshots are compared with them."""
        baseline = self.baseline
        assert baseline is not None
        completed = self._with_outside(baseline, outside, None)
        if self.snapshot is baseline:
            self.snapshot = completed
        self.baseline = completed
        if outside.error is not None:
            self.degrade(outside.error, "outside-check")

    @staticmethod
    def _with_outside(snapshot: Snapshot, outside: Outside, baseline: Snapshot | None) -> Snapshot:
        """``snapshot`` with its ``state``: what its ``O`` proves, and its ``N`` and the
        outside readings compared with ``baseline``'s (None: it is the baseline itself).
        Equal to the baseline counts only when both sides are known."""
        environment = _known(snapshot.environment)
        mappings = outside.mappings is not None
        if baseline is not None:
            environment = (
                environment
                and _known(baseline.environment)
                and snapshot.environment == baseline.environment
            )
            mappings = mappings and outside.mappings == baseline.mappings
        state = dataclasses.replace(
            parse_options(snapshot.options),
            environment_is_baseline=environment,
            mappings_are_baseline=mappings,
            cwd=outside.cwd,
        )
        return dataclasses.replace(snapshot, mappings=outside.mappings, state=state)

    def _finish(self, record: Record, nxt: int) -> tuple[str, object] | None:
        done = self._done(record)
        if done.seq != nxt:
            return self._out_of_order("D", f"with sequence number {done.seq}, expected {nxt}")
        self.done = done
        self.command_over = True
        self.phase = Phase.SNAPSHOT
        return ("D", done)

    def _out_of_order(self, rtype: str, where: str) -> None:
        self.degrade(f"control record '{rtype}' arrived out of order ({where})")
        return None

    @staticmethod
    def _done(record: Record) -> Done:
        numbers = [int(n) for n in record.fields.split(" ")]
        return Done(numbers[0], numbers[1], tuple(numbers[2:]))

    def _end_snapshot(self) -> tuple[str, object] | None:
        fields, self._fields = self._fields, {}
        missing = [t for t in SNAPSHOT_TYPES if t not in fields]
        if missing:
            self.degrade(f"snapshot is missing record(s) {', '.join(missing)}", "missing-record")
            return None
        text = {t: decode_field(v) for t, v in fields.items() if t != "J"}
        outside = None
        if self.baseline is not None and self._outside is not None:
            outside = self._outside()
        snapshot = Snapshot(
            seq=self.done.seq if self.done is not None else 0,
            functions=tuple(name for name in text["F"].split("\n") if name),
            aliases=text["L"],
            traps=text["T"],
            disabled_builtins=text["B"],
            extdebug=text["X"],
            path=text["P"],
            stopped_jobs=int(fields["J"]),
            hooks=text["H"],
            variables=text["V"],
            options=text["O"],
            environment=text["N"],
        )
        if self.baseline is not None:
            snapshot = self._with_outside(snapshot, outside or Outside(), self.baseline)
        self.snapshot = snapshot
        if self.baseline is None:
            if snapshot.hooks.count(_seq_line(snapshot.seq)) != 1:
                self.degrade("the baseline's H does not report the sequence counter")
                return None
            self.baseline = snapshot
        elif snapshot.hooks != expected_hooks(self.baseline, snapshot.seq):
            self.degrade(
                "nl-shell's hooks changed (PROMPT_COMMAND, PS0, PS1/PS2, TERM, promptvars,"
                " the hook functions, their state variables or the saved user hook):"
                " the snapshot's H differs from the baseline",
                "h-changed",
            )
            return None
        elif outside is not None and outside.error is not None:
            self.degrade(outside.error, "outside-check")
            return None
        self.seq = snapshot.seq
        self.phase = Phase.IDLE
        return ("E", snapshot)
