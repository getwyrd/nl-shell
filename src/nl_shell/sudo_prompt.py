"""Recognising a privilege password prompt in PTY output (ADR-0015 points 1, 2 and 4).

Two prompts count, and nothing else does:

- **The session's sudo prompt.** nl-shell chooses a value per session
  (:func:`make_session_prompt`) and exports it as ``SUDO_PROMPT``. sudo-rs does not print
  the value as given: it wraps it, ``[sudo: <value>] Password: ``. The detector looks for
  the wrapper around this session's own value. The bare value, the wrapper around other
  text (the stock prompt, a ``-p`` prompt, another session's value) and the prompt of any
  other sudo implementation are ordinary output.
- **The PAM password prompt** of ``su`` and ``pkexec``, ``Password: `` at the start of a
  line, and only when the caller allows it for the running command.

The bytes were recorded on the target (``sudo-pty-vectors.toml`` in the target folder).
They are written out here as a rule per sudo implementation; this module reads no target
file.

:class:`PromptDetector` reads the output of one command in whatever pieces the PTY hands
over, and never sees input. From the first byte of a recognised prompt to the end of that
line is the **protected span**: the prompt, the feedback asterisks sudo-rs writes for each
typed character and the backspace-space-backspace sequences that erase them. No byte of a
span is returned and none is kept. Everything else is returned unchanged and in order.

The detector only reports. Whether a prompt may start passthrough is decided by its
caller, which also needs the gate's class of the running command (ADR-0015 point 1).

:class:`Passthrough` is that decision for one running command. ``Session.run`` makes one
only when its caller handed in the gate's ``privileged`` result for exactly the command
text, and the terminal side of the run (``nl_shell.session_terminal``) passes the
command's output through it and tells it about every forwarded key, without the key.
"""

from __future__ import annotations

import copy
import enum
import re
import secrets

__all__ = ["Passthrough", "PromptDetector", "PromptKind", "make_session_prompt"]

# The value nl-shell exports as SUDO_PROMPT (ADR-0015 point 2).
_SESSION_PROMPT = re.compile(r"\[nl-shell sudo [0-9a-f]{16}\] password: ")

# What each sudo implementation writes before and after the SUDO_PROMPT value. The match
# ends with the value's closing part: the text after it on the line comes from PAM and
# may read differently in another locale.
_SUDO_WRAPPERS: dict[str, tuple[bytes, bytes]] = {
    "sudo-rs": (b"[sudo: ", b"] "),
}

# What `su` and `pkexec` ask with, through PAM.
_PAM_PROMPT = b"Password: "

_LF = b"\n"


def make_session_prompt() -> str:
    """A new ``SUDO_PROMPT`` value for one session: 16 random hex characters in the ADR's
    fixed text."""
    return f"[nl-shell sudo {secrets.token_hex(8)}] password: "


class PromptKind(enum.Enum):
    SESSION_SUDO = "the session's sudo prompt"
    PAM = "a PAM password prompt"


class PromptDetector:
    """Takes the privilege prompt lines out of one command's PTY output.

    ``session_prompt`` is this session's ``SUDO_PROMPT`` value, ``sudo_implementation``
    the name the target declares (``[sudo] implementation`` in ``target.toml``), and
    ``allow_pam`` says whether the running command may ask with the PAM prompt (only
    ``su`` and ``pkexec`` may). The first byte fed must be the first byte of the command's
    output, which counts as the start of a line. After that a line starts after a line
    feed, and a span ends with the next line feed; a carriage return alone does neither.

    After each :meth:`feed` the caller can read what happened: :attr:`open` is the kind of
    the span that is open now, :attr:`opened` counts the spans opened so far by kind, and
    :attr:`closed` counts the spans whose line end has come.
    """

    def __init__(self, session_prompt: str, *, sudo_implementation: str,
                 allow_pam: bool = False) -> None:
        if not isinstance(session_prompt, str) or not _SESSION_PROMPT.fullmatch(session_prompt):
            raise ValueError("not a session prompt value (see make_session_prompt)")
        wrapper = _SUDO_WRAPPERS.get(sudo_implementation)
        # None: the prompt of this implementation is not known, so none is recognised.
        self._sudo: bytes | None = None
        if wrapper is not None:
            self._sudo = wrapper[0] + session_prompt.encode("ascii") + wrapper[1]
        self._pam: bytes | None = _PAM_PROMPT if allow_pam else None
        self._open: PromptKind | None = None
        self._opened = {kind: 0 for kind in PromptKind}
        self._closed = 0
        # Bytes at the end of what was fed that may be the start of a prompt; never bytes
        # of a span. Shorter than the longest prompt looked for.
        self._held = b""
        # Whether the first held byte, or else the next byte fed, starts a line.
        self._line_start = True

    @property
    def open(self) -> PromptKind | None:
        """The kind of the protected span that is open, None outside a span."""
        return self._open

    @property
    def opened(self) -> dict[PromptKind, int]:
        """How many spans have opened so far, by kind."""
        return dict(self._opened)

    @property
    def closed(self) -> int:
        """How many spans have ended at a line end."""
        return self._closed

    def feed(self, data: bytes) -> bytes:
        """Take the next piece of output; return the bytes that are free to be captured.

        Bytes of a protected span are dropped. Bytes that may still turn out to be the
        start of a prompt are held back until the next piece, or :meth:`flush`, decides.
        """
        buf = self._held + bytes(data)
        self._held = b""
        released = bytearray()
        pos = 0
        while True:
            if self._open is not None:
                end = buf.find(_LF, pos)
                if end < 0:
                    # The line has not ended: the rest belongs to the span and is dropped.
                    self._line_start = False
                    return bytes(released)
                pos = end + 1
                self._open = None
                self._closed += 1
                continue
            found = self._next_prompt(buf, pos)
            if found is None:
                break
            start, kind, length = found
            released += buf[pos:start]
            self._open = kind
            self._opened[kind] += 1
            pos = start + length
        cut = len(buf) - self._undecided(buf, pos)
        released += buf[pos:cut]
        self._line_start = self._starts_line(buf, cut)
        self._held = buf[cut:]
        return bytes(released)

    def flush(self) -> bytes:
        """The output has ended: return what was held back. An unfinished prompt is not a
        prompt. Inside a span there is nothing to return, and :attr:`open` stays set."""
        held, self._held = self._held, b""
        if held:
            self._line_start = False  # the start of a prompt holds no line end
        return held

    def _starts_line(self, buf: bytes, index: int) -> bool:
        if index == 0:
            return self._line_start
        return buf[index - 1 : index] == _LF

    def _next_prompt(self, buf: bytes, pos: int) -> tuple[int, PromptKind, int] | None:
        """The first prompt in ``buf`` at or after ``pos``: its index, kind and length."""
        found = None
        if self._sudo is not None:
            index = buf.find(self._sudo, pos)
            if index >= 0:
                found = (index, PromptKind.SESSION_SUDO, len(self._sudo))
        if self._pam is not None:
            index = buf.find(self._pam, pos)
            while index >= 0 and (found is None or index < found[0]):
                if self._starts_line(buf, index):
                    return index, PromptKind.PAM, len(self._pam)
                index = buf.find(self._pam, index + 1)
        return found

    def _undecided(self, buf: bytes, pos: int) -> int:
        """How many bytes at the end of ``buf``, none before ``pos``, may be the start of
        a prompt whose rest has not arrived."""
        available = len(buf) - pos
        held = 0
        if self._sudo is not None:
            for size in range(min(len(self._sudo) - 1, available), 0, -1):
                if self._sudo.startswith(buf[len(buf) - size :]):
                    held = size
                    break
        if self._pam is not None:
            for size in range(min(len(self._pam) - 1, available), held, -1):
                start = len(buf) - size
                if self._pam.startswith(buf[start:]) and self._starts_line(buf, start):
                    held = size
                    break
        return held


class _Keys(enum.Enum):
    """What was forwarded to the PTY while the open prompt line was open."""

    NONE = "nothing"
    TYPING = "bytes, no line end yet"
    ENTERED = "bytes that end with their only line end"
    UNCLEAR = "bytes after a line end, or written while echo was on"


class Passthrough:
    """Sudo passthrough for one running command (ADR-0015 points 1 and 4): what of its
    output may be captured.

    Make one only for a command the gate classed ``privileged`` (``Session.run`` checks
    that). The arguments are those of :class:`PromptDetector`. :meth:`output` takes the
    command's output as the PTY hands it over and returns the bytes that may be captured;
    :meth:`forwarded` is told of every write of typed input to the PTY. From the first
    recognised prompt on, :attr:`happened` is true; nothing printed turns it off, and the
    rules below hold until the command's done record ends the run.

    - A prompt line (the protected span) is never returned.
    - Capture goes on after the span only if all of this holds: it is the first span of
      the command; it is the session's sudo prompt, not a PAM prompt; and what was
      forwarded while it was open is nothing at all, or bytes that end with their one and
      only line end (CR or LF: the password and Enter), each write made while the PTY had
      echo off. Then none of those bytes is in the output that follows.
    - In every other case capture is over for the rest of the command: a second prompt, a
      PAM prompt, a key after Enter (it may have arrived after echo was back on), a key
      written while echo was on or could not be read, a span that ended without Enter
      (Ctrl-C), and any key forwarded while no span was open, before or after the prompt.
      That last case is the rule for every command (ADR-0014): capture stops at the first
      forwarded key.

    No typed byte is handed to this class: :meth:`forwarded` gets a count, the position of
    the first line end and the PTY's echo setting.
    """

    def __init__(self, session_prompt: str, *, sudo_implementation: str,
                 allow_pam: bool = False) -> None:
        self._detector = PromptDetector(
            session_prompt, sudo_implementation=sudo_implementation, allow_pam=allow_pam)
        self._spans = 0
        self._keys = _Keys.NONE
        # Capture is over for the rest of the command. Never set back.
        self._stopped = False

    @property
    def happened(self) -> bool:
        """A privilege prompt was recognised in this command's output."""
        return self._spans > 0

    @property
    def open(self) -> bool:
        """A prompt line is open: its line end has not come yet."""
        return self._detector.open is not None

    def output(self, data: bytes) -> bytes:
        """Take the next piece of the command's output; return what may be captured."""
        if self._stopped:
            # Nothing more is captured; the detector still says whether a prompt came.
            before = sum(self._detector.opened.values())
            self._detector.feed(data)
            self._spans += sum(self._detector.opened.values()) - before
            return b""
        kept = bytearray()
        start = 0
        whole = True
        while start < len(data) and not self._stopped:
            if whole and self._detector.open is None:
                # Most pieces hold no prompt. Whether this one does shows on a copy of the
                # detector; if it does not, the copy is the detector from now on.
                trial = copy.deepcopy(self._detector)
                released = trial.feed(data[start:])
                if trial.opened == self._detector.opened:
                    self._detector = trial
                    return bytes(kept + released)
                whole = False
            # A prompt is open or starts further on. Up to the end of its line the piece
            # is fed a line at a time: a span ends at a line feed, so what one line
            # releases lies before the prompt that starts in it.
            end = data.find(_LF, start) + 1 or len(data)
            closed = self._detector.closed
            kept += self._line(data[start:end])
            start = end
            whole = self._detector.closed != closed  # past that prompt's line
        if start < len(data):
            self.output(data[start:])  # capture stopped inside this piece
        return bytes(kept)

    def end_of_output(self) -> bytes:
        """The output has ended: what the detector held back, if it may be captured."""
        held = self._detector.flush()
        return b"" if self._stopped else held

    def forwarded(self, count: int, line_end: int, *, echo_off: bool) -> None:
        """``count`` bytes of typed input were written to the PTY. ``line_end`` is the
        index of the first CR or LF among them, -1 if there is none. ``echo_off``: the
        PTY had echo off just before the write; pass False when that is not known."""
        if count <= 0:
            return
        if self._detector.open is None:
            self._stopped = True  # the rule for every command: the echo may follow
        elif self._keys is _Keys.UNCLEAR:
            pass
        elif echo_off is not True:
            self._keys = _Keys.UNCLEAR  # the prompt's program is no longer reading it
        elif self._keys is _Keys.ENTERED or 0 <= line_end < count - 1:
            self._keys = _Keys.UNCLEAR
        elif line_end == count - 1:
            self._keys = _Keys.ENTERED
        else:
            self._keys = _Keys.TYPING

    def _line(self, piece: bytes) -> bytes:
        """Feed at most one line while capture is on. What it releases lies before any
        prompt in it."""
        was_open = self._detector.open is not None
        before = self._detector.opened
        released = self._detector.feed(piece)
        started = [kind for kind, count in self._detector.opened.items() if count != before[kind]]
        if started:
            self._spans += 1
            self._keys = _Keys.NONE
            if self._spans > 1 or started != [PromptKind.SESSION_SUDO]:
                self._stopped = True
        if (was_open or started) and self._detector.open is None:
            # The prompt's line has ended.
            if self._keys not in (_Keys.NONE, _Keys.ENTERED):
                self._stopped = True
            self._keys = _Keys.NONE
        return released
