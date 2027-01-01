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
Nothing calls this module yet (#13).
"""

from __future__ import annotations

import enum
import re
import secrets

__all__ = ["PromptDetector", "PromptKind", "make_session_prompt"]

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
