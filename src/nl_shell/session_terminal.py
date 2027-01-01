"""Terminal ownership while a command runs (pty-protocol v1 §6, ADR-0014 Decision 4).

``Session.run(command, terminal=Terminal(fd))`` hands the user's real terminal to the
command between sending the paste and its ``D`` record:

- the real terminal is put in raw mode and every byte typed on it goes to the PTY master
  unchanged; no forwarded byte is logged, captured or kept (§6.1). Bytes typed before the
  paste are discarded, and bytes still queued in nl-shell when ``D`` arrives are dropped;
- the copy of PTY output goes through :class:`OutputFilter`, which takes out what must not
  reach a real terminal (clipboard and title strings, requests the terminal answers,
  concealed text); the capture stays raw;
- PTY output is copied to the real terminal and captured, except on the alternate screen:
  capture stops on ``ESC [?1049h``, ``ESC [?47h`` or ``ESC [?1047h`` and resumes only on
  the reset of the same mode, wherever the mode appears in the sequence (§6.2). The copy
  never blocks the session: it is queued, written through a non-blocking description of
  nl-shell's own (the terminal's shared fds keep their flags) only when the real terminal
  takes it, and dropped past ``MIRROR_LIMIT`` or when the terminal stops reading, so
  ``D``, ``E`` and the caller's timeout still come; ``CommandResult.mirror_dropped``
  says when that happened;
- on ``SIGWINCH`` the real terminal's size is copied to the PTY (§6.3);
- control keys travel as bytes (§6.4): raw mode turns the real terminal's own signal keys
  off, so Ctrl-C reaches the PTY's line discipline as ``\\x03``;
- the real terminal's settings are put back on every exit path (§6.5).

Once a byte has been forwarded, the rest of that command's output is not captured, and
``CommandResult.input_forwarded`` says so: the output now holds the echo of what was
typed (decision 7 of #10). Forwarded input that the command did not read is discarded by
the prompt hook before bash reads its next line (decision 6, the drain in
``nl_shell.session.RCFILE``).

The one exception is sudo passthrough (ADR-0015, spec §6.1): for a command the gate classed
``privileged``, the session hands :meth:`_Ownership.protect` a
``nl_shell.sudo_prompt.Passthrough``. It takes the privilege prompt line out of the
capture, and after the session's own sudo prompt it lets the capture go on from the next
line, if the password and Enter were all that was typed. It is told how many bytes each
write forwarded, where their first line end was and whether the PTY had echo off just
before, never the bytes.

The real terminal is given by its fds, so tests can use an ``os.openpty()`` pair. Only
the standard library is imported here.
"""

from __future__ import annotations

import fcntl
import os
import re
import select
import signal
import stat
import struct
import termios
import threading
import time
import tty

__all__ = ["OutputFilter", "Terminal"]

# Forwarded input goes to the session master in writes of at most this many bytes, and the
# control channel is checked before every one of them (the brief of #102).
CHUNK = 1024

# The copy of PTY output waiting for the real terminal (§6.2) holds at most this much;
# more is dropped (the capture keeps it). At the end of a run the rest is written for at
# most MIRROR_SETTLE seconds, and only while the terminal keeps taking bytes.
MIRROR_LIMIT = 1 << 20
MIRROR_SETTLE = 1.0
_MIRROR_STALL = 0.25
# Without a description of its own (see ``_open_private``) the copy is written only when
# ``select`` says the terminal has room, and at most this much at a time.
_SHARED_CHUNK = 256

# The alternate-screen modes (xterm: 1049 saves the cursor and clears, 47 and 1047 do not).
# A terminal acts on them anywhere in a DEC private mode sequence: alone (``ESC [?1049h``),
# among other parameters (``ESC [?25;1049h``), with leading zeros (``ESC [?01049h``), or
# after U+009B, the 8-bit CSI. So the whole parameter list is parsed. The real terminal is
# taken to decode UTF-8, where U+009B is the two bytes C2 9B. Any other ``0x9b`` is text: a
# byte of another character (``Û`` is C3 9B), or a lone byte, which the terminal shows as
# U+FFFD and does not act on. If a lone one counted, output could fake a reset (#164).
_ALT_MODES = frozenset({47, 1047, 1049})
# C2 always starts a character in UTF-8, so C2 9B is U+009B whatever comes before it.
_PRIVATE_MODE = re.compile(rb"(?:\x1b\[|\xc2\x9b)\?([0-9;]*)([hl])")
# The end of a read that may be the start of such a sequence, split across reads.
_PRIVATE_MODE_START = re.compile(
    rb"(?:\x1b(?:\[(?:\?[0-9;]*)?)?|\xc2(?:\x9b(?:\?[0-9;]*)?)?)\Z"
)
# At most this much is held back waiting for the rest of a split sequence.
_HOLD_LIMIT = 4096


def _held_tail(buf: bytes) -> int:
    """How many bytes at the end of ``buf`` may be the start of a private mode sequence
    split across reads."""
    match = _PRIVATE_MODE_START.search(buf[-_HOLD_LIMIT:])
    return len(match.group(0)) if match else 0


def _alt_modes(params: bytes) -> list[int]:
    """The alternate-screen modes in a private mode parameter list, in order."""
    modes = []
    for param in params.split(b";"):
        digits = param.lstrip(b"0")
        if 0 < len(digits) <= 4 and int(digits) in _ALT_MODES:
            modes.append(int(digits))
    return modes


class _AltScreen:
    """Drops the output that a program draws on the alternate screen from the capture
    (§6.2). Capture stops at a set sequence and resumes after the reset of the SAME mode;
    a reset of another mode, or a second set, changes nothing."""

    def __init__(self) -> None:
        self.mode: int | None = None  # the alternate-screen mode in use, None: main screen
        self._held = b""

    def filter(self, data: bytes) -> bytes:
        buf = self._held + data
        self._held = b""
        kept = bytearray()
        pos = 0
        for match in _PRIVATE_MODE.finditer(buf):
            before = self.mode
            if before is None:
                kept += buf[pos : match.start()]
            action = match.group(2)
            for mode in _alt_modes(match.group(1)):
                if action == b"h" and self.mode is None:
                    self.mode = mode
                elif action == b"l" and self.mode == mode:
                    self.mode = None
            if before is None and self.mode is None:
                kept += match.group(0)  # no switch: plain output on the main screen
            pos = match.end()
        rest = buf[pos:]
        held = _held_tail(rest)
        if held:
            self._held, rest = rest[-held:], rest[:-held]
        if self.mode is None:
            kept += rest
        return bytes(kept)

    def flush(self) -> bytes:
        held, self._held = self._held, b""
        return held if self.mode is None else b""


# ----- what of a command's output may reach the real terminal (§6.2, #163) --
#
# The filter sends only text and complete escape sequences. One that is cut short by another
# control, or that no terminal defines, has no effect there and is dropped whole: if its
# start were sent, the text after a removed sequence could complete it (``ESC [``, a removed
# ``ESC [6n``, then the text ``6n``).

# The longest string or sequence the filter removes or waits for, from the first byte of
# its introducer to the last of its end. Past it the filter is back in ordinary text.
SEQUENCE_LIMIT = 4096

# Text: controls other than ENQ and ESC, and whole UTF-8 characters, including the C1
# controls (C2 80 to C2 9F) other than the string introducers, CSI and DECID.
_TEXT = re.compile(
    rb"(?:[\x00-\x04\x06-\x1a\x1c-\x7f]++"
    rb"|\xc2[\x80-\x8f\x91-\x97\x99\x9c\xa0-\xbf]|[\xc3-\xdf][\x80-\xbf]"
    rb"|\xe0[\xa0-\xbf][\x80-\xbf]|\xed[\x80-\x9f][\x80-\xbf]"
    rb"|[\xe1-\xec\xee\xef][\x80-\xbf]{2}"
    rb"|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}"
    rb"|\xf4[\x80-\x8f][\x80-\xbf]{2})++"
)
# A character whose last bytes are still to come, at the end of a read.
_PARTIAL_CHAR = re.compile(
    rb"(?:[\xc2-\xdf]|\xe0[\xa0-\xbf]?|\xed[\x80-\x9f]?|[\xe1-\xec\xee\xef][\x80-\xbf]?"
    rb"|\xf0(?:[\x90-\xbf][\x80-\xbf]?)?|[\xf1-\xf3][\x80-\xbf]{0,2}"
    rb"|\xf4(?:[\x80-\x8f][\x80-\xbf]?)?)\Z"
)
# A terminal acts on a control character inside a sequence and then goes on with the
# sequence, so the patterns allow them there (all but CAN, SUB and ESC, which end it).
_ESCAPE = re.compile(rb"\x1b([\x00-\x17\x19\x1c-\x2f\x7f]*+)([\x30-\x7e])?")
_CSI_REST = re.compile(rb"([\x00-\x17\x19\x1c-\x3f\x7f]*+)([\x40-\x7e])?")
# Private marker, parameters, intermediate.
_CSI_BODY = re.compile(rb"([<=>?]?)([0-9:;]*)([ -/]?)")
_CONTROLS = bytes(range(0x20)) + b"\x7f"
_NOT_CONTROLS = b"\x05\x1b" + bytes(range(0x20, 0x100))  # what never stays on its own
_RAW_C1 = bytes(range(0x80, 0xA0))

# The second byte of the 7-bit form and of the C1 form (after C2) of each string
# introducer. ``ESC k`` is the title string of tmux and screen; it has no C1 form.
_STRINGS = frozenset(b"]PX^_k")
_C1_STRINGS = frozenset(b"\x9d\x90\x98\x9e\x9f")
_STRING_END = re.compile(rb"[\x18\x1a\x1b]|\xc2\x9c")
_OSC_END = re.compile(rb"[\x07\x18\x1a\x1b]|\xc2\x9c")

# Control sequences the copy never sends, as intermediate + final byte, with the private
# markers they count for (None: any).
_REMOVED_CSI: dict[bytes, tuple[bytes, ...] | None] = {
    b"c": (b"", b">", b"="),  # device attributes (``CSI ? c`` is Linux's cursor shape)
    b"n": (b"", b"?"),  # status and cursor position reports
    b"$p": None,  # DECRQM, mode state
    b"x": None,  # DECREQTPARM
    b"q": (b">",),  # XTVERSION
    b" q": (b">",),  # kitty's multiple cursors query
    b"u": (b"?",),  # kitty's keyboard query
    b"*y": None,  # DECRQCRA, checksum of a screen area
    b"t": None,  # window operations and reports
    b"i": None,  # printing
    # Conceal without SGR: xterm takes attribute 8 for a rectangle.
    b"$r": None,  # DECCARA, set attributes
    b"$t": None,  # DECRARA, reverse attributes
    # Other requests that xterm or a VT answers.
    b"m": (b"?",),  # XTQMODKEYS
    b"g": (b"?",),  # XTQFMTKEYS
    b"S": (b"?",),  # XTSMGRAPHICS
    b"#S": None,  # XTTITLEPOS, position on the title stack
    b"#R": None,  # XTREPORTCOLORS
    b"#|": None,  # XTREPORTSGR
    b"'|": None,  # DECRQLP, locator position
    b'"v': None,  # DECRQDE, displayed extent
    b"$w": None,  # DECRQPSR, cursor and tab state
    b"$u": None,  # DECRQTSR, terminal state
    b"&u": None,  # DECRQUPSS, preferred character set
    b"+x": None,  # DECRQPKFM, function keys
    b"+p": None,  # DECSR, secure reset with a confirmation
}


def _conceals(param: bytes) -> bool:
    """An SGR parameter that is 8 (leading zeros and subparameters allowed), or that has
    no meaning and could become 8 in a parser that lets large numbers overflow."""
    digits = param.split(b":", 1)[0].lstrip(b"0")
    return digits == b"8" or len(digits) > 3


def _reveal(params: bytes) -> bytes | None:
    """SGR parameters without conceal; None if none are left (an empty list would be a
    reset). The numbers of a colour (``38;5;8``) are not conceal. An underline colour
    (58) that holds an 8 gets its colon form: terminals that don't know 58, such as xterm,
    would read ``58;5;8`` as blink and conceal, but skip ``58:5:8`` whole."""
    parts = params.split(b";")
    if not any(_conceals(part) for part in parts):
        return params
    kept: list[bytes] = []
    pos = 0
    while pos < len(parts):
        if parts[pos].lstrip(b"0") in (b"38", b"48", b"58"):
            kind = parts[pos + 1].lstrip(b"0") if pos + 1 < len(parts) else b""
            size = {b"5": 3, b"2": 5}.get(kind, 0)
            colour = parts[pos : pos + size]
            if not size or len(colour) < size or any(b":" in part for part in colour):
                break  # not a colour: terminals differ on what the rest then means
            if parts[pos].lstrip(b"0") == b"58":
                if kind == b"2":
                    colour.insert(2, b"")  # the colour space
                colour = [b":".join(colour)]
            kept += colour
            pos += size
            continue
        if not _conceals(parts[pos]):
            kept.append(parts[pos])
        pos += 1
    return b";".join(kept) if kept else None


def _sets_resize_reports(param: bytes) -> bool:
    """A private mode parameter that holds 2048, in-band resize reports. A number that is
    2048 in a parser with 16-bit or wider numbers that wrap counts too; for that, only its
    last 16 digits matter (65536 divides 10**16)."""
    return any(
        digits and int(digits[-16:]) % 65536 == 2048 for digits in param.split(b":")
    )


def _without_resize_reports(params: bytes) -> bytes | None:
    """The private modes to set without 2048; None if none are left. A terminal that has
    this mode answers at once with its size, and again at each resize."""
    parts = params.split(b";")
    kept = [part for part in parts if not _sets_resize_reports(part)]
    if len(kept) == len(parts):
        return params
    return b";".join(kept) if any(kept) else None


class OutputFilter:
    """What of a command's output may reach the real terminal (pty-protocol v1 §6.2): no
    clipboard, title or other control string, no request the terminal answers, no in-band
    resize reports, no window operation, no printing and no concealed text. Everything
    else passes unchanged.

    :meth:`feed` takes the output in any pieces and returns units: runs of text, and whole
    sequences, which a caller that drops output must drop whole. The real terminal is
    taken to decode UTF-8, as in :class:`_AltScreen`."""

    def __init__(self) -> None:
        self._held = b""  # the start of a sequence or character, split across reads
        self._left = 0  # inside a string: how many more bytes it may take
        self._string_end = _STRING_END

    def feed(self, data: bytes) -> list[bytes]:
        buf = self._held + data
        self._held = b""
        out: list[bytes] = []
        pos = 0
        while pos < len(buf):
            if self._left:
                pos = self._skip_string(buf, pos)
                continue
            text = _TEXT.match(buf, pos)
            if text:
                out.append(text.group())
                pos = text.end()
                continue
            byte = buf[pos]
            if byte == 0x1B or (byte == 0xC2 and pos + 1 < len(buf)):
                pos = self._sequence(buf, pos, out)
            elif byte == 0x05 or 0x80 <= byte <= 0x9F:
                pos += 1  # ENQ; a raw C1 byte, which is not a control in UTF-8 (#164)
            elif _PARTIAL_CHAR.match(buf, pos):
                self._held = buf[pos:]
                break
            else:
                out.append(buf[pos : pos + 1])  # not UTF-8: shown as U+FFFD
                pos += 1
        return out

    def finish(self) -> list[bytes]:
        """At the end of the output: an unfinished sequence is dropped, so it can't swallow
        what is printed next, and does not carry over."""
        held, self._held = self._held, b""
        in_string, self._left = self._left > 0, 0
        if in_string:
            return []
        if held.startswith((b"\x1b", b"\xc2\x9b")):
            held = held.translate(None, _NOT_CONTROLS)
        else:
            held = held.translate(None, _RAW_C1)  # an unfinished character
        return [held] if held else []

    def _skip_string(self, buf: bytes, pos: int) -> int:
        """Drop string bytes from ``pos``; the position where the filter goes on."""
        limit = pos + self._left
        end = self._string_end.search(buf, pos, limit)
        if end is None:
            stop = min(limit, len(buf))
            if stop < limit and buf[stop - 1] == 0xC2:
                stop -= 1  # may be the first byte of ST
                self._held = buf[stop:]
                self._left -= stop - pos
                return len(buf)
            self._left -= stop - pos
            return stop
        stop = end.end()
        if end.group() == b"\x1b" and stop < limit:
            if stop == len(buf):  # ST or a new sequence: the next byte tells
                self._held = b"\x1b"
                self._left -= end.start() - pos
                return stop
            stop = stop + 1 if buf[stop] == 0x5C else end.start()
        self._left = 0
        return stop

    def _sequence(self, buf: bytes, pos: int, out: list[bytes]) -> int:
        """Handle the sequence that starts at ``pos``: add what may be shown of it to
        ``out``, or hold it if the rest is still to come."""
        if buf[pos] == 0x1B:
            match = _ESCAPE.match(buf, pos)
            assert match is not None
            between = match.group(1).translate(None, _CONTROLS)
            final = match.group(2)
            csi = final == b"[" and not between
            string = final is not None and not between and final[0] in _STRINGS
            osc = final == b"]"
            # ``ESC % @`` and the like leave UTF-8, on which the rest of the filter relies
            # (``Û`` would then hold a CSI); ``ESC % G`` selects it.
            removed = (final == b"Z" and not between) or (
                between.startswith(b"%") and between + (final or b"") != b"%G"
            )
            end = match.end()
        else:
            second = buf[pos + 1]
            final = b""
            csi = second == 0x9B
            string = second in _C1_STRINGS
            osc = second == 0x9D
            removed = second == 0x9A  # DECID, as ESC Z
            end = pos + 2
            if not (csi or string or removed):  # a broken character, not a sequence
                out.append(buf[pos : pos + 1])
                return pos + 1
        params = b""
        if csi:
            match = _CSI_REST.match(buf, end)
            assert match is not None
            params, final = match.group(1).translate(None, _CONTROLS), match.group(2)
            end = match.end()

        size = end - pos
        if size > SEQUENCE_LIMIT or (final is None and size == SEQUENCE_LIMIT):
            end = pos + SEQUENCE_LIMIT
            removed = True
        elif final is None and end == len(buf):
            self._held = buf[pos:]
            return end
        elif string:
            self._left = SEQUENCE_LIMIT - size
            self._string_end = _OSC_END if osc else _STRING_END
            removed = True  # but not a control character inside the introducer, below
        raw = buf[pos:end]
        shown: bytes | None = raw.replace(b"\x05", b"")
        if removed or final is None:
            shown = None
        elif csi:
            body = _CSI_BODY.fullmatch(params)
            if body is None:
                shown = None  # not a form any terminal defines
            else:
                marker, numbers, intermediate = body.groups()
                markers = _REMOVED_CSI.get(intermediate + final, ())
                kept: bytes | None = numbers
                if markers is None or marker in markers:
                    kept = None
                elif marker + intermediate + final == b"m":
                    kept = _reveal(numbers)
                elif marker + intermediate + final == b"?h":
                    kept = _without_resize_reports(numbers)
                if kept is None:
                    shown = None
                elif kept != numbers:
                    intro = b"\x1b[" if raw[0] == 0x1B else b"\xc2\x9b"
                    inside = raw.translate(None, _NOT_CONTROLS)
                    if inside:
                        out.append(inside)
                    shown = intro + marker + kept + final
        if shown is None:
            # The terminal acts on the control characters inside, so they stay.
            shown = raw.translate(None, _NOT_CONTROLS)
        if shown:
            out.append(shown)
        return end


def _open_private(fd: int) -> tuple[int, bool]:
    """A non-blocking way to write to what ``fd`` refers to, without changing ``fd``.

    ``O_NONBLOCK`` belongs to the open file description, which every copy of ``fd``
    shares (on a real terminal: the login shell and its background jobs). So the terminal
    or pipe is opened again, giving nl-shell its own description; it is closed at the end
    of the run. Returns ``(fd, own)``: ``own`` is False when ``fd`` itself is returned,
    for a regular file (writes never block, and a reopen would lose its offset) or when
    nothing could be opened."""
    try:
        mode = os.fstat(fd).st_mode
    except OSError:
        return fd, False
    if stat.S_ISREG(mode):
        return fd, False
    paths = []
    if os.isatty(fd):
        try:
            paths.append(os.ttyname(fd))
        except OSError:
            pass
    paths.append(f"/proc/self/fd/{fd}")
    flags = os.O_WRONLY | os.O_NOCTTY | os.O_NONBLOCK | os.O_CLOEXEC
    for path in paths:
        try:
            return os.open(path, flags), True
        except OSError:
            continue
    return fd, False


class Terminal:
    """The user's real terminal: ``input_fd`` (a tty, put in raw mode while a command runs)
    and ``output_fd`` (where PTY output is copied; ``input_fd`` if not given)."""

    def __init__(self, input_fd: int, output_fd: int | None = None) -> None:
        self.input_fd = input_fd
        self.output_fd = input_fd if output_fd is None else output_fd

    def own(self, master_fd: int) -> "_Ownership":
        """One command's hold on this terminal (used by ``Session.run``)."""
        return _Ownership(self, master_fd)


class _Ownership:
    """The terminal side of one ``Session.run``. The session's loop drives it: it calls
    :meth:`begin` before the paste, :meth:`read_fds` / :meth:`write_fds` /
    :meth:`pump` at each turn of its loop, :meth:`stop` at the ``D`` record, passes the
    command's output through :meth:`mirror`, and through :meth:`capture` up to the first
    end-of-output marker (§6.2), and calls :meth:`end` on every way out. For a privileged
    command it calls :meth:`protect` first."""

    def __init__(self, terminal: Terminal, master_fd: int) -> None:
        self._terminal = terminal
        self._master = master_fd
        self._pending = bytearray()  # read from the real terminal, not yet written
        self._forwarding = False
        self._input_open = True
        self._output_open = True
        self._saved_mode: list | None = None
        self._master_blocking: bool | None = None
        self._out = terminal.output_fd  # where the copy is written (see begin)
        self._out_own = False  # _out is nl-shell's own description, closed in end()
        self._filter = OutputFilter()  # what of the output the copy may hold
        self._mirror = bytearray()  # filtered PTY output not yet taken by the terminal
        self.mirror_dropped = False  # some of the copy never reached the real terminal
        self._previous_winch: object = None
        self._winch_installed = False
        self._alt = _AltScreen()
        self.forwarded = False  # a byte reached the PTY: capture stopped (decision 7)
        # Sudo passthrough for this run (``nl_shell.sudo_prompt.Passthrough``); None for
        # every command the gate did not class privileged. It then decides what is captured.
        self._passthrough = None

    def protect(self, passthrough) -> None:
        """Before the paste: the gate classed this command privileged, so a privilege
        prompt in its output starts sudo passthrough (ADR-0015 point 1)."""
        self._passthrough = passthrough

    @property
    def passthrough(self) -> bool:
        """A privilege prompt was recognised in this run's output."""
        return self._passthrough is not None and self._passthrough.happened

    # ----- the window --

    def begin(self) -> None:
        """Before the paste: raw mode, drop what was typed before, follow window sizes,
        and make writes to the master non-blocking so a full tty input buffer never
        stalls the session's loop. The copy of the output goes through a non-blocking
        description of nl-shell's own, so a stuck terminal never blocks the loop either
        and the flags of the terminal's shared fds are not touched."""
        fd = self._terminal.input_fd
        self._saved_mode = termios.tcgetattr(fd)
        tty.setraw(fd, termios.TCSANOW)
        termios.tcflush(fd, termios.TCIFLUSH)  # typed before the paste: not this command's
        self._master_blocking = os.get_blocking(self._master)
        os.set_blocking(self._master, False)
        self._out, self._out_own = _open_private(self._terminal.output_fd)
        if threading.current_thread() is threading.main_thread():
            self._previous_winch = signal.signal(signal.SIGWINCH, self._on_winch)
            self._winch_installed = True
        self._copy_size()
        self._forwarding = True

    def stop(self) -> None:
        """The ``D`` record: forwarding ends; input not yet written is dropped."""
        self._forwarding = False
        self._drop_pending()

    def end(self) -> None:
        """Every way out of ``Session.run``: undo :meth:`begin`."""
        self.stop()
        self._alt = _AltScreen()
        try:
            self.settle()
            if self._winch_installed:
                signal.signal(signal.SIGWINCH, self._previous_winch)  # type: ignore[arg-type]
                self._winch_installed = False
        finally:
            try:
                if self._master_blocking is not None:
                    try:
                        os.set_blocking(self._master, self._master_blocking)
                    except OSError:
                        pass
                    self._master_blocking = None
                if self._out_own:
                    self._out_own = False
                    try:
                        os.close(self._out)
                    except OSError:
                        pass
                self._out = self._terminal.output_fd
            finally:
                if self._saved_mode is not None:
                    termios.tcsetattr(
                        self._terminal.input_fd, termios.TCSANOW, self._saved_mode
                    )
                    self._saved_mode = None

    # ----- forwarding (§6.1, §6.4) --

    def read_fds(self) -> list[int]:
        """Read the real terminal only while forwarding and nothing is queued, so input
        never piles up in nl-shell."""
        if self._forwarding and self._input_open and not self._pending:
            return [self._terminal.input_fd]
        return []

    def write_fds(self) -> list[int]:
        fds = [self._master] if self._forwarding and self._pending else []
        if self._mirror and self._output_open:
            fds.append(self._out)
        return fds

    def pump(self, readable, writable, check_control) -> None:
        """Copy queued output to the real terminal if it is ``writable``; read the real
        terminal if it is ``readable``, then write at most one chunk to the master.
        ``check_control()`` handles whatever the control channel holds and returns True
        once forwarding must stop; it runs before every write to the master."""
        if self._out in writable:
            self._write_mirror()
        if not self._forwarding:
            return
        fd = self._terminal.input_fd
        if fd in readable and not self._pending:
            try:
                data = os.read(fd, CHUNK)
            except (BlockingIOError, InterruptedError):
                data = None
            except OSError:
                data = b""
            if data == b"":
                self._input_open = False  # the real terminal went away
            elif data:
                self._pending += data
            data = None
        if not self._pending or self._master not in writable:
            return
        if check_control() or not self._forwarding:
            self.stop()
            return
        # Asked before the write: whether these bytes can be echoed (sudo passthrough).
        echo_off = (self._passthrough is not None and self._passthrough.open
                    and self._echo_is_off())
        try:
            written = os.write(self._master, self._pending[:CHUNK])
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self.stop()  # the session's PTY is gone; the session loop reports it
            return
        if written:
            self.forwarded = True
            if self._passthrough is not None:
                # It learns how many bytes went and where the first line end was. The
                # bytes are read in place: no copy of typed input is made for this.
                ends = [
                    index
                    for index in (
                        self._pending.find(b"\r", 0, written),
                        self._pending.find(b"\n", 0, written),
                    )
                    if index >= 0
                ]
                self._passthrough.forwarded(written, min(ends, default=-1), echo_off=echo_off)
            del self._pending[:written]

    def _echo_is_off(self) -> bool:
        """The session's PTY does not echo input right now. False if that cannot be read."""
        try:
            return not termios.tcgetattr(self._master)[3] & termios.ECHO
        except (termios.error, OSError):
            return False

    def _drop_pending(self) -> None:
        for i in range(len(self._pending)):
            self._pending[i] = 0
        del self._pending[:]

    # ----- output (§6.2) --

    def mirror(self, data: bytes) -> None:
        """Copy the command's output to the real terminal, filtered: queue it and write
        what the terminal takes now, without waiting. :meth:`pump` writes the rest when the
        terminal is writable. Past ``MIRROR_LIMIT`` queued bytes the copy is dropped."""
        if not self._output_open:
            return
        self._queue(self._filter.feed(data))
        self._write_mirror()

    def _queue(self, units: list[bytes]) -> None:
        """Queue what fits. A sequence is queued whole or not at all: cut in the middle, it
        would join the text queued after it, once there is room again, into another one."""
        for unit in units:
            room = MIRROR_LIMIT - len(self._mirror)
            if len(unit) > room:
                self.mirror_dropped = True
                if unit[0] != 0x1B and unit[:2] != b"\xc2\x9b":  # text: cut at a character
                    while room > 0 and 0x80 <= unit[room] <= 0xBF:
                        room -= 1
                    self._mirror += unit[: max(room, 0)]
                return
            self._mirror += unit

    def _write_mirror(self) -> bool:
        """One write of the queued copy that cannot block; True if the terminal took
        bytes."""
        if not self._mirror or not self._output_open:
            return False
        data = self._mirror
        if not self._out_own:
            # The shared fd keeps its flags (it may block): write only what fits now.
            try:
                if not select.select([], [self._out], [], 0)[1]:
                    return False
            except (OSError, ValueError):
                return False
            data = self._mirror[:_SHARED_CHUNK]
        try:
            written = os.write(self._out, data)
        except (BlockingIOError, InterruptedError):
            return False
        except OSError:
            self._output_open = False  # the real terminal went away
            self.mirror_dropped = True  # this copy, and the rest of the run's, is lost
            self._drop_mirror()
            return False
        del self._mirror[:written]
        return written > 0

    def settle(self) -> None:
        """At the end of the run: write the rest of the copy while the terminal keeps
        taking it, for at most ``MIRROR_SETTLE`` s; then drop what is left and set
        ``mirror_dropped``. ``Session`` calls it before building the result."""
        rest = self._filter.finish()  # what it held may be an echo of forwarded input
        if self._output_open:
            self._queue(rest)
        fd = self._out
        deadline = time.monotonic() + MIRROR_SETTLE
        try:
            while self._mirror and self._output_open:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                try:
                    _, ready, _ = select.select([], [fd], [], min(left, _MIRROR_STALL))
                except (OSError, ValueError):
                    break
                if not ready:
                    break  # the terminal stopped reading
                self._write_mirror()
        finally:
            if self._mirror:
                self.mirror_dropped = True
                self._drop_mirror()

    def _drop_mirror(self) -> None:
        # The copy may hold the echo of forwarded input: zeroed, like ``_pending``.
        for i in range(len(self._mirror)):
            self._mirror[i] = 0
        del self._mirror[:]

    def capture(self, data: bytes) -> bytes:
        """What of ``data`` the result may keep: nothing on the alternate screen, and
        nothing once a byte has been forwarded. In a run that may enter sudo passthrough,
        the passthrough decides instead of that second rule: it takes out the prompt
        line, and applies the rule to every key that was not typed at the prompt."""
        if self._passthrough is not None:
            return self._alt.filter(self._passthrough.output(data))
        kept = self._alt.filter(data)
        return b"" if self.forwarded else kept

    def flush(self) -> bytes:
        """At the end of the output: the bytes held back in case they started a sequence
        or a prompt."""
        if self._passthrough is not None:
            return self._alt.filter(self._passthrough.end_of_output()) + self._alt.flush()
        kept = self._alt.flush()
        return b"" if self.forwarded else kept

    # ----- window size (§6.3) --

    def _on_winch(self, signum, frame) -> None:
        self._copy_size()

    def _copy_size(self) -> None:
        try:
            size = fcntl.ioctl(self._terminal.input_fd, termios.TIOCGWINSZ, b"\0" * 8)
            rows, cols = struct.unpack("HHHH", size)[:2]
            if rows and cols:
                fcntl.ioctl(self._master, termios.TIOCSWINSZ, size)
        except OSError:
            pass  # not a terminal, or gone: the PTY keeps its size
