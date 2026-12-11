"""Scriptable confirmation for a gate verdict. The caller owns editing and execution."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from enum import Enum, auto
from typing import Protocol, TextIO

from nl_shell import gate, render
from nl_shell.gate import parse

SUDO_WARNING = "sudo credentials are cached: this command can gain root without a password."
BACKGROUND_NOTICE = "background output waiting"
SESSION_ALTERING_WARNING = "This changes the shell session: later commands may be classed differently."


class Action(Enum):
    EDIT = auto()


class Operand(Enum):
    UNKNOWN = auto()
    ABSENT = auto()


@dataclass(frozen=True)
class Assessment:
    """Verdict and metadata for this exact source and origin.

    ``operand`` is the literal first affected operand, or its availability. The optional
    ``privileged_span`` is a half-open range of character indices in that same source.
    """

    verdict: gate.Result
    operand: str | Operand = Operand.UNKNOWN
    privileged_span: tuple[int, int] | None = None
    sensitive_location: str | None = None


class Classifier(Protocol):
    def __call__(self, source: str, *, origin: str, label: str | None) -> Assessment: ...


def _command_rows(source: str, assessment: Assessment, width: int) -> Iterator[str]:
    if assessment.verdict.cls != "privileged":
        yield from render.command_rows(source, width, ascii_only=True)
        return
    start, end = assessment.privileged_span or (0, len(source))
    if not 0 <= start < end <= len(source):
        start, end = 0, len(source)
    if start:
        yield from render.command_rows(source[:start], width, ascii_only=True)
    yield from render.command_rows(
        source[start:end], width, first="  * ", continuation=" *> ", ascii_only=True
    )
    if end < len(source):
        yield from render.command_rows(source[end:], width, first="  > ", ascii_only=True)


def confirm(
    source: str,
    read: Callable[[str], str | Action],
    out: TextIO,
    *,
    width: int,
    origin: str = "typed",
    label: str | None = None,
    target_id: str | None = None,
    classify: Classifier | None = None,
    edit: Callable[[str], str] | None = None,
    sudo_warm: bool = False,
    background_waiting: bool = False,
) -> str | None:
    """Return the exact approved source, or None when no consent was recorded.

    A caller maps its edit action to ``Action.EDIT`` and provides an editor prefilled
    with the current source. Both callbacks may raise EOFError or KeyboardInterrupt
    to cancel. A literal Esc reply cancels. Read-only routing belongs to the caller.
    """
    while True:
        if classify is None:
            assessment = Assessment(gate.classify(source, origin=origin, label=label, target_id=target_id))
        else:
            assessment = classify(source, origin=origin, label=label)
        verdict = assessment.verdict
        if verdict.rejected or verdict.cls not in gate.CLASSES:
            print("Command rejected.", file=out)
            return None
        try:
            count = len(parse.shell_layer(source).invocations)
        except parse.GateFailure:
            print("Command rejected.", file=out)
            return None

        simple = verdict.cls in ("mutating", "session-altering")
        typed = verdict.cls in ("destructive", "privileged")
        required = "y" if simple else None
        operand = assessment.operand
        if typed:
            if operand is Operand.ABSENT:
                required = "yes"
            elif (
                isinstance(operand, str)
                and operand.strip().casefold() not in ("", "y", "yes", "n", "no")
                and operand not in ("\x1b", "\x03")
            ):
                required = operand

        noun = "command" if count == 1 else "commands"
        lines = [f"Confirmation: {verdict.cls} ({count} {noun})"]
        if verdict.cls == "privileged":
            lines.append("Privileged portion is marked with *.")
        elif verdict.cls == "session-altering":
            lines.append(SESSION_ALTERING_WARNING)
        try:
            lines.extend(_command_rows(source, assessment, width))
            if assessment.sensitive_location:
                lines.append("Matched sensitive location:")
                lines.extend(
                    render.command_rows(assessment.sensitive_location, width, ascii_only=True)
                )
            if typed and required is not None and isinstance(operand, str):
                lines.append("Type the literal operand to approve (escapes show characters):")
                lines.extend(render.command_rows(operand, width, ascii_only=True))
        except render.DisplayTooNarrow:
            print("Terminal too narrow to display the command safely.", file=out)
            return None

        if sudo_warm and (simple or verdict.cls == "destructive"):
            lines.append(SUDO_WARNING)
        if background_waiting:
            lines.append(BACKGROUND_NOTICE)
        print("\n".join(lines), file=out)

        if verdict.cls == "read-only":
            return None
        if required is None:
            print("Command cannot be approved with the supplied operand information.", file=out)
            return None
        if edit is not None:
            print("Choose Edit to revise the command.", file=out)
        if simple:
            prompt = "Approve with y [No]: "
        elif operand is Operand.ABSENT:
            prompt = "Type yes to approve [No]: "
        else:
            prompt = "Approve [No]: "

        try:
            reply = read(prompt)
            if reply is Action.EDIT and edit is not None:
                source = edit(source)
                origin, label = "typed", None
                continue
        except (EOFError, KeyboardInterrupt):
            return None
        return source if reply == required else None
