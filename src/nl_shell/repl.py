"""The read-eval loop and the exact-source gate, review and submission boundary.

The loop also keeps the session's model state (``nl_shell.model_state``, ADR-0018
point 7). A model request that ends in a timeout or a connection error marks the model
unavailable; until the background check finds it again, a line that needs the model gets
the "Model unavailable" reply at once and no request is sent. Typed commands never look
at that state. The recovery line is written only while the read at the ``nl> `` prompt is
pending, or just before that prompt: never into a model request, a confirm or a command.
"""

from __future__ import annotations

import json
import shutil
import sys
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Protocol, TextIO

from nl_shell import agent, confirm, gate, input_modes, proposal, render
from nl_shell.gate.parse import RANK
from nl_shell.input_modes import Mode, StatusLine
from nl_shell.model_state import ModelState
from nl_shell.reader import StateItem
from nl_shell.router import Route, route
from nl_shell.session import CommandRefused, SessionError

if TYPE_CHECKING:
    from nl_shell.backend import Backend
    from nl_shell.prompts import Message, Prompts
    from nl_shell.session import CommandResult, Session, Snapshot
    from nl_shell.session_terminal import Terminal

PROMPT = "nl> "
AUTHORITY_UNAVAILABLE = "Command not submitted: execution authority unavailable."
REJECTED = "Command rejected."
DECLINED = "Command not submitted: approval not recorded."
AGENT_CLEANUP_FAILED = "Agent credential cleanup failed. Ending this session."
TOO_NARROW = "Terminal too narrow to display the command safely."
STAGE_PROMPT = "Run this proposal with y [No]: "
EDIT_PROMPT = "Edit command: "
CLEAN_LABELS = frozenset({"trusted", "local-reference"})
PROMPT_LABELS = CLEAN_LABELS | {"untrusted"}
NO_BACKEND = (
    "No model backend is configured, so nl-shell can't answer this yet: "
    "the model client arrives with #77."
)
NO_USABLE_PROPOSAL = "No usable proposal came back from the model."
# ADR-0018 point 7. The reply when a model request ends in a timeout or a connection
# error, and for every line that needs the model while it is unavailable; the reason is
# the error's own text. Then the line written once the background check finds the model
# again.
MODEL_UNAVAILABLE = "Model unavailable: {reason}."
MODEL_BACK = "Model is back."
# The reply for any other `BackendError` (an error status, a redirect, an oversized or
# malformed answer): it says nothing about whether the model is available.
SERVER_UNUSABLE = "The model server could not be used: {reason}."
# The reply when Ctrl-C ends the wait for a proposal. It says nothing about the server:
# a cancel is none of ADR-0018 point 7's reasons to call the model unavailable.
REQUEST_CANCELLED = "Model request cancelled."
REASON_TEXT = {
    "unclear-request": "the request is unclear",
    "not-a-shell-task": "this is not a shell task",
    "unsafe-request": "the request looks unsafe",
    "missing-information": "some information is missing",
}
CLARIFY = "The model needs more from you before it can propose a command: {reason}."
REFUSE = "The model will not propose a command for this: {reason}."


def show_proposal(result: object, *, width: int = 80) -> str:
    """The reply for one parsed model answer (``nl_shell.proposal.parse``)."""
    if isinstance(result, proposal.Command):
        from prompt_toolkit.utils import get_cwidth

        lines = result.command.split("\n")
        count = f"{len(lines)} line" + ("" if len(lines) == 1 else "s")
        framed = [f"Proposed command (model risk: {result.risk}, {count}):"]
        for line in lines:
            framed.extend(render.command_rows(line, width, cell_width=get_cwidth))
        return "\n".join(framed)
    if isinstance(result, proposal.Answer):
        template = CLARIFY if result.kind == "clarify" else REFUSE
        return template.format(reason=REASON_TEXT[result.reason])
    return NO_USABLE_PROPOSAL


@dataclass(frozen=True)
class Authorization:
    """Complete assessment for the supplied session and snapshot, not user consent.

    A privileged assessment must also provide the protected terminal path. The
    classification-only gate must not be wrapped as complete authority.
    """

    assessment: confirm.Assessment
    terminal: Terminal | None = None


class Authority(Protocol):
    def __call__(
        self, source: str, *, origin: str, session: Session, snapshot: Snapshot
    ) -> Authorization | None: ...


class AgentCleanup(Protocol):
    """Protected housekeeping capability supplied by trusted composition."""

    @property
    def session(self) -> Session: ...

    def invalidate(self) -> None: ...


class _AgentCleanupFailed(Exception):
    pass


@dataclass(frozen=True)
class Decision:
    source: str
    assessment: confirm.Assessment
    session: Session | None = None
    snapshot: Snapshot | None = None
    terminal: Terminal | None = None

    @property
    def rejected(self) -> bool:
        verdict = self.assessment.verdict
        return verdict.rejected or verdict.cls not in RANK

    @property
    def current(self) -> bool:
        return (
            self.session is not None
            and self.snapshot is not None
            and self.session.snapshot is self.snapshot
            and not self.session.degraded
        )

    @property
    def eligible(self) -> bool:
        return (
            not self.rejected
            and self.current
            and (self.assessment.verdict.cls != "privileged" or self.terminal is not None)
        )


class Repl:
    """One REPL session. ``read`` returns the next line or raises EOFError."""

    def __init__(
        self,
        read: Callable[[str], str],
        out: TextIO,
        status_lines: Sequence[StatusLine] = (),
        *,
        target_id: str | None = None,
        backend: Backend | None = None,
        prompts: Prompts | None = None,
        session: Session | None = None,
        authority: Authority | None = None,
        edit: Callable[[str], str] | None = None,
        agent_cleanup: AgentCleanup | None = None,
        keep_credentials: bool = False,
        model_state: ModelState | None = None,
        while_reading: Callable[[Callable[[], None]], None] | None = None,
    ) -> None:
        if backend is not None and prompts is None:
            raise ValueError("a Repl with a backend needs the prompts to build its input")
        self._read = read
        self._out = out
        # This session's own `:status` lines, after the version line
        # (see the `StatusLine` comment in nl_shell.input_modes).
        self._status_lines = tuple(status_lines)
        # No backend is the interactive default until the CLI builds the model client.
        self._target_id = target_id
        self._backend = backend
        self._prompts = prompts
        self._session = session
        self._authority = authority
        self._edit = edit
        self._agent_cleanup = agent_cleanup
        self._keep_credentials = keep_credentials
        self._status: int | None = None
        # The model input of the last request, for `:context`.
        self._last_input: tuple[Message, ...] | None = None
        # Whether the model answers. Whoever builds the session passes the state it also
        # put into `status_lines`; without one, the Repl makes its own, with the backend's
        # recovery check if it has one (`TeacherClient.healthy`).
        if model_state is None:
            model_state = ModelState.for_backend(backend)
        self._model = model_state
        # How another thread writes while `read` waits at the `nl> ` prompt: it hands over
        # a function that writes, to be called once. The default calls it where it is,
        # which is right for a `read` that draws nothing; `interactive` passes
        # prompt_toolkit's way.
        self._while_reading = while_reading or (lambda write: write())
        # True while `read(PROMPT)` is pending. The lock orders that flag, the recovery
        # line and the prompt: the line is written before the flag is set or while it is.
        self._at_prompt = False
        self._prompt_lock = threading.Lock()

    @classmethod
    def interactive(
        cls,
        status_lines: Sequence[StatusLine] = (),
        *,
        target_id: str | None = None,
        backend: Backend | None = None,
        prompts: Prompts | None = None,
        session: Session | None = None,
        authority: Authority | None = None,
        model_state: ModelState | None = None,
    ) -> "Repl":
        from prompt_toolkit import PromptSession
        from prompt_toolkit.application import run_in_terminal

        reader: PromptSession[str] = PromptSession()

        def read(prompt: str) -> str:
            # `pre_run` is called on the prompt's event loop before the prompt is drawn:
            # a recovery found since `run` last looked is written there, above it.
            return reader.prompt(prompt, pre_run=repl._write_recovery)

        def while_reading(write: Callable[[], None]) -> None:
            """Have the prompt's own event loop call ``write`` (any thread may ask).

            ``run_in_terminal`` erases the prompt, calls ``write`` and draws the prompt
            again with what was typed so far. With no prompt up, or one that ends first,
            ``write`` is not called: ``pre_run`` or ``run`` writes the line instead.
            """
            loop = reader.app.loop
            if loop is None:
                return
            context = reader.app.context
            try:
                loop.call_soon_threadsafe(
                    lambda: run_in_terminal(write),
                    context=None if context is None else context.copy(),
                )
            except RuntimeError:
                pass  # the loop closed: the prompt has ended

        repl = cls(
            read,
            sys.stdout,
            status_lines,
            target_id=target_id,
            backend=backend,
            prompts=prompts,
            session=session,
            authority=authority,
            edit=lambda source: reader.prompt(EDIT_PROMPT, default=source),
            model_state=model_state,
            while_reading=while_reading,
        )
        return repl

    def run(self) -> int:
        """Loop until an exit command or end of input. Returns the exit status.

        The background check for an unavailable model runs only while this does.
        """
        self._model.watch(self._model_recovered)
        try:
            return self._turns()
        finally:
            self._model.stop()

    def _turns(self) -> int:
        while True:
            try:
                line = self._read_line()
            except EOFError:
                return 0
            except KeyboardInterrupt:
                # Ctrl-C clears the current line, as in bash; Ctrl-D exits.
                continue
            text = line.strip()
            if not text:
                continue
            if input_modes.is_exit(text):
                return 0
            try:
                self._say(self._reply(text))
            except _AgentCleanupFailed:
                self._say(AGENT_CLEANUP_FAILED)
                return 1

    def _read_line(self) -> str:
        """Read at the ``nl> `` prompt: the one wait the recovery line may be written in."""
        with self._prompt_lock:
            if self._model.take_recovery():
                self._say(MODEL_BACK)
            self._at_prompt = True
        try:
            return self._read(PROMPT)
        finally:
            with self._prompt_lock:
                self._at_prompt = False

    def _model_recovered(self) -> None:
        """The background check found the model again. Called in the check's thread."""
        with self._prompt_lock:
            at_prompt = self._at_prompt
        # Otherwise a request, a confirm or a command is in progress, or the loop has
        # ended: the line waits for the next `nl> ` prompt, if there is one.
        if at_prompt:
            self._while_reading(self._write_recovery)

    def _write_recovery(self) -> None:
        """Write the recovery line if it is owed and the ``nl> `` read is pending."""
        with self._prompt_lock:
            if self._at_prompt and self._model.take_recovery():
                self._say(MODEL_BACK)

    def _model_failed(self, exc: Exception) -> str:
        """The reply when the backend could not get an answer (``BackendError``).

        A timeout and a connection error mark the model unavailable; any other failure
        leaves the state as it is.
        """
        from nl_shell.teacher_client import DeadlineExceeded, ServerNotRunning, TransportError

        if isinstance(exc, (DeadlineExceeded, ServerNotRunning, TransportError)):
            reason = str(exc)
            self._model.failed(reason)
            return MODEL_UNAVAILABLE.format(reason=reason)
        return SERVER_UNUSABLE.format(reason=exc)

    def _say(self, text: str) -> None:
        print(render.escape(text), file=self._out)

    def _reply(self, text: str) -> str:
        """The reply for one stripped, non-blank, non-exit line."""
        prefixed = input_modes.parse(text)
        if prefixed is None:
            if route(text) is Route.COMMAND:
                return self._review(self._assess(text, origin="typed"))
            return self._propose(text)
        if prefixed.mode is Mode.COMMAND and prefixed.payload:
            return self._review(self._assess(prefixed.payload, origin="typed"))
        if prefixed.mode is Mode.PROPOSE and prefixed.payload:
            return self._propose(prefixed.payload, staged=True)
        if prefixed.mode is Mode.AGENT and prefixed.payload:
            return self._agent(prefixed.payload)
        return input_modes.reply(prefixed, self._status_lines, self._model_input_text())

    def _assess(self, source: str, *, origin: str, label: str | None = None) -> Decision:
        session = self._session
        snapshot = session.snapshot if session is not None else None
        if session is not None and snapshot is not None and self._authority is not None:
            try:
                authorization = self._authority(
                    source, origin=origin, session=session, snapshot=snapshot
                )
            except Exception:
                # A failed security decision supplies no authority or display clearance.
                authorization = None
            if authorization is not None:
                assessment = authorization.assessment
                verdict = assessment.verdict
                if label in RANK and verdict.cls in RANK and RANK[label] > RANK[verdict.cls]:
                    assessment = replace(
                        assessment, verdict=replace(verdict, cls=label)
                    )
                return Decision(
                    source, assessment, session, snapshot, authorization.terminal
                )
        assessment = confirm.Assessment(
            gate.classify(source, origin=origin, label=label, target_id=self._target_id)
        )
        return Decision(source, assessment)

    def _review(
        self,
        decision: Decision,
        *,
        candidate: proposal.Command | None = None,
        staged: bool = False,
        untrusted: tuple[int, ...] = (),
        still_current: Callable[[], bool] | None = None,
        on_run: Callable[[CommandResult, Decision], None] | None = None,
        sudo_warm: bool = False,
    ) -> str:
        if decision.rejected:
            return REJECTED
        if still_current is not None and not still_current():
            return AUTHORITY_UNAVAILABLE
        width = shutil.get_terminal_size().columns
        if not decision.eligible or decision.session is None:
            if candidate is not None and not untrusted:
                try:
                    self._say(show_proposal(candidate, width=width))
                except render.DisplayTooNarrow:
                    self._say(TOO_NARROW)
            return AUTHORITY_UNAVAILABLE

        cls = decision.assessment.verdict.cls
        if cls == "read-only":
            approved = decision.source
            if staged:
                try:
                    rows = list(render.command_rows(decision.source, width, ascii_only=True))
                except render.DisplayTooNarrow:
                    return TOO_NARROW
                self._say("\n".join(("Staged proposal (read-only)", *rows)))
                try:
                    if self._read(STAGE_PROMPT) != "y":
                        return DECLINED
                except (EOFError, KeyboardInterrupt):
                    return DECLINED
        else:
            if untrusted:
                self._say("Suggested after reading untrusted text from:")
                for index in untrusted:
                    self._say(f"  State item #{index} (untrusted)")
            current = decision
            first_review = True
            initial_origin = "proposal" if candidate is not None else "typed"

            def classify(source: str, *, origin: str, label: str | None) -> confirm.Assessment:
                nonlocal current, first_review
                if not first_review:
                    current = self._assess(source, origin=origin, label=label)
                first_review = False
                if (
                    not current.eligible
                    or current.source != source
                    or (still_current is not None and not still_current())
                ):
                    return confirm.Assessment(gate.Result("privileged", (), True))
                return current.assessment

            def read_review(prompt: str) -> str | confirm.Action:
                reply = self._read(prompt)
                if reply == "edit" and reply != current.assessment.operand:
                    return confirm.Action.EDIT
                return reply

            approved = confirm.confirm(
                decision.source,
                read_review,
                self._out,
                width=width,
                origin=initial_origin,
                classify=classify,
                edit=self._edit or (lambda _source: self._read(EDIT_PROMPT)),
                sudo_warm=sudo_warm,
                background_waiting=decision.session.background_waiting,
            )
            decision = current
        if approved is None or approved != decision.source:
            return DECLINED
        session = decision.session
        if (
            session is None
            or session is not self._session
            or not decision.eligible
            or (still_current is not None and not still_current())
        ):
            return AUTHORITY_UNAVAILABLE
        try:
            result = session.run(approved, terminal=decision.terminal)
        except (CommandRefused, SessionError, OSError, KeyboardInterrupt):
            return "Command submission did not complete."
        if not result.ran:
            return "No command ran."
        self._status = result.status
        if on_run is not None:
            on_run(result, decision)
        return f"Command exited with status {result.status}."

    def _state_items(self) -> Sequence[StateItem]:
        """Prelabelled items for the current request, before prompt selection."""
        if self._status is None:
            return ()
        return (StateItem("trusted", f"Last command exit status: {self._status}"),)

    def _propose(self, request: str, *, staged: bool = False) -> str:
        if self._backend is None or self._prompts is None:
            return NO_BACKEND
        from nl_shell import prompts
        from nl_shell.backend import BackendError

        # Allow only canonical displayable labels. This also drops unknown, unlabelled
        # and noncanonical secret labels before either model input is rendered.
        items = tuple(item for item in self._state_items() if item.label in PROMPT_LABELS)
        while True:
            untrusted = tuple(i for i, item in enumerate(items, 1) if item.label == "untrusted")
            state = json.dumps([{"label": item.label, "text": item.text} for item in items])
            # Nothing is built or sent while the model is unavailable, so `:context`
            # keeps the last input that was really sent.
            waiting = self._model.waiting_reason()
            if waiting is not None:
                return MODEL_UNAVAILABLE.format(reason=waiting)
            messages = prompts.build(self._prompts, request, state=state if items else "")
            self._last_input = messages
            try:
                raw = self._backend.complete(messages)
            except BackendError as exc:
                return self._model_failed(exc)
            except KeyboardInterrupt:
                return REQUEST_CANCELLED
            self._model.answered()
            candidate = proposal.parse(raw)
            if not isinstance(candidate, proposal.Command):
                return show_proposal(candidate)
            decision = self._assess(candidate.command, origin="proposal", label=candidate.risk)
            if untrusted:
                if not decision.current or decision.assessment.verdict.cls not in RANK:
                    return AUTHORITY_UNAVAILABLE
                if decision.rejected:
                    return REJECTED
                if decision.assessment.verdict.cls == "privileged":
                    # The next request cannot enter this branch: no untrusted items remain.
                    items = tuple(item for item in items if item.label in CLEAN_LABELS)
                    continue
            return self._review(decision, candidate=candidate, staged=staged, untrusted=untrusted)

    def _agent(self, request: str) -> str:
        session = self._session
        cleanup = self._agent_cleanup
        authority = self._authority
        backend, loaded = self._backend, self._prompts
        keep_credentials = self._keep_credentials

        if session is None or cleanup is None or authority is None or backend is None or loaded is None:
            return input_modes.AGENT_UNAVAILABLE

        def live() -> bool:
            return (
                self._session is session
                and self._authority is authority
                and getattr(session, "pid", None) is not None
                and not session.degraded
                and session.snapshot is not None
            )

        try:
            if cleanup.session is not session or not live():
                return input_modes.AGENT_UNAVAILABLE
        except Exception:
            return input_modes.AGENT_UNAVAILABLE

        cleanup_failed = False

        def invalidate() -> bool:
            nonlocal cleanup_failed
            if not keep_credentials:
                try:
                    cleanup.invalidate()
                except (Exception, KeyboardInterrupt):
                    cleanup_failed = True
                    return False
            return True

        reply = "Agent loop did not complete."
        try:
            if invalidate():
                reply = self._agent_steps(
                    request, session, backend, loaded, live, invalidate, sudo_warm=keep_credentials
                )
        except (Exception, KeyboardInterrupt):
            # Unexpected collaborator failures must not continue the loop.
            pass
        finally:
            invalidate()

        if cleanup_failed:
            self._say(reply)
            raise _AgentCleanupFailed
        return reply

    def _agent_steps(
        self,
        request: str,
        session: Session,
        backend: Backend,
        loaded: Prompts,
        live: Callable[[], bool],
        invalidate: Callable[[], bool],
        *,
        sudo_warm: bool,
    ) -> str:
        from nl_shell import prompts
        from nl_shell.backend import BackendError

        loaded = replace(loaded, system=f"{loaded.system}\n\n{agent.INSTRUCTION}")
        state = ""
        for step in range(agent.STEP_LIMIT):
            if not live():
                return AUTHORITY_UNAVAILABLE
            snapshot = session.snapshot

            def still_current() -> bool:
                return live() and session.snapshot is snapshot

            waiting = self._model.waiting_reason()
            if waiting is not None:
                return MODEL_UNAVAILABLE.format(reason=waiting)
            messages = prompts.build(loaded, request, state=state)
            self._last_input = messages
            try:
                raw = backend.complete(messages, schema=agent.SCHEMA)
            except BackendError as exc:
                return self._model_failed(exc)
            self._model.answered()
            candidate = agent.parse(raw)
            if isinstance(candidate, agent.Stop):
                return "Agent loop stopped."
            if not isinstance(candidate, proposal.Command):
                return show_proposal(candidate)
            if not still_current():
                return AUTHORITY_UNAVAILABLE

            witness: tuple[CommandResult, Decision] | None = None

            def record(result: CommandResult, decision: Decision) -> None:
                nonlocal witness
                witness = result, decision

            decision = self._assess(candidate.command, origin="proposal", label=candidate.risk)
            reply = self._review(
                decision,
                candidate=candidate,
                staged=True,
                still_current=still_current,
                on_run=record,
                sudo_warm=sudo_warm,
            )
            if witness is None:
                return reply
            result, final_decision = witness
            if final_decision.assessment.verdict.cls == "privileged" and not invalidate():
                return reply
            if result.status != 0:
                return reply
            self._say(reply)
            if step + 1 < agent.STEP_LIMIT:
                state = json.dumps(
                    [{"label": "trusted", "text": f"Last command exit status: {result.status}"}]
                )
        return f"Agent loop reached the {agent.STEP_LIMIT}-step limit."

    def _model_input_text(self) -> str | None:
        """The ``:context`` text of the last model input, or None before any request."""
        if self._last_input is None:
            return None
        from nl_shell import prompts

        return prompts.render_input(self._last_input)
