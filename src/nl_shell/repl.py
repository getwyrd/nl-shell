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
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Protocol, TextIO

from nl_shell import agent, confirm, gate, input_modes, proposal, render, secret_filter, state_block
from nl_shell.gate.parse import RANK
from nl_shell.input_modes import Mode, StatusLine
from nl_shell.model_state import ModelState
from nl_shell.reader import StateItem
from nl_shell.router import Route, route
from nl_shell.session import Approval, CommandRefused, SessionError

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
# The labels a state item may carry into a model request (`state_block.for_prompt`).
CLEAN_LABELS = state_block.CLEAN_LABELS
PROMPT_LABELS = state_block.PROMPT_LABELS
_UNREAD = object()  # the target's sensitive locations have not been loaded yet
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

    ``pam_prompt`` says the command runs ``su`` or ``pkexec``, which ask with PAM's
    prompt (ADR-0015 point 1). The gate's result does not name the program, so the
    authority that holds the gate's walk says it.
    """

    assessment: confirm.Assessment
    terminal: Terminal | None = None
    pam_prompt: bool = False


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
    # The authority's own verdict for ``source``, before the model's label could raise its
    # class (``assessment`` holds the raised one), and whether it said the command asks
    # with PAM's prompt. None without execution authority.
    gated: gate.Result | None = None
    pam_prompt: bool = False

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


def _handoff(decision: Decision) -> dict[str, Approval]:
    """What the session is told about a command the gate classed privileged: the gate's
    own result, bound to the text it was given for (ADR-0015 point 1). The session lets a
    privilege prompt start sudo passthrough only with it. A class that only the model's
    label raised to privileged hands over nothing, and neither does any other class."""
    gated = decision.gated
    if isinstance(gated, gate.Result) and gated.cls == "privileged" and not gated.rejected:
        return {"approval": Approval(decision.source, gated, pam_prompt=decision.pam_prompt)}
    return {}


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
        inventory: Callable[[], state_block.Inventory] | None = None,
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
        # What the state block (nl_shell.state_block) needs between requests. All of it
        # is kept in memory only, for the session it was read from:
        # the last command that ran, with its output already scrubbed and cut;
        self._last: state_block.LastCommand | None = None
        # the secret filter's seed set, which starts from the session's spawn environment
        # and grows with what each scrub finds (ADR-0030 §2);
        self._seeds = secret_filter.seeds_from_env({})
        self._seeded: object | None = None
        # the host's locale and terminfo names, read at the first request that needs them;
        self._inventory = inventory if inventory is not None else state_block.host_inventory
        self._host: object | None = None
        # and the target's sensitive locations (ADR-0025), which the filter matches paths on.
        self._locations: object = _UNREAD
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
                    source,
                    assessment,
                    session,
                    snapshot,
                    authorization.terminal,
                    gated=verdict,
                    pam_prompt=getattr(authorization, "pam_prompt", False) is True,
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
        ran_in = self._cwd(session)  # before the command can change it
        try:
            result = session.run(approved, terminal=decision.terminal, **_handoff(decision))
        except (CommandRefused, SessionError, OSError, KeyboardInterrupt):
            return "Command submission did not complete."
        if not result.ran:
            return "No command ran."
        self._record(
            session,
            approved,
            result,
            decision.assessment.verdict,
            typed=candidate is None,
            ran_in=ran_in,
        )
        if on_run is not None:
            on_run(result, decision)
        return f"Command exited with status {result.status}."

    def _filter_facts(
        self, session: Session
    ) -> tuple[Mapping[str, str] | None, secret_filter.SeedSet]:
        """The environment ``session``'s bash was started with, and the seed set. A new
        session starts a new seed set and has no last command. A session that does not
        give its spawn environment gets a seed set no filter call accepts."""
        env = getattr(session, "spawn_env", None)
        if not isinstance(env, Mapping):
            env = None
        if self._seeded is not session:
            self._seeded = session
            self._seeds = secret_filter.seeds_from_env(env)  # type: ignore[arg-type]
            self._last = None
        return env, self._seeds

    def _filter_context(
        self, cwd: str | None, env: Mapping[str, str] | None
    ) -> secret_filter.Context | None:
        """What the secret filter needs to know about this request, or None if a part is
        missing: the cwd, the home the session's bash started with, and the target's
        sensitive locations."""
        if self._locations is _UNREAD:
            self._locations = state_block.sensitive_locations(self._target_id)
        home = env.get("HOME") if env is not None else None
        return state_block.context_for(cwd, home, self._locations)  # type: ignore[arg-type]

    @staticmethod
    def _cwd(session: Session) -> str | None:
        """The working directory of ``session``'s bash right now, or None."""
        return state_block.read_cwd(
            getattr(session, "pid", None), getattr(session, "proc_root", "/proc")
        )

    def _record(
        self,
        session: Session,
        source: str,
        result: CommandResult,
        verdict: gate.Result,
        *,
        typed: bool,
        ran_in: str | None,
    ) -> None:
        """Keep what the next request's state block shows of the command that just ran:
        ``source`` as the session ran it, and ``typed`` False when the model proposed it.
        Its output is scrubbed and cut here; the captured bytes are not kept. Output that
        ``verdict`` labels ``secret`` is not read at all.

        ``ran_in`` is the session's cwd from before the command was submitted. A command
        such as ``cat .ssh/config; cd /tmp`` names its file below that directory, so the
        command and its output are checked with it as well as with the cwd of now."""
        env, seeds = self._filter_facts(session)
        kept, self._seeds = state_block.keep_output(
            result.output,
            truncated=result.output_truncated,
            # A verdict without the field is read as secret.
            output_label=getattr(verdict, "output_label", state_block.SECRET),
            context=self._filter_context(self._cwd(session), env),
            started=self._filter_context(ran_in, env),
            seeds=seeds,
        )
        self._last = state_block.LastCommand(source, typed, result.status, kept, ran_in)

    def _state_items(self) -> Sequence[StateItem]:
        """The labelled items of the current request, before prompt selection: the
        session's cwd, the last command with its status and output, and the admitted
        environment (``nl_shell.state_block``). Without a session there are none."""
        session = self._session
        if session is None:
            return ()
        env, seeds = self._filter_facts(session)
        cwd = self._cwd(session)
        if self._host is None and state_block.env_candidates(env):
            try:
                self._host = self._inventory()
            except Exception:
                self._host = state_block.Inventory()  # no inventory: nothing is admitted
        return state_block.build(
            cwd=cwd,
            last=self._last,
            env=env,
            inventory=self._host,
            background_waiting=getattr(session, "background_waiting", False) is True,
            context=self._filter_context(cwd, env),
            seeds=seeds,
        )

    def _propose(self, request: str, *, staged: bool = False) -> str:
        if self._backend is None or self._prompts is None:
            return NO_BACKEND
        from nl_shell import prompts
        from nl_shell.backend import BackendError

        # Allow only canonical displayable labels. This also drops unknown, unlabelled
        # and noncanonical secret labels before either model input is rendered. The
        # selection and its text come from one call, which the prompt regression tests
        # use too (#264).
        state = state_block.for_prompt(self._state_items(), PROMPT_LABELS)
        while True:
            items = state.items
            untrusted = tuple(i for i, item in enumerate(items, 1) if item.label == "untrusted")
            # Nothing is built or sent while the model is unavailable, so `:context`
            # keeps the last input that was really sent.
            waiting = self._model.waiting_reason()
            if waiting is not None:
                return MODEL_UNAVAILABLE.format(reason=waiting)
            messages = prompts.build(self._prompts, request, state=state.text)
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
                    state = state_block.for_prompt(items, CLEAN_LABELS)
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
