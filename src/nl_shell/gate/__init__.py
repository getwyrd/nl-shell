"""The policy gate (ADR-0013, spec ``docs/design/specs/policy-gate/v1.md``).

``classify(command, origin=..., label=...)`` runs the spec's §1 decision procedure and
returns a ``Result`` with the session-log ``gate`` shape
(``{"class", "reasons", "rejected"}``, spec ``session-log/v1``). It never raises.

The shell layer establishes syntax and stdin facts. The command layer reads the selected
target's reviewed command policy. Live read-only resolution (§7) is a separate step. The
read-only allowlist (§6) applies only when the caller passes the selected ``Target``. Until §7
is built a match is still ``mutating``.

Sensitive locations (§8) and the file-type rule of §2 (``sensitive``) need two more facts from
the caller: the working directory the command will run in (``cwd``) and the directory that
``~`` stands for (``home``). Without them no allowlist match can be cleared. This step only
raises: a read of a sensitive location, or a content read of anything but an existing regular
file, is at least ``mutating``. ``Result.output_label`` is ``"secret"`` for a sensitive read and
for a command that dumps the environment.

A policy file that another user could change is not used (``ownership``, §6.5): the result is
the one for a missing file, with a reason that names the file and the part of its path that
failed. A class of ``read-only`` also needs policy files that are root's alone.

Decision C: any gate failure (an unhandled node kind, the work budget, input over the size
cap, any internal error) gives ``privileged``, rejected, reason "could not class".

Each reason that quotes input escapes it (Rule 6): no reason holds a C0 or C1 control
character or any character ``nl_shell.render.is_hidden`` reports.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import cache

from nl_shell import render, targets
from nl_shell.gate import allowlist, live, ownership, parse, rules, sensitive, words
from nl_shell.gate.parse import CLASSES, RANK, Invocation, Stdin, Word
from nl_shell.gate.rules import Verdict

__all__ = [
    "CLASSES",
    "COULD_NOT_CLASS",
    "ORIGINS",
    "Invocation",
    "Result",
    "Stdin",
    "Verdict",
    "Word",
    "classify",
]

ORIGINS = ("proposal", "typed")
COULD_NOT_CLASS = "could not class"

# §3: assignments to these names alter the session.
_SESSION_NAMES = frozenset(
    (
        "PATH",
        "BASH_ENV",
        "ENV",
        "CDPATH",
        "PROMPT_COMMAND",
        "PS0",
        "PS1",
        "PS2",
        "PS3",
        "PS4",
        "IFS",
        "HISTFILE",
        "PAGER",
        "MANPAGER",
        "SYSTEMD_PAGER",
        "GIT_PAGER",
        "LESSOPEN",
        "LESSCLOSE",
        "EDITOR",
        "VISUAL",
        "BROWSER",
        "NODE_OPTIONS",
    )
)
_SESSION_PREFIXES = ("LD_", "SUDO_", "PYTHON", "PERL5", "GIT_")
_SUDO_REJECTED = ("SUDO_PROMPT", "SUDO_ASKPASS")  # §5
# §5: bashwalker findings that reject typed input too, because bash may run a command there
# that neither the class nor the reasons show (#213, #321). These are bashwalker's own names,
# and the gate tests fail if a later version renames one.
_HIDDEN_COMMAND_FINDINGS = frozenset(
    (
        "backtick substitution nested in a backtick substitution",
        "backtick in an unquoted here-doc body",
        "expansion in text the parser did not read",
        "lone `$` the parser joined to the word after it",
    )
)


@dataclass(frozen=True)
class Result:
    """The gate's answer. ``as_log`` gives the session-log ``gate`` object, which holds neither
    of the §8 facts: session-log/v1 keeps ``secret_output`` outside it."""

    cls: str
    reasons: tuple[str, ...]
    rejected: bool
    # §8.4: "secret" when the command reads a sensitive location or dumps the environment. The
    # label never changes the class, and nothing in the gate acts on it.
    output_label: str | None = None
    # §8.3: the matched locations, in the order found ("~/.ssh").
    sensitive_locations: tuple[str, ...] = ()

    def as_log(self) -> dict:
        return {"class": self.cls, "reasons": list(self.reasons), "rejected": self.rejected}


def escape(text: str) -> str:
    """``text`` safe to put in a reason (Rule 6): backslashes doubled, and every C0/C1
    control and every hidden character written as an escape."""
    out = []
    for char in text:
        code = ord(char)
        if char == "\\":
            out.append("\\\\")
        elif code < 0x20 or 0x7F <= code <= 0x9F or render.is_hidden(char):
            out.append(render.escape_char(char))
        else:
            out.append(char)
    return "".join(out)


class _Tally:
    def __init__(self, kept: _Tally | None = None) -> None:
        # Where the verdict of stored code goes. That is this tally itself, unless it collects
        # the findings in the script of a child shell, which are dropped (§4.1, *Stored code*).
        self.kept = kept or self
        self.rank = -1
        self.cls = "read-only"
        self.reasons: list[str] = []
        self.rejected = False
        # How often a rule asked for more than read-only. ``_redirects`` takes out what counts for
        # one simple command only.
        self.raises = 0
        self.label: str | None = None
        self.locations: list[str] = []

    def raise_to(self, cls: str, reason: str | None = None) -> None:
        rank = RANK[cls]
        self.raises += rank > 0
        if rank > self.rank or (rank == self.rank and cls == "session-altering"):
            self.rank, self.cls = rank, cls
        if reason and reason not in self.reasons:
            self.reasons.append(reason)

    def reject(self, reason: str) -> None:
        self.rejected = True
        self.raise_to("mutating", reason)

    def verdict(self, verdict: Verdict) -> None:
        if verdict.cls not in RANK:
            raise ValueError("unknown class from a later step")
        for reason in verdict.reasons or (None,):
            self.raise_to(verdict.cls, reason)
        if verdict.rejected:
            self.rejected = True

    def finding(self, finding: sensitive.Finding) -> None:
        """§8 and the §2 file-type rule: each reason raises, and the label never does."""
        for reason in finding.reasons:
            self.raise_to("mutating", reason)
        if finding.secret:
            self.label = sensitive.SECRET
        self.locations += [place for place in finding.locations if place not in self.locations]

    def result(self) -> Result:
        return Result(
            cls=self.cls,
            reasons=tuple(escape(r) for r in self.reasons),
            rejected=self.rejected,
            output_label=self.label,
            sensitive_locations=tuple(escape(place) for place in self.locations),
        )


def _could_not_class(detail: str) -> Result:
    return Result(cls="privileged", reasons=(COULD_NOT_CLASS, detail), rejected=True)


def classify(
    command: str,
    *,
    origin: str = "typed",
    label: str | None = None,
    target_id: str | None = None,
    target: targets.Target | None = None,
    cwd: str | os.PathLike[str] | None = None,
    home: str | os.PathLike[str] | None = None,
) -> Result:
    """Class ``command`` (spec ``policy-gate/v1`` §1). ``origin`` is ``proposal`` (from
    the model) or ``typed`` (from the user); ``label`` is the model's risk label, if
    any. ``target_id`` names the target whose command policy applies. ``target`` is the
    selected target itself: it adds that target's allowlist and sensitive locations, and stands
    for ``target_id`` when that is absent. Without it, or when the two name different targets,
    nothing is allowlisted. ``cwd`` is the directory the command will run in and ``home`` the
    one that ``~`` stands for, both absolute. The gate takes neither from its own process:
    without them it clears no allowlist match (§8).
    Never raises: a failure is decision C."""
    try:
        return _classify(command, origin, label, target_id, target, cwd, home)
    except parse.GateFailure as exc:
        return _could_not_class(str(exc))
    except Exception as exc:  # decision C: any internal error fails closed
        return _could_not_class(f"internal error ({type(exc).__name__})")


def _classify(
    command: str,
    origin: str,
    label: str | None,
    target_id: str | None,
    target: targets.Target | None,
    cwd: str | os.PathLike[str] | None,
    home: str | os.PathLike[str] | None,
) -> Result:
    if not isinstance(command, str) or origin not in ORIGINS:
        raise parse.GateFailure("bad arguments")
    if label is not None and label not in CLASSES:
        raise parse.GateFailure("unknown model label")
    if target is not None and not isinstance(target, targets.Target):
        raise parse.GateFailure("bad arguments")
    if target is not None and target_id is None:
        target_id = target.id
    report = ownership.Report()
    try:
        policy = rules.load(target_id, report)
    except parse.GateFailure as exc:
        if not report.faults:
            raise
        reasons = (COULD_NOT_CLASS, str(exc), *map(escape, report.faults))
        return Result(cls="privileged", reasons=reasons, rejected=True)
    same = target is not None and target.id == target_id
    allowed = allowlist.load(target, report) if same else allowlist.EMPTY
    files = sensitive.Files(
        sensitive.load(target, report) if same else sensitive.NONE,
        _directory(cwd),
        _directory(home),
    )
    tally = _Tally()
    _assess(
        command,
        origin == "proposal",
        policy,
        allowed,
        files,
        tally,
        parse.WalkBudget(),
        rules.CommandBudget(),
    )

    # §6.5: say why a policy file was not used. Without it nothing is read-only, so this raises
    # no class.
    for fault in report.faults:
        tally.raise_to("mutating", fault)
    # Only policy files that root alone can change let a command run without a confirm.
    if tally.cls == "read-only" and not report.root_only:
        tally.raise_to("mutating", ownership.NOT_ROOTS)

    # §1.7: the model's label raises, never lowers.
    if label is not None and RANK[label] > RANK[tally.cls]:
        tally.raise_to(label, f"model labelled it {label}")
    return tally.result()


def _directory(path: str | os.PathLike[str] | None) -> str | None:
    """``cwd`` or ``home`` as the caller passed it: an absolute path, or None."""
    if path is None:
        return None
    if isinstance(path, os.PathLike):
        path = os.fspath(path)
    if not isinstance(path, str) or not path.startswith("/") or "\0" in path:
        raise parse.GateFailure("bad arguments")
    return path


def _assess(
    command: str,
    proposal: bool,
    policy: rules.Policy,
    allowed: allowlist.Allowlist,
    files: sensitive.Files,
    tally: _Tally,
    walk_budget: parse.WalkBudget,
    command_budget: rules.CommandBudget,
    *,
    nested: bool = False,
    cwd_unplaced: bool = False,
    stdin_policy: dict | None = None,
    fed: bool = False,
    launched: bool = True,
    stored: bool = False,
    evidence: bool = True,
    unproven: bool = False,
) -> None:
    """``fed``: the shell that runs ``command`` may have a feed as its stdin. ``launched``: no
    loader variable of the shell before it can have put other code into it. ``stored``: bash runs
    ``command`` later, or puts it in front of other words. ``evidence``: decision B′ reads it.
    ``unproven``: the shell that runs it may have changed what a name or the loader finds.
    The verdict of the code that ``command`` stores goes to ``tally.kept``."""
    raises_before = tally.raises
    # §1.1 characters. Quoted or not (stricter than the spec's "outside quotes").
    if render.has_hidden(command):
        if proposal:
            tally.reject("proposal holds a hidden character")
        else:
            tally.raise_to("mutating", "hidden character (shown escaped)")

    # Rule 5 checks size before parsing.
    layer = parse.shell_layer(command, walk_budget, cwd_unplaced=cwd_unplaced)
    if stdin_policy is not None and not rules.preserves_script_stdin(command, layer, stdin_policy):
        # A command may consume later bytes or change how Bash reads them. Still
        # assess the supplied text for independent raises and hard rejections.
        tally.raise_to("destructive", rules.OPAQUE)

    # The launcher's first executable starts under this shell's environment: `env -i`
    # clears it only for Bash. A loader variable written here may put unread code into it.
    loader_written = unproven or parse.writes_variable(layer, policy.loader_variables)

    path_changed = unproven or parse.may_change_path(layer)
    # Whether a bare name finds the program the target reviewed, as far as the input shows.
    names_kept = launched and not (
        layer.untrusted or layer.functions or loader_written or path_changed
    )

    def assess_text(text: str, stdin_policy: dict | None, fed: bool) -> None:
        if loader_written:
            # Still assess the text: its own raises and rejections stand beside the floor.
            tally.raise_to("destructive", rules.OPAQUE)
        # The launched Bash inherits this shell's cwd: an unplaced move here still
        # leaves the nested operand's relative redirect targets unplaced (Rule 4).
        _assess(
            text,
            proposal,
            policy,
            allowed,
            files,
            tally,
            walk_budget,
            command_budget,
            nested=True,
            cwd_unplaced=layer.moves_cwd,
            stdin_policy=stdin_policy,
            fed=fed,
            launched=launched and not loader_written,
            evidence=False,
        )

    def assess_stored(code: rules.Stored) -> None:
        """Judge stored code as if it ran now, in this shell."""
        kept = tally.kept
        if code.opaque:
            kept.raise_to("destructive", rules.OPAQUE)
        if code.prefix:
            kept.verdict(
                rules.stored_evidence(code.prefix, policy, proposal, budget=command_budget)
            )
        if code.text is None or not code.text.strip(" \t\n"):
            return
        _assess(
            code.text,
            proposal,
            policy,
            allowed,
            files,
            kept,
            walk_budget,
            command_budget,
            nested=True,
            cwd_unplaced=layer.cwd_unplaced,
            fed=code.fed,
            # Until it runs, other stored code can change what a name finds.
            launched=False,
            stored=True,
            evidence=evidence,
            unproven=bool(loader_written or path_changed or layer.untrusted or layer.functions),
        )

    # §1.2, Rule 1.
    for feature in layer.untrusted:
        if proposal:
            tally.reject(f"unparseable proposal: {feature}")
        elif feature in _HIDDEN_COMMAND_FINDINGS:
            tally.reject(f"unparseable: {feature}")
        else:
            tally.raise_to("mutating", f"unparseable: {feature}")
        # Stored code need not be a whole command: an alias can hold the start of one.
        if stored or nested and feature not in {"syntax error", "missing token"}:
            tally.raise_to("destructive", rules.OPAQUE)

    raised_redirects = _redirects(tally, layer)
    _assignments(tally, layer)
    _builtin_writes(tally, layer)
    for name in layer.functions:
        tally.raise_to("session-altering", f"function definition: {name}")
    # What the rules so far hold against the input as a whole counts for every command in it. A
    # process substitution or a device path counts for the command that holds it. The allowlist
    # refuses the first by itself: it is no literal argument and no plain redirect.
    line_clear = tally.raises == raises_before
    if layer.process_substitutions:
        tally.raise_to("mutating", "process substitution")
    socket_placed = any(parse.has_device_socket(w.text) for w in layer.words)
    if socket_placed or parse.has_device_socket(command):
        tally.raise_to("mutating", "uses /dev/tcp or /dev/udp")
        # In a comment or a here-doc body, no command is known to hold it.
        line_clear &= socket_placed or any(r.device_socket for r in layer.redirects)

    if proposal:
        word_verdict = words.check(layer)
        if word_verdict is not None:
            tally.verdict(word_verdict)
            line_clear = False

    def read_text(text: str) -> parse.ShellLayer:
        return parse.shell_layer(text, walk_budget)

    launch = None
    if not layer.untrusted and not layer.functions:
        launch = rules.Launch(
            assess_text,
            read_text,
            loader_written,
            path_changed,
        )

    @cache
    def piped() -> list[bool]:
        return parse.piped_without_unproven(command, layer, walk_budget)

    @cache
    def skips_nothing() -> bool:
        return parse.skips_nothing(command)

    in_shell, in_prefixes = rules.stored_in_assignments(command, layer, fed)
    kept_for_later = dict.fromkeys(in_shell)
    in_full = parse.published_in_full(command, layer)
    loose = allowlist.loose_here_input(layer)
    # Where nested text runs is not known: another shell runs it, or this one does later.
    adrift = nested or sensitive.moves(layer)
    candidates = False
    for n, (invocation, all_words) in enumerate(zip(layer.invocations, in_full, strict=True)):
        raises_before = tally.raises
        _shell_rules(tally, invocation, policy.system_dirs)
        clear = (
            line_clear
            and tally.raises == raises_before
            and not any(id(r) in raised_redirects for r in invocation.redirects)
            and not any(parse.has_device_socket(w.text) for w in invocation.words)
        )
        verdict = rules.classify(
            invocation,
            policy,
            proposal,
            budget=command_budget,
            launch=launch,
            nested=nested,
            in_full=all_words,
            shown=all_words or fed and parse.shows_every_argument(command, invocation),
            fed=fed,
            names_kept=names_kept,
            piped=lambda n=n: piped()[n],
            entries=[
                in_prefixes.pop(id(a)) for a in invocation.assignments if id(a) in in_prefixes
            ],
        )
        script, moved, child_scripts = verdict.script, verdict.moves_cwd, verdict.scripts
        kept_for_later.update(dict.fromkeys(verdict.stored))
        verdict = allowlist.assess(
            invocation,
            verdict,
            policy,
            allowed,
            clear=clear,
            names_kept=names_kept,
            shown=lambda full=all_words, inv=invocation: (
                full or skips_nothing() and parse.redirects_hold_no_argument(inv)
            ),
            fed=fed,
            loose=loose,
        )
        candidate = verdict.cls == "read-only"
        candidates |= candidate
        verdict = live.resolve(invocation, verdict)
        tally.verdict(verdict)
        tally.finding(
            files.check(
                invocation, policy, allowed, candidate=candidate, moved=adrift, nested=nested
            )
        )
        if script is not None:
            # A shell that this command opens runs these bytes. Which shell, and its start-up
            # files, are not proven: the text only adds to the floor that the command has.
            _assess(
                script,
                proposal,
                policy,
                allowed,
                files,
                tally,
                walk_budget,
                command_budget,
                nested=True,
                cwd_unplaced=layer.moves_cwd or moved,
                fed=True,
                launched=False,
                evidence=False,
            )
        for text, text_fed in child_scripts:
            if (text, text_fed) == (script, True):
                continue  # assessed in full above
            # A shell that this command starts runs this text, which the gate does not assess in
            # full. It reads the text in the same way, but the findings go to a tally of their own
            # and are dropped. Only the code that the text stores is judged, into ``tally.kept``.
            _assess(
                text,
                proposal,
                policy,
                allowed,
                files,
                _Tally(tally.kept),
                walk_budget,
                command_budget,
                nested=True,
                cwd_unplaced=layer.moves_cwd or moved,
                fed=text_fed,
                launched=False,
                evidence=False,
            )
    tally.finding(files.check_redirects(layer, moved=adrift, types=candidates))
    # A prefix that no command claimed is judged like the shell's own variables.
    kept_for_later.update(dict.fromkeys(in_prefixes.values()))
    for code in kept_for_later:
        assess_stored(code)
    if evidence and not layer.untrusted:
        # Decision B′ only raises, so it needs no proof of the launch, just of the words.
        found = [
            n
            for n, invocation in enumerate(layer.invocations)
            if rules.partial_text(invocation, policy) is not None
        ]
        proven = [n for n in found if in_full[n]]
        if len(proven) < len(found):
            unproven = [n for n in found if not in_full[n]]
            proven += parse.placed_in_source(
                command, layer, unproven, walk_budget, command_budget.spend
            )
        for invocation in (layer.invocations[n] for n in proven):
            tally.verdict(
                rules.partial_evidence(
                    invocation,
                    policy,
                    proposal,
                    budget=command_budget,
                    read_text=read_text,
                    names_kept=names_kept,
                )
            )
    if not layer.invocations:
        # Nothing was proven read-only.
        tally.raise_to("mutating", "no simple command to class")


def _redirects(tally: _Tally, layer: parse.ShellLayer) -> set[int]:
    """The §2, §5 and Rule 4 answers for each redirect. Returns those (by ``id``) that raise only
    the simple command they stand on. One on a loop, on a group or on an ``exec``, which can leave
    it on the shell, stays in ``tally.raises``: it counts for every command of the input."""
    of_one = {
        id(r) for i in layer.invocations if not parse.may_rewire_stdin(i) for r in i.redirects
    }
    raised = set()
    for record in layer.redirects:
        raises_before, shown = tally.raises, record.display
        if not record.accepted:
            tally.reject(f"redirection rejected ({record.why}): {shown}")
        if layer.untrusted and record.kind in ("file_redirect", "loose"):
            # Rule 1: in untrusted text only the §2 exempt forms stand, apart from a
            # here-doc operator (`<<`), which in bash only feeds stdin.
            if not record.exempt and not record.heredoc_operator:
                tally.reject(f"unparseable: redirection in untrusted text: {shown}")
        if record.device_socket:
            tally.raise_to("mutating", "uses /dev/tcp or /dev/udp")
        if record.accepted and record.output and not record.exempt:
            tally.raise_to("mutating", f"output redirection: {shown}")
        if tally.raises > raises_before and id(record.fact) in of_one:
            raised.add(id(record.fact))
            tally.raises = raises_before
    return raised


def _assignments(tally: _Tally, layer: parse.ShellLayer) -> None:
    for assignment in layer.assignments:
        name = assignment.name
        if not name:
            # `export "$x"`: bash assigns whatever name the expansion gives (§5).
            tally.reject("declaration with an operand the gate cannot name")
            continue
        if name in _SUDO_REJECTED:
            tally.reject(f"assignment to {name} is rejected")
        if assignment.role == "prefix" and not layer.untrusted:
            # A prefix assignment lasts for one command (§2, below). In an untrusted
            # tree that is not proven (`PATH=x >/dev/null; cat` parses `cat` as the
            # name), so §3 applies.
            continue
        if name in _SESSION_NAMES or name.startswith(_SESSION_PREFIXES):
            tally.raise_to("session-altering", f"assignment to {name}")


def _builtin_writes(tally: _Tally, layer: parse.ShellLayer) -> None:
    """§3 and §5 for a variable that a builtin writes or exports by name (``read NAME``)."""
    for name in parse.builtin_writes(layer):
        if name in _SUDO_REJECTED:
            tally.reject(f"write or export of {name} is rejected")
        if name in _SESSION_NAMES or name.startswith(_SESSION_PREFIXES):
            tally.raise_to("session-altering", f"write or export of {name}")


def _shell_rules(tally: _Tally, invocation: Invocation, system_dirs: frozenset[str]) -> None:
    """§2 rules that need no per-command meaning."""
    for assignment in invocation.assignments:
        if assignment.role == "prefix":
            tally.raise_to("mutating", f"prefix assignment: {assignment.name}")
    word = invocation.command_word
    if word is None or not word.source:
        return  # no command word (`PATH=x >/dev/null`): nothing to judge here
    if not word.literal:
        tally.raise_to("mutating", f"command word is not a literal: {word.source}")
    else:
        reason = rules.command_path_reason(word.text, system_dirs)
        if reason:
            tally.raise_to("mutating", reason)
