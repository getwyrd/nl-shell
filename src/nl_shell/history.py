"""History retrieval (#79): earlier turns of the user as examples in the state block.

For one request, ``retrieve`` reads the user's session log (``session_log.read_records``),
keeps the records that may serve as an example, and picks the few that are closest to the
request. The state block (``nl_shell.state_block``) turns each into one item labelled
``local-reference`` (ADR-0016 point 4).

The session log is the only source. A line of ``~/.bash_history`` has no record of what
was in the prompt when the command was proposed, so it is a command with no record, and
spec ``session-log/v2`` §7.3 forbids taking it. This module never reads that file.

Which record gives an example (``example``):

- the rule of spec ``session-log/v2`` §7.2: a full record (``omitted`` false) with
  ``tainted`` false, a ``decision`` of ``ran`` or ``edited`` and a string ``final``. An
  omitted record, a line the reader skipped and a turn without a record give nothing;
- ``input.mode`` is ``plain`` or ``one``, and the record holds a command proposal: the
  user asked in words and the model answered with a command. A typed command (``raw``, or
  a ``plain`` line the router took for a command) has no request text. ``ask`` and
  ``meta`` run nothing. A step of an ``@@`` goal (``agent``) is one command of several for
  a goal, not the answer to a request, and would teach a one-command proposal the wrong
  thing;
- the command ended with exit status 0. A command that failed is what the user should not
  get proposed again for a like request;
- the record is not a session event.

``passthrough`` and ``secret_output`` do not exclude a record. Both say something about
what was typed or printed while the command ran, and no field holds any of that (spec
§2.1, ADR-0015, ADR-0025). The command text itself was checked when the record was
written and is checked again before it is sent; the request after such a command already
carries it as the ``Last command`` item.

An example is two texts and nothing else: the request, which is ``input.text`` without
the blanks around it and without the ``@`` prefix, so exactly what was sent to the model
as the request in that turn, and ``final``. No other field is read for text. A ``context``
value is never read: an example that an earlier request carried cannot come back as the
request or the command of a later one.

How examples are picked (``select``): by the share of words the two requests have in
common, then by recency. See ``score``. The same files and the same request always give
the same examples in the same order: the order of the files is the order of their names,
and nothing depends on a file time or a hash order. A clock is used for one thing only,
the deadline of the read (``READ_TIMEOUT_S``): past it there are no examples at all,
never a part of them.

The files are read before the model is asked, and a read from a stalled network or FUSE
mount has no bound of its own. So the read runs in a worker thread and the request waits
for it no longer than the deadline; see ``_candidates``.

Before an example is picked it must pass the secret filter with the context and seeds of
the current request (``state_block.history_item``). An example that does not pass is
left out; there is no placeholder for it. Without a filter context nothing is retrieved.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import closing
from fractions import Fraction

from nl_shell import input_modes, secret_filter, session_log, state_block
from nl_shell.router import FUNCTION_WORDS
from nl_shell.state_block import HistoryExample

__all__ = ["MODES", "READ_TIMEOUT_S", "example", "examples", "retrieve", "score", "select",
           "words"]

# How long a request waits for the session files to be read. The reader's budgets bound
# the bytes, not the time: a regular file on a stalled mount blocks in `read` however
# little is asked for. Reading what the budgets allow from a local disk takes a small
# part of this.
READ_TIMEOUT_S = 0.5
_reader_lock = threading.Lock()
_reader: threading.Thread | None = None  # the last read that was started

# The `input.mode` values of a turn in which the user asked in words (spec §5.2).
MODES = ("plain", "one")
_DECISIONS = ("ran", "edited")


def example(record: object) -> HistoryExample | None:
    """The example that ``record`` gives, or None (see the module docstring). ``record``
    is a record as ``session_log.parse_line`` returned it."""
    if not isinstance(record, dict):
        return None
    if record.get("v") != session_log.VERSION or record.get("omitted") is not False:
        return None
    if record.get("tainted") is not False or "event" in record:
        return None
    status = record.get("exit")
    if record.get("decision") not in _DECISIONS or type(status) is not int or status != 0:
        return None
    final, entered, proposed = record.get("final"), record.get("input"), record.get("proposal")
    if not isinstance(final, str) or not isinstance(entered, dict):
        return None
    if not isinstance(proposed, dict) or proposed.get("kind") != "command":
        return None
    mode, text = entered.get("mode"), entered.get("text")
    if not isinstance(text, str) or mode not in MODES:
        return None
    # The request as the REPL sent it to the model: the stripped line, and for an `@`
    # line what follows the prefix. A line whose prefix does not fit its mode is not used.
    request = text.strip()
    prefixed = input_modes.parse(request)
    if mode == "one":
        if prefixed is None or prefixed.mode is not input_modes.Mode.PROPOSE:
            return None
        request = prefixed.payload
    elif prefixed is not None:
        return None
    found = HistoryExample(request, final)
    return found if state_block.history_text(found) is not None else None


def examples(records: Iterable[object]) -> tuple[HistoryExample, ...]:
    """The examples of ``records``, in the order of the records."""
    return tuple(found for found in map(example, records) if found is not None)


def words(text: object) -> frozenset[str]:
    """The words of a request that count for the measure: the runs of letters and digits,
    in lower case, without the common English function words (``the``, ``in``, ``my``;
    the router's list). A function word says nothing about what was asked."""
    if not isinstance(text, str):
        return frozenset()
    found, run = set(), []
    for char in text.casefold() + " ":
        if char.isalnum():
            run.append(char)
        elif run:
            found.add("".join(run))
            run = []
    return frozenset(found - FUNCTION_WORDS)


def score(request: object, earlier: object) -> Fraction:
    """How close two requests are: the number of words both have, divided by the number
    of words either has (the Jaccard index of the two word sets of ``words``). 0 when
    they share no word, 1 when the sets are equal. An exact fraction, so two scores are
    equal or ordered the same way on every run."""
    return _share(words(request), words(earlier))


def _share(ours: frozenset[str], theirs: frozenset[str]) -> Fraction:
    # The union is counted, not built: a pasted request can hold very many words, and a
    # copy of its word set for each of thousands of candidates takes seconds.
    both = len(ours & theirs)
    union = len(ours) + len(theirs) - both
    return Fraction(both, union) if union else Fraction(0)


def select(
    request: object,
    candidates: Sequence[HistoryExample],
    *,
    admit: Callable[[HistoryExample], int | None],
    limit: int = state_block.HISTORY_EXAMPLES,
    budget: int = state_block.HISTORY_BUDGET_BYTES,
) -> tuple[HistoryExample, ...]:
    """At most ``limit`` of ``candidates`` for ``request``, the closest first.

    ``candidates`` are in order of recency, the newest first. They are ranked by ``score``
    against ``request``; among equal scores the newer one comes first. One that shares no
    word with the request is not picked. Walking down that order, an example is picked if
    no picked one has the same command, ``admit`` gives its size in bytes (None: it may
    not be sent), and the size fits in what is left of ``budget``. One that does not fit
    is passed over and the walk goes on. An example whose request equals the current
    request is picked like any other."""
    ours = words(request)
    ranked = []
    for age, candidate in enumerate(candidates):
        closeness = _share(ours, words(candidate.request))
        if closeness > 0:
            ranked.append((-closeness, age, candidate))
    ranked.sort(key=lambda entry: entry[:2])
    picked: list[HistoryExample] = []
    commands: set[str] = set()
    left = budget
    for _, _, candidate in ranked:
        if len(picked) >= limit:
            break
        if candidate.command in commands:
            continue
        size = admit(candidate)
        if size is None or size > left:
            continue
        picked.append(candidate)
        commands.add(candidate.command)
        left -= size
    return tuple(picked)


def _candidates(
    env: Mapping[str, str] | None, timeout: float
) -> tuple[HistoryExample, ...] | None:
    """The examples the session files hold, the newest first, or None when they were not
    read within ``timeout`` seconds.

    The files are read in a daemon thread, so a read that never comes back holds neither
    the request nor the exit of the process. While such a read is out no second one is
    started: every request until it ends gets None at once. What a late read returns is
    dropped; it serves no later request. A read that ends after the deadline and before
    this thread looks is late too."""
    global _reader
    deadline = time.monotonic() + timeout
    found: list[tuple[HistoryExample, ...]] = []

    def read() -> None:
        try:
            with closing(session_log.read_records(env)) as records:
                found.append(examples(records))
        except Exception:  # as in `retrieve`: a failure costs the examples
            found.append(())

    with _reader_lock:
        if _reader is not None and _reader.is_alive():
            return None
        worker = threading.Thread(target=read, name="nl-shell-history-read", daemon=True)
        _reader = worker
        worker.start()
    worker.join(max(0.0, deadline - time.monotonic()))
    if worker.is_alive() or time.monotonic() > deadline:
        return None
    return found[0] if found else None


def retrieve(
    request: str,
    *,
    context: secret_filter.Context | None,
    seeds: secret_filter.SeedSet,
    env: Mapping[str, str] | None = None,
    timeout: float = READ_TIMEOUT_S,
) -> tuple[HistoryExample, ...]:
    """The history examples for ``request``, the closest first; ``()`` when there are
    none, when ``context`` is None (no text can be checked), when the session files are
    not read within ``timeout`` seconds and when anything fails.

    ``context`` and ``seeds`` are the secret filter's facts of the current request.
    ``env`` says where the session files are (``session_log.sessions_dir``)."""
    if context is None or not isinstance(request, str):
        return ()

    def admit(candidate: HistoryExample) -> int | None:
        item = state_block.history_item(candidate, context=context, seeds=seeds)
        return None if item is None else len(item.text.encode("utf-8"))

    try:
        candidates = _candidates(env, timeout)
        if candidates is None:
            return ()
        return select(request, candidates, admit=admit)
    except Exception:  # retrieval is an aid: a failure costs the examples, not the turn
        return ()
