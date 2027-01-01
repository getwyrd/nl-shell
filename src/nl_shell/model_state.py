"""Whether this session's model server answers, and the check for its return.

ADR-0018 point 7: the shell works without the model. One ``ModelState`` belongs to one
REPL session. The REPL tells it how each model request ended (``answered``, ``failed``)
and asks it before the next one (``waiting_reason``); ``status_line`` is the session's
``model:`` line in ``:status``. Typed commands never ask it.

While the model is unavailable, and only inside ``watch`` … ``stop`` (one ``Repl.run()``),
one background thread runs the recovery check (``probe``, in the shipped CLI
``TeacherClient.healthy``): the first check one interval (``retry_s``) after the failure,
then one per interval, each bounded by the probe's own deadline. When a check finds the
model ready, the thread marks it available, calls ``on_recovery`` and ends. ``stop`` ends
it too: no check starts after that, and a check that is already running changes nothing
when it returns. Nothing is checked before the first failure or after a recovery.

No request is held back unless such a thread is running: with no probe, or outside
``watch`` … ``stop``, the next request is itself the only way to find the model again.
"""

from __future__ import annotations

import math
import threading
from collections.abc import Callable

# Seconds between two recovery checks, and from a failure to the first one. A constant,
# not a config key; a test passes a shorter one where it builds the state.
RETRY_S = 5.0
NOT_CONTACTED = "model: not contacted yet"
AVAILABLE = "model: available"
UNAVAILABLE = "model: unavailable ({reason})"
WATCHER_NAME = "nl-shell-model-watch"

# The recovery check: True only when the server is ready. It is handed an event and must
# send nothing more once the event is set.
Probe = Callable[[threading.Event], bool]


class ModelState:
    """The availability of one session's model, as its requests and checks found it."""

    def __init__(self, probe: Probe | None = None, *, retry_s: float = RETRY_S) -> None:
        if (
            isinstance(retry_s, bool)
            or not isinstance(retry_s, (int, float))
            or not math.isfinite(retry_s)
            or retry_s <= 0
        ):
            raise ValueError("retry_s must be a positive, finite number of seconds")
        self._probe = probe
        self._retry_s = float(retry_s)
        self._lock = threading.Lock()
        self._contacted = False
        # Why the model is unavailable; None while it is not.
        self._reason: str | None = None
        # A recovery the background check found and the REPL has not written yet.
        self._recovered = False
        self._watching = False
        self._on_recovery: Callable[[], None] | None = None
        # The running check thread's stop event; None when no such thread is wanted.
        self._stop: threading.Event | None = None

    @classmethod
    def for_backend(cls, backend: object, *, retry_s: float = RETRY_S) -> "ModelState":
        """The state for a session on ``backend``, with its recovery check if it has one.

        The check is the backend's ``healthy`` (``TeacherClient.healthy``). A backend
        without one, a test stub for example, gets a state that holds no request back.
        """
        probe = getattr(backend, "healthy", None)
        return cls(probe if callable(probe) else None, retry_s=retry_s)

    def status_line(self) -> str:
        """The ``model:`` line of ``:status``."""
        with self._lock:
            if self._reason is not None:
                return UNAVAILABLE.format(reason=self._reason)
            return AVAILABLE if self._contacted else NOT_CONTACTED

    def waiting_reason(self) -> str | None:
        """Why no request may be sent now; None when one may.

        A reason comes back only while the background check is looking for the model.
        """
        with self._lock:
            return self._reason if self._stop is not None else None

    def answered(self) -> None:
        """A model request got a full 200 answer: the model is available."""
        with self._lock:
            self._contacted = True
            self._reason = None
            self._end_check()

    def failed(self, reason: str) -> None:
        """A model request ended in a timeout or a connection error."""
        with self._lock:
            self._contacted = True
            self._reason = reason
            # A recovery not yet written belongs to the outage before this one.
            self._recovered = False
            self._start_check()

    def take_recovery(self) -> bool:
        """True once for each recovery the background check found: write the line now."""
        with self._lock:
            recovered, self._recovered = self._recovered, False
            return recovered

    def watch(self, on_recovery: Callable[[], None] | None = None) -> None:
        """Allow the background check from now until ``stop``.

        ``on_recovery`` is called, in the check's thread, each time it finds the model
        ready again.
        """
        with self._lock:
            self._watching = True
            self._on_recovery = on_recovery
            self._start_check()

    def stop(self) -> None:
        """End the background check: no further check starts, nothing more is reported."""
        with self._lock:
            self._watching = False
            self._on_recovery = None
            self._end_check()

    def _start_check(self) -> None:
        """Start the check thread if it is wanted and not running. Lock held."""
        if (
            not self._watching
            or self._probe is None
            or self._reason is None
            or self._stop is not None
        ):
            return
        stop = threading.Event()
        self._stop = stop
        threading.Thread(
            target=self._check, args=(self._probe, stop), name=WATCHER_NAME, daemon=True
        ).start()

    def _end_check(self) -> None:
        """Tell the check thread, if any, to end. Lock held."""
        if self._stop is not None:
            self._stop.set()
            self._stop = None

    def _check(self, probe: Probe, stop: threading.Event) -> None:
        """Ask ``probe`` once per interval until it says ready or ``stop`` is set."""
        while not stop.wait(self._retry_s):
            try:
                ready = probe(stop) is True
            except Exception:
                ready = False  # a check that cannot tell has not found the model
            if not ready:
                continue
            with self._lock:
                if stop.is_set():
                    return  # stopped, or found by a request, while the check ran
                self._stop = None
                self._reason = None
                self._recovered = True
                on_recovery = self._on_recovery
            if on_recovery is not None:
                on_recovery()
            return
