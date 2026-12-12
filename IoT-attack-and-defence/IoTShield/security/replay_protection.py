"""Replay protection with per-device monotonically increasing counters.

Two steps keep rejected messages from ever moving state:

* ``check()``  - read-only; raises :class:`ReplayError` if the counter is bad.
* ``commit()`` - called by the gateway only AFTER every other check passed (and
  the message was forwarded). It re-checks under a lock, then stores the counter.

Limitations of the default in-memory store
------------------------------------------
* A gateway restart forgets all counters, so an attacker could replay recorded
  messages made before the restart (until their JWT expires - the short token
  lifetime is a second line of defence).
* One process only; two gateways would each keep their own counters.
:class:`PersistentReplayProtector` is the optional extension: it keeps counters
in a JSON file (atomic replace) so they survive restarts. Use a real database for
multi-instance deployments.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path

MAX_COUNTER = 2**63 - 1


class ReplayError(Exception):
    """Counter rejected. ``code`` is a stable reason such as ``replay.duplicate_counter``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ReplayStateError(RuntimeError):
    """The persistent counter file could not be read or written."""


def validate_counter(counter: object) -> int:
    """Return ``counter`` if it is a positive int. Booleans are rejected explicitly."""
    if isinstance(counter, bool) or not isinstance(counter, int):
        raise ReplayError("replay.invalid_counter_type")
    if counter < 1 or counter > MAX_COUNTER:
        raise ReplayError("replay.invalid_counter_value")
    return counter


class ReplayProtector:
    """In-memory last-accepted-counter store."""

    def __init__(self) -> None:
        self._last: dict[str, int] = {}
        self._lock = threading.Lock()

    def last_counter(self, device_id: str) -> int | None:
        with self._lock:
            return self._last.get(device_id)

    def check(self, device_id: str, counter: object) -> int:
        """Validate without changing any state. Returns the validated counter."""
        value = validate_counter(counter)
        with self._lock:
            self._reject_if_not_newer(device_id, value)
        return value

    def commit(self, device_id: str, counter: object) -> None:
        """Record ``counter`` as accepted. Re-validates, so a stale commit cannot go backwards."""
        value = validate_counter(counter)
        with self._lock:
            self._reject_if_not_newer(device_id, value)
            self._last[device_id] = value  # memory first: replay stays blocked even if saving fails
            self._persist()

    def _reject_if_not_newer(self, device_id: str, value: int) -> None:
        last = self._last.get(device_id)
        if last is None:
            return
        if value == last:
            raise ReplayError("replay.duplicate_counter")
        if value < last:
            raise ReplayError("replay.counter_out_of_order")

    def _persist(self) -> None:  # hook for subclasses
        return None


class PersistentReplayProtector(ReplayProtector):
    """Optional extension: counters survive gateway restarts (JSON file)."""

    def __init__(self, state_file: Path | str) -> None:
        super().__init__()
        self._path = Path(state_file)
        self._load()

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            counters = data["counters"]
            self._last = {str(k): validate_counter(v) for k, v in counters.items()}
        except (OSError, ValueError, KeyError, TypeError, AttributeError, ReplayError) as exc:
            # Fail closed: silently starting from zero would re-open the replay window.
            raise ReplayStateError(
                f"Replay state file {self._path} is unreadable or corrupt ({type(exc).__name__}). "
                "Fix or delete it deliberately."
            ) from exc

    def _persist(self) -> None:
        payload = json.dumps({"version": 1, "counters": self._last}, indent=2)
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            handle, temp_name = tempfile.mkstemp(dir=self._path.parent, prefix=".replay-", suffix=".tmp")
            with os.fdopen(handle, "w", encoding="utf-8") as temp_file:
                temp_file.write(payload)
            os.replace(temp_name, self._path)  # atomic on Windows and POSIX
        except OSError as exc:
            raise ReplayStateError(f"Could not save replay state to {self._path}: {exc}") from exc
