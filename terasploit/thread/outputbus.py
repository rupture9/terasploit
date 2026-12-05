import threading
import time


class OutputBus:
    """Thread-safe single-producer / single-consumer event buffer."""

    def __init__(self):
        self._lock = threading.Lock()
        self._events = []

    def emit(self, job_id, level, message):
        """Append one log event to the buffer."""
        event = {
            "ts": time.time(),
            "job_id": job_id,
            "level": level,
            "message": message,
        }

        with self._lock:
            self._events.append(event)

    def drain(self):
        """Atomically retrieve and clear all buffered events."""
        with self._lock:
            events = list(self._events)
            self._events = []

        return events

    def drain_job(self, job_id):
        """Atomically retrieve and remove events belonging to *job_id* only.

        Events from other jobs remain in the buffer untouched.
        """
        with self._lock:
            matched = [e for e in self._events if e["job_id"] == job_id]
            self._events = [e for e in self._events if e["job_id"] != job_id]

        return matched

    def pending(self):
        """Return the number of events currently waiting in the buffer."""
        with self._lock:
            return len(self._events)
