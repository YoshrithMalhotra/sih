"""In-memory replay sessions for uploaded traffic.

An upload used to be a single shot: parse the file, forecast from its final
window, return one payload, delete the file. That made the console's own replay
controls useless on the operator's own data - the only thing you could step
through was the bundled capture.

A session keeps the *parsed* state sequence from an upload alive so the monitor
can play it forward window by window, re-forecasting at each step. What it
deliberately does not keep is the uploaded file: extraction happens once, in the
request's temporary directory, exactly as before. Everything held here is the
canonical state matrix, which is the same shape of data the bundled replay CSV
already is.

Sessions live in this process only. They are never written to disk, never
outlive a restart, and are capped so a long demo session cannot grow without
bound.
"""

from __future__ import annotations

import secrets
from collections import OrderedDict
from dataclasses import dataclass
from datetime import UTC, datetime
from threading import Lock

from .flow_alerts import FlaggedFlow
from .state import StateSequence

# Four uploads is more than a demo or a review needs open at once, and each one
# is bounded by the state matrix rather than the source capture: a 256 MB PCAP
# collapses to a few thousand rows of 27 floats.
MAX_SESSIONS = 4


@dataclass(frozen=True)
class ReplaySession:
    token: str
    sequence: StateSequence
    input_format: str
    source_name: str
    window_seconds: int
    steps: int
    created_at: datetime
    # Ranked for the attributions of the forecast made from the capture's final
    # window, so they belong to that cursor and no other. Playback to any
    # earlier window reports no flow evidence rather than reusing these.
    final_flagged_flows: tuple[FlaggedFlow, ...]


class ReplaySessionStore:
    def __init__(self, capacity: int = MAX_SESSIONS) -> None:
        self._sessions: OrderedDict[str, ReplaySession] = OrderedDict()
        self._capacity = capacity
        # FastAPI runs the analysis in a worker thread, so registration and
        # lookup can genuinely interleave.
        self._lock = Lock()

    def register(
        self,
        *,
        sequence: StateSequence,
        input_format: str,
        source_name: str,
        window_seconds: int,
        steps: int,
        flagged_flows: tuple[FlaggedFlow, ...],
    ) -> ReplaySession:
        session = ReplaySession(
            token=secrets.token_urlsafe(12),
            sequence=sequence,
            input_format=input_format,
            source_name=source_name,
            window_seconds=window_seconds,
            steps=steps,
            created_at=datetime.now(UTC),
            final_flagged_flows=flagged_flows,
        )
        with self._lock:
            self._sessions[session.token] = session
            while len(self._sessions) > self._capacity:
                self._sessions.popitem(last=False)
        return session

    def get(self, token: str) -> ReplaySession | None:
        with self._lock:
            session = self._sessions.get(token)
            if session is not None:
                # Playing one upload while another sits idle should evict the
                # idle one, not the one on screen.
                self._sessions.move_to_end(token)
            return session

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)


SESSIONS = ReplaySessionStore()
