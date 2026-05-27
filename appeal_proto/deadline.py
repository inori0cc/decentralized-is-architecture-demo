"""Deadline auto-escalation. Closes Gap 1 (IS doc §7).

Deadlines are expressed in protocol terms — block_height deltas — not wall
clock seconds. Each node holds its own watcher; it consumes that node's
audit-log entries one at a time, tracks open appeals by segment_hash, and
when the node's own block_height has advanced past a configured window
without seeing the expected response, emits a `deadline_elapsed` action.

The implementation is deliberately node-local: each node decides
independently whether a deadline has elapsed using only material it has
itself signed. Cross-log consistency in verify.py then confirms whether
multiple nodes agree on the deadline event.

Mapping:
  - Cosmin Req 3 — Deadline tracking
  - No single Sampson article fully covers this (the IS doc names it as
    the additional contribution beyond the six framework articles).
"""

from __future__ import annotations

from dataclasses import dataclass, field

DEFAULT_MAX_BLOCKS_RESPONSE = 5
ACTION_DEADLINE_ELAPSED = "deadline_elapsed"


@dataclass
class DeadlineWatcher:
    """Per-node, in-memory deadline tracker.

    `max_blocks_response` is the number of additional block_height ticks
    after the watched node observes the appeal during which the expected
    response must arrive. If the watcher's own block_height advances past
    `submitted_at + max_blocks_response` without the response, tick()
    returns the elapsed segment_hashes — one per appeal — and the caller
    is expected to publish a `deadline_elapsed` segment.
    """

    max_blocks_response: int = DEFAULT_MAX_BLOCKS_RESPONSE
    expected_responder_role: str = "A"
    expected_response_action: str = "original_decision"
    appeal_submitted_action: str = "appeal_submitted"

    _open: dict[str, int] = field(default_factory=dict)
    _fired: set[str] = field(default_factory=set)

    def observe(self, action_type: str, actor_role: str,
                segment_hash: str, block_height: int) -> None:
        """Fold one audit-log entry (newest) into the watcher's state."""
        if action_type == self.appeal_submitted_action:
            self._open.setdefault(segment_hash, block_height)
        elif (action_type == self.expected_response_action
              and actor_role == self.expected_responder_role):
            # Any open appeal is considered responded-to by the first matching
            # response. This is a reasonable simplification for the prototype:
            # the appeal lifecycle is one decision per appeal.
            self._open.clear()

    def tick(self, current_block_height: int) -> list[str]:
        """Return list of segment_hashes whose deadline has just elapsed.

        Idempotent: each segment_hash is returned at most once across the
        lifetime of the watcher (via `_fired`). Callers can therefore tick
        on every audit-log append without producing duplicate events.
        """
        elapsed: list[str] = []
        for segment_hash, submitted_at in list(self._open.items()):
            if segment_hash in self._fired:
                continue
            if current_block_height - submitted_at > self.max_blocks_response:
                self._fired.add(segment_hash)
                elapsed.append(segment_hash)
        return elapsed

    # Convenience for tests and audits: full state snapshot.
    def open_appeals(self) -> dict[str, int]:
        return dict(self._open)

    def already_fired(self) -> set[str]:
        return set(self._fired)
