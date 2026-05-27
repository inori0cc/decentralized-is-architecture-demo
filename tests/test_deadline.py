"""Gap 1 (IS doc §7): deadline auto-escalation via hash-anchored block_height.

Three layers of evidence:
  1. The DeadlineWatcher class in isolation — observe/tick semantics.
  2. Integration with a single Node — the watcher fires a deadline_elapsed
     segment when the response window elapses.
  3. End-to-end with three nodes where A is deliberately unresponsive — R's
     watcher fires deadline_elapsed and the event appears in peer audit logs.

Cosmin Req 3 (Deadline tracking). Sampson articles do not directly cover
this; the IS doc names it as the additional contribution beyond the six.
"""

from pathlib import Path
from unittest.mock import patch

import pytest

from appeal_proto.audit_log import AuditLog, verify_export
from appeal_proto.bootstrap import bootstrap
from appeal_proto.crypto_utils import generate_keypair, write_keypair
from appeal_proto.deadline import (
    ACTION_DEADLINE_ELAPSED,
    DEFAULT_MAX_BLOCKS_RESPONSE,
    DeadlineWatcher,
)
from appeal_proto.identity import KeyRegistry, ROLES, RoleToken
from appeal_proto.node import Node
from appeal_proto.protocol import submit_appeal
from appeal_proto.transport import wait_until


# ---- Unit tests for the watcher ------------------------------------------


def test_watcher_returns_no_event_if_no_appeal():
    w = DeadlineWatcher(max_blocks_response=3)
    assert w.tick(current_block_height=999) == []


def test_watcher_fires_when_window_exceeded():
    w = DeadlineWatcher(max_blocks_response=3)
    w.observe("appeal_submitted", "R", "seg-abc", block_height=0)
    assert w.tick(current_block_height=1) == []
    assert w.tick(current_block_height=3) == []  # still within (delta == 3)
    assert w.tick(current_block_height=4) == ["seg-abc"]
    # Idempotent: re-tick after firing must not re-emit.
    assert w.tick(current_block_height=10) == []


def test_watcher_clears_on_expected_response():
    w = DeadlineWatcher(max_blocks_response=3,
                        expected_responder_role="A",
                        expected_response_action="original_decision")
    w.observe("appeal_submitted", "R", "seg-abc", block_height=0)
    w.observe("original_decision", "A", "seg-dec", block_height=1)
    # Window has elapsed but the response was already observed.
    assert w.tick(current_block_height=99) == []


# ---- Node integration ----------------------------------------------------


@pytest.fixture
def standalone_R(tmp_path: Path):
    """R alone, no peer inboxes — so deadline_elapsed is recorded locally
    rather than emitted, simplifying the assertion."""
    keys = tmp_path / "keys"
    for role in ROLES:
        priv, _ = generate_keypair()
        write_keypair(priv, keys, role)
    # The Node loader expects the per-role keys dir at <workdir>/keys.
    role_dir = tmp_path / "R"
    role_dir.mkdir()
    (role_dir / "keys").mkdir()
    # Copy R's keys into the per-role workdir.
    for name in ("R.priv.pem", "R.pub.pem"):
        (role_dir / "keys" / name).write_bytes((keys / name).read_bytes())
    registry = KeyRegistry.load_from(keys)
    node = Node(role="R", workdir=role_dir, registry=registry,
                deadline_watcher=DeadlineWatcher(max_blocks_response=2))
    return node


def test_node_fires_deadline_when_appeal_unanswered(standalone_R):
    node = standalone_R
    # Submit an "appeal" by directly appending to the audit log (R has no peers
    # configured here, so we synthesize a segment_hash on its own).
    node.audit_log.append(
        action_type="appeal_submitted",
        actor_role="R",
        segment_hash="aa" * 32,
        ts_signed=1000.0,
        signer=node.token,
    )
    node._after_audit_event("appeal_submitted", "R", "aa" * 32)
    # No deadline yet — only one entry.
    assert not any(e.action_type == ACTION_DEADLINE_ELAPSED
                   for e in node.audit_log.entries())
    # Advance block_height by appending unrelated entries.
    for i in range(4):
        node.audit_log.append(
            action_type="filler",
            actor_role="R",
            segment_hash=f"{i:064d}",
            ts_signed=1001.0 + i,
            signer=node.token,
        )
        node._after_audit_event("filler", "R", f"{i:064d}")
    # Deadline must have fired and been recorded in the audit log.
    deadline_entries = [e for e in node.audit_log.entries()
                        if e.action_type == ACTION_DEADLINE_ELAPSED]
    assert len(deadline_entries) == 1


# ---- End-to-end with three nodes, A deliberately silent -----------------


@pytest.fixture
def three_nodes_silent_A(tmp_path: Path):
    """A is started but its appeal_submitted handler is patched out so the
    decision is never issued — emulating a non-responsive authority."""
    root = tmp_path / "nodes"
    bootstrap(root)
    nodes = {
        role: Node(
            role=role,
            workdir=root / role,
            registry=KeyRegistry.load_from(root / role / "registry"),
            deadline_watcher=DeadlineWatcher(max_blocks_response=2),
        )
        for role in ROLES
    }
    for me in ROLES:
        for peer in ROLES:
            if peer != me:
                nodes[me].add_peer(peer, root / peer / "inbox")
    # Silence A's handler.
    from appeal_proto import protocol
    saved = protocol.HANDLERS.pop(("A", "appeal_submitted"), None)
    for n in nodes.values():
        n.start()
    yield nodes
    for n in nodes.values():
        n.stop()
    if saved is not None:
        protocol.HANDLERS[("A", "appeal_submitted")] = saved


def test_e2e_deadline_elapsed_emitted_to_peers(three_nodes_silent_A):
    R, A, V = (three_nodes_silent_A[r] for r in ("R", "A", "V"))
    submit_appeal(R, case_id="C-late", grievance="A never replies")

    # Drive R's block_height forward by repeatedly appending filler entries.
    # In a real deployment this would happen because R is doing other work or
    # a timer fires; for the test we just force a few entries to advance the
    # logical clock past the threshold.
    for i in range(4):
        R.audit_log.append(
            action_type="filler",
            actor_role="R",
            segment_hash=f"f{i:063d}",
            ts_signed=1000.0 + i,
            signer=R.token,
        )
        R._after_audit_event("filler", "R", f"f{i:063d}")

    # R must have recorded a deadline_elapsed in its own audit log.
    assert any(e.action_type == ACTION_DEADLINE_ELAPSED
               for e in R.audit_log.entries())

    # Peers (A and V) eventually observe the deadline_elapsed segment via
    # the receive loop.
    wait_until(lambda: any(e.action_type == ACTION_DEADLINE_ELAPSED
                            for e in V.audit_log.entries()), timeout=3.0)
    wait_until(lambda: any(e.action_type == ACTION_DEADLINE_ELAPSED
                            for e in A.audit_log.entries()), timeout=3.0)

    # R's export still verifies.
    bundle = R.audit_log.export_signed(R.workdir / "exports" / "audit_export.signed.json", R.token)
    ok, problems = verify_export(bundle)
    assert ok, problems
