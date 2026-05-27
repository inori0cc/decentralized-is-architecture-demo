"""End-to-end protocol test, all in-process.

This test uses three Node instances in a single process (NOT subprocesses)
because the test harness needs synchronous access to all three nodes' state.
The real demo uses three subprocesses; the per-node *behaviour* is identical.
The Nodes still touch only their own filesystem dirs — I1 holds for the
storage layer even when the test is single-process.
"""

from pathlib import Path

import pytest

from appeal_proto.audit_log import verify_export
from appeal_proto.bootstrap import bootstrap
from appeal_proto.case_file import DECISION_RECORD
from appeal_proto.identity import KeyRegistry, ROLES
from appeal_proto.node import Node
from appeal_proto.protocol import escalate_to_reviewer, submit_appeal
from appeal_proto.transport import wait_until


@pytest.fixture
def three_nodes(tmp_path: Path):
    root = tmp_path / "nodes"
    bootstrap(root)
    nodes = {
        role: Node(
            role=role,
            workdir=root / role,
            registry=KeyRegistry.load_from(root / role / "registry"),
        )
        for role in ROLES
    }
    # Wire peer inboxes (P2P symmetric — every node knows every peer).
    for me in ROLES:
        for peer in ROLES:
            if peer != me:
                nodes[me].add_peer(peer, root / peer / "inbox")
    for n in nodes.values():
        n.start()
    yield nodes
    for n in nodes.values():
        n.stop()


def test_full_happy_path(three_nodes):
    R, A, V = three_nodes["R"], three_nodes["A"], three_nodes["V"]

    appeal_seg = submit_appeal(R, case_id="C-2026-001", grievance="grading inconsistency")

    # Wait until A and V have both observed the appeal AND A has issued
    # the original_decision (which is asynchronous through the receive loop).
    wait_until(lambda: any(e.entry_type == "original_decision_received"
                            for e in R.case_file.entries()), timeout=3.0)
    wait_until(lambda: any(e.entry_type == "candidate_for_review"
                            for e in V.case_file.entries()), timeout=3.0)

    # Find R's record of the original decision so we can escalate.
    r_dec_entry = next(e for e in R.case_file.entries()
                       if e.entry_type == "original_decision_received")
    decision_seg_hash = r_dec_entry.payload["decision_segment_hash"]

    escalate_to_reviewer(R, appeal_seg.segment_hash, decision_seg_hash,
                         note="examiner did not address evidence in transcript pp.3-5")

    wait_until(lambda: any(e.entry_type == "review_decision_received"
                            for e in R.case_file.entries()), timeout=3.0)
    wait_until(lambda: any(e.entry_type == "review_decision_received"
                            for e in A.case_file.entries()), timeout=3.0)

    # Original_decision must NOT be mutated — slide 11 immutability.
    a_decisions = [e for e in A.case_file.entries() if e.entry_type == DECISION_RECORD]
    assert len(a_decisions) == 1, "A's original Decision Record was modified or duplicated"
    assert a_decisions[0].payload["decision"] == "denied"

    # V should have appended its own (separate) Decision Record for the review.
    v_decisions = [e for e in V.case_file.entries() if e.entry_type == DECISION_RECORD]
    assert len(v_decisions) == 1
    assert v_decisions[0].payload["decision"] == "remand_for_regrade"
    assert v_decisions[0].payload["references_decision_segment_hash"] == decision_seg_hash


def test_audit_logs_consistent_after_happy_path(three_nodes):
    R, A, V = three_nodes["R"], three_nodes["A"], three_nodes["V"]
    appeal_seg = submit_appeal(R, case_id="C-X", grievance="g")
    wait_until(lambda: any(e.entry_type == "original_decision_received"
                            for e in R.case_file.entries()), timeout=3.0)
    r_dec = next(e for e in R.case_file.entries()
                 if e.entry_type == "original_decision_received")
    escalate_to_reviewer(R, appeal_seg.segment_hash,
                         r_dec.payload["decision_segment_hash"], note="n")
    wait_until(lambda: any(e.entry_type == "review_decision_received"
                            for e in A.case_file.entries()), timeout=3.0)

    # Exports must each verify under the exporter's own pubkey.
    for n in (R, A, V):
        bundle = n.audit_log.export_signed(n.workdir / "exports" / "audit_export.signed.json", n.token)
        ok, problems = verify_export(bundle)
        assert ok, (n.role, problems)

    # Cross-log: every (segment_hash, action_type) pair seen by ≥2 nodes must
    # carry an identical ts_signed across all observers.
    by_hash: dict[str, list[tuple[str, str, float]]] = {}
    for n in (R, A, V):
        for e in n.audit_log.entries():
            by_hash.setdefault(e.segment_hash, []).append(
                (n.role, e.action_type, e.ts_signed)
            )
    shared = {h: rows for h, rows in by_hash.items() if len(rows) >= 2}
    assert shared, "expected at least one segment to be observed by multiple nodes"
    for h, rows in shared.items():
        actions = {r[1] for r in rows}
        ts = {r[2] for r in rows}
        assert len(actions) == 1, f"action mismatch on {h}: {rows}"
        assert len(ts) == 1, f"ts_signed mismatch on {h}: {rows}"
