"""Gap 2 (IS doc §7): conflict-of-interest detection at the routing gate.

Covers `appeal_proto.coi.CoIGate` and its integration with the protocol's
`appeal_to_reviewer` handler. Verifies:
  - distinct identities behind A and V → routing allowed
  - same identity behind A and V → routing blocked, `coi_blocked` emitted,
    no `review_decision` is appended to V's case file
  - the bounded `unseal_for_coi_check` counter increments while the wide
    `_unseal_call_count` stays at zero (I5 controlled-visibility intact)
  - the `coi_check` audit entry carries identity HASHES only — never raw
    identities — so disclosure is bounded by storage, not policy.
"""

from pathlib import Path

import pytest

from appeal_proto.audit_log import verify_export
from appeal_proto.bootstrap import bootstrap
from appeal_proto.case_file import DECISION_RECORD
from appeal_proto.coi import CoIGate
from appeal_proto.identity import (
    KeyRegistry,
    ROLES,
    SEALED_MAP_FILENAME,
    coi_check_count,
    reset_unseal_counter,
    unseal_call_count,
    write_sealed_map_stub,
)
from appeal_proto.node import Node
from appeal_proto.protocol import escalate_to_reviewer, submit_appeal
from appeal_proto.transport import wait_until


# ---- CoIGate unit tests --------------------------------------------------


@pytest.fixture
def sealed_map(tmp_path: Path):
    path = tmp_path / "sealed" / SEALED_MAP_FILENAME
    return path


def test_distinct_identities_allowed(sealed_map):
    reset_unseal_counter()
    write_sealed_map_stub(sealed_map, {
        "R": "student-001",
        "A": "examiner-Smith",
        "V": "reviewer-Jones",
    })
    gate = CoIGate(sealed_map_path=sealed_map)
    decision = gate.check_routing("A", "V")
    assert decision.allowed
    assert decision.authority_identity_hash != decision.reviewer_identity_hash
    # Wide-open unseal must NOT have been called.
    assert unseal_call_count() == 0
    assert coi_check_count() == 1


def test_same_identity_blocked(sealed_map):
    reset_unseal_counter()
    write_sealed_map_stub(sealed_map, {
        "R": "student-001",
        "A": "examiner-Smith",
        "V": "examiner-Smith",  # same legal person behind both roles
    })
    gate = CoIGate(sealed_map_path=sealed_map)
    decision = gate.check_routing("A", "V")
    assert not decision.allowed
    assert "conflict" in decision.reason.lower()
    assert decision.authority_identity_hash == decision.reviewer_identity_hash
    assert unseal_call_count() == 0


def test_audit_payload_carries_hashes_only(sealed_map):
    reset_unseal_counter()
    write_sealed_map_stub(sealed_map, {
        "R": "student-001",
        "A": "examiner-Smith",
        "V": "examiner-Smith",
    })
    gate = CoIGate(sealed_map_path=sealed_map)
    decision = gate.check_routing("A", "V")
    payload = decision.to_audit_payload()
    # No raw identity strings ever appear.
    assert "examiner-Smith" not in str(payload)
    assert "Smith" not in str(payload)
    # Hashes are present.
    assert len(payload["authority_identity_hash"]) == 64
    assert len(payload["reviewer_identity_hash"]) == 64


# ---- End-to-end protocol integration -------------------------------------


@pytest.fixture
def three_nodes_conflicted(tmp_path: Path):
    """Bootstrap a three-node system where A and V share an identity."""
    root = tmp_path / "nodes"
    bootstrap(root)
    # Overwrite the sealed map with a conflict scenario.
    write_sealed_map_stub(root / "sealed" / SEALED_MAP_FILENAME, {
        "R": "student-001",
        "A": "examiner-Smith",
        "V": "examiner-Smith",
    })
    nodes = {
        role: Node(
            role=role,
            workdir=root / role,
            registry=KeyRegistry.load_from(root / role / "registry"),
        )
        for role in ROLES
    }
    for me in ROLES:
        for peer in ROLES:
            if peer != me:
                nodes[me].add_peer(peer, root / peer / "inbox")
    for n in nodes.values():
        n.start()
    yield nodes
    for n in nodes.values():
        n.stop()


def test_escalation_to_conflicted_reviewer_is_blocked(three_nodes_conflicted):
    reset_unseal_counter()
    R, A, V = (three_nodes_conflicted[r] for r in ("R", "A", "V"))
    appeal_seg = submit_appeal(R, case_id="C-X", grievance="g")
    wait_until(lambda: any(e.entry_type == "original_decision_received"
                            for e in R.case_file.entries()), timeout=3.0)
    r_dec = next(e for e in R.case_file.entries()
                 if e.entry_type == "original_decision_received")
    escalate_to_reviewer(R, appeal_seg.segment_hash,
                         r_dec.payload["decision_segment_hash"],
                         note="conflicted reviewer should block")

    # V must record a coi_blocked entry instead of issuing a review_decision.
    wait_until(lambda: any(e.entry_type == "coi_blocked"
                            for e in V.case_file.entries()), timeout=3.0)
    v_decisions = [e for e in V.case_file.entries() if e.entry_type == DECISION_RECORD]
    assert v_decisions == [], "V should not have issued a review under CoI"
    # The audit log carries the coi_check entry.
    coi_actions = [e for e in V.audit_log.entries() if e.action_type == "coi_check"]
    assert len(coi_actions) == 1
    # Wide-open unseal still never called.
    assert unseal_call_count() == 0
    # Exports remain internally consistent.
    bundle = V.audit_log.export_signed(V.workdir / "exports" / "audit_export.signed.json", V.token)
    ok, problems = verify_export(bundle)
    assert ok, problems
