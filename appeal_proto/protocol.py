"""Protocol lifecycle. Enforces I2: each role parses incoming bodies with its
OWN local schema; no shared body dataclass exists.

Boundary objects: Submission (what R→A sends), Decision Record (atomic
{decision, justification, evidence_snapshot_hash} entry in the Case File),
implicit Audit Trail (touched by Node on every send/receive).

Slide reference: second-presentation slides on the appeal lifecycle and
slide 11 (review_decision links to original_decision but does NOT overwrite).
"""

from __future__ import annotations

import json
import time
from typing import Any, Callable

from .case_file import DECISION_RECORD
from .coi import CoIGate
from .crypto_utils import canonical_json, sha256_hex
from .identity import SEALED_MAP_FILENAME
from .message import Segment
from .node import Node

HANDLERS: dict[tuple[str, str], Callable[[Node, Segment], None]] = {}


def handler(role: str, action_type: str):
    def deco(fn: Callable[[Node, Segment], None]):
        HANDLERS[(role, action_type)] = fn
        return fn

    return deco


# ============================================================================
# Driver-side high-level entry points (called by the orchestrator / R-driver)
# ============================================================================


def submit_appeal(node_R: Node, case_id: str, grievance: str) -> Segment:
    """R drafts and broadcasts the appeal to A and V.

    Body schema is R's unilateral choice — A and V parse it with their own
    schemas (see HANDLERS below). Broadcasting to V at this stage models a
    boundary infrastructure where the prospective arbitrator witnesses the
    initial event, which is honest about the auditor's later cross-check.
    """
    body = canonical_json({
        "case_id": case_id,
        "appellant_role": "R",
        "grievance": grievance,
        "requested_remedy": "regrade",
        "evidence_refs": ["doc:transcript", "doc:rubric"],
    })
    # Append to R's own Case File first (the appeal exists for R).
    node_R.case_file.append(
        entry_type="appeal_drafted",
        payload={"case_id": case_id, "grievance_excerpt": grievance[:80]},
        signer=node_R.token,
    )
    last = node_R.case_file.entries()[-1]
    node_R.print_case_file_append("appeal_drafted", last.entry_index, last.entry_hash)
    return node_R.emit("appeal_submitted", body, to=["A", "V"])


def escalate_to_reviewer(
    node_R: Node,
    original_appeal_segment_hash: str,
    original_decision_segment_hash: str,
    note: str,
) -> Segment:
    body = canonical_json({
        "appellant_note": note,
        "references": {
            "original_appeal_segment_hash": original_appeal_segment_hash,
            "original_decision_segment_hash": original_decision_segment_hash,
        },
    })
    return node_R.emit("appeal_to_reviewer", body, to="V")


# ============================================================================
# Receiver-side handlers — each role parses bodies with its OWN local schema.
# This is the operationalization of Sandoz & Stiefel's claim: data
# standardization is neither necessary nor sufficient for a working digital
# boundary infrastructure.
# ============================================================================


# --- A's view of an appeal: "authority-side" schema -------------------------

def _parse_as_authority(body: bytes) -> dict[str, Any]:
    """A's local schema. Selects fields A cares about and renames them
    in A's vocabulary. The emitter (R) has no say in this."""
    raw = json.loads(body)
    return {
        "case_id": raw.get("case_id"),
        "grievance": raw.get("grievance"),
        "requested_remedy": raw.get("requested_remedy"),
        "appellant": raw.get("appellant_role"),
    }


@handler("A", "appeal_submitted")
def authority_on_appeal(node: Node, seg: Segment) -> None:
    parsed = _parse_as_authority(seg.body)
    node.print_interpretation("[A] parses body as", parsed)

    # Append observation to A's own Case File.
    e = node.case_file.append(
        entry_type="appeal_received",
        payload={
            "case_id": parsed["case_id"],
            "from_role": "R",
            "appeal_segment_hash": seg.segment_hash,
            "evidence_snapshot_hash": sha256_hex(seg.body),
        },
        signer=node.token,
    )
    node.print_case_file_append(e.entry_type, e.entry_index, e.entry_hash)

    # 1. Acknowledge.
    ack_body = canonical_json({
        "acknowledged_segment_hash": seg.segment_hash,
        "status": "received",
    })
    node.emit("acknowledged", ack_body, to="R")

    # 2. Issue the original Decision Record. Atomic-coupled: decision +
    #    justification + evidence_snapshot_hash all live in one signed entry.
    decision_payload = {
        "decision": "denied",
        "justification": (
            "examiner standards 7.2(a)(b) were applied; grievance does not "
            "meet the threshold for a regrade under section 14."
        ),
        "evidence_snapshot_hash": sha256_hex(seg.body),
        "references_appeal_segment_hash": seg.segment_hash,
    }
    e_dec = node.case_file.append(DECISION_RECORD, decision_payload, signer=node.token)
    node.print_case_file_append(e_dec.entry_type, e_dec.entry_index, e_dec.entry_hash)

    decision_body = canonical_json(decision_payload)
    node.emit("original_decision", decision_body, to=["R", "V"])


# --- V's view of the same appeal body: "reviewer-side" schema --------------

def _parse_as_reviewer(body: bytes) -> dict[str, Any]:
    """V's local schema, applied to the SAME body bytes A parses above.
    Demonstrates I2: identical bytes, different field selections, no shared
    canonical schema between A and V."""
    raw = json.loads(body)
    return {
        "case_no": raw.get("case_id"),
        "summary": raw.get("grievance"),
        "evidence_refs": raw.get("evidence_refs"),
    }


@handler("V", "appeal_submitted")
def reviewer_on_appeal_observed(node: Node, seg: Segment) -> None:
    parsed = _parse_as_reviewer(seg.body)
    node.print_interpretation("[V] parses SAME body as", parsed)

    # V doesn't act yet — V witnesses. Record the observation only.
    e = node.case_file.append(
        entry_type="appeal_observed_for_potential_review",
        payload={
            "case_no": parsed["case_no"],
            "appeal_segment_hash": seg.segment_hash,
            "evidence_snapshot_hash": sha256_hex(seg.body),
        },
        signer=node.token,
    )
    node.print_case_file_append(e.entry_type, e.entry_index, e.entry_hash)


# --- R observes A's acknowledgement and decision ---------------------------

@handler("R", "acknowledged")
def requester_on_ack(node: Node, seg: Segment) -> None:
    parsed = json.loads(seg.body)
    e = node.case_file.append(
        entry_type="acknowledgement_received",
        payload={"refers_to_segment_hash": parsed.get("acknowledged_segment_hash")},
        signer=node.token,
    )
    node.print_case_file_append(e.entry_type, e.entry_index, e.entry_hash)


@handler("R", "original_decision")
def requester_on_decision(node: Node, seg: Segment) -> None:
    """R receives A's decision and stores it as its own Case File entry —
    NOT as a write to a shared decision record (there is no shared record;
    each peer holds its own copy)."""
    parsed = json.loads(seg.body)
    e = node.case_file.append(
        entry_type="original_decision_received",
        payload={
            "decision": parsed["decision"],
            "justification_excerpt": parsed["justification"][:80],
            "evidence_snapshot_hash": parsed["evidence_snapshot_hash"],
            "decision_segment_hash": seg.segment_hash,
            "references_appeal_segment_hash": parsed.get("references_appeal_segment_hash"),
        },
        signer=node.token,
    )
    node.print_case_file_append(e.entry_type, e.entry_index, e.entry_hash)


# --- V witnesses A's decision (same body, V's schema) ----------------------

def _parse_decision_as_reviewer(body: bytes) -> dict[str, Any]:
    raw = json.loads(body)
    return {
        "outcome": raw.get("decision"),
        "rationale_text": raw.get("justification"),
        "evidence_ref": raw.get("evidence_snapshot_hash"),
    }


@handler("V", "original_decision")
def reviewer_on_decision(node: Node, seg: Segment) -> None:
    parsed = _parse_decision_as_reviewer(seg.body)
    node.print_interpretation("[V] parses A's decision body as", parsed)
    e = node.case_file.append(
        entry_type="candidate_for_review",
        payload={
            "outcome": parsed["outcome"],
            "decision_segment_hash": seg.segment_hash,
            "evidence_ref": parsed["evidence_ref"],
        },
        signer=node.token,
    )
    node.print_case_file_append(e.entry_type, e.entry_index, e.entry_hash)


# --- V receives the formal escalation request ------------------------------

@handler("V", "appeal_to_reviewer")
def reviewer_on_escalation(node: Node, seg: Segment) -> None:
    parsed = json.loads(seg.body)
    refs = parsed.get("references", {})
    e = node.case_file.append(
        entry_type="escalation_received",
        payload={
            "appellant_note_excerpt": parsed.get("appellant_note", "")[:80],
            "appeal_segment_hash": refs.get("original_appeal_segment_hash"),
            "decision_segment_hash": refs.get("original_decision_segment_hash"),
            "escalation_segment_hash": seg.segment_hash,
        },
        signer=node.token,
    )
    node.print_case_file_append(e.entry_type, e.entry_index, e.entry_hash)

    # Conflict-of-Interest gate (Gap 2 closed): before V issues any review,
    # check that the legal person behind A is not the same as behind V. The
    # sealed map is opened HERE and only here; the gate returns hashes, not
    # raw identities, so I5 (controlled visibility) is preserved.
    gate = CoIGate(sealed_map_path=node.workdir.parent / "sealed" / SEALED_MAP_FILENAME)
    decision = gate.check_routing("A", node.role)
    coi_body = canonical_json(decision.to_audit_payload())
    node.audit_log.append(
        action_type="coi_check",
        actor_role=node.role,
        segment_hash=sha256_hex(coi_body),
        ts_signed=time.time(),
        signer=node.token,
    )
    node.print_interpretation("[V] CoI gate", decision.to_audit_payload())
    if not decision.allowed:
        node.case_file.append(
            entry_type="coi_blocked",
            payload=decision.to_audit_payload(),
            signer=node.token,
        )
        node.emit("coi_blocked", coi_body, to=["R", "A"])
        return

    # Issue review_decision. Per slide-11 immutability, this LINKS to the
    # original Decision Record by hash; it does NOT overwrite anything.
    review_payload = {
        "decision": "remand_for_regrade",
        "justification": (
            "the standards in 7.2(b) were not consistently applied to the "
            "evidence; remand to a different examiner per section 18."
        ),
        "evidence_snapshot_hash": parsed.get("references", {}).get("original_decision_segment_hash", ""),
        "references_decision_segment_hash": refs.get("original_decision_segment_hash"),
        "references_appeal_segment_hash": refs.get("original_appeal_segment_hash"),
    }
    e_rev = node.case_file.append(DECISION_RECORD, review_payload, signer=node.token)
    node.print_case_file_append(e_rev.entry_type, e_rev.entry_index, e_rev.entry_hash)

    review_body = canonical_json(review_payload)
    node.emit("review_decision", review_body, to=["R", "A"])


# --- R and A both receive the review_decision ------------------------------

@handler("R", "review_decision")
def requester_on_review(node: Node, seg: Segment) -> None:
    parsed = json.loads(seg.body)
    e = node.case_file.append(
        entry_type="review_decision_received",
        payload={
            "outcome": parsed["decision"],
            "review_segment_hash": seg.segment_hash,
            "links_to_decision": parsed.get("references_decision_segment_hash"),
        },
        signer=node.token,
    )
    node.print_case_file_append(e.entry_type, e.entry_index, e.entry_hash)


@handler("A", "review_decision")
def authority_on_review(node: Node, seg: Segment) -> None:
    """A is informed of the review outcome. A's prior original_decision
    Case File entry is NOT mutated — slide 11 immutability. The review
    is appended as a new, distinct entry that REFERENCES the original."""
    parsed = json.loads(seg.body)
    e = node.case_file.append(
        entry_type="review_decision_received",
        payload={
            "outcome": parsed["decision"],
            "review_segment_hash": seg.segment_hash,
            "links_to_decision": parsed.get("references_decision_segment_hash"),
        },
        signer=node.token,
    )
    node.print_case_file_append(e.entry_type, e.entry_index, e.entry_hash)
