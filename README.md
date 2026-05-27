# Decentralized Information-System Architecture — Appeal-System Demo

A small, runnable prototype that demonstrates **how a multi-actor decision-appeal process can be governed by a decentralized information-system architecture instead of a central server**. It is the engineering artifact behind the *Information System* chapter of an SP 2026 *Socio-technical Information Systems* project (Univ. de Neuchâtel): the design argument is that an information system built to constrain authority must not reintroduce, in its own architecture, the very power asymmetry it was designed to eliminate.

Three actors — **Requestor (R)**, **Authority (A)**, **Reviewer (V)** — each run the *same* code as an independent process, hold their *own* keypair and append-only logs on disk, and coordinate only by exchanging signed messages. There is no database, no broker, no privileged operator. Trust is not granted by location; it is earned by cryptographic verification and corroborated across independent logs.

## Quick start

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# Full demo (three acts), pausing between steps for narration
python -m appeal_proto.demo --act all --pause-between-steps

# Or one act at a time
python -m appeal_proto.demo --act 1 --pause-between-steps   # happy-path appeal
python -m appeal_proto.demo --act 2                          # external auditor (clean → green)
python -m appeal_proto.demo --act 3 --pause-between-steps   # tamper test (→ red)

# Tests
python -m pytest tests/        # 59 tests
```

The demo creates per-role working directories under `nodes/{R,A,V}/`, each holding its own keypair, peer-pubkey registry, Case File, Audit Trail, inbox, and signed exports — no shared state. Re-running `--act 1` wipes and re-bootstraps them.

## What the demo shows (the analysis in one page)

The prototype implements two **boundary objects** end-to-end — the **Case File** (each actor's own signed, append-only record) and the **Audit Trail** (a Merkle-chained log with a signed export) — and proves four claims by making them visible on screen.

**Act 1 — coordination without a shared schema.** R broadcasts one appeal to both A and V. A parses the *same bytes* as `{case_id, grievance, requested_remedy}`; V parses them as `{case_no, summary, evidence_refs}`. Two roles, two local schemas, one byte-for-byte body, and coordination still works — because the shared identity of an event is the hash of its exact bytes, not an agreed data model. This is Sandoz & Stiefel's (2025) claim that *data standardization is neither necessary nor sufficient* for a working digital boundary infrastructure, made executable. The same act shows immutability: when V issues a review decision, A's original decision record is **not** overwritten — the review is appended as a new, distinct, hash-linked entry.

**Act 2 — supervision without privileged access.** A separate auditor (`verify.py`) is handed nothing but the three public keys and the three *voluntarily published* signed exports. It verifies in two passes: (1) **per-export integrity** — recompute every entry hash, re-derive and signature-check the Merkle root; (2) **cross-log consistency** — group entries across all three logs by segment hash and check that every actor who witnessed an event agrees on it. A clean run returns `ALL CONSISTENT`. The auditor never reads any node's internal state.

**Act 3 — breakdown becomes visible.** The strongest realistic attack: an insider, A, edits one field of its *own* audit log and re-signs the export with its *own* legitimate key. The auditor still catches it twice: A's per-export signature now fails, and the cross-log table shows a red `MISMATCH`, because R and V independently signed the original value. The only way to falsify the record consistently is to compromise **all three roles at once** — the protocol-level form of separation of duties. (Star & Ruhleder 1996: infrastructure becomes visible upon breakdown.)

## Architecture: six invariants

| # | Invariant | What it means in the code |
|---|---|---|
| **I1** | No central state | Three independent processes, three on-disk state dirs. No DB, no broker, no neutral server. |
| **I2** | No shared body schema | A `Segment` has a fixed header but an opaque body; each role parses it with its own local schema (`protocol.py`). |
| **I3** | Signatures everywhere | Real Ed25519 (`cryptography`) on every segment, Case File entry, Audit Log entry, and export. Attribution is non-repudiable. |
| **I4** | Append-only + Merkle chaining | Case File and Audit Log are append-only JSONL; each entry carries prev-hash + a hash-anchored block height; the auditor recomputes the Merkle root rather than trusting a stored field. |
| **I5** | Pseudonymous role tokens | The protocol exposes role tags (R/A/V) and pubkeys; a sealed identity map is opened only by the single bounded conflict-of-interest gate (`coi.py`). |
| **I6** | Peer-to-peer symmetry | One `Node` class, one entrypoint; every role runs identical code — only configuration (keys, dirs, peers) differs. |

## Sandoz design principles → where enforced

| Principle | Mechanism in this prototype |
|---|---|
| **Legality** | A segment is rejected unless its claimed role, claimed public key, and signature all agree (`KeyRegistry` + `Segment.verify`), checked on every receive. |
| **Responsibility** | Ed25519 signatures on every message, Case File entry, Audit Log entry, and signed export — non-repudiable attribution. |
| **Transparency** | Append-only Case File + Merkle Audit Log + voluntary signed exports + an external auditor that reads *only* those exports. Oversight without privileged peering. |
| **Symmetry** | A single peer-symmetric `Node`; the IS does not become a new privileged authority above the actors it governs. |

## Repository layout

```
appeal_proto/
    crypto_utils.py   — Ed25519, SHA-256, canonical JSON, Merkle root
    identity.py       — RoleToken, KeyRegistry, sealed-map stub
    message.py        — Segment (fixed header, opaque body)
    case_file.py      — append-only signed Case File
    audit_log.py      — Merkle-chained Audit Log + signed export
    transport.py      — file-drop transport (atomic rename, no broker)
    bootstrap.py      — generates per-role keys + registry + sealed stub
    node.py           — peer-symmetric runtime
    protocol.py       — appeal-lifecycle handlers, per-role body parsers
    coi.py            — bounded conflict-of-interest gate
    deadline.py       — per-node logical-clock deadline watcher
    run_node.py       — standalone per-role subprocess CLI
    verify.py         — external auditor (signed exports only)
    tamper.py         — adversary simulator (--rebuild-export)
    demo.py           — three-act orchestrator (--pause-between-steps)
tests/                — one test file per module (59 tests)
nodes/                — created at runtime; per-role state (git-ignored)
```

## What is deliberately *not* here

No web UI, no REST API, no database (not even SQLite), no broker or message bus, no shared/canonical body schema, no heavy frameworks, no mocked cryptography, and no "global ledger" abstraction. The contrast with a centralized web implementation is the architectural point.

## References

- Sandoz, A. (2009). *Design Principles for E-Government Architectures.*
- Sandoz, A. & Stiefel, L. (2025). *Digital boundary infrastructures of analogue boundary objects require more than data standards.*
- Star, S. L. & Griesemer, J. R. (1989). *Institutional Ecology, "Translations" and Boundary Objects.* Social Studies of Science 19(3).
- Star, S. L. & Ruhleder, K. (1996). *Steps Toward an Ecology of Infrastructure.* Information Systems Research 7(1).
