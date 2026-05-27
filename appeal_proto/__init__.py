"""Decentralized Appeal-System Prototype (CTO contribution, SP 2026 STIS).

Demonstrates two boundary objects end-to-end (Case File, Audit Trail) under
six architectural invariants:
    I1. No central state.
    I2. No shared body schema (segment-based message passing).
    I3. Ed25519 signatures everywhere.
    I4. Append-only + Merkle hash chaining.
    I5. Pseudonymous role tokens (sealed identity mapping).
    I6. Peer-to-peer symmetry (same code on every node).
"""

__version__ = "0.1.0"
