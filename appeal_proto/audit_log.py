"""Audit Trail boundary object. Enforces I3 and I4 (signed + Merkle-chained).

Each actor maintains its own peer-local Audit Log of metadata about every
segment they emit or receive. The log is hash-chained AND covered by a
Merkle root over per-entry hashes; nodes voluntarily publish a signed
export, which is the only artifact an external auditor (verify.py) reads.

Slide reference: second-presentation slides on Audit Trail (visibility upon
breakdown — Star & Ruhleder 1996).
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .crypto_utils import (
    canonical_json,
    merkle_root as _merkle_root_fn,
    pubkey_from_bytes,
    pubkey_to_bytes,
    sha256_bytes,
    sha256_hex,
    sign,
    verify,
)
from .identity import KeyRegistry, RoleToken

GENESIS_PREV = "0" * 64


@dataclass
class AuditEntry:
    entry_index: int
    block_height: int           # hash-anchored logical clock; monotonic per log, signed
    ts_signed: float            # emitter's signed timestamp (canonical, cross-node) — forensic only
    ts_received_local: float    # this node's wall-clock at observation (forensic only)
    actor_role: str             # the role that took the action
    actor_pubkey_hex: str
    action_type: str
    segment_hash: str           # canonical event identifier
    prev_hash: str
    entry_hash: str
    signature_hex: str

    def core(self) -> dict[str, Any]:
        return {
            "entry_index": self.entry_index,
            "block_height": self.block_height,
            "ts_signed": self.ts_signed,
            "ts_received_local": self.ts_received_local,
            "actor_role": self.actor_role,
            "actor_pubkey_hex": self.actor_pubkey_hex,
            "action_type": self.action_type,
            "segment_hash": self.segment_hash,
            "prev_hash": self.prev_hash,
        }

    def to_line(self) -> str:
        return json.dumps(
            {**self.core(), "entry_hash": self.entry_hash, "signature_hex": self.signature_hex},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )

    @classmethod
    def from_line(cls, line: str) -> "AuditEntry":
        d = json.loads(line)
        return cls(
            entry_index=d["entry_index"],
            block_height=d["block_height"],
            ts_signed=d["ts_signed"],
            ts_received_local=d["ts_received_local"],
            actor_role=d["actor_role"],
            actor_pubkey_hex=d["actor_pubkey_hex"],
            action_type=d["action_type"],
            segment_hash=d["segment_hash"],
            prev_hash=d["prev_hash"],
            entry_hash=d["entry_hash"],
            signature_hex=d["signature_hex"],
        )


@dataclass
class AuditLog:
    path: Path
    _entries: list[AuditEntry] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.path = Path(self.path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            self._entries = [
                AuditEntry.from_line(line)
                for line in self.path.read_text().splitlines()
                if line.strip()
            ]

    # ---------- read API ----------

    def __len__(self) -> int:
        return len(self._entries)

    def entries(self) -> list[AuditEntry]:
        return list(self._entries)

    # ---------- write API ----------

    def next_block_height(self) -> int:
        """The block_height the next appended entry will carry.

        Hash-anchored logical clock: monotonic per log, included in the
        signed core so any rewrite invalidates the signature and Merkle root.
        Auditors use this for ordering instead of wall-clock ts_signed.
        """
        return self._entries[-1].block_height + 1 if self._entries else 0

    def append(
        self,
        action_type: str,
        actor_role: str,
        segment_hash: str,
        ts_signed: float,
        signer: RoleToken,
        ts_received_local: float | None = None,
        block_height: int | None = None,
    ) -> AuditEntry:
        prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_PREV
        local = ts_received_local if ts_received_local is not None else time.time()
        bh = block_height if block_height is not None else self.next_block_height()
        core = {
            "entry_index": len(self._entries),
            "block_height": bh,
            "ts_signed": ts_signed,
            "ts_received_local": local,
            "actor_role": actor_role,
            "actor_pubkey_hex": pubkey_to_bytes(signer.pub).hex(),
            "action_type": action_type,
            "segment_hash": segment_hash,
            "prev_hash": prev_hash,
        }
        core_bytes = canonical_json(core)
        entry_hash = sha256_hex(core_bytes)
        signature_hex = sign(signer.priv, core_bytes).hex()

        entry = AuditEntry(**core, entry_hash=entry_hash, signature_hex=signature_hex)
        self._entries.append(entry)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(entry.to_line() + "\n")
            f.flush()
            os.fsync(f.fileno())
        return entry

    # ---------- Merkle ----------

    def merkle_root(self) -> str | None:
        """Recompute leaves from each entry's canonical core. Stored entry_hash
        fields are NOT trusted as leaf input — an auditor cannot rely on a
        possibly-tampered self-reported hash. Tampering any core field thus
        directly shifts the Merkle root."""
        if not self._entries:
            return None
        leaves = [sha256_bytes(canonical_json(e.core())) for e in self._entries]
        return _merkle_root_fn(leaves).hex()

    # ---------- chain verification ----------

    def verify_chain(self, registry: KeyRegistry) -> tuple[bool, list[str]]:
        problems: list[str] = []
        prev_hash = GENESIS_PREV
        prev_height = -1
        for i, e in enumerate(self._entries):
            if e.entry_index != i:
                problems.append(f"entry {i}: index mismatch")
            if e.block_height != prev_height + 1:
                problems.append(f"entry {i}: block_height not monotonic (+1)")
            prev_height = e.block_height
            if e.prev_hash != prev_hash:
                problems.append(f"entry {i}: prev_hash mismatch")
            recomputed = sha256_hex(canonical_json(e.core()))
            if e.entry_hash != recomputed:
                problems.append(f"entry {i}: entry_hash mismatch (tamper)")
            try:
                claimed = bytes.fromhex(e.actor_pubkey_hex)
                reg_pub = pubkey_to_bytes(registry.pub(e.actor_role))
            except (KeyError, ValueError):
                problems.append(f"entry {i}: cannot resolve pubkey for role {e.actor_role!r}")
                prev_hash = e.entry_hash
                continue
            if claimed != reg_pub:
                problems.append(f"entry {i}: pubkey does not match registry for {e.actor_role}")
            try:
                sig = bytes.fromhex(e.signature_hex)
            except ValueError:
                problems.append(f"entry {i}: signature not hex")
                prev_hash = e.entry_hash
                continue
            if not verify(pubkey_from_bytes(claimed), canonical_json(e.core()), sig):
                problems.append(f"entry {i}: signature invalid")
            prev_hash = e.entry_hash
        return (not problems, problems)

    # ---------- signed export (the only artifact verify.py reads) ----------

    def export_signed(self, out_path: Path, exporter: RoleToken) -> dict[str, Any]:
        """Voluntary disclosure: full chain + Merkle root + exporter signature.

        verify.py reads only files of this shape — never the underlying
        audit_log.jsonl. This preserves I1: the auditor has no central
        view, only what nodes have published of their own accord.
        """
        out_path.parent.mkdir(parents=True, exist_ok=True)
        merkle = self.merkle_root() or ""
        body = {
            "exporter_role": exporter.role,
            "exporter_pubkey_hex": pubkey_to_bytes(exporter.pub).hex(),
            "ts_export": time.time(),
            "merkle_root_hex": merkle,
            "n_entries": len(self._entries),
            "entries": [
                {**e.core(), "entry_hash": e.entry_hash, "signature_hex": e.signature_hex}
                for e in self._entries
            ],
        }
        sig = sign(exporter.priv, canonical_json(body)).hex()
        bundle = {**body, "export_signature_hex": sig}
        out_path.write_text(json.dumps(bundle, indent=2, sort_keys=True))
        return bundle


def verify_export(bundle: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate an audit_export bundle's exporter signature and Merkle root.

    Used by verify.py. Does NOT need a KeyRegistry — the export carries the
    exporter's claimed pubkey, and per-entry actor pubkeys; the auditor's job
    is to check internal consistency and cross-export agreement, not to
    re-prove pubkey-to-role binding (which is the exporter's responsibility
    via voluntary disclosure of their own pubkey).
    """
    problems: list[str] = []
    try:
        sig = bytes.fromhex(bundle["export_signature_hex"])
        exporter_pub = pubkey_from_bytes(bytes.fromhex(bundle["exporter_pubkey_hex"]))
    except (KeyError, ValueError) as exc:
        return False, [f"export header malformed: {exc}"]

    body = {k: v for k, v in bundle.items() if k != "export_signature_hex"}
    if not verify(exporter_pub, canonical_json(body), sig):
        problems.append("export signature invalid")

    # Recompute merkle from entries — leaves derived from canonical core,
    # NOT from any self-reported entry_hash field.
    entries = bundle.get("entries", [])
    cores: list[dict[str, Any]] = []
    if entries:
        for e in entries:
            cores.append({k: e[k] for k in (
                "entry_index", "block_height", "ts_signed", "ts_received_local", "actor_role",
                "actor_pubkey_hex", "action_type", "segment_hash", "prev_hash",
            )})
        leaves = [sha256_bytes(canonical_json(c)) for c in cores]
        recomputed = _merkle_root_fn(leaves).hex()
        if recomputed != bundle.get("merkle_root_hex"):
            problems.append("merkle_root_hex disagrees with recomputed root over entries")
    else:
        if bundle.get("merkle_root_hex"):
            problems.append("merkle_root_hex set but entries empty")

    # Recompute per-entry chain hashes and per-entry signatures
    prev_hash = GENESIS_PREV
    prev_height = -1
    for i, e in enumerate(entries):
        core = cores[i]
        if core["prev_hash"] != prev_hash:
            problems.append(f"entry {i}: prev_hash mismatch in export")
        if core["block_height"] != prev_height + 1:
            problems.append(f"entry {i}: block_height not monotonic in export")
        prev_height = core["block_height"]
        if sha256_hex(canonical_json(core)) != e["entry_hash"]:
            problems.append(f"entry {i}: entry_hash recomputation fails (tampered export)")
        try:
            actor_pub = pubkey_from_bytes(bytes.fromhex(e["actor_pubkey_hex"]))
            sigb = bytes.fromhex(e["signature_hex"])
        except ValueError:
            problems.append(f"entry {i}: malformed pubkey or signature in export")
            prev_hash = e["entry_hash"]
            continue
        if not verify(actor_pub, canonical_json(core), sigb):
            problems.append(f"entry {i}: per-entry signature invalid")
        prev_hash = e["entry_hash"]

    return (not problems, problems)
