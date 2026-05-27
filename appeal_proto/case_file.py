"""Case File boundary object. Enforces I3 (signatures) and I4 (append-only chain).

Each actor holds its own peer-local Case File — there is no shared canonical
copy (I1). Entries are signed and prev-hash linked so that any post-hoc
mutation is locally detectable.

Slide reference: second-presentation slides on Case File (immutability of
prior decisions when a new Decision Record is appended).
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
    pubkey_to_bytes,
    sha256_hex,
    sign,
    verify,
)
from .identity import KeyRegistry, RoleToken

GENESIS_PREV = "0" * 64
DECISION_RECORD = "decision_record"
DECISION_REQUIRED_FIELDS = ("decision", "justification", "evidence_snapshot_hash")


class CaseFileError(Exception):
    pass


@dataclass
class CaseFileEntry:
    entry_index: int
    block_height: int           # hash-anchored logical clock; monotonic per Case File, signed
    ts_signed: float
    actor_role: str
    actor_pubkey_hex: str
    entry_type: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str
    signature_hex: str

    def core(self) -> dict[str, Any]:
        """The fields covered by entry_hash and signature."""
        return {
            "entry_index": self.entry_index,
            "block_height": self.block_height,
            "ts_signed": self.ts_signed,
            "actor_role": self.actor_role,
            "actor_pubkey_hex": self.actor_pubkey_hex,
            "entry_type": self.entry_type,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
        }

    def to_line(self) -> str:
        return json.dumps(
            {
                **self.core(),
                "entry_hash": self.entry_hash,
                "signature_hex": self.signature_hex,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )

    @classmethod
    def from_line(cls, line: str) -> "CaseFileEntry":
        d = json.loads(line)
        return cls(
            entry_index=d["entry_index"],
            block_height=d["block_height"],
            ts_signed=d["ts_signed"],
            actor_role=d["actor_role"],
            actor_pubkey_hex=d["actor_pubkey_hex"],
            entry_type=d["entry_type"],
            payload=d["payload"],
            prev_hash=d["prev_hash"],
            entry_hash=d["entry_hash"],
            signature_hex=d["signature_hex"],
        )


@dataclass
class CaseFile:
    path: Path
    _entries: list[CaseFileEntry] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.path = Path(self.path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            self._entries = [
                CaseFileEntry.from_line(line)
                for line in self.path.read_text().splitlines()
                if line.strip()
            ]

    # ---------- read API ----------

    def __len__(self) -> int:
        return len(self._entries)

    def entries(self) -> list[CaseFileEntry]:
        return list(self._entries)

    def last(self) -> CaseFileEntry | None:
        return self._entries[-1] if self._entries else None

    def export_view(self, role: str) -> list[dict[str, Any]]:
        """Return a serialized view for the given role.

        In this prototype the Case File is fully observable to all three
        roles (it is a boundary object — coordination without consensus
        requires shared visibility of decisions and their justifications).
        The role parameter is preserved for future ACL extension and to
        make the caller's perspective explicit in the API.
        """
        _ = role  # all roles see all entries; signature suffices as ACL.
        return [
            {**e.core(), "entry_hash": e.entry_hash, "signature_hex": e.signature_hex}
            for e in self._entries
        ]

    # ---------- write API ----------

    def next_block_height(self) -> int:
        return self._entries[-1].block_height + 1 if self._entries else 0

    def append(
        self,
        entry_type: str,
        payload: dict[str, Any],
        signer: RoleToken,
        ts_signed: float | None = None,
        block_height: int | None = None,
    ) -> CaseFileEntry:
        if entry_type == DECISION_RECORD:
            missing = [f for f in DECISION_REQUIRED_FIELDS if f not in payload]
            if missing:
                raise CaseFileError(
                    f"decision_record requires fields {DECISION_REQUIRED_FIELDS}; "
                    f"missing: {missing}"
                )
            # Fail-closed: justification must be a non-empty string (Art. 4 / Req 2).
            justification = payload.get("justification", "")
            if not isinstance(justification, str) or not justification.strip():
                raise CaseFileError(
                    "decision_record.justification must be a non-empty string "
                    "(Art. 4 Information Completeness / Req 2 Structured submission)"
                )

        prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_PREV
        ts = ts_signed if ts_signed is not None else time.time()
        bh = block_height if block_height is not None else self.next_block_height()
        core = {
            "entry_index": len(self._entries),
            "block_height": bh,
            "ts_signed": ts,
            "actor_role": signer.role,
            "actor_pubkey_hex": pubkey_to_bytes(signer.pub).hex(),
            "entry_type": entry_type,
            "payload": payload,
            "prev_hash": prev_hash,
        }
        core_bytes = canonical_json(core)
        entry_hash = sha256_hex(core_bytes)
        signature_hex = sign(signer.priv, core_bytes).hex()

        entry = CaseFileEntry(
            **core,
            entry_hash=entry_hash,
            signature_hex=signature_hex,
        )
        self._entries.append(entry)
        self._append_line(entry)
        return entry

    def _append_line(self, entry: CaseFileEntry) -> None:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(entry.to_line() + "\n")
            f.flush()
            os.fsync(f.fileno())

    # ---------- verification ----------

    def verify_chain(self, registry: KeyRegistry) -> tuple[bool, list[str]]:
        """Return (ok, problems). Each problem describes one detected break."""
        problems: list[str] = []
        prev_hash = GENESIS_PREV
        prev_height = -1
        for i, e in enumerate(self._entries):
            if e.entry_index != i:
                problems.append(f"entry {i}: index mismatch (claims {e.entry_index})")
            if e.block_height != prev_height + 1:
                problems.append(f"entry {i}: block_height not monotonic (+1)")
            prev_height = e.block_height
            if e.prev_hash != prev_hash:
                problems.append(f"entry {i}: prev_hash mismatch")
            recomputed = sha256_hex(canonical_json(e.core()))
            if e.entry_hash != recomputed:
                problems.append(f"entry {i}: entry_hash mismatch (tamper)")
            try:
                claimed_pub_raw = bytes.fromhex(e.actor_pubkey_hex)
            except ValueError:
                problems.append(f"entry {i}: actor_pubkey_hex not hex")
                prev_hash = e.entry_hash
                continue
            try:
                reg_pub_raw = pubkey_to_bytes(registry.pub(e.actor_role))
            except KeyError:
                problems.append(f"entry {i}: unknown actor_role {e.actor_role!r}")
                prev_hash = e.entry_hash
                continue
            if claimed_pub_raw != reg_pub_raw:
                problems.append(f"entry {i}: actor_pubkey does not match registry for {e.actor_role}")
            try:
                sig = bytes.fromhex(e.signature_hex)
            except ValueError:
                problems.append(f"entry {i}: signature not hex")
                prev_hash = e.entry_hash
                continue
            from .crypto_utils import pubkey_from_bytes

            if not verify(pubkey_from_bytes(claimed_pub_raw), canonical_json(e.core()), sig):
                problems.append(f"entry {i}: signature invalid")
            prev_hash = e.entry_hash
        return (not problems, problems)
