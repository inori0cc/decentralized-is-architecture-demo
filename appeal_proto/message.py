"""Segment format. Enforces I2 (no shared body schema) and I3 (signed transport).

Boundary object: Submission (and the wire format of every inter-node message).
Slide reference: second-presentation slide on segment-based message passing
(Sandoz & Stiefel 2025) — header is infrastructural and shared, body schema
is unilaterally defined by the emitter and parsed locally by each receiver.
"""

from __future__ import annotations

import base64
import time
import uuid
from dataclasses import dataclass
from typing import Any

from .crypto_utils import (
    canonical_json,
    pubkey_to_bytes,
    pubkey_from_bytes,
    sha256_hex,
    sign,
    verify,
)
from .identity import KeyRegistry, RoleToken

SCHEMA_VERSION = "appeal-proto/1"


@dataclass(frozen=True)
class Segment:
    """A signed message between nodes.

    `header` is canonical and shared across the infrastructure.
    `body` is opaque bytes whose internal schema is the emitter's unilateral
    choice. Receivers parse it locally — there is no canonical body schema.
    """

    header: dict[str, Any]
    body: bytes
    signature_hex: str

    # ---------- factory ----------

    @classmethod
    def create(
        cls,
        action_type: str,
        body: bytes,
        signer: RoleToken,
        ts_signed: float | None = None,
    ) -> "Segment":
        ts = ts_signed if ts_signed is not None else time.time()
        header = {
            "schema_version": SCHEMA_VERSION,
            "emitter_role": signer.role,
            "emitter_pubkey_hex": pubkey_to_bytes(signer.pub).hex(),
            "ts_signed": ts,
            "action_type": action_type,
            "segment_id": uuid.uuid4().hex,
            "body_hash": sha256_hex(body),
        }
        sig = sign(signer.priv, _signing_payload(header, body)).hex()
        return cls(header=header, body=body, signature_hex=sig)

    # ---------- wire format ----------

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "header": self.header,
            "signature_hex": self.signature_hex,
            "body_b64": base64.b64encode(self.body).decode("ascii"),
        }

    def serialize(self) -> bytes:
        return canonical_json(self.to_wire_dict())

    @classmethod
    def parse(cls, raw: bytes) -> "Segment":
        import json

        d = json.loads(raw)
        return cls(
            header=d["header"],
            body=base64.b64decode(d["body_b64"]),
            signature_hex=d["signature_hex"],
        )

    # ---------- canonical identifiers ----------

    @property
    def segment_hash(self) -> str:
        """Canonical event identifier — sha256 of the canonical header.

        Identical for every observer of the same emitted segment, regardless
        of when each receives it. Excludes the signature: an event is
        identified by its content (header + body_hash), not its envelope.
        """
        return sha256_hex(canonical_json(self.header))

    @property
    def emitter_role(self) -> str:
        return self.header["emitter_role"]

    @property
    def action_type(self) -> str:
        return self.header["action_type"]

    @property
    def ts_signed(self) -> float:
        return self.header["ts_signed"]

    # ---------- verification ----------

    def verify(self, registry: KeyRegistry) -> bool:
        """Independent verification by any receiver.

        Checks (in order):
          1. body_hash in header matches recomputed sha256(body)
          2. emitter_pubkey_hex matches the registry's pubkey for emitter_role
          3. signature validates over canonical(header) || body_hash
        """
        if sha256_hex(self.body) != self.header.get("body_hash"):
            return False
        try:
            claimed_pub_raw = bytes.fromhex(self.header["emitter_pubkey_hex"])
        except (KeyError, ValueError):
            return False
        try:
            registry_pub_raw = pubkey_to_bytes(registry.pub(self.header["emitter_role"]))
        except KeyError:
            return False
        if claimed_pub_raw != registry_pub_raw:
            return False
        try:
            sig = bytes.fromhex(self.signature_hex)
        except ValueError:
            return False
        pub = pubkey_from_bytes(claimed_pub_raw)
        return verify(pub, _signing_payload(self.header, self.body), sig)


def _signing_payload(header: dict[str, Any], body: bytes) -> bytes:
    """The exact bytes signed by the emitter. The header is canonicalized
    (sorted keys, no whitespace) and concatenated with the raw body bytes
    so that any tamper to either component invalidates the signature."""
    return canonical_json(header) + body
