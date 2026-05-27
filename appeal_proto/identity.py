"""Identity layer. Enforces I5 (pseudonymous role tokens).

Boundary object: Identity / Role Token.
The protocol exposes role tokens, never legal personalities. A sealed mapping
file simulates the unsealing trigger but is never accessed during normal flow.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .crypto_utils import (
    load_priv,
    load_pub,
    pubkey_fingerprint,
    pubkey_to_bytes,
)

ROLES = ("R", "A", "V")
SEALED_MAP_FILENAME = "sealed_identity_map.json.locked"


@dataclass(frozen=True)
class RoleToken:
    """A role's signing identity. Holds the private key — exists only inside
    that role's own process. Never transmitted, never imported elsewhere."""

    role: str
    priv: Ed25519PrivateKey
    pub: Ed25519PublicKey

    @property
    def fingerprint(self) -> str:
        return pubkey_fingerprint(self.pub)

    @classmethod
    def load(cls, keys_dir: Path, role: str) -> "RoleToken":
        priv = load_priv(keys_dir / f"{role}.priv.pem")
        return cls(role=role, priv=priv, pub=priv.public_key())


class KeyRegistry:
    """Public-key directory: role -> Ed25519PublicKey.

    Loaded by every node from its own copy of the registry directory. The
    public keys are the only cross-node identity material; private keys
    never leave their role's process.
    """

    def __init__(self, by_role: dict[str, Ed25519PublicKey]):
        self._by_role = dict(by_role)

    @classmethod
    def load_from(cls, registry_dir: Path) -> "KeyRegistry":
        by_role: dict[str, Ed25519PublicKey] = {}
        for role in ROLES:
            pub_path = registry_dir / f"{role}.pub.pem"
            if not pub_path.exists():
                raise FileNotFoundError(f"missing pubkey for role {role!r} at {pub_path}")
            by_role[role] = load_pub(pub_path)
        return cls(by_role)

    def pub(self, role: str) -> Ed25519PublicKey:
        return self._by_role[role]

    def role_of(self, pub_raw: bytes) -> str | None:
        """Reverse lookup: given a raw pubkey, return the role it belongs to.
        Returns None if no role matches — used by receivers to authenticate
        an incoming segment's claimed emitter_role against the actual signing key."""
        for role, pub in self._by_role.items():
            if pubkey_to_bytes(pub) == pub_raw:
                return role
        return None

    def fingerprint(self, role: str) -> str:
        return pubkey_fingerprint(self._by_role[role])


# --- Sealed identity mapping ----------------------------------------------------
# A sealed file simulates the unsealing trigger (e.g. court order) that would
# bind a pseudonymous role token to a legal personality. The protocol never
# reads it; only an external authority would, under defined conditions.

_unseal_call_count = 0
_coi_check_count = 0


def write_sealed_map_stub(out_path: Path, mapping: dict[str, str]) -> None:
    """Write a stub sealed mapping. The 'sealed' part is symbolic — the file
    is only marked as such by its name and a header. The protocol never opens
    it, so confidentiality is enforced by the convention, not by encryption."""
    payload = {
        "_warning": "sealed: do not open during normal protocol flow",
        "mapping": mapping,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))


def unseal(sealed_path: Path) -> dict[str, str]:
    """Simulated unsealing. The protocol must NEVER call this. Test fixtures
    assert that a happy-path run leaves _unseal_call_count at zero."""
    global _unseal_call_count
    _unseal_call_count += 1
    payload = json.loads(sealed_path.read_text())
    return payload["mapping"]


def reset_unseal_counter() -> None:
    global _unseal_call_count, _coi_check_count
    _unseal_call_count = 0
    _coi_check_count = 0


def unseal_call_count() -> int:
    return _unseal_call_count


def coi_check_count() -> int:
    return _coi_check_count


def unseal_for_coi_check(sealed_path: Path, roles: tuple[str, ...]) -> dict[str, str]:
    """Bounded disclosure for the routing CoI gate.

    Reads the sealed map and returns SHA-256 hashes of the identities of the
    named roles — never the raw identities themselves. The protocol can
    compare hashes to detect "same identity behind two roles" without ever
    learning who that identity is. Increments a dedicated CoI-check counter
    so test fixtures can assert that the wide-open `unseal()` was not called.
    """
    global _coi_check_count
    _coi_check_count += 1
    payload = json.loads(sealed_path.read_text())
    mapping = payload["mapping"]
    return {r: hashlib.sha256(mapping[r].encode("utf-8")).hexdigest() for r in roles}
