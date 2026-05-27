"""Cryptographic primitives. Enforces I3 (signatures everywhere) and I4 (Merkle chaining).

Boundary object served: Audit Trail (Merkle), Identity Token (Ed25519).
Slide reference: second-presentation slides on signed entries and tamper-evident logs.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON: sorted keys, no whitespace, UTF-8.

    Two emitters with identical content always produce the same bytes,
    which is required for stable signatures and chain hashes.
    """
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def sign(priv: Ed25519PrivateKey, msg: bytes) -> bytes:
    return priv.sign(msg)


def verify(pub: Ed25519PublicKey, msg: bytes, sig: bytes) -> bool:
    try:
        pub.verify(sig, msg)
        return True
    except InvalidSignature:
        return False


def pubkey_to_bytes(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def pubkey_from_bytes(raw: bytes) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(raw)


def privkey_to_pem(priv: Ed25519PrivateKey) -> bytes:
    return priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def privkey_from_pem(pem: bytes) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("expected Ed25519 private key")
    return key


def pubkey_to_pem(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def pubkey_from_pem(pem: bytes) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("expected Ed25519 public key")
    return key


def pubkey_fingerprint(pub: Ed25519PublicKey, n: int = 8) -> str:
    """First n hex chars of the raw pubkey — for human-readable display only."""
    return pubkey_to_bytes(pub).hex()[:n]


def merkle_root(leaves: list[bytes]) -> bytes:
    """Binary Merkle tree root over already-hashed leaves.

    Order-sensitive: permuting leaves changes the root. Last node is
    duplicated when a level has an odd count (Bitcoin convention).
    """
    if not leaves:
        raise ValueError("merkle_root: empty leaf list")
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [
            sha256_bytes(level[i] + level[i + 1])
            for i in range(0, len(level), 2)
        ]
    return level[0]


def write_keypair(priv: Ed25519PrivateKey, dst_dir: Path, role: str) -> None:
    dst_dir.mkdir(parents=True, exist_ok=True)
    (dst_dir / f"{role}.priv.pem").write_bytes(privkey_to_pem(priv))
    (dst_dir / f"{role}.pub.pem").write_bytes(pubkey_to_pem(priv.public_key()))


def load_priv(path: Path) -> Ed25519PrivateKey:
    return privkey_from_pem(path.read_bytes())


def load_pub(path: Path) -> Ed25519PublicKey:
    return pubkey_from_pem(path.read_bytes())
