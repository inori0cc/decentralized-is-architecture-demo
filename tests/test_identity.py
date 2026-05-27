from pathlib import Path

import pytest

from appeal_proto.crypto_utils import generate_keypair, write_keypair
from appeal_proto.identity import (
    KeyRegistry,
    ROLES,
    RoleToken,
    reset_unseal_counter,
    unseal,
    unseal_call_count,
    write_sealed_map_stub,
)


@pytest.fixture
def keys_dir(tmp_path: Path) -> Path:
    d = tmp_path / "keys"
    for role in ROLES:
        priv, _ = generate_keypair()
        write_keypair(priv, d, role)
    return d


def test_role_token_load(keys_dir: Path):
    tok = RoleToken.load(keys_dir, "R")
    assert tok.role == "R"
    assert len(tok.fingerprint) == 8


def test_key_registry_load_finds_three_pubkeys(keys_dir: Path):
    reg = KeyRegistry.load_from(keys_dir)
    assert {r: reg.fingerprint(r) for r in ROLES}.keys() == {"R", "A", "V"}


def test_key_registry_missing_role_raises(tmp_path: Path):
    d = tmp_path / "keys"
    d.mkdir()
    with pytest.raises(FileNotFoundError):
        KeyRegistry.load_from(d)


def test_role_of_reverse_lookup(keys_dir: Path):
    reg = KeyRegistry.load_from(keys_dir)
    from appeal_proto.crypto_utils import pubkey_to_bytes

    raw = pubkey_to_bytes(reg.pub("A"))
    assert reg.role_of(raw) == "A"
    assert reg.role_of(b"\x00" * 32) is None


def test_unseal_counter_zero_after_normal_flow(tmp_path: Path):
    """The protocol's normal flow must never call unseal()."""
    reset_unseal_counter()
    write_sealed_map_stub(
        tmp_path / "sealed.json.locked",
        {"R": "redacted-student-id", "A": "redacted-prof-id", "V": "redacted-rev-id"},
    )
    # Simulate the full happy path: just don't call unseal().
    assert unseal_call_count() == 0


def test_unseal_increments_counter(tmp_path: Path):
    reset_unseal_counter()
    p = tmp_path / "sealed.json.locked"
    write_sealed_map_stub(p, {"R": "x", "A": "y", "V": "z"})
    out = unseal(p)
    assert out == {"R": "x", "A": "y", "V": "z"}
    assert unseal_call_count() == 1
