from pathlib import Path

import pytest

from appeal_proto.crypto_utils import generate_keypair, write_keypair
from appeal_proto.identity import KeyRegistry, ROLES, RoleToken
from appeal_proto.message import Segment


@pytest.fixture
def env(tmp_path: Path):
    keys = tmp_path / "keys"
    for role in ROLES:
        priv, _ = generate_keypair()
        write_keypair(priv, keys, role)
    registry = KeyRegistry.load_from(keys)
    tokens = {role: RoleToken.load(keys, role) for role in ROLES}
    return registry, tokens


def test_serialize_parse_roundtrip(env):
    _, tokens = env
    seg = Segment.create("appeal_submitted", b'{"appellant":"R","case":"42"}', tokens["R"])
    seg2 = Segment.parse(seg.serialize())
    assert seg2.header == seg.header
    assert seg2.body == seg.body
    assert seg2.signature_hex == seg.signature_hex


def test_signature_verifies_after_roundtrip(env):
    registry, tokens = env
    seg = Segment.create("appeal_submitted", b"opaque body", tokens["R"])
    seg2 = Segment.parse(seg.serialize())
    assert seg2.verify(registry)


def test_body_byte_tamper_invalidates(env):
    registry, tokens = env
    seg = Segment.create("appeal_submitted", b"opaque body", tokens["R"])
    tampered_body = b"opaque bodY"  # one byte case-flipped
    bad = Segment(header=seg.header, body=tampered_body, signature_hex=seg.signature_hex)
    assert not bad.verify(registry)


def test_emitter_pubkey_mismatch_rejected(env):
    """Claiming to be R while signing with V's key must fail verification.
    Tests that the registry consistency check (point 2 in Segment.verify) holds."""
    registry, tokens = env
    seg = Segment.create("appeal_submitted", b"x", tokens["V"])
    # Forge: keep V's signature/pubkey but claim role R.
    forged_header = dict(seg.header)
    forged_header["emitter_role"] = "R"
    forged = Segment(header=forged_header, body=seg.body, signature_hex=seg.signature_hex)
    assert not forged.verify(registry)


def test_header_field_tamper_invalidates(env):
    registry, tokens = env
    seg = Segment.create("appeal_submitted", b"x", tokens["R"])
    tampered_header = dict(seg.header)
    tampered_header["ts_signed"] = 0.0
    bad = Segment(header=tampered_header, body=seg.body, signature_hex=seg.signature_hex)
    assert not bad.verify(registry)


def test_segment_hash_stable_across_roundtrip(env):
    _, tokens = env
    seg = Segment.create("appeal_submitted", b"x", tokens["R"])
    seg2 = Segment.parse(seg.serialize())
    assert seg.segment_hash == seg2.segment_hash


def test_segment_hash_excludes_signature(env):
    """Two segments with the same header but different signatures should have
    the same segment_hash. (We forge a signature change by mutating the field
    on a parsed copy — the hash should still match the original.)"""
    _, tokens = env
    seg = Segment.create("appeal_submitted", b"x", tokens["R"])
    other = Segment(header=seg.header, body=seg.body, signature_hex="00" * 64)
    assert seg.segment_hash == other.segment_hash
