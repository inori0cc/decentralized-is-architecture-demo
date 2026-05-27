from appeal_proto.crypto_utils import (
    canonical_json,
    generate_keypair,
    merkle_root,
    sha256_bytes,
    sign,
    verify,
)


def test_sign_verify_roundtrip():
    priv, pub = generate_keypair()
    msg = b"appeal segment payload"
    sig = sign(priv, msg)
    assert verify(pub, msg, sig)


def test_verify_fails_on_message_tamper():
    priv, pub = generate_keypair()
    msg = b"appeal segment payload"
    sig = sign(priv, msg)
    tampered = bytearray(msg)
    tampered[0] ^= 0x01
    assert not verify(pub, bytes(tampered), sig)


def test_verify_fails_on_signature_tamper():
    priv, pub = generate_keypair()
    msg = b"appeal segment payload"
    sig = bytearray(sign(priv, msg))
    sig[0] ^= 0x01
    assert not verify(pub, msg, bytes(sig))


def test_canonical_json_key_order_invariant():
    assert canonical_json({"a": 1, "b": 2}) == canonical_json({"b": 2, "a": 1})


def test_canonical_json_value_change_changes_bytes():
    assert canonical_json({"a": 1}) != canonical_json({"a": 2})


def test_merkle_root_single_leaf():
    leaf = sha256_bytes(b"x")
    assert merkle_root([leaf]) == leaf


def test_merkle_root_two_leaves_deterministic():
    leaves = [sha256_bytes(b"a"), sha256_bytes(b"b")]
    r1 = merkle_root(leaves)
    r2 = merkle_root(leaves)
    assert r1 == r2 and len(r1) == 32


def test_merkle_root_order_sensitive():
    a, b = sha256_bytes(b"a"), sha256_bytes(b"b")
    assert merkle_root([a, b]) != merkle_root([b, a])


def test_merkle_root_odd_count_duplicates_last():
    a, b, c = (sha256_bytes(x) for x in (b"a", b"b", b"c"))
    expected_pairs = [
        sha256_bytes(a + b),
        sha256_bytes(c + c),
    ]
    expected = sha256_bytes(expected_pairs[0] + expected_pairs[1])
    assert merkle_root([a, b, c]) == expected


def test_merkle_root_empty_raises():
    import pytest

    with pytest.raises(ValueError):
        merkle_root([])
