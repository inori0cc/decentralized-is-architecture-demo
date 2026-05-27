import json
from pathlib import Path

import pytest

from appeal_proto.audit_log import AuditLog, verify_export
from appeal_proto.crypto_utils import generate_keypair, write_keypair
from appeal_proto.identity import KeyRegistry, ROLES, RoleToken


@pytest.fixture
def env(tmp_path: Path):
    keys = tmp_path / "keys"
    for role in ROLES:
        priv, _ = generate_keypair()
        write_keypair(priv, keys, role)
    registry = KeyRegistry.load_from(keys)
    tokens = {role: RoleToken.load(keys, role) for role in ROLES}
    return tmp_path, registry, tokens


def _populate(log: AuditLog, tokens):
    log.append("appeal_submitted", "R", "deadbeef", ts_signed=1000.0, signer=tokens["R"])
    log.append("acknowledged", "A", "cafebabe", ts_signed=1001.0, signer=tokens["A"])
    log.append("review_decision", "V", "feedface", ts_signed=1002.0, signer=tokens["V"])


def test_merkle_root_reproducible(env):
    tmp, _, tokens = env
    log = AuditLog(path=tmp / "audit.jsonl")
    _populate(log, tokens)
    r1 = log.merkle_root()
    log2 = AuditLog(path=tmp / "audit.jsonl")
    r2 = log2.merkle_root()
    assert r1 == r2 and r1 and len(r1) == 64


def test_export_verifies(env):
    tmp, _, tokens = env
    log = AuditLog(path=tmp / "audit.jsonl")
    _populate(log, tokens)
    bundle = log.export_signed(tmp / "export.json", exporter=tokens["A"])
    ok, problems = verify_export(bundle)
    assert ok, problems


def test_ts_signed_tamper_flips_verify_chain_and_merkle(env):
    tmp, registry, tokens = env
    path = tmp / "audit.jsonl"
    log = AuditLog(path=path)
    _populate(log, tokens)
    original_root = log.merkle_root()

    # Tamper one ts_signed in entry 1 on disk
    lines = path.read_text().splitlines()
    d = json.loads(lines[1])
    d["ts_signed"] = 9999999999.0
    lines[1] = json.dumps(d, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n")

    log2 = AuditLog(path=path)
    ok, problems = log2.verify_chain(registry)
    assert not ok
    assert log2.merkle_root() != original_root


def test_export_tamper_detected(env):
    tmp, _, tokens = env
    log = AuditLog(path=tmp / "audit.jsonl")
    _populate(log, tokens)
    bundle = log.export_signed(tmp / "export.json", exporter=tokens["A"])

    # Tamper one entry's ts_signed inside the bundle (simulating an attacker
    # who has access to the export but not the signing key).
    bundle["entries"][1]["ts_signed"] = 0.0

    ok, problems = verify_export(bundle)
    assert not ok
    assert any("entry_hash recomputation" in p or "merkle_root_hex" in p or "signature invalid" in p for p in problems)


def test_export_signature_tamper_detected(env):
    tmp, _, tokens = env
    log = AuditLog(path=tmp / "audit.jsonl")
    _populate(log, tokens)
    bundle = log.export_signed(tmp / "export.json", exporter=tokens["A"])

    bundle["export_signature_hex"] = "00" * 64
    ok, problems = verify_export(bundle)
    assert not ok and any("export signature invalid" in p for p in problems)


def test_block_height_monotonic_and_in_core(env):
    tmp, _, tokens = env
    log = AuditLog(path=tmp / "audit.jsonl")
    _populate(log, tokens)
    heights = [e.block_height for e in log.entries()]
    assert heights == [0, 1, 2]
    # block_height is part of the signed core: serialized line must include it
    lines = (tmp / "audit.jsonl").read_text().splitlines()
    for line in lines:
        assert "block_height" in line


def test_block_height_tamper_detected_by_chain(env):
    tmp, registry, tokens = env
    path = tmp / "audit.jsonl"
    log = AuditLog(path=path)
    _populate(log, tokens)
    original_root = log.merkle_root()

    lines = path.read_text().splitlines()
    d = json.loads(lines[1])
    d["block_height"] = 99
    lines[1] = json.dumps(d, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n")

    log2 = AuditLog(path=path)
    ok, problems = log2.verify_chain(registry)
    assert not ok
    # Tampering block_height shifts both the entry_hash and the Merkle root
    assert log2.merkle_root() != original_root


def test_block_height_tamper_detected_in_export(env):
    tmp, _, tokens = env
    log = AuditLog(path=tmp / "audit.jsonl")
    _populate(log, tokens)
    bundle = log.export_signed(tmp / "export.json", exporter=tokens["A"])

    bundle["entries"][1]["block_height"] = 42
    ok, problems = verify_export(bundle)
    assert not ok
