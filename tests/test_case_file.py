import json
from pathlib import Path

import pytest

from appeal_proto.case_file import (
    CaseFile,
    CaseFileError,
    DECISION_RECORD,
    GENESIS_PREV,
)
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


def test_append_two_entries_chain(env):
    tmp_path, registry, tokens = env
    cf = CaseFile(path=tmp_path / "case_file.jsonl")

    e0 = cf.append("appeal_submitted", {"case": "42"}, tokens["R"])
    e1 = cf.append("acknowledged", {"by": "A"}, tokens["A"])

    assert e0.entry_index == 0
    assert e1.entry_index == 1
    assert e0.prev_hash == GENESIS_PREV
    assert e1.prev_hash == e0.entry_hash

    ok, problems = cf.verify_chain(registry)
    assert ok, problems


def test_decision_record_atomic_coupling(env):
    tmp_path, _, tokens = env
    cf = CaseFile(path=tmp_path / "case_file.jsonl")

    # Missing justification → must reject.
    with pytest.raises(CaseFileError) as ei:
        cf.append(
            DECISION_RECORD,
            {"decision": "denied", "evidence_snapshot_hash": "abcd"},
            tokens["A"],
        )
    assert "justification" in str(ei.value)

    # All three required fields present → accepted.
    e = cf.append(
        DECISION_RECORD,
        {"decision": "denied", "justification": "see report 7.2", "evidence_snapshot_hash": "abcd"},
        tokens["A"],
    )
    assert e.entry_type == DECISION_RECORD


def test_payload_tamper_breaks_chain(env):
    tmp_path, registry, tokens = env
    path = tmp_path / "case_file.jsonl"
    cf = CaseFile(path=path)
    cf.append("appeal_submitted", {"case": "42"}, tokens["R"])
    cf.append("acknowledged", {"by": "A"}, tokens["A"])

    # Mutate the first entry's payload on disk.
    lines = path.read_text().splitlines()
    d = json.loads(lines[0])
    d["payload"] = {"case": "WRONG"}
    lines[0] = json.dumps(d, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n")

    cf2 = CaseFile(path=path)
    ok, problems = cf2.verify_chain(registry)
    assert not ok
    # Both entry_hash mismatch on entry 0 and prev_hash mismatch on entry 1
    # are valid evidence; require at least one of them.
    assert any("entry_hash mismatch" in p or "signature invalid" in p for p in problems)


def test_reload_persists_entries(env):
    tmp_path, registry, tokens = env
    path = tmp_path / "case_file.jsonl"
    cf = CaseFile(path=path)
    cf.append("appeal_submitted", {"case": "42"}, tokens["R"])
    cf.append("acknowledged", {"by": "A"}, tokens["A"])

    cf2 = CaseFile(path=path)
    assert len(cf2) == 2
    ok, _ = cf2.verify_chain(registry)
    assert ok


def test_export_view_returns_all_entries(env):
    tmp_path, _, tokens = env
    cf = CaseFile(path=tmp_path / "case_file.jsonl")
    cf.append("appeal_submitted", {"case": "42"}, tokens["R"])
    view = cf.export_view("V")
    assert len(view) == 1 and view[0]["entry_type"] == "appeal_submitted"
