"""Gap 3 (IS doc §7): mandatory justification at protocol/storage level.

The schema permitted a `justification` field but the original prototype did
not fail closed when the field was missing or empty. This file proves the
fail-closed behaviour at the CaseFile.append boundary (the structural gate
through which every decision_record must pass before it is signed and
chained). The mapping is to Art. 4 (Information Completeness Rule) and
Cosmin's Req 2 (Structured appeal submission, mandatory fields).
"""

from pathlib import Path

import pytest

from appeal_proto.case_file import CaseFile, CaseFileError, DECISION_RECORD
from appeal_proto.crypto_utils import generate_keypair, write_keypair
from appeal_proto.identity import KeyRegistry, ROLES, RoleToken


@pytest.fixture
def env(tmp_path: Path):
    keys = tmp_path / "keys"
    for role in ROLES:
        priv, _ = generate_keypair()
        write_keypair(priv, keys, role)
    KeyRegistry.load_from(keys)
    tokens = {role: RoleToken.load(keys, role) for role in ROLES}
    return tmp_path, tokens


def test_missing_justification_field_rejected(env):
    tmp, tokens = env
    cf = CaseFile(path=tmp / "case_file.jsonl")
    with pytest.raises(CaseFileError) as ei:
        cf.append(
            DECISION_RECORD,
            {"decision": "denied", "evidence_snapshot_hash": "abcd"},
            tokens["A"],
        )
    assert "justification" in str(ei.value)
    assert len(cf) == 0  # nothing was appended


def test_empty_justification_rejected(env):
    tmp, tokens = env
    cf = CaseFile(path=tmp / "case_file.jsonl")
    with pytest.raises(CaseFileError):
        cf.append(
            DECISION_RECORD,
            {
                "decision": "denied",
                "justification": "",
                "evidence_snapshot_hash": "abcd",
            },
            tokens["A"],
        )
    assert len(cf) == 0


def test_whitespace_only_justification_rejected(env):
    tmp, tokens = env
    cf = CaseFile(path=tmp / "case_file.jsonl")
    with pytest.raises(CaseFileError):
        cf.append(
            DECISION_RECORD,
            {
                "decision": "denied",
                "justification": "   \t\n  ",
                "evidence_snapshot_hash": "abcd",
            },
            tokens["A"],
        )


def test_non_string_justification_rejected(env):
    tmp, tokens = env
    cf = CaseFile(path=tmp / "case_file.jsonl")
    with pytest.raises(CaseFileError):
        cf.append(
            DECISION_RECORD,
            {
                "decision": "denied",
                "justification": None,
                "evidence_snapshot_hash": "abcd",
            },
            tokens["A"],
        )


def test_valid_justification_accepted(env):
    tmp, tokens = env
    cf = CaseFile(path=tmp / "case_file.jsonl")
    e = cf.append(
        DECISION_RECORD,
        {
            "decision": "denied",
            "justification": "examiner standards 7.2(a)(b) were applied.",
            "evidence_snapshot_hash": "abcd",
        },
        tokens["A"],
    )
    assert e.entry_type == DECISION_RECORD
    assert len(cf) == 1
