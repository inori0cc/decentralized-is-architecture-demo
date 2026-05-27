import json
from pathlib import Path

import pytest

from appeal_proto.bootstrap import bootstrap
from appeal_proto.identity import KeyRegistry, ROLES
from appeal_proto.node import Node
from appeal_proto.protocol import escalate_to_reviewer, submit_appeal
from appeal_proto.transport import wait_until
from appeal_proto.verify import main as verify_main


@pytest.fixture
def happy_path_exports(tmp_path: Path):
    root = tmp_path / "nodes"
    bootstrap(root)
    nodes = {
        role: Node(
            role=role,
            workdir=root / role,
            registry=KeyRegistry.load_from(root / role / "registry"),
        )
        for role in ROLES
    }
    for me in ROLES:
        for peer in ROLES:
            if peer != me:
                nodes[me].add_peer(peer, root / peer / "inbox")
    for n in nodes.values():
        n.start()
    try:
        appeal_seg = submit_appeal(nodes["R"], case_id="C-1", grievance="g")
        wait_until(
            lambda: any(e.entry_type == "original_decision_received"
                        for e in nodes["R"].case_file.entries()),
            timeout=3.0,
        )
        r_dec = next(e for e in nodes["R"].case_file.entries()
                     if e.entry_type == "original_decision_received")
        escalate_to_reviewer(
            nodes["R"], appeal_seg.segment_hash,
            r_dec.payload["decision_segment_hash"], note="n",
        )
        wait_until(
            lambda: any(e.entry_type == "review_decision_received"
                        for e in nodes["A"].case_file.entries()),
            timeout=3.0,
        )
        export_paths = [n.export_audit() for n in nodes.values()]
    finally:
        for n in nodes.values():
            n.stop()
    return root, export_paths


def test_happy_path_verify_zero(happy_path_exports, capsys):
    _, exports = happy_path_exports
    rc = verify_main([str(p) for p in exports])
    assert rc == 0
    captured = capsys.readouterr().out
    assert "ALL CONSISTENT" in captured


def test_tampered_export_detected(happy_path_exports, capsys):
    root, exports = happy_path_exports
    # Tamper inside one of the export bundles directly: change ts_signed of
    # entry 1 in A's export. Per-export integrity check should fail (entry_hash
    # mismatch and signature invalid).
    a_export = next(p for p in exports if "/A/" in str(p))
    bundle = json.loads(a_export.read_text())
    bundle["entries"][1]["ts_signed"] = 0.0
    a_export.write_text(json.dumps(bundle, indent=2, sort_keys=True))

    rc = verify_main([str(p) for p in exports])
    assert rc == 1
    out = capsys.readouterr().out
    assert "INCONSISTENT" in out
    # Either per-export integrity flags it, or cross-check does — both are valid
    # detection paths. At least one signal must appear.
    assert ("entry_hash recomputation" in out
            or "merkle_root_hex" in out
            or "MISMATCH" in out
            or "signature invalid" in out)


def test_verify_refuses_internal_log_path(tmp_path, capsys):
    """Defensive: verify.py must not be pointed at internal logs.
    A2 is enforced in code, not just by convention."""
    fake_internal = tmp_path / "audit_log.jsonl"
    fake_internal.write_text("{}\n")
    rc = verify_main([str(fake_internal)])
    assert rc == 3
    assert "refusing to read internal log path" in capsys.readouterr().out
