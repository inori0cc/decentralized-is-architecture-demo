"""Standalone per-role CLI. Spawnable as a subprocess for purist process
isolation (literal I1). Reads driver commands from stdin (one JSON object
per line) so an orchestrator can step the protocol from outside the process.

For the live demo, demo.py uses single-process orchestration (three Node
objects, three threads, three filesystem dirs) — easier to pause between
steps. This module exists so that `python -m appeal_proto.run_node --role X`
also works as an honest peer process.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
from pathlib import Path

from .identity import KeyRegistry
from .node import Node
from .protocol import escalate_to_reviewer, submit_appeal


def _build_node(role: str, root: Path) -> Node:
    workdir = root / role
    registry = KeyRegistry.load_from(workdir / "registry")
    node = Node(role=role, workdir=workdir, registry=registry)
    for peer in ("R", "A", "V"):
        if peer != role:
            node.add_peer(peer, root / peer / "inbox")
    return node


def _serve(node: Node, stop: threading.Event) -> int:
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            cmd = json.loads(raw)
        except json.JSONDecodeError:
            print(json.dumps({"error": "bad-json", "raw": raw}), flush=True)
            continue
        op = cmd.get("op")
        if op == "shutdown":
            stop.set()
            print(json.dumps({"ack": "shutdown"}), flush=True)
            return 0
        elif op == "export_audit":
            path = node.export_audit()
            print(json.dumps({"ack": "export_audit", "path": str(path)}), flush=True)
        elif op == "submit_appeal" and node.role == "R":
            seg = submit_appeal(node, case_id=cmd["case_id"], grievance=cmd["grievance"])
            print(json.dumps({"ack": "submit_appeal", "segment_hash": seg.segment_hash}), flush=True)
        elif op == "escalate" and node.role == "R":
            seg = escalate_to_reviewer(
                node,
                original_appeal_segment_hash=cmd["appeal_seg_hash"],
                original_decision_segment_hash=cmd["decision_seg_hash"],
                note=cmd.get("note", ""),
            )
            print(json.dumps({"ack": "escalate", "segment_hash": seg.segment_hash}), flush=True)
        else:
            print(json.dumps({"error": "unknown-op", "op": op, "role": node.role}), flush=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="appeal_proto.run_node")
    p.add_argument("--role", choices=("R", "A", "V"), required=True)
    p.add_argument("--root", type=Path, default=Path("nodes"))
    args = p.parse_args(argv)

    node = _build_node(args.role, args.root)
    stop = threading.Event()
    node.start()
    try:
        return _serve(node, stop)
    finally:
        node.stop()


if __name__ == "__main__":
    raise SystemExit(main())
