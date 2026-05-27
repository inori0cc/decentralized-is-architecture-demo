"""tamper.py — adversary simulator. Mutates one field of one entry on disk.

Usage:
    python -m appeal_proto.tamper \
        --target nodes/A/audit_log.jsonl --entry 2 --field ts_signed \
        --to-value 9999999999.0 --rebuild-export

Models the realistic adversary in a governance setting: the authority (A)
tries to retroactively rewrite the record. Even with full access to A's
private key, the cross-log auditor still detects the tamper because R and V
have independently signed and published the same segment from their own
perspectives.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from rich.console import Console

from .audit_log import AuditLog
from .identity import RoleToken


def _coerce(raw: str, kind: str) -> object:
    if kind == "float":
        return float(raw)
    if kind == "int":
        return int(raw)
    if kind == "json":
        return json.loads(raw)
    return raw  # default: string


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="appeal_proto.tamper")
    p.add_argument("--target", type=Path, required=True,
                   help="path to a node's audit_log.jsonl")
    p.add_argument("--entry", type=int, required=True,
                   help="zero-based entry index to mutate")
    p.add_argument("--field", required=True,
                   help="name of the core field to overwrite")
    p.add_argument("--to-value", required=True,
                   help="new value (string by default; see --as)")
    p.add_argument("--as", dest="kind", default="string",
                   choices=("string", "float", "int", "json"))
    p.add_argument("--rebuild-export", action="store_true",
                   help="after tamper, re-publish exports/audit_export.signed.json "
                        "using the role's signing key (simulates the role colluding "
                        "with their own log mutation)")
    args = p.parse_args(argv)

    console = Console()

    if not args.target.exists():
        console.print(f"[red]error:[/red] target not found: {args.target}")
        return 2

    lines = args.target.read_text().splitlines()
    if not (0 <= args.entry < len(lines)):
        console.print(f"[red]error:[/red] entry index out of range (have {len(lines)})")
        return 2

    obj = json.loads(lines[args.entry])
    if args.field not in obj:
        console.print(f"[red]error:[/red] field {args.field!r} not in entry; "
                      f"present: {sorted(obj)}")
        return 2

    new_val = _coerce(args.to_value, args.kind)
    old_val = obj[args.field]
    obj[args.field] = new_val
    lines[args.entry] = json.dumps(obj, sort_keys=True, separators=(",", ":"))
    args.target.write_text("\n".join(lines) + "\n")
    console.print(
        f"[yellow]tampered[/yellow] {args.target}  entry #{args.entry}  "
        f"{args.field}: {old_val!r} → {new_val!r}"
    )

    if args.rebuild_export:
        # Infer the role from the target path: nodes/<role>/audit_log.jsonl
        role_dir = args.target.parent
        role = role_dir.name
        keys_dir = role_dir / "keys"
        token = RoleToken.load(keys_dir, role)
        log = AuditLog(path=args.target)
        out = role_dir / "exports" / "audit_export.signed.json"
        log.export_signed(out, exporter=token)
        console.print(
            f"[yellow]re-exported[/yellow] {out} with {role}'s key — the cross-log "
            f"auditor should now detect the breakdown."
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
