"""External auditor. The ONLY path that reads from multiple nodes' artifacts.

Reads only signed audit-log exports (`audit_export.signed.json` files), never
internal `audit_log.jsonl` or `case_file.jsonl`. By construction this preserves
I1: there is no central viewpoint, only voluntary disclosures published by
each node. The same architecture would work for an oversight body in real life.

Refuses to read internal log paths (defensive — proves A2 in code).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from .audit_log import verify_export

INTERNAL_LOG_NAMES = ("audit_log.jsonl", "case_file.jsonl")


@dataclass
class ExportRecord:
    role: str
    bundle: dict[str, Any]
    path: Path


def _load_exports(paths: list[Path]) -> list[ExportRecord]:
    out: list[ExportRecord] = []
    for p in paths:
        if p.name in INTERNAL_LOG_NAMES:
            raise PermissionError(
                f"refusing to read internal log path {p} — verify.py operates only "
                f"on signed audit exports (A2: no central viewpoint)"
            )
        bundle = json.loads(p.read_text())
        out.append(ExportRecord(
            role=bundle["exporter_role"],
            bundle=bundle,
            path=p,
        ))
    return out


def _check_each_export(records: list[ExportRecord], console: Console) -> bool:
    all_ok = True
    for r in records:
        ok, problems = verify_export(r.bundle)
        if ok:
            console.print(
                f"[green]✓[/green] export from [bold]{r.role}[/bold] "
                f"({len(r.bundle.get('entries', []))} entries, "
                f"merkle={r.bundle.get('merkle_root_hex','')[:12]}…) — internally consistent"
            )
        else:
            all_ok = False
            console.print(f"[red]✗[/red] export from [bold]{r.role}[/bold] — issues:")
            for prob in problems:
                console.print(f"    [red]·[/red] {prob}")
    return all_ok


def _cross_check(records: list[ExportRecord], console: Console) -> bool:
    """Cross-log consistency keyed on segment_hash (hash-anchored event id).

    For each segment_hash observed by ≥2 nodes, the (action_type, ts_signed)
    pair must match across observers. ts_signed travels inside the segment
    header (hash-covered), so disagreement here implies tampering of either
    the body or the audit entry — not clock drift. Local receive timestamps
    and per-observer block_height are NOT compared (each node's logical clock
    is independent — I1)."""
    by_hash: dict[str, list[tuple[str, str, float, int, int]]] = defaultdict(list)
    for r in records:
        for e in r.bundle.get("entries", []):
            by_hash[e["segment_hash"]].append(
                (r.role, e["action_type"], e["ts_signed"], e["entry_index"], e["block_height"])
            )

    shared = {h: rows for h, rows in by_hash.items() if len(rows) >= 2}
    if not shared:
        console.print("[yellow]warning:[/yellow] no segment was observed by multiple nodes")
        return True

    table = Table(title="Cross-log consistency on shared segments (primary key: segment_hash)")
    table.add_column("segment_hash")
    table.add_column("observers")
    table.add_column("action_type")
    table.add_column("ts_signed (forensic)")
    table.add_column("block_height per observer")
    table.add_column("status")

    all_consistent = True
    for h, rows in sorted(shared.items()):
        actions = {r[1] for r in rows}
        ts = {r[2] for r in rows}
        observers = ",".join(sorted({r[0] for r in rows}))
        ok = (len(actions) == 1 and len(ts) == 1)
        status = "[green]OK[/green]" if ok else "[red]MISMATCH[/red]"
        if not ok:
            all_consistent = False
        action_disp = (next(iter(actions)) if len(actions) == 1
                       else "/".join(sorted(actions)))
        ts_disp = (f"{next(iter(ts)):.3f}" if len(ts) == 1
                   else "/".join(f"{t:.3f}" for t in sorted(ts)))
        bh_disp = ",".join(f"{r[0]}#{r[4]}" for r in sorted(rows))
        table.add_row(h[:12] + "…", observers, action_disp, ts_disp, bh_disp, status)
    console.print(table)

    if not all_consistent:
        console.print()
        for h, rows in sorted(shared.items()):
            actions = {r[1] for r in rows}
            ts = {r[2] for r in rows}
            if len(actions) > 1 or len(ts) > 1:
                console.print(f"[red]inconsistency on segment {h}:[/red]")
                for role, act, t, idx, bh in rows:
                    console.print(
                        f"    {role}: entry #{idx}  block_height={bh}  "
                        f"action={act}  ts_signed={t}"
                    )
    return all_consistent


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="appeal_proto.verify",
        description="External auditor for signed audit-log exports.",
    )
    p.add_argument("exports", nargs="+", type=Path,
                   help="paths to audit_export.signed.json files (one per role)")
    args = p.parse_args(argv)

    console = Console()
    try:
        records = _load_exports(args.exports)
    except PermissionError as exc:
        console.print(f"[red]error:[/red] {exc}")
        return 3
    except (FileNotFoundError, json.JSONDecodeError, KeyError) as exc:
        console.print(f"[red]error loading exports:[/red] {exc}")
        return 2

    console.rule("Per-export integrity")
    per_ok = _check_each_export(records, console)

    console.rule("Cross-log consistency")
    cross_ok = _cross_check(records, console)

    console.rule("Verdict")
    if per_ok and cross_ok:
        console.print("[green bold]ALL CONSISTENT[/green bold]")
        return 0
    console.print("[red bold]INCONSISTENT[/red bold] — see above")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
