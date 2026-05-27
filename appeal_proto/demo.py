"""demo.py — live-presentation orchestrator.

Runs the three roles as Node objects in a single Python process, each with
its own filesystem dir, keypair, and ReceiveLoop thread. This satisfies
I1's intent (independent on-disk states, no central state, no broker) while
keeping pause-control trivial for the live demo.

For purist literal-process isolation, see run_node.py — each role can also
be spawned as `python -m appeal_proto.run_node --role X`.

Acts:
    --act 1   happy-path appeal → original_decision → escalation → review
    --act 2   external auditor verifies the three signed exports (expect green)
    --act 3   tamper + republish A's export → re-verify (expect red)
    --act 4   fail-closed parser refuses a decision without justification (Gap 3)
    --act all   1, then 2, then 3, then 4
"""

from __future__ import annotations

import argparse
import time
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule

from .bootstrap import bootstrap
from .case_file import DECISION_RECORD, CaseFileError
from .identity import KeyRegistry, ROLES
from .node import Node
from .protocol import escalate_to_reviewer, submit_appeal
from .transport import wait_until


def _pause(console: Console, msg: str, enabled: bool) -> None:
    if enabled:
        # Let worker threads finish flushing their per-handler console output
        # (case_file append lines etc.) before we print the pause prompt — the
        # wait_until predicates only observe state, not the trailing print().
        time.sleep(0.15)
        console.print(f"[bold cyan]·[/bold cyan] {msg}")
        try:
            input("    [press Enter to continue] ")
        except EOFError:
            pass


def _spin_up(root: Path, console: Console) -> dict[str, Node]:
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
    return nodes


def _spin_down(nodes: dict[str, Node]) -> None:
    for n in nodes.values():
        n.stop()


def act1(root: Path, pause: bool, console: Console) -> None:
    console.print(Rule("[bold]Act 1 — happy path[/bold]", style="cyan"))
    console.print(Panel(
        "Three independent Node instances will run, each with its own keypair, "
        "Case File, and Audit Trail on disk.\n"
        "Watch the [italic]I2 demonstration[/italic]: lines starting with "
        "[bold]\\[A] parses body as[/bold] and [bold]\\[V] parses SAME body as[/bold] "
        "show two roles extracting different fields from byte-for-byte identical body bytes — "
        "no shared body schema (Sandoz & Stiefel 2025).",
        title="setup", border_style="dim",
    ))
    nodes = _spin_up(root, console)
    try:
        _pause(console, "Nodes started. Press Enter to broadcast the appeal.", pause)

        appeal_seg = submit_appeal(
            nodes["R"],
            case_id="C-2026-001",
            grievance=("the rubric component on essay structure was not consistently "
                       "applied; transcript pp.3-5 contradict the awarded grade"),
        )
        # Wait for ALL three peers to finish processing before showing the next
        # pause prompt — otherwise V's async parse of A's decision body races
        # past the "Press Enter to escalate" prompt and lands in the wrong
        # narration window during the live demo.
        wait_until(
            lambda: (
                any(e.entry_type == "original_decision_received"
                    for e in nodes["R"].case_file.entries())
                and any(e.entry_type == "candidate_for_review"
                        for e in nodes["V"].case_file.entries())
            ),
            timeout=4.0,
        )

        _pause(
            console,
            "Appeal broadcast → A and V each parsed the SAME body with their own schemas. "
            "A issued an [italic]original_decision[/italic] (atomic-coupled: decision + justification + evidence_snapshot_hash). "
            "Press Enter to escalate.",
            pause,
        )

        r_dec = next(e for e in nodes["R"].case_file.entries()
                     if e.entry_type == "original_decision_received")
        escalate_to_reviewer(
            nodes["R"],
            original_appeal_segment_hash=appeal_seg.segment_hash,
            original_decision_segment_hash=r_dec.payload["decision_segment_hash"],
            note="examiner did not address evidence in transcript pp.3-5",
        )
        # Same race fix: both A and R must finish appending review_decision_received
        # before the next pause prompt fires.
        wait_until(
            lambda: (
                any(e.entry_type == "review_decision_received"
                    for e in nodes["A"].case_file.entries())
                and any(e.entry_type == "review_decision_received"
                        for e in nodes["R"].case_file.entries())
            ),
            timeout=4.0,
        )

        _pause(
            console,
            "V issued the [italic]review_decision[/italic] (slide-11 immutability: A's original "
            "Decision Record is NOT mutated; the review is appended as a new, distinct, "
            "hash-linked entry). Press Enter to publish the signed audit exports.",
            pause,
        )

        # Sanity assertion for the live narration
        a_decisions = [e for e in nodes["A"].case_file.entries() if e.entry_type == DECISION_RECORD]
        assert len(a_decisions) == 1 and a_decisions[0].payload["decision"] == "denied"

        for n in nodes.values():
            n.export_audit()

        console.print(Panel(
            "Each node has voluntarily published a signed audit export under "
            "[italic]nodes/<role>/exports/audit_export.signed.json[/italic]. "
            "These are the ONLY artifacts the external auditor (verify.py) reads — "
            "internal Audit Trails and Case Files remain peer-private. (A2)",
            title="exports published", border_style="green",
        ))
    finally:
        _spin_down(nodes)


def act2(root: Path, console: Console) -> int:
    console.print(Rule("[bold]Act 2 — external auditor[/bold]", style="cyan"))
    from .verify import main as verify_main

    paths = [str(root / role / "exports" / "audit_export.signed.json") for role in ROLES]
    rc = verify_main(paths)
    return rc


def act3(root: Path, pause: bool, console: Console) -> int:
    console.print(Rule("[bold]Act 3 — tamper test[/bold]", style="cyan"))
    console.print(Panel(
        "Even an actor with their own private key cannot rewrite history "
        "without breaking cross-log consistency. We will mutate one field "
        "([italic]ts_signed[/italic]) in A's audit log entry #2 (the "
        "[italic]original_decision[/italic] emission), re-publish A's signed "
        "export, and rerun the auditor. R and V independently witnessed the "
        "original ts_signed — the mismatch should appear as a red row.",
        title="setup", border_style="yellow",
    ))
    _pause(console, "Press Enter to tamper.", pause)

    from .tamper import main as tamper_main
    rc = tamper_main([
        "--target", str(root / "A" / "audit_log.jsonl"),
        "--entry", "2",
        "--field", "ts_signed",
        "--to-value", "9999999999.0",
        "--as", "float",
        "--rebuild-export",
    ])
    if rc != 0:
        return rc

    _pause(console, "Press Enter to rerun the external auditor.", pause)
    return act2(root, console)


def act4(root: Path, pause: bool, console: Console) -> int:
    console.print(Rule("[bold]Act 4 — fail-closed parser[/bold]", style="cyan"))
    console.print(Panel(
        "Gap 3 from the IS-doc §7 (mandatory justification at the protocol "
        "level) is now closed. The CaseFile [italic]decision_record[/italic] "
        "schema fails closed if [italic]justification[/italic] is missing, "
        "empty, or non-string. We will demonstrate this against A's case file: "
        "first an attempt without justification (rejected, NOT appended), then "
        "a valid attempt (accepted).",
        title="setup", border_style="cyan",
    ))
    _pause(console, "Press Enter to spin up nodes for the Act 4 demonstration.", pause)

    nodes = _spin_up(root, console)
    A = nodes["A"]
    try:
        baseline_len = len(A.case_file.entries())
        console.print(
            f"[dim]A.case_file currently holds {baseline_len} entries.[/dim]"
        )

        # Attempt 1: missing justification.
        console.print(Rule("attempt 1: missing justification", style="red"))
        bad_payload = {
            "decision": "denied",
            "evidence_snapshot_hash": "abcd" * 16,
        }
        console.print(
            f"  payload (truncated): decision=denied, evidence_snapshot_hash="
            f"{bad_payload['evidence_snapshot_hash'][:8]}…  [italic](no justification)[/italic]"
        )
        try:
            A.case_file.append(DECISION_RECORD, bad_payload, A.token)
        except CaseFileError as exc:
            console.print(
                f"  [red bold]✗ rejected[/red bold] by CaseFile.append: "
                f"[italic]{exc}[/italic]"
            )
        else:
            console.print("  [red]unexpected success — Gap 3 NOT closed[/red]")
            return 1
        assert len(A.case_file.entries()) == baseline_len, (
            "case_file must not have grown on a fail-closed rejection"
        )
        console.print(
            f"  case_file length unchanged: {len(A.case_file.entries())} entries "
            "(structural enforcement, not just convention)"
        )

        _pause(console, "Attempt 1 failed closed as required. Press Enter for attempt 2.", pause)

        # Attempt 2: valid justification.
        console.print(Rule("attempt 2: justification present", style="green"))
        good_payload = {
            "decision": "denied",
            "justification": (
                "examiner standards 7.2(a)(b) were applied; grievance does not "
                "meet the threshold for a regrade under section 14."
            ),
            "evidence_snapshot_hash": "abcd" * 16,
            "references_appeal_segment_hash": "demo-act-4",
        }
        console.print(
            "  payload: decision=denied, justification=[italic]examiner standards 7.2(a)(b)…[/italic], "
            "evidence_snapshot_hash=abcdabcd…"
        )
        entry = A.case_file.append(DECISION_RECORD, good_payload, A.token)
        console.print(
            f"  [green bold]✓ accepted[/green bold]  entry_index={entry.entry_index}  "
            f"block_height={entry.block_height}  entry_hash={entry.entry_hash[:12]}…"
        )

        console.print(Panel(
            "Schema permission was never sufficient. The structural fail-closed "
            "at CaseFile.append is what makes Cosmin Req 2 (mandatory fields) "
            "and Sampson Art. 4 (Information Completeness) enforceable rather "
            "than aspirational.",
            title="Gap 3 closed", border_style="green",
        ))
        return 0
    finally:
        _spin_down(nodes)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="appeal_proto.demo")
    p.add_argument("--act", choices=("1", "2", "3", "4", "all"), default="all")
    p.add_argument("--pause-between-steps", action="store_true",
                   help="prompt for Enter between phases (use for live narration)")
    p.add_argument("--root", type=Path, default=Path("nodes"))
    p.add_argument("--no-bootstrap", action="store_true",
                   help="do not wipe/re-bootstrap before Act 1; reuse existing keys")
    args = p.parse_args(argv)

    console = Console()

    if args.act in ("1", "all") and not args.no_bootstrap:
        bootstrap(args.root, force=True)

    if args.act in ("1", "all"):
        act1(args.root, pause=args.pause_between_steps, console=console)

    if args.act in ("2", "all"):
        rc2 = act2(args.root, console=console)
        if args.act == "2":
            return rc2

    if args.act in ("3", "all"):
        rc3 = act3(args.root, pause=args.pause_between_steps, console=console)
        if args.act == "3":
            return rc3
        # In "all" mode: Act 2 is expected to be 0 (clean), Act 3 is expected to
        # be non-zero (tampered); both are part of the demonstration's success.
        if rc3 == 0:
            console.print("[red]warning:[/red] Act 3 did not detect the tamper")
            return 1

    if args.act in ("4", "all"):
        # Act 4 runs against a fresh bootstrap to keep its case_file pristine.
        bootstrap(args.root, force=True)
        rc4 = act4(args.root, pause=args.pause_between_steps, console=console)
        return rc4

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
