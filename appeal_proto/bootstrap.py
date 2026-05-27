"""Bootstrap. Creates the per-node directory skeleton for R, A, V.

Each role gets its own filesystem-isolated working directory:

    nodes/<role>/
        keys/                  # private + public keypair (this role only)
        registry/              # public keys of all peers (read-only at runtime)
        inbox/                 # incoming segments dropped by peers
        exports/               # voluntarily-published audit-log exports
        sealed_identity_map.json.locked   # I5 stub, never opened by protocol

There is no shared state between nodes — only the registry/ pubkeys, which
each node keeps its own copy of (loaded once at startup, immutable thereafter).
"""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path

from rich.console import Console

from .crypto_utils import generate_keypair, pubkey_fingerprint, pubkey_to_pem, write_keypair
from .identity import ROLES, SEALED_MAP_FILENAME, write_sealed_map_stub

DEFAULT_ROOT = Path("nodes")


def bootstrap(root: Path, force: bool = False) -> dict[str, str]:
    """Create per-role node skeletons. Returns role -> pubkey fingerprint."""
    root = Path(root)
    if root.exists():
        if not force:
            raise FileExistsError(
                f"{root} already exists; pass --force to wipe and re-bootstrap"
            )
        shutil.rmtree(root)

    # 1. Generate keypairs for each role in their own keys/ dir.
    privs = {}
    for role in ROLES:
        priv, _ = generate_keypair()
        write_keypair(priv, root / role / "keys", role)
        privs[role] = priv

    # 2. Each node also gets a registry/ dir holding *every* role's pubkey
    #    (only the .pub.pem — never private material). This is the only
    #    cross-role disclosure made at bootstrap.
    for role in ROLES:
        registry_dir = root / role / "registry"
        registry_dir.mkdir(parents=True, exist_ok=True)
        for peer_role in ROLES:
            (registry_dir / f"{peer_role}.pub.pem").write_bytes(
                pubkey_to_pem(privs[peer_role].public_key())
            )

    # 3. Per-node runtime dirs.
    for role in ROLES:
        (root / role / "inbox").mkdir(parents=True, exist_ok=True)
        (root / role / "inbox" / "_processed").mkdir(parents=True, exist_ok=True)
        (root / role / "exports").mkdir(parents=True, exist_ok=True)

    # 4. Sealed identity-mapping stub. Lives in a shared location named
    #    `sealed/`, but the protocol code never opens it; only an external
    #    authority (not modeled here) would, under defined trigger conditions.
    sealed_dir = root / "sealed"
    write_sealed_map_stub(
        sealed_dir / SEALED_MAP_FILENAME,
        mapping={
            "R": "redacted-student-id",
            "A": "redacted-examiner-id",
            "V": "redacted-reviewer-id",
        },
    )

    return {role: pubkey_fingerprint(privs[role].public_key()) for role in ROLES}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="appeal_proto.bootstrap")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--force", action="store_true", help="wipe existing root")
    args = parser.parse_args(argv)

    console = Console()
    try:
        fps = bootstrap(args.root, force=args.force)
    except FileExistsError as exc:
        console.print(f"[red]error:[/red] {exc}")
        return 2

    console.print(f"[green]bootstrapped[/green] under {args.root}/")
    for role, fp in fps.items():
        console.print(f"  role [bold]{role}[/bold]  pubkey={fp}…")
    console.print(f"  sealed map stub at {args.root}/sealed/{SEALED_MAP_FILENAME} (do not open)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
