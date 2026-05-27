"""Node — peer-symmetric runtime. Enforces I1, I3, I6.

Same code on every node; only configuration (role, keypair, peer inboxes)
differs. Each Node owns its own filesystem state and never reads any other
node's internal storage.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from rich.console import Console

from .audit_log import AuditLog
from .case_file import CaseFile
from .crypto_utils import canonical_json, sha256_hex
from .deadline import ACTION_DEADLINE_ELAPSED, DeadlineWatcher
from .identity import KeyRegistry, RoleToken
from .message import Segment
from .transport import ReceiveLoop, send

ROLE_COLORS = {"R": "green", "A": "blue", "V": "magenta"}


@dataclass
class Node:
    role: str
    workdir: Path
    registry: KeyRegistry
    token: RoleToken = field(init=False)
    case_file: CaseFile = field(init=False)
    audit_log: AuditLog = field(init=False)
    peers: dict[str, Path] = field(default_factory=dict)
    on_segment_received: Callable[["Node", Segment], None] | None = None

    deadline_watcher: DeadlineWatcher = field(default_factory=DeadlineWatcher)

    _loop: ReceiveLoop | None = field(default=None, init=False, repr=False)
    _console: Console = field(init=False, repr=False)
    _firing_deadline: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        self.workdir = Path(self.workdir)
        self.token = RoleToken.load(self.workdir / "keys", self.role)
        self.case_file = CaseFile(self.workdir / "case_file.jsonl")
        self.audit_log = AuditLog(self.workdir / "audit_log.jsonl")
        self._console = Console(force_terminal=True, color_system="truecolor")

    # ---------- lifecycle ----------

    def add_peer(self, role: str, inbox: Path) -> None:
        self.peers[role] = Path(inbox)

    def start(self) -> None:
        self._loop = ReceiveLoop(
            inbox=self.workdir / "inbox",
            on_segment=self._handle_received,
            poll_interval_sec=0.05,
        )
        self._loop.start()
        self._print_status("started")

    def stop(self) -> None:
        if self._loop is not None:
            self._loop.stop()
        self._print_status("stopped")

    # ---------- emit ----------

    def emit(self, action_type: str, body: bytes, to: list[str] | str) -> Segment:
        seg = Segment.create(action_type, body, self.token)
        self.audit_log.append(
            action_type=action_type,
            actor_role=self.role,
            segment_hash=seg.segment_hash,
            ts_signed=seg.ts_signed,
            signer=self.token,
        )
        targets = [to] if isinstance(to, str) else list(to)
        for peer in targets:
            if peer not in self.peers:
                raise KeyError(f"unknown peer role {peer!r}; known: {list(self.peers)}")
            send(self.peers[peer], seg)
        self._print_emit(seg, targets)
        self._after_audit_event(action_type, self.role, seg.segment_hash)
        return seg

    # ---------- inbound dispatch ----------

    def _handle_received(self, seg: Segment) -> None:
        if not seg.verify(self.registry):
            self._print(
                f"[red]✗ rejected[/red] action={seg.action_type} from={seg.emitter_role} "
                f"(signature or schema mismatch)"
            )
            return
        # Independent receiver-side audit-log entry. We record under THIS
        # node's signing key; the actor_role field names the emitter — that
        # is "the role that took the action this entry observes".
        self.audit_log.append(
            action_type=seg.action_type,
            actor_role=seg.emitter_role,
            segment_hash=seg.segment_hash,
            ts_signed=seg.ts_signed,
            signer=self.token,
        )
        self._print_recv(seg)
        self._after_audit_event(seg.action_type, seg.emitter_role, seg.segment_hash)
        # Hand off to the protocol handler registered for (this role, action).
        from . import protocol  # local import: protocol depends on Node

        handler = protocol.HANDLERS.get((self.role, seg.action_type))
        if handler:
            handler(self, seg)
        if self.on_segment_received is not None:
            self.on_segment_received(self, seg)

    # ---------- deadline watcher hook ----------

    def _after_audit_event(self, action_type: str, actor_role: str,
                            segment_hash: str) -> None:
        """Feed the just-appended entry into the deadline watcher and fire
        deadline_elapsed events when the window has been exceeded.

        Recursion-safe: `_firing_deadline` is set while emitting a
        deadline_elapsed segment so that the recursive call into emit→
        _after_audit_event does not re-evaluate the watcher (which would
        be harmless thanks to `_fired`, but adds noise to console output)."""
        if self._firing_deadline:
            return
        self.deadline_watcher.observe(
            action_type=action_type,
            actor_role=actor_role,
            segment_hash=segment_hash,
            block_height=self.audit_log.entries()[-1].block_height,
        )
        current_height = self.audit_log.entries()[-1].block_height
        for elapsed_segment_hash in self.deadline_watcher.tick(current_height):
            self._fire_deadline_elapsed(elapsed_segment_hash, current_height)

    def _fire_deadline_elapsed(self, appeal_segment_hash: str,
                                current_height: int) -> None:
        self._firing_deadline = True
        try:
            body = canonical_json({
                "missed_appeal_segment_hash": appeal_segment_hash,
                "elapsed_at_block_height": current_height,
                "responder_role_expected": self.deadline_watcher.expected_responder_role,
                "max_blocks_response": self.deadline_watcher.max_blocks_response,
            })
            self._print(
                f"[yellow]⏰ deadline elapsed[/yellow] for appeal "
                f"seg={appeal_segment_hash[:8]}… at block_height={current_height}"
            )
            targets = [r for r in self.peers if r != self.role]
            if targets:
                self.emit(ACTION_DEADLINE_ELAPSED, body, to=targets)
            else:
                # Standalone (e.g. unit test): record locally only.
                self.audit_log.append(
                    action_type=ACTION_DEADLINE_ELAPSED,
                    actor_role=self.role,
                    segment_hash=sha256_hex(body),
                    ts_signed=self.audit_log.entries()[-1].ts_signed,
                    signer=self.token,
                )
        finally:
            self._firing_deadline = False

    # ---------- audit export ----------

    def export_audit(self) -> Path:
        out = self.workdir / "exports" / "audit_export.signed.json"
        self.audit_log.export_signed(out, self.token)
        self._print(f"audit exported → {out}")
        return out

    # ---------- console output ----------

    @property
    def color(self) -> str:
        return ROLE_COLORS.get(self.role, "white")

    def _print(self, msg: str) -> None:
        self._console.print(f"[{self.color}][{self.role}][/] {msg}")
        sys.stdout.flush()

    def _print_status(self, status: str) -> None:
        self._print(f"[dim]{status}[/dim] (pubkey {self.token.fingerprint}…)")

    def _print_emit(self, seg: Segment, peers: list[str]) -> None:
        last = self.audit_log.entries()[-1]
        self._print(
            f"→ emit  action={seg.action_type:<22} to={','.join(peers):<6} "
            f"seg={seg.segment_hash[:8]}… "
            f"[dim]audit#{last.entry_index} hash={last.entry_hash[:8]}…[/dim]"
        )

    def _print_recv(self, seg: Segment) -> None:
        last = self.audit_log.entries()[-1]
        self._print(
            f"← recv  action={seg.action_type:<22} from={seg.emitter_role:<6} "
            f"[green]✓[/green] seg={seg.segment_hash[:8]}… "
            f"[dim]audit#{last.entry_index} hash={last.entry_hash[:8]}…[/dim]"
        )

    def print_case_file_append(self, entry_type: str, entry_index: int, entry_hash: str) -> None:
        self._print(
            f"  case_file append type={entry_type:<22} "
            f"#{entry_index} hash={entry_hash[:8]}…"
        )

    def print_interpretation(self, label: str, body: dict) -> None:
        self._print(f"  [italic]{label}:[/italic] {body}")
