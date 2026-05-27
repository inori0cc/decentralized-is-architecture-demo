"""File-drop transport. Enforces I1 (no central state) and I6 (P2P symmetry).

There is no broker, no shared bus, no coordinator process. Each node knows
only its peers' inbox directories; sending is a direct atomic write into a
peer's inbox, receiving is local file-system polling.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .message import Segment

PROCESSED_SUBDIR = "_processed"


def send(peer_inbox: Path, segment: Segment) -> Path:
    """Atomically place a segment in a peer's inbox.

    Writes to a `.tmp` file then renames to `.json`; the receiver's poller
    will only see the final filename, never a half-written file.
    """
    peer_inbox = Path(peer_inbox)
    peer_inbox.mkdir(parents=True, exist_ok=True)
    name = f"{segment.header['ts_signed']:.6f}-{segment.header['segment_id']}.json"
    tmp = peer_inbox / (name + ".tmp")
    final = peer_inbox / name
    tmp.write_bytes(segment.serialize())
    os.replace(tmp, final)
    return final


@dataclass
class ReceiveLoop:
    inbox: Path
    on_segment: Callable[[Segment], None]
    poll_interval_sec: float = 0.05
    _stop: threading.Event = None  # type: ignore[assignment]
    _thread: threading.Thread | None = None

    def __post_init__(self) -> None:
        self.inbox = Path(self.inbox)
        self.inbox.mkdir(parents=True, exist_ok=True)
        (self.inbox / PROCESSED_SUBDIR).mkdir(parents=True, exist_ok=True)
        self._stop = threading.Event()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 1.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    def drain_once(self) -> int:
        """Synchronously process all currently-pending files. Returns count."""
        count = 0
        for path in self._pending_files():
            self._consume(path)
            count += 1
        return count

    def _run(self) -> None:
        while not self._stop.is_set():
            self.drain_once()
            self._stop.wait(self.poll_interval_sec)

    def _pending_files(self) -> list[Path]:
        files: list[Path] = []
        for entry in os.scandir(self.inbox):
            if entry.is_file() and entry.name.endswith(".json"):
                files.append(Path(entry.path))
        files.sort(key=lambda p: p.name)  # ts_signed-prefix gives stable order
        return files

    def _consume(self, path: Path) -> None:
        raw = path.read_bytes()
        try:
            seg = Segment.parse(raw)
        except Exception:
            # Malformed file — move it aside so we don't re-fire on it.
            self._archive(path, suffix=".malformed")
            return
        try:
            self.on_segment(seg)
        finally:
            # Move to processed/ regardless of handler outcome; otherwise
            # an exception in the handler would replay the segment forever.
            self._archive(path)

    def _archive(self, path: Path, suffix: str = "") -> None:
        dst = self.inbox / PROCESSED_SUBDIR / (path.name + suffix)
        # Atomic move; survives concurrent scans.
        try:
            os.replace(path, dst)
        except FileNotFoundError:
            pass


def wait_until(predicate: Callable[[], bool], timeout: float = 2.0, step: float = 0.02) -> bool:
    """Small helper for tests/demos that need to wait on async receive."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return predicate()
