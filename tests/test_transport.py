from pathlib import Path

import pytest

from appeal_proto.crypto_utils import generate_keypair, write_keypair
from appeal_proto.identity import ROLES, RoleToken
from appeal_proto.message import Segment
from appeal_proto.transport import PROCESSED_SUBDIR, ReceiveLoop, send, wait_until


@pytest.fixture
def tokens(tmp_path: Path):
    keys = tmp_path / "keys"
    for role in ROLES:
        priv, _ = generate_keypair()
        write_keypair(priv, keys, role)
    return {role: RoleToken.load(keys, role) for role in ROLES}


def test_send_lands_atomically(tmp_path: Path, tokens):
    inbox = tmp_path / "A_inbox"
    seg = Segment.create("appeal_submitted", b"x", tokens["R"])
    final = send(inbox, seg)
    assert final.exists() and final.suffix == ".json"
    # No leftover .tmp
    assert not list(inbox.glob("*.tmp"))


def test_receive_loop_invokes_callback_once_per_file(tmp_path: Path, tokens):
    inbox = tmp_path / "A_inbox"
    received: list[Segment] = []
    loop = ReceiveLoop(inbox=inbox, on_segment=received.append, poll_interval_sec=0.01)
    loop.start()
    try:
        for i in range(3):
            seg = Segment.create("appeal_submitted", f"body-{i}".encode(), tokens["R"])
            send(inbox, seg)
        wait_until(lambda: len(received) >= 3, timeout=2.0)
    finally:
        loop.stop()
    assert len(received) == 3
    bodies = sorted(s.body for s in received)
    assert bodies == [b"body-0", b"body-1", b"body-2"]
    # Files are moved to processed/, none left in inbox top level
    leftover = [p for p in inbox.iterdir() if p.is_file() and p.suffix == ".json"]
    assert leftover == []
    processed = list((inbox / PROCESSED_SUBDIR).iterdir())
    assert len(processed) == 3


def test_drain_once_processes_existing_files(tmp_path: Path, tokens):
    inbox = tmp_path / "A_inbox"
    received: list[Segment] = []
    for i in range(2):
        seg = Segment.create("appeal_submitted", f"x{i}".encode(), tokens["R"])
        send(inbox, seg)
    loop = ReceiveLoop(inbox=inbox, on_segment=received.append)
    n = loop.drain_once()
    assert n == 2 and len(received) == 2


def test_handler_exception_still_archives(tmp_path: Path, tokens):
    """If the handler raises, the file must still be archived; otherwise
    receive_loop would replay it forever."""
    inbox = tmp_path / "A_inbox"

    def boom(seg: Segment) -> None:
        raise RuntimeError("oh no")

    seg = Segment.create("appeal_submitted", b"x", tokens["R"])
    send(inbox, seg)
    loop = ReceiveLoop(inbox=inbox, on_segment=boom)
    with pytest.raises(RuntimeError):
        loop.drain_once()
    # File moved to processed/, not still in inbox
    leftover = [p for p in inbox.iterdir() if p.is_file() and p.suffix == ".json"]
    assert leftover == []
