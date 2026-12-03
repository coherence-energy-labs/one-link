"""v0.6.3 robustness tests.

These pin behaviors the user audit surfaced as broken:
  - File-send no longer hangs forever when the receiver is silent
    (handshake timeout, per-chunk ACK timeout).
  - The transfer ledger reaper fails any transfer stuck for too long
    so the UI never shows "sending..." indefinitely.
  - The paste-image handler in the UI markup is wired via the JS
    contract that's checked by the existing UI smoke test
    (test_ui_markup.py).
"""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

import blake3
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from one_link.daemon import (
    OUTBOUND_SESSION_IDLE_S,
    Daemon,
    FILE_ACK_DEADLINE_S,
    HANDSHAKE_DEADLINE_OUTBOUND_S,
    IncomingFile,
    OutboundSession,
    TransferPausedError,
    _is_transient_send_error,
)
from one_link.discovery import Peer
from one_link.identity import Identity, fingerprint_of
from one_link.state import State
from one_link.wire import decode_msg, encode_msg, make_msg


def _new_identity() -> Identity:
    sk = Ed25519PrivateKey.generate()
    pub_obj = sk.public_key()
    pub_bytes = pub_obj.public_bytes_raw()
    fp = fingerprint_of(pub_bytes)
    return Identity(
        private=sk, public=pub_obj, public_bytes=pub_bytes,
        fingerprint=fp, short_id=fp[:8], hostname="x",
    )


async def _close_silent_server(
    server: asyncio.AbstractServer,
    writers: list[asyncio.StreamWriter],
    handler_tasks: set[asyncio.Task[None]],
) -> None:
    """Close a synthetic peer and every accepted-side handler it owns."""
    server.close()
    for task in handler_tasks:
        if not task.done():
            task.cancel()
    await asyncio.gather(*handler_tasks, return_exceptions=True)
    for writer in writers:
        writer.close()
    try:
        await asyncio.wait_for(
            asyncio.gather(
                *(writer.wait_closed() for writer in writers),
                return_exceptions=True,
            ),
            timeout=2.0,
        )
    except TimeoutError:
        for writer in writers:
            transport = writer.transport
            transport.abort()
        await asyncio.sleep(0)
    await asyncio.wait_for(server.wait_closed(), timeout=2.0)


def test_timeout_errors_are_transient_send_errors() -> None:
    assert _is_transient_send_error(asyncio.TimeoutError())


@pytest.mark.asyncio
async def test_fire_and_forget_retry_tasks_are_owned_and_drained_by_stop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    daemon = Daemon(_new_identity())
    daemon.state = State(db_path=tmp_path / "state.db")
    peer_fp = "ab" * 32
    started = asyncio.Event()
    cancelled: set[str] = set()

    async def _hold_resume(_peer_fp: str, *, force: bool = False) -> None:
        del force
        started.set()
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            cancelled.add("resume")
            raise

    async def _hold_outbox(_peer_fp: str) -> None:
        started.set()
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            cancelled.add("outbox")
            raise

    monkeypatch.setattr(daemon, "_resume_paused_swallow", _hold_resume)
    monkeypatch.setattr(daemon, "_flush_outbox_swallow", _hold_outbox)

    daemon._schedule_resume_paused(peer_fp)
    daemon._schedule_outbox_flush(peer_fp)
    await asyncio.wait_for(started.wait(), timeout=1.0)
    await asyncio.sleep(0)
    assert len(daemon._background_tasks) == 2

    await daemon.stop()

    assert cancelled == {"resume", "outbox"}
    assert not daemon._background_tasks


class _DesyncedChannel:
    async def send(self, payload: bytes) -> None:
        return None

    async def recv(self) -> bytes:
        raise ValueError("unsupported ratchet header version: 152")

    async def close(self) -> None:
        return None


# ─── handshake-timeout protection ─────────────────────────────────

@pytest.mark.asyncio
async def test_send_text_retries_same_message_id_after_transient_read_drop(
    tmp_path: Path,
    monkeypatch,
):
    me = _new_identity()
    them = _new_identity()
    daemon = Daemon(me)
    daemon.state = State(db_path=tmp_path / "state.db")
    daemon.state.upsert_peer(
        fingerprint=them.fingerprint,
        short_id=them.short_id,
        pubkey=them.public_bytes,
    )
    daemon.state.set_peer_trust(them.fingerprint, "pinned")
    peer = Peer(
        short_id=them.short_id,
        hostname="peer",
        address="127.0.0.1",
        port=1,
        ed_pub_hex=them.public_bytes.hex(),
    )
    sent_ids: list[str] = []

    async def fake_send_to(_peer, msgs):
        sent_ids.append(str(msgs[0]["id"]))
        if len(sent_ids) == 1:
            raise asyncio.IncompleteReadError(partial=b"", expected=4)
        return [{"t": "ACK", "of": msgs[0]["id"]}]

    monkeypatch.setattr(daemon, "send_to", fake_send_to)
    result = await daemon.send_text(peer, "hello")

    assert result["ack"]["of"] == result["sent"]["id"]
    assert len(sent_ids) == 2
    assert sent_ids[0] == sent_ids[1] == result["sent"]["id"]


@pytest.mark.asyncio
async def test_send_file_aborts_when_receiver_doesnt_speak_protocol(
    tmp_path: Path,
    monkeypatch,
):
    """Stand up a TCP listener that ACCEPTS connections but never
    sends the handshake REPLY frame. send_file should time out within
    the handshake deadline rather than hang forever."""
    me_a = _new_identity()
    me_b = _new_identity()

    state_a = State(db_path=tmp_path / "state.db")
    state_a.upsert_peer(
        fingerprint=me_b.fingerprint, short_id=me_b.short_id,
        pubkey=me_b.public_bytes,
    )
    state_a.set_peer_trust(me_b.fingerprint, "pinned")

    daemon_a = Daemon(me_a)
    daemon_a.state = state_a
    daemon_a.discovery = None

    # Silent listener: accept and hold; never reply.
    accepted_writers: list[asyncio.StreamWriter] = []
    handler_tasks: set[asyncio.Task[None]] = set()

    async def _silent(reader, writer):
        task = asyncio.current_task()
        if task is not None:
            handler_tasks.add(task)
        accepted_writers.append(writer)
        try:
            await asyncio.sleep(60.0)
        except asyncio.CancelledError:
            pass

    server = await asyncio.start_server(_silent, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]

    f = tmp_path / "small.txt"
    f.write_bytes(b"X" * 15_000)

    peer_b = Peer(
        short_id=me_b.short_id, hostname="b",
        address="127.0.0.1", port=port,
        ed_pub_hex=me_b.public_bytes.hex(),
    )

    # Compress the deadline so the test runs in seconds, not 8s.
    monkeypatch.setattr(
        "one_link.daemon.HANDSHAKE_DEADLINE_OUTBOUND_S", 1.0,
    )

    started = time.monotonic()
    try:
        with pytest.raises(RuntimeError, match="handshake timed out"):
            await daemon_a.send_file(peer_b, f)
    finally:
        elapsed = time.monotonic() - started
        # Must abort within the tight window, NOT hang forever.
        assert elapsed < 5.0, f"send_file took {elapsed:.1f}s — did the timeout fire?"
        await _close_silent_server(server, accepted_writers, handler_tasks)
        await daemon_a.stop()


@pytest.mark.asyncio
async def test_send_file_marks_transfer_paused_with_reason(
    tmp_path: Path, monkeypatch,
):
    """When send_file aborts on a transient timeout, the transfer-ledger
    row must be 'paused' with a human-readable reason in metadata.
    The UI/API can then show "will resume" instead of a 500 or spinner."""
    me_a = _new_identity()
    me_b = _new_identity()
    state_a = State(db_path=tmp_path / "state.db")
    state_a.upsert_peer(
        fingerprint=me_b.fingerprint, short_id=me_b.short_id,
        pubkey=me_b.public_bytes,
    )
    state_a.set_peer_trust(me_b.fingerprint, "pinned")
    daemon_a = Daemon(me_a)
    daemon_a.state = state_a
    daemon_a.discovery = None

    accepted_writers: list[asyncio.StreamWriter] = []
    handler_tasks: set[asyncio.Task[None]] = set()

    async def _silent(reader, writer):
        task = asyncio.current_task()
        if task is not None:
            handler_tasks.add(task)
        accepted_writers.append(writer)
        try:
            await asyncio.sleep(30.0)
        except asyncio.CancelledError:
            pass
    server = await asyncio.start_server(_silent, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    f = tmp_path / "x.txt"
    f.write_bytes(b"hi")
    peer_b = Peer(
        short_id=me_b.short_id, hostname="b",
        address="127.0.0.1", port=port,
        ed_pub_hex=me_b.public_bytes.hex(),
    )
    monkeypatch.setattr(
        "one_link.daemon.HANDSHAKE_DEADLINE_OUTBOUND_S", 0.5,
    )
    try:
        with pytest.raises(TransferPausedError):
            await daemon_a.send_file(peer_b, f)
        # The ledger row should now be 'paused' with our reason.
        rows = state_a.list_transfers(limit=10)
        assert rows, "no transfer recorded"
        rec = rows[0]
        assert rec.status == "paused"
        # Reason populated.
        assert "error" in rec.metadata
        assert "timed out" in rec.metadata["error"].lower()
        assert rec.metadata.get("transient") is True
    finally:
        await _close_silent_server(server, accepted_writers, handler_tasks)
        await daemon_a.stop()


@pytest.mark.asyncio
async def test_resume_retry_preserves_existing_progress_on_handshake_timeout(
    tmp_path: Path,
):
    """A retry attempt must not reset a durable transfer row back to 0%
    before the peer answers. Crash/restart recovery depends on the ledger
    staying truthful while One Link waits for the device again."""
    me_a = _new_identity()
    me_b = _new_identity()
    state_a = State(db_path=tmp_path / "state.db")
    state_a.upsert_peer(
        fingerprint=me_b.fingerprint,
        short_id=me_b.short_id,
        pubkey=me_b.public_bytes,
    )
    state_a.set_peer_trust(me_b.fingerprint, "pinned")
    daemon_a = Daemon(me_a)
    daemon_a.state = state_a
    src = tmp_path / "resume.bin"
    src.write_bytes(b"x" * 1024 * 1024)
    transfer_id = "resume-progress-row"
    state_a.upsert_transfer(
        id=transfer_id,
        direction="out",
        peer_fp=me_b.fingerprint,
        kind="file",
        name=src.name,
        size=src.stat().st_size,
        status="paused",
        progress_bytes=256 * 1024,
        total_bytes=src.stat().st_size,
        chunks_done=1,
        chunks_total=4,
        metadata={"path": str(src), "next_retry_ms": 0},
    )
    peer_b = Peer(
        short_id=me_b.short_id,
        hostname="b",
        address="127.0.0.1",
        port=9,
        ed_pub_hex=me_b.public_bytes.hex(),
    )

    async def _timeout(*_args, **_kwargs):
        raise asyncio.TimeoutError()

    daemon_a._get_outbound_session = _timeout  # type: ignore[method-assign]

    with pytest.raises(TransferPausedError):
        await daemon_a.send_file(peer_b, src, transfer_id=transfer_id)

    rec = state_a.get_transfer(transfer_id)
    assert rec.status == "paused"
    assert rec.progress_bytes == 256 * 1024
    assert rec.chunks_done == 1
    assert rec.chunks_total >= 4
    assert rec.metadata["delivery_state"] == "waiting_for_device"
    await daemon_a.stop()


def test_ratchet_header_mismatch_is_transient():
    assert _is_transient_send_error(
        ValueError("unsupported ratchet header version: 152")
    )


@pytest.mark.asyncio
async def test_send_file_pauses_and_preserves_on_ratchet_desync(tmp_path: Path):
    """If an existing secure session is desynced, files must pause for
    automatic retry instead of being marked permanently failed."""
    me_a = _new_identity()
    me_b = _new_identity()
    state_a = State(db_path=tmp_path / "state.db")
    state_a.upsert_peer(
        fingerprint=me_b.fingerprint,
        short_id=me_b.short_id,
        pubkey=me_b.public_bytes,
    )
    state_a.set_peer_trust(me_b.fingerprint, "pinned")
    daemon_a = Daemon(me_a)
    daemon_a.state = state_a
    peer_b = Peer(
        short_id=me_b.short_id,
        hostname="b",
        address="127.0.0.1",
        port=9,
        ed_pub_hex=me_b.public_bytes.hex(),
    )
    sess = OutboundSession(
        peer_fp=me_b.fingerprint,
        peer=peer_b,
        channel=_DesyncedChannel(),  # type: ignore[arg-type]
        lock=asyncio.Lock(),
        last_used=time.time(),
        regime="lan",
    )
    daemon_a._outbound_sessions[me_b.fingerprint] = sess
    src = tmp_path / "movie.mp4"
    src.write_bytes(b"video-bytes" * 4096)

    with pytest.raises(TransferPausedError) as ei:
        await daemon_a.send_file(peer_b, src)
    assert ei.value.path == src
    assert src.is_file()
    row = state_a.list_transfers(limit=1)[0]
    assert row.status == "paused"
    assert row.metadata["transient"] is True
    assert "ratchet header version" in row.metadata["error"]
    assert me_b.fingerprint not in daemon_a._outbound_sessions
    await daemon_a.stop()


# ─── transfer-ledger watchdog ──────────────────────────────────────

def test_reap_stuck_transfers_marks_old_offered_as_waiting(tmp_path: Path):
    me = _new_identity()
    state = State(db_path=tmp_path / "state.db")
    daemon = Daemon(me)
    daemon.state = state

    # Stuck transfer: offered status, last update > deadline ago.
    long_ago = int(time.time() * 1000) - (10 * 60 * 1000)  # 10 min ago
    state.upsert_transfer(
        id="stuck1",
        direction="out",
        peer_fp="aa" * 32,
        kind="file",
        name="big.bin",
        size=1_000_000,
        status="offered",
        progress_bytes=0,
        total_bytes=1_000_000,
        chunks_done=0,
        chunks_total=10,
    )
    # Force the updated_ms field backward via direct UPDATE (the
    # upsert helper stamps it to now).
    with state._write_lock:
        state._conn.execute(
            "UPDATE transfers SET updated_ms = ? WHERE id = ?",
            (long_ago, "stuck1"),
        )
    # Healthy transfer: also offered but recent.
    state.upsert_transfer(
        id="fresh1",
        direction="out",
        peer_fp="bb" * 32,
        kind="file",
        name="ok.bin",
        size=1_000,
        status="offered",
        progress_bytes=0,
        total_bytes=1_000,
        chunks_done=0,
        chunks_total=1,
    )

    reaped = daemon._reap_stuck_transfers()
    assert reaped == 1

    # Stuck row is now retryable, not dead.
    rows = {r.id: r for r in state.list_transfers(limit=10)}
    assert rows["stuck1"].status == "paused"
    assert rows["stuck1"].metadata.get("transient") is True
    assert rows["stuck1"].metadata.get("delivery_state") == "waiting_for_device"
    assert rows["stuck1"].metadata.get("next_retry_ms")
    assert rows["stuck1"].metadata.get("reaped") is True
    assert rows["stuck1"].metadata.get("reaped_reason") == "no_progress_within_deadline"
    # Fresh row still 'offered'.
    assert rows["fresh1"].status == "offered"
    state.close()


def test_reaper_preserves_inbound_offer_waiting_for_acceptance(tmp_path: Path):
    me = _new_identity()
    state = State(db_path=tmp_path / "state.db")
    daemon = Daemon(me)
    daemon.state = state
    old = int(time.time() * 1000) - (10 * 60 * 1000)
    state.upsert_transfer(
        id="in:held", direction="in", peer_fp="aa" * 32, kind="file",
        name="ACE.zip", size=100, status="offered", progress_bytes=40,
        total_bytes=100, chunks_done=4, chunks_total=10,
        metadata={"needs_accept": True, "delivery_state": "awaiting_acceptance"},
    )
    with state._write_lock:
        state._conn.execute(
            "UPDATE transfers SET updated_ms = ? WHERE id = ?", (old, "in:held"),
        )

    assert daemon._reap_stuck_transfers() == 0
    row = state.get_transfer("in:held")
    assert row.status == "offered"
    assert row.progress_bytes == 40
    assert row.metadata["delivery_state"] == "awaiting_acceptance"
    state.close()


def test_reaper_labels_stale_inbound_as_waiting_for_sender(tmp_path: Path):
    me = _new_identity()
    state = State(db_path=tmp_path / "state.db")
    daemon = Daemon(me)
    daemon.state = state
    old = int(time.time() * 1000) - (10 * 60 * 1000)
    state.upsert_transfer(
        id="in:stalled", direction="in", peer_fp="bb" * 32, kind="file",
        name="ACE.zip", size=100, status="active", progress_bytes=40,
        total_bytes=100, chunks_done=4, chunks_total=10,
        metadata={"delivery_state": "receiving"},
    )
    with state._write_lock:
        state._conn.execute(
            "UPDATE transfers SET updated_ms = ? WHERE id = ?", (old, "in:stalled"),
        )

    assert daemon._reap_stuck_transfers() == 1
    row = state.get_transfer("in:stalled")
    assert row.status == "paused"
    assert row.progress_bytes == 40
    assert row.metadata["delivery_state"] == "waiting_for_sender"
    assert "next_retry_ms" not in row.metadata
    state.close()


def test_reaper_parks_cdc_partial_and_releases_capacity(
    tmp_path: Path,
    monkeypatch,
):
    monkeypatch.setenv("ONE_LINK_HOME", str(tmp_path))
    me = _new_identity()
    peer_fp = "bb" * 32
    state = State(db_path=tmp_path / "state.db")
    daemon = Daemon(me)
    daemon.state = state
    payload = b"park resumable progress"
    blob = blake3.blake3(payload).hexdigest()
    out_path = tmp_path / "data" / "inbox" / "park.partial"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(out_path, "x+b")
    handle.write(payload)
    chunks = [{
        "index": 0,
        "start": 0,
        "end": len(payload),
        "size": len(payload),
        "hash": blob,
    }]
    transfer_id = f"in:{blob}"
    incoming = IncomingFile(
        name="park.bin",
        size=len(payload),
        blob_hex=blob,
        out_path=out_path,
        handle=handle,
        hasher=blake3.blake3(payload),
        cdc_chunks=chunks,
        cdc_missing=set(),
        cdc_parts={},
        cdc_streamed={0},
        transfer_id=transfer_id,
        acceptance_granted=True,
        peer_fp=peer_fp,
        reservation_id=transfer_id,
        cache_reservation_id=transfer_id,
    )
    daemon._incoming_files[blob] = incoming
    admission = daemon._transfer_reservation_ledger().reserve(
        reservation_id=transfer_id,
        name="park.bin",
        size=len(payload),
        peer_fp=peer_fp,
        policy=daemon._transfer_admission_policy.__class__(
            min_free_reserve_bytes=0,
            free_reserve_ratio=0,
        ),
    )
    assert admission.ok
    state.upsert_transfer(
        id=transfer_id,
        direction="in",
        peer_fp=peer_fp,
        kind="file",
        name="park.bin",
        size=len(payload),
        blob_hash=blob,
        status="active",
        progress_bytes=len(payload),
        total_bytes=len(payload),
        chunks_done=1,
        chunks_total=1,
        metadata={"delivery_state": "receiving"},
    )
    old = int(time.time() * 1000) - (10 * 60 * 1000)
    with state._write_lock:
        state._conn.execute(
            "UPDATE transfers SET updated_ms = ? WHERE id = ?",
            (old, transfer_id),
        )

    incoming.finalizing = True
    assert daemon._reap_stuck_transfers() == 0
    assert daemon._incoming_files[blob] is incoming
    assert state.get_transfer(transfer_id).status == "active"

    incoming.finalizing = False
    with state._write_lock:
        state._conn.execute(
            "UPDATE transfers SET status = ?, updated_ms = ? WHERE id = ?",
            ("paused", old, transfer_id),
        )
    assert daemon._reap_stuck_transfers() == 1
    assert blob not in daemon._incoming_files
    assert incoming.handle.closed
    assert out_path.is_file()
    assert daemon._transfer_reservation_ledger().snapshot() == ()
    assert (peer_fp, blob) in set(daemon._resume_registry.keys())
    row = state.get_transfer(transfer_id)
    assert row is not None and row.status == "paused"
    state.close()


def test_resume_selects_partial_with_verified_bytes_across_manifest_change(
    tmp_path: Path, monkeypatch,
):
    """A zero-byte retry duplicate must not replace a useful old partial."""
    monkeypatch.setenv("ONE_LINK_HOME", str(tmp_path))
    daemon = Daemon(_new_identity())
    inbox = tmp_path / "data" / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    payload = b"abcdefgh"
    blob = blake3.blake3(payload).hexdigest()
    canonical = inbox / f"{blob[:8]}_ACE.zip"
    canonical.write_bytes(payload)
    preferred = inbox / f"{blob[:8]}_staged_ACE.zip"
    preferred.write_bytes(b"")
    chunks = [
        {
            "index": 0, "start": 0, "end": 4, "size": 4,
            "hash": blake3.blake3(payload[:4]).hexdigest(),
        },
        {
            "index": 1, "start": 4, "end": 8, "size": 4,
            "hash": blake3.blake3(payload[4:]).hexdigest(),
        },
    ]

    selected, handle, valid = daemon._open_best_resume_partial(
        blob=blob, size=len(payload), cdc_chunks=chunks,
        preferred_path=preferred, canonical_name="ACE.zip",
    )
    try:
        assert selected == canonical.resolve()
        assert valid == {0, 1}
        assert handle.read() == payload
    finally:
        handle.close()


def test_reap_stuck_transfers_marks_old_planning_queue_as_waiting(tmp_path: Path):
    me = _new_identity()
    state = State(db_path=tmp_path / "state.db")
    daemon = Daemon(me)
    daemon.state = state

    src = tmp_path / "huge-video.bin"
    src.write_bytes(b"x" * 1024)
    long_ago = int(time.time() * 1000) - (10 * 60 * 1000)
    state.upsert_transfer(
        id="planning1",
        direction="out",
        peer_fp="aa" * 32,
        kind="file",
        name=src.name,
        size=src.stat().st_size,
        status="queued",
        progress_bytes=0,
        total_bytes=src.stat().st_size,
        chunks_done=0,
        chunks_total=1,
        metadata={
            "mode": "planning",
            "path": str(src),
            "delivery_state": "queued",
        },
    )
    with state._write_lock:
        state._conn.execute(
            "UPDATE transfers SET updated_ms = ? WHERE id = ?",
            (long_ago, "planning1"),
        )

    reaped = daemon._reap_stuck_transfers()
    assert reaped == 1
    row = state.get_transfer("planning1")
    assert row is not None
    assert row.status == "paused"
    assert row.metadata.get("transient") is True
    assert row.metadata.get("delivery_state") == "waiting_for_device"
    assert row.metadata.get("error_class") == "PlanningInterrupted"
    assert row.metadata.get("reaped_reason") == "stale_planning_row"
    state.close()


def test_reap_stuck_transfers_ignores_complete_and_failed(tmp_path: Path):
    """Don't churn rows that are already in a terminal state."""
    me = _new_identity()
    state = State(db_path=tmp_path / "state.db")
    daemon = Daemon(me)
    daemon.state = state

    long_ago = int(time.time() * 1000) - (10 * 60 * 1000)
    for status in ("complete", "failed"):
        state.upsert_transfer(
            id=f"old-{status}",
            direction="in",
            peer_fp="aa" * 32,
            kind="file",
            name="x.bin",
            size=1,
            status=status,
            progress_bytes=1,
            total_bytes=1,
            chunks_done=1,
            chunks_total=1,
        )
        with state._write_lock:
            state._conn.execute(
                "UPDATE transfers SET updated_ms = ? WHERE id = ?",
                (long_ago, f"old-{status}"),
            )

    reaped = daemon._reap_stuck_transfers()
    assert reaped == 0
    rows = {r.id: r for r in state.list_transfers(limit=10)}
    assert rows["old-complete"].status == "complete"
    assert rows["old-failed"].status == "failed"
    state.close()


# ─── startup reconciliation of transfers orphaned by a restart ─────


def test_boot_reconcile_marks_prior_active_transfers_waiting(tmp_path: Path):
    """A daemon that boots with 'active'/'offered' rows left over from
    a killed run must flip them to retryable immediately — not wait out
    the 5-min no-progress reaper. This is the root-cause fix for the
    "said Sending for 2 minutes and nothing moved" report after a
    'kill all daemons / open new tab'."""
    me = _new_identity()
    state = State(db_path=tmp_path / "state.db")
    daemon = Daemon(me)
    daemon.state = state

    # Two orphans from the PRIOR run: one outbound, one inbound. Both
    # were last touched before this process booted.
    prior = int(time.time() * 1000) - (90 * 1000)  # 90s ago (< 5min!)
    for tid, direction, name in (
        ("out:orphan", "out", "explainer.coherence"),
        ("in:orphan", "in", "diagnostics.json"),
    ):
        state.upsert_transfer(
            id=tid,
            direction=direction,
            peer_fp="aa" * 32,
            kind="file",
            name=name,
            size=960,
            status="active",
            progress_bytes=0,
            total_bytes=960,
            chunks_done=0,
            chunks_total=1,
        )
        with state._write_lock:
            state._conn.execute(
                "UPDATE transfers SET updated_ms = ? WHERE id = ?",
                (prior, tid),
            )

    # Boot instant is AFTER those rows were last touched.
    daemon._boot_wall_ms = int(time.time() * 1000)
    reconciled = daemon._reconcile_orphaned_transfers_on_boot()
    assert reconciled == 2

    rows = {r.id: r for r in state.list_transfers(limit=10)}
    for tid in ("out:orphan", "in:orphan"):
        assert rows[tid].status == "paused"
        assert rows[tid].metadata.get("transient") is True
        assert rows[tid].metadata.get("reaped_reason") == "orphaned_by_restart"
        assert rows[tid].metadata.get("error_class") == "DaemonRestarted"
    assert rows["out:orphan"].metadata.get("next_retry_ms")
    assert rows["out:orphan"].metadata.get("delivery_state") == "waiting_for_device"
    assert "next_retry_ms" not in rows["in:orphan"].metadata
    assert rows["in:orphan"].metadata.get("delivery_state") == "waiting_for_sender"
    assert "doctor" not in rows["in:orphan"].metadata
    # Direction is preserved on the row (the receiver still reads
    # "Receiving"/"Paused", the sender still retries).
    assert rows["out:orphan"].direction == "out"
    assert rows["in:orphan"].direction == "in"
    assert rows["out:orphan"].metadata.get("orphaned_direction") == "out"
    assert rows["in:orphan"].metadata.get("orphaned_direction") == "in"
    state.close()


def test_boot_reconcile_never_touches_transfers_from_this_run(tmp_path: Path):
    """The boot instant anchors the reconciliation: a transfer this
    process started (updated_ms >= boot) must be left alone, so there's
    no race where a just-started send gets wrongly paused."""
    me = _new_identity()
    state = State(db_path=tmp_path / "state.db")
    daemon = Daemon(me)
    daemon.state = state

    # Boot FIRST, then start a transfer (updated_ms stamped to now,
    # which is after boot).
    daemon._boot_wall_ms = int(time.time() * 1000) - 5
    state.upsert_transfer(
        id="this-run",
        direction="out",
        peer_fp="aa" * 32,
        kind="file",
        name="live.bin",
        size=1000,
        status="active",
        progress_bytes=128,
        total_bytes=1000,
        chunks_done=1,
        chunks_total=8,
    )

    reconciled = daemon._reconcile_orphaned_transfers_on_boot()
    assert reconciled == 0
    assert state.get_transfer("this-run").status == "active"
    state.close()


def test_boot_reconcile_ignores_terminal_rows(tmp_path: Path):
    """complete/failed rows from a prior run stay terminal."""
    me = _new_identity()
    state = State(db_path=tmp_path / "state.db")
    daemon = Daemon(me)
    daemon.state = state

    prior = int(time.time() * 1000) - (90 * 1000)
    for status in ("complete", "failed"):
        state.upsert_transfer(
            id=f"old-{status}",
            direction="in",
            peer_fp="aa" * 32,
            kind="file",
            name="x.bin",
            size=1,
            status=status,
            progress_bytes=1,
            total_bytes=1,
            chunks_done=1,
            chunks_total=1,
        )
        with state._write_lock:
            state._conn.execute(
                "UPDATE transfers SET updated_ms = ? WHERE id = ?",
                (prior, f"old-{status}"),
            )

    daemon._boot_wall_ms = int(time.time() * 1000)
    reconciled = daemon._reconcile_orphaned_transfers_on_boot()
    assert reconciled == 0
    rows = {r.id: r for r in state.list_transfers(limit=10)}
    assert rows["old-complete"].status == "complete"
    assert rows["old-failed"].status == "failed"
    state.close()


# ─── UI markup contract for paste-image ────────────────────────────

def test_paste_image_handler_is_bound(tmp_path):
    """The HTML smoke test (test_ui_markup.py) covers the structural
    contract; this is the targeted feature check — ensures the paste
    handler wiring exists."""
    p = Path(__file__).parent.parent / "src" / "one_link" / "web" / "index.html"
    text = p.read_text(encoding="utf-8")
    # The function exists.
    assert "function handlePasteImage(" in text
    # It's bound on the chat input.
    assert '$("#input").addEventListener("paste"' in text
    # AND on the document so paste-with-no-focus also lands.
    assert 'document.addEventListener("paste"' in text


def test_upload_failure_uses_server_reason_in_toast(tmp_path):
    """Pin the contract that uploadFile shows the server's error
    string, not a generic 'send failed'. Post-ac3d63f the failure
    path routes through `errorToastBody(e)` — a server-error
    translator that maps codes/messages to human language. We
    assert the helper is invoked rather than asserting on a fixed
    string, since the wording is allowed to evolve."""
    p = Path(__file__).parent.parent / "src" / "one_link" / "web" / "index.html"
    text = p.read_text(encoding="utf-8")
    # The success path removes the sticky "sending" toast.
    assert "sendingToast?.remove" in text
    # The failure path translates the server reason via errorToastBody.
    assert "errorToastBody" in text


def test_every_direct_upload_coalesces_one_stable_file_intent(tmp_path):
    p = Path(__file__).parent.parent / "src" / "one_link" / "web" / "index.html"
    text = p.read_text(encoding="utf-8")
    idx = text.find("function _uploadIntentEntry(")
    assert idx > 0
    upload_idx = text.find("async upload(peer, file, opts = {})", idx)
    upload_end = text.find("\n    folders()", upload_idx)
    assert idx < upload_idx < upload_end
    helper = text[idx:upload_idx]
    snippet = text[upload_idx:upload_end]
    assert "const _implicitUploadIntents = new WeakMap()" in text
    assert "clientDeliveryId: opts.clientDeliveryId || _newClientMsgId()" in helper
    assert "if (intent.inFlight) return await intent.inFlight" in snippet
    assert 'fd.append("client_delivery_id", intent.clientDeliveryId)' in snippet
    assert "intent.inFlight = operation" in snippet
    key_pos = snippet.find('fd.append("client_delivery_id"')
    size_pos = snippet.find('fd.append("file_size"')
    complete_pos = snippet.find('fd.append("intent_metadata_complete"')
    file_pos = snippet.find('fd.append("file", file, file.name)')
    assert 0 < key_pos < size_pos < complete_pos < file_pos


# ─── deadline constants exposed for tests ──────────────────────────

def test_handshake_outbound_deadline_constant_exists():
    assert HANDSHAKE_DEADLINE_OUTBOUND_S > 0
    assert HANDSHAKE_DEADLINE_OUTBOUND_S < 60  # not absurdly long


def test_file_ack_deadline_constant_exists():
    assert FILE_ACK_DEADLINE_S > 0
    assert FILE_ACK_DEADLINE_S < 600  # not absurdly long


# ─── session-open starvation + glare (2026-12-02 live field bug) ──────
#
# Two LAN peers opened a channel every ~30s: inbound ALICE, outbound BOB,
# inbound EOF, outbound probe failed, resume of a paused transfer died with
# "0 bytes read on a total of 4 expected bytes".  Every one of those was a
# healthy handshake torn down by the other side ~1s later.  The interactive
# send path then starved: `_get_outbound_session` held the per-peer CREATE
# lock across the liveness PING (up to 1.5s) and across the whole dial +
# handshake + CAPS, so `send_text -> send_to -> create_lock` hit the
# foreground `asyncio.wait_for` and raised TimeoutError.  These tests pin
# the two invariants that fix it.

import contextlib as _contextlib

from one_link import channel as _channel_mod


class _ScriptedChannel:
    """Minimal Channel stand-in for daemon-level session tests."""

    def __init__(self, *, on_recv=None) -> None:
        self._on_recv = on_recv
        self.peer_short_id = "peer"
        self.peer_ed_pub = b"\x11" * 32
        self.transcript_hex = "ab" * 32
        self.transcript_hash = b"\x22" * 32
        self.send_started = asyncio.Event()
        self.closed = False

    async def send(self, payload: bytes) -> None:
        self.send_started.set()
        return None

    async def recv(self) -> bytes:
        if self._on_recv is not None:
            return await self._on_recv()
        return b"{}"

    async def close(self) -> None:
        self.closed = True


async def _install_daemon_channel(monkeypatch, daemon, *, make_channel):
    """Route a daemon's peer dial through the no-CAPS test seam.

    The real handshake is out of scope here; what matters is that a dial
    reports "in progress" to every competing caller while it is still
    running. `_negotiate_outbound_caps` is replaced by a no-op and
    `_verify_channel_peer` by an identity passthrough.
    """
    reader = asyncio.StreamReader()

    async def _dial(_peer, *, timeout=None):
        del timeout
        return reader, _RecordingWriter(), "lan"

    async def _no_caps(_channel, **_kw):
        return {}

    monkeypatch.setattr(daemon, "_dial_peer_with_regime", _dial)
    monkeypatch.setattr(_channel_mod, "initiate", make_channel)
    monkeypatch.setattr(daemon, "_negotiate_outbound_caps", _no_caps)
    monkeypatch.setattr(
        daemon, "_verify_channel_peer",
        lambda _peer, _channel: fingerprint_of(_channel.peer_ed_pub),
    )


class _RecordingWriter:
    def close(self) -> None:
        return None

    async def wait_closed(self) -> None:
        return None


def _peer_identity_pair():
    me = _new_identity()
    them = _new_identity()
    peer = Peer(
        short_id=them.short_id,
        hostname="peer",
        address="127.0.0.1",
        port=9,
        ed_pub_hex=them.public_bytes.hex(),
    )
    return me, them, peer


@pytest.mark.asyncio
async def test_glare_simultaneous_open_does_not_starve_interactive_send(
    tmp_path: Path, monkeypatch,
):
    """Both peers open in the same tick (the live field bug: one inbound
    ALICE + our outbound BOB).  A background resume must not be able to
    park an interactive send behind the session-create critical section.

    Reproduces the live failure before the fix: the background task holds
    the create lock across a probe; send_text waits on it and times out."""
    me, them, peer = _peer_identity_pair()
    daemon = Daemon(me)
    daemon.state = State(db_path=tmp_path / "state.db")
    daemon.state.upsert_peer(
        fingerprint=them.fingerprint,
        short_id=them.short_id,
        pubkey=them.public_bytes,
    )
    daemon.state.set_peer_trust(them.fingerprint, "pinned")

    channel = _ScriptedChannel(
        on_recv=lambda: asyncio.sleep(60),  # live peer answers no PONG
    )
    probe_entered = asyncio.Event()
    probe_release = asyncio.Event()

    async def _stalled_probe(_sess) -> bool:
        probe_entered.set()
        await probe_release.wait()
        return False

    stale_sess = OutboundSession(
        peer_fp=them.fingerprint,
        peer=peer,
        channel=channel,
        lock=asyncio.Lock(),
        last_used=time.time(),
        regime="lan",
    )
    # Past the ping-after threshold but inside the idle window => probe due.
    stale_sess.last_used = time.time() - (OUTBOUND_SESSION_IDLE_S - 60.0)
    daemon._outbound_sessions[them.fingerprint] = stale_sess
    monkeypatch.setattr(daemon, "_probe_outbound_session", _stalled_probe)
    gone: list[str] = []

    async def _observe_drop(peer_fp: str, *, expected=None) -> None:
        gone.append(peer_fp)

    monkeypatch.setattr(daemon, "_drop_outbound_session", _observe_drop)
    monkeypatch.setattr(daemon, "_schedule_outbox_flush", lambda _fp: None)
    monkeypatch.setattr(daemon, "_schedule_resume_paused", lambda _fp, **_kw: None)

    sent_ids: list[str] = []

    async def _fake_send_to(_peer, msgs) -> list[dict]:
        sent_ids.append(str(msgs[0]["id"]))
        return [{"t": "ACK", "of": msgs[0]["id"], "durable": True}]

    monkeypatch.setattr(daemon, "send_to", _fake_send_to)

    background = asyncio.create_task(
        daemon._get_outbound_session(peer)
    )
    await asyncio.wait_for(probe_entered.wait(), timeout=2.0)

    # The field failure: interactive send behind a stalled background task.
    # It must return promptly, not wait for the probe to finish. Without
    # the fix the create lock is held across the probe and this call hangs.
    started = time.monotonic()
    result = await asyncio.wait_for(
        daemon.send_text(peer, "hi"), timeout=1.0,
    )
    assert time.monotonic() - started < 1.0
    assert result["ack"]["of"] == result["sent"]["id"]
    assert sent_ids == [result["sent"]["id"]]
    assert gone == []

    # Release the probe; the background task re-reads the slot, sees the
    # same (still-dead) session, retires it and re-dials. Cancel it once it
    # has released the session so the test does not depend on dial success.
    probe_release.set()
    await asyncio.sleep(0.05)
    background.cancel()
    with _contextlib.suppress(asyncio.CancelledError, RuntimeError):
        await background


@pytest.mark.asyncio
async def test_concurrent_openers_collapse_onto_one_dial(
    tmp_path: Path, monkeypatch,
):
    """N simultaneous senders must produce ONE dial, and every caller must
    receive that same channel — never one opener tearing down another's
    live channel (the 30s "peer connected" -> "<1s peer disconnected" loop)."""
    me, them, peer = _peer_identity_pair()
    daemon = Daemon(me)
    daemon.state = State(db_path=tmp_path / "state.db")
    daemon.state.upsert_peer(
        fingerprint=them.fingerprint,
        short_id=them.short_id,
        pubkey=them.public_bytes,
    )
    daemon.state.set_peer_trust(them.fingerprint, "pinned")

    dials: list[str] = []
    dial_gate = asyncio.Event()
    built: list[_ScriptedChannel] = []

    async def _slow_dial(_peer, *, timeout=None):
        dials.append("d")
        await dial_gate.wait()
        return asyncio.StreamReader(), _RecordingWriter(), "lan"

    async def _channel(*_a, **_kw):
        ch = _ScriptedChannel()
        built.append(ch)
        return ch

    async def _no_caps(_channel, **_kw):
        return {}

    monkeypatch.setattr(daemon, "_dial_peer_with_regime", _slow_dial)
    monkeypatch.setattr(_channel_mod, "initiate", _channel)
    monkeypatch.setattr(daemon, "_negotiate_outbound_caps", _no_caps)
    monkeypatch.setattr(
        daemon, "_verify_channel_peer", lambda _peer, _channel: them.fingerprint,
    )
    monkeypatch.setattr(daemon, "_schedule_outbox_flush", lambda _fp: None)
    monkeypatch.setattr(daemon, "_schedule_resume_paused", lambda _fp, **_kw: None)

    waiters = [
        asyncio.create_task(daemon._get_outbound_session(peer))
        for _ in range(5)
    ]
    await asyncio.sleep(0.05)  # let all five enter the open loop
    dial_gate.set()
    sessions = await asyncio.wait_for(
        asyncio.gather(*waiters), timeout=3.0,
    )

    assert len(dials) == 1, f"expected one dial, got {len(dials)}"
    assert len({id(s) for s in sessions}) == 1
    assert built[0] is sessions[0].channel
    assert not built[0].closed


@pytest.mark.asyncio
async def test_drop_of_retired_session_never_closes_replacement(
    tmp_path: Path, monkeypatch,
):
    """A probe that failed must drop only the session it probed.  If a
    concurrent opener already put a healthy session in the slot, the old
    session's teardown must not close or forget it."""
    me, them, peer = _peer_identity_pair()
    daemon = Daemon(me)
    daemon.state = State(db_path=tmp_path / "state.db")

    stale = _ScriptedChannel()
    live = _ScriptedChannel()
    stale_sess = OutboundSession(
        peer_fp=them.fingerprint, peer=peer, channel=stale,
        lock=asyncio.Lock(), last_used=time.time(), regime="lan",
    )
    live_sess = OutboundSession(
        peer_fp=them.fingerprint, peer=peer, channel=live,
        lock=asyncio.Lock(), last_used=time.time(), regime="lan",
    )
    daemon._outbound_sessions[them.fingerprint] = live_sess

    # Stale session is already retired by the probe path; the replacement
    # is in the slot.  Dropping "expected=stale" must be a no-op.
    await daemon._drop_outbound_session(them.fingerprint, expected=stale_sess)

    assert daemon._outbound_sessions[them.fingerprint] is live_sess
    assert not live.closed


@pytest.mark.asyncio
async def test_backed_off_resume_row_is_not_retried_on_reconnect(
    tmp_path: Path,
):
    """An unrecoverable outbound resume (EOF family) must back off instead
    of re-firing on every ~30s reconnect."""
    me, them, peer = _peer_identity_pair()
    daemon = Daemon(me)
    daemon.state = State(db_path=tmp_path / "state.db")
    daemon.state.upsert_peer(
        fingerprint=them.fingerprint,
        short_id=them.short_id,
        pubkey=them.public_bytes,
    )
    daemon.state.set_peer_trust(them.fingerprint, "pinned")
    src = tmp_path / "payload.bin"
    src.write_bytes(b"x" * 1024)
    row = daemon.state.upsert_transfer(
        id="out:" + "a" * 64 + ":" + "b" * 12,
        direction="out",
        peer_fp=them.fingerprint,
        kind="file",
        name="payload.bin",
        size=1024,
        blob_hash="a" * 64,
        status="paused",
        progress_bytes=0,
        total_bytes=1024,
        chunks_done=0,
        chunks_total=1,
        metadata={"path": str(src), "next_retry_ms": 0},
    )

    eof = asyncio.IncompleteReadError(partial=b"", expected=4)
    daemon._backoff_resume_row(row.id, eof)

    backed_off = daemon.state.get_transfer(row.id)
    assert backed_off is not None
    assert backed_off.metadata["resume_attempts"] == 1
    assert backed_off.metadata["next_retry_ms"] > int(time.time() * 1000)
    assert "IncompleteReadError" in backed_off.metadata["last_transient_error"]


@pytest.mark.asyncio
async def test_keepalive_pings_idle_live_channel(
    tmp_path: Path, monkeypatch,
):
    """An idle but healthy pair must not be evicted by the PEER_IDLE_S read
    deadline. The keepalive loop sends a PING (which the peer answers with a
    PONG) often enough to reset both read deadlines — the live 120s "idle for
    120s, closing channel" storm showed it was never sent."""
    import one_link.daemon as _daemon

    monkeypatch.setattr(_daemon, "HEARTBEAT_MIN_INTERVAL_S", 0.05)
    me, them, peer = _peer_identity_pair()
    daemon = Daemon(me)
    daemon.state = State(db_path=tmp_path / "state.db")

    channel = _ScriptedChannel()
    sess = OutboundSession(
        peer_fp=them.fingerprint, peer=peer, channel=channel,
        lock=asyncio.Lock(), last_used=time.time(), regime="lan",
    )
    daemon._outbound_sessions[them.fingerprint] = sess

    daemon._ensure_peer_keepalive(them.fingerprint)
    sent: list[dict] = []

    orig_send = channel.send

    async def _record(payload: bytes) -> None:
        from one_link.wire import decode_msg as _decode
        try:
            sent.append(_decode(payload))
        except Exception:
            sent.append({"t": "<binary>"})
        await orig_send(payload)

    monkeypatch.setattr(channel, "send", _record)
    await asyncio.sleep(0.35)

    pings = [m for m in sent if m.get("t") == "PING"]
    assert len(pings) >= 3, f"expected repeated keepalive PINGs, got {pings}"
    assert daemon._peer_keepalive_tasks.get(them.fingerprint) is not None

    await daemon.stop()


@pytest.mark.asyncio
async def test_keepalive_task_exits_when_peer_has_no_channel(
    tmp_path: Path, monkeypatch,
):
    import one_link.daemon as _daemon

    monkeypatch.setattr(_daemon, "HEARTBEAT_MIN_INTERVAL_S", 0.02)
    me, them, _peer = _peer_identity_pair()
    daemon = Daemon(me)
    daemon.state = State(db_path=tmp_path / "state.db")

    daemon._ensure_peer_keepalive(them.fingerprint)
    task = daemon._peer_keepalive_tasks.get(them.fingerprint)
    assert task is not None

    # No live channel is ever installed: the loop gives up after two idle
    # intervals and unregisters itself, so tasks never leak per peer.
    await asyncio.wait_for(task, timeout=2.0)
    assert them.fingerprint not in daemon._peer_keepalive_tasks
    await daemon.stop()


@pytest.mark.asyncio
async def test_ack_timeout_does_not_resend_text(
    tmp_path: Path, monkeypatch,
):
    """A TEXT whose frame reached the peer but whose ACK is late must NOT be
    resent. Resending is what produced the 2026-12-02 duplicate storm: the
    peer received the message 2-3 times, 30s apart, and its (late) ACK never
    reached us in the 2s foreground window. send_text must report
    sent-unconfirmed instead of raising and retrying."""
    import one_link.daemon as _d

    me = _new_identity()
    them = _new_identity()
    daemon = Daemon(me)
    daemon.state = State(db_path=tmp_path / "state.db")
    daemon.state.upsert_peer(
        fingerprint=them.fingerprint,
        short_id=them.short_id,
        pubkey=them.public_bytes,
    )
    daemon.state.set_peer_trust(them.fingerprint, "pinned")
    peer = Peer(
        short_id=them.short_id, hostname="peer",
        address="127.0.0.1", port=9, ed_pub_hex=them.public_bytes.hex(),
    )

    calls: list[str] = []

    async def _send_to(_peer, msgs):
        calls.append(str(msgs[0]["id"]))
        raise _d.MessageDeliveryUnconfirmed(
            "timed out waiting for ACK from peer", message_id=msgs[0]["id"],
        )

    monkeypatch.setattr(daemon, "send_to", _send_to)

    result = await daemon.send_text(peer, "only once")

    assert len(calls) == 1, f"TEXT must be sent exactly once, got {len(calls)}"
    assert result["delivery_state"] == "sent_unconfirmed"
    assert result["ack"] is None


@pytest.mark.asyncio
async def test_file_offer_accept_wait_releases_session_lock(
    tmp_path: Path, monkeypatch,
):
    """Waiting for the receiver to accept a file offer must not hold the
    shared outbound session lock.

    Live field bug (2026-12-03): _send_file_once held ``sess.lock`` for the
    whole FILE_OFFER_ACCEPT_WAIT_S window (default 300 s) while it waited
    for a human on the other machine. Every chat to that peer then failed
    with "outbound session for <peer> busy for 5s", because send_text
    could not take the lock. The accept wait moves no bytes, so it must run
    with the lock released and re-take it only for the file body.

    The failure this pins: while the offer is waiting, the lock is still
    held, so `sess.lock.locked()` is True."""
    me, them, peer = _peer_identity_pair()
    daemon = Daemon(me)
    daemon.state = State(db_path=tmp_path / "state.db")
    daemon.state.upsert_peer(
        fingerprint=them.fingerprint,
        short_id=them.short_id,
        pubkey=them.public_bytes,
    )
    daemon.state.set_peer_trust(them.fingerprint, "pinned")

    held_offer = asyncio.Event()
    in_accept_wait = asyncio.Event()
    lock_free_in_wait: list[bool] = []
    state = {"offer_id": None}

    async def _recv() -> bytes:
        # First recv is the FILE_OFFER; remember its id so our reply
        # correlates (the sender drops replies whose `of` does not match).
        if state["offer_id"] is None:
            state["offer_id"] = _last_sent_id.get("id")
            return encode_msg(make_msg(
                "FILE_OFFER_HELD", them.short_id, of=state["offer_id"],
            ))
        # We are now inside the accept wait. Sampling the lock HERE is the
        # assertion that matters: without the fix _send_file_once still holds
        # sess.lock across this await.
        in_accept_wait.set()
        lock_free_in_wait.append(not sess.lock.locked())
        await asyncio.sleep(3600)  # never resolves; the test cancels
        raise AssertionError("unreachable")

    _last_sent_id: dict = {}

    class _OfferRecordingChannel(_ScriptedChannel):
        async def send(self, payload: bytes) -> None:
            try:
                _last_sent_id["id"] = decode_msg(payload).get("id")
            except Exception:
                pass
            await super().send(payload)

    sess = OutboundSession(
        peer_fp=them.fingerprint,
        peer=peer,
        channel=_OfferRecordingChannel(on_recv=_recv),  # type: ignore[arg-type]
        lock=asyncio.Lock(),
        last_used=time.time(),
        regime="lan",
    )
    daemon._outbound_sessions[them.fingerprint] = sess

    src = tmp_path / "offer.bin"
    src.write_bytes(b"payload" * 512)

    send = asyncio.create_task(daemon.send_file(peer, src))
    try:
        await asyncio.wait_for(in_accept_wait.wait(), 10.0)
    finally:
        send.cancel()
        with _contextlib.suppress(asyncio.CancelledError, Exception):
            await send

    assert lock_free_in_wait == [True], (
        "session lock must be released while the file offer is waiting for "
        "the receiver to accept; holding it starves chat with "
        "'outbound session busy'"
    )
    await daemon.stop()

async def _wait_until(predicate, *, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition not met before timeout")
