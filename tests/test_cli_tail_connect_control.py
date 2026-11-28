"""Regression tests for one_link.cli._connect_control (used by `one-link tail`).

`_connect_control` must match `_request` by calling
`daemon.read_control_port(clear_stale=False)` so `tail` never fails on a
500 ms status-probe hiccup or triggers stale-port clearing when the daemon is
momentarily busy under load, and retries transient connect failures before
giving up.
"""

from __future__ import annotations

import socket
import threading

import pytest

from one_link import cli as cli_mod
from one_link import daemon as daemon_mod


def test_connect_control_uses_clear_stale_false_and_connects(monkeypatch: pytest.MonkeyPatch) -> None:
    """`_connect_control` must pass `clear_stale=False` to `read_control_port`."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(2)
    port = server.getsockname()[1]

    accepted: list[socket.socket] = []

    def _accept() -> None:
        try:
            conn, _ = server.accept()
            accepted.append(conn)
        except OSError:
            pass

    t = threading.Thread(target=_accept, daemon=True)
    t.start()

    seen_kwargs: list[dict[str, object]] = []

    def _fake_read_control_port(*, clear_stale: bool = True) -> int:
        seen_kwargs.append({"clear_stale": clear_stale})
        if clear_stale:
            raise RuntimeError("daemon not running (busy 500ms probe)")
        return port

    monkeypatch.setattr(daemon_mod, "read_control_port", _fake_read_control_port)
    try:
        sock, got_port = cli_mod._connect_control(timeout=2.0)
        try:
            assert got_port == port
            assert seen_kwargs == [{"clear_stale": False}]
            assert sock.gettimeout() == pytest.approx(2.0)
        finally:
            sock.close()
    finally:
        server.close()
        for conn in accepted:
            conn.close()
        t.join(timeout=1.0)


def test_connect_control_retries_transient_connect_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """Transient loopback connect errors retry before surfacing ClickException."""
    monkeypatch.setattr(daemon_mod, "read_control_port", lambda *, clear_stale=True: 54321)

    attempts = 0
    fake_sock_closed = 0

    class _FakeSocket:
        def __init__(self, *_a: object, **_kw: object) -> None:
            self.timeout = None

        def settimeout(self, t: float) -> None:
            self.timeout = t

        def connect(self, _addr: tuple[str, int]) -> None:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise ConnectionRefusedError("transient busy backlog")

        def close(self) -> None:
            nonlocal fake_sock_closed
            fake_sock_closed += 1

    monkeypatch.setattr(cli_mod.socket, "socket", _FakeSocket)
    monkeypatch.setattr("time.sleep", lambda _s: None)

    sock, got_port = cli_mod._connect_control(timeout=3.5)
    assert got_port == 54321
    assert attempts == 2
    assert fake_sock_closed == 1
    assert sock.timeout == pytest.approx(3.5)


def test_connect_control_raises_click_exception_after_retries_exhausted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Persistent connect errors raise ClickException cleanly and close every socket."""
    import click

    monkeypatch.setattr(daemon_mod, "read_control_port", lambda *, clear_stale=True: 54321)

    closed = 0

    class _AlwaysRefused:
        def __init__(self, *_a: object, **_kw: object) -> None:
            pass

        def settimeout(self, _t: float) -> None:
            pass

        def connect(self, _addr: tuple[str, int]) -> None:
            raise ConnectionRefusedError("still down")

        def close(self) -> None:
            nonlocal closed
            closed += 1

    monkeypatch.setattr(cli_mod.socket, "socket", _AlwaysRefused)
    monkeypatch.setattr("time.sleep", lambda _s: None)

    with pytest.raises(click.ClickException, match="54321"):
        cli_mod._connect_control(timeout=1.0)
    assert closed == 3
