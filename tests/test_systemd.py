from unittest.mock import MagicMock

import pytest

from namerite import systemd


def test_notify_ready_without_socket(monkeypatch):
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    factory = MagicMock()
    monkeypatch.setattr(systemd.socket, "socket", factory)

    systemd.notify_ready()

    factory.assert_not_called()


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("/run/systemd/notify", "/run/systemd/notify"),
        ("@/systemd/notify", "\0/systemd/notify"),
    ],
)
def test_notify_ready(monkeypatch, address, expected):
    monkeypatch.setenv("NOTIFY_SOCKET", address)
    monkeypatch.setattr(systemd.socket, "AF_UNIX", 1, raising=False)
    factory = MagicMock()
    monkeypatch.setattr(systemd.socket, "socket", factory)

    systemd.notify_ready()

    factory.assert_called_once_with(1, systemd.socket.SOCK_DGRAM)
    sock = factory.return_value.__enter__.return_value
    sock.sendto.assert_called_once_with(b"READY=1", expected)
    factory.return_value.__exit__.assert_called_once_with(None, None, None)
