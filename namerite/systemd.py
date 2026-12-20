"""systemd service readiness notification."""

import os
import socket


def notify_ready() -> None:
    """Report readiness when systemd provides a notification socket."""
    if address := os.getenv("NOTIFY_SOCKET"):
        if address.startswith("@"):
            address = "\0" + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(b"READY=1", address)
