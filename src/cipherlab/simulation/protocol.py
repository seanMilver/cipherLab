"""How client and server frame their messages over TCP, and how bytes are counted.

Every message is framed as: 1 byte type, 4 bytes length (big-endian), payload.
One trial uses one connection. The client's first message starts with the trial
number (4 bytes); what follows, and every later message, is up to the scenario
(see scenario.py; kem.py is the ML-KEM key exchange).

Two message types belong to the transport: ERR (the peer could not continue; the
payload says why) and QUIT (the client asks the server to stop).
"""

from __future__ import annotations

import socket
import struct

__all__ = ["ERR", "QUIT", "HEADER", "MAX_PAYLOAD", "Channel", "ProtocolError"]

ERR, QUIT = b"X", b"Q"
HEADER = 5                     # 1 type byte + 4 length bytes
MAX_PAYLOAD = 1 << 20          # refuse absurd lengths from a broken peer


class ProtocolError(Exception):
    """The peer sent something unexpected or closed the connection early."""


class Channel:
    """A TCP connection that sends/receives framed messages and counts every byte."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.bytes_sent = 0
        self.bytes_received = 0

    def send(self, kind: bytes, payload: bytes = b"") -> None:
        data = kind + struct.pack(">I", len(payload)) + payload
        self.sock.sendall(data)
        self.bytes_sent += len(data)

    def receive(self, *expected: bytes) -> tuple[bytes, bytes]:
        header = self._exactly(HEADER)
        kind, length = header[:1], struct.unpack(">I", header[1:])[0]
        if length > MAX_PAYLOAD:
            raise ProtocolError(f"message of {length} bytes is too large")
        payload = self._exactly(length)
        if kind == ERR and ERR not in expected:
            raise ProtocolError(f"peer reported an error: {payload.decode('utf-8', 'replace')}")
        if expected and kind not in expected:
            raise ProtocolError(f"expected {b'/'.join(expected).decode()}, got {kind.decode('ascii', 'replace')}")
        return kind, payload

    def _exactly(self, n: int) -> bytes:
        chunks, got = [], 0
        while got < n:
            chunk = self.sock.recv(n - got)
            if not chunk:
                raise ProtocolError("connection closed early")
            chunks.append(chunk)
            got += len(chunk)
        self.bytes_received += n
        return b"".join(chunks)
