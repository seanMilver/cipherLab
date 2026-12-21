"""The messages client and server exchange over TCP, and how bytes are counted.

Every message is framed as: 1 byte type, 4 bytes length (big-endian), payload.
One trial on one connection:

    client                                   server
      | --- EK   trial number (4) + ek -------> |   encaps(ek) -> k, c
      | <-- CT   c ---------------------------- |
      |  decaps(dk, c) -> k                     |
      | --- FIN  confirmation tag (32) -------> |   compare with own tag
      | <-- OK   1 = same key, 0 = different -- |

The shared key k never travels. FIN carries a hash of k (key confirmation, the
same idea as TLS's Finished message), so both sides learn whether the exchange
worked without revealing k. If the server cannot complete, it answers ERR.
"""

from __future__ import annotations

import hashlib
import socket
import struct

__all__ = [
    "EK", "CT", "FIN", "OK", "ERR", "QUIT", "HEADER", "Channel", "ProtocolError", "confirmation_tag",
]

EK, CT, FIN, OK, ERR, QUIT = b"E", b"C", b"F", b"O", b"X", b"Q"
HEADER = 5                     # 1 type byte + 4 length bytes
MAX_PAYLOAD = 1 << 20          # refuse absurd lengths from a broken peer


class ProtocolError(Exception):
    """The peer sent something unexpected or closed the connection early."""


def confirmation_tag(k: bytes) -> bytes:
    """A hash of the shared key, safe to send: it reveals nothing about k itself."""
    return hashlib.sha3_256(b"cipherlab key confirmation" + k).digest()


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
