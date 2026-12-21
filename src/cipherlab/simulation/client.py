"""The client side of one trial: keygen, send ek, receive c, decaps, confirm."""

from __future__ import annotations

import errno
import os
import select
import socket
import struct
import sys
import time

from cipherlab.backends.base import AlgorithmBackend, BackendError, run_checked
from cipherlab.simulation.measure import Randomness, measure
from cipherlab.simulation.protocol import CT, EK, FIN, OK, QUIT, Channel, ProtocolError, confirmation_tag

__all__ = ["connect", "run_trial", "send_quit"]


def connect(address: tuple[str, int], timeout: float) -> socket.socket:
    """Open a TCP connection, giving up after ``timeout`` seconds.

    Used instead of ``socket.create_connection(..., timeout=...)``, which on Windows
    often takes about 15 ms even on loopback, which would be measured as network time.
    The slow step is reading SO_ERROR right after connecting, so on Windows it is read
    only when ``select`` reports that the connection failed.
    """
    error: OSError | None = None
    for family, kind, proto, _, target in socket.getaddrinfo(*address, type=socket.SOCK_STREAM):
        sock = None
        try:
            sock = socket.socket(family, kind, proto)
            sock.setblocking(False)
            code = sock.connect_ex(target)
            if code in (errno.EINPROGRESS, errno.EWOULDBLOCK):
                _, writable, failed = select.select([], [sock], [sock], timeout)
                if not writable and not failed:
                    raise TimeoutError("connect timed out")
                # Windows puts a failed connection in the third set; Linux only marks it writable.
                check = failed or sys.platform != "win32"
                code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) if check else 0
            if code:
                raise OSError(code, getattr(socket, "errorTab", {}).get(code) or os.strerror(code))
            sock.settimeout(timeout)
            return sock
        except OSError as exc:           # try the host's next address, if it has one
            error = exc
            if sock is not None:
                sock.close()
    raise error or OSError(f"no address found for {address[0]}")


def run_trial(backend: AlgorithmBackend, address: tuple[str, int], trial: int, *,
              randomness: Randomness, timeout: float, memory: bool = False) -> dict:
    """One complete key exchange. Returns timings, byte counts and a status, never keys.

    ``total`` is the whole exchange as the client sees it, from connecting to the
    server's answer: client keygen + network + server encaps + client decaps.
    """
    record: dict = {"trial": trial, "status": "failed"}
    ch = None
    start = time.perf_counter_ns()
    try:
        keys, record["keygen"] = measure(lambda: run_checked(backend, "keygen", {
            "d": randomness.bytes(trial, "d"), "z": randomness.bytes(trial, "z")}), memory=memory)
        with connect(address, timeout) as sock:
            ch = Channel(sock)
            ch.send(EK, struct.pack(">I", trial) + keys["ek"])
            _, c = ch.receive(CT)
            out, record["decaps"] = measure(lambda: run_checked(
                backend, "decaps", {"dk": keys["dk"], "c": c}), memory=memory)
            ch.send(FIN, confirmation_tag(out["k"]))
            _, same = ch.receive(OK)
        record["status"] = "completed" if same == b"\x01" else "failed"
        if same != b"\x01":
            record["error"] = "key confirmation: different keys"
    except (socket.timeout, TimeoutError):
        record["status"] = "timed out"
    except (BackendError, ProtocolError, OSError) as exc:
        record["error"] = f"{type(exc).__name__}: {exc}"[:200]
    record["total"] = {"wall_ns": time.perf_counter_ns() - start}
    record["bytes_sent"] = ch.bytes_sent if ch else 0
    record["bytes_received"] = ch.bytes_received if ch else 0
    return record


def send_quit(address: tuple[str, int], timeout: float = 10.0) -> None:
    """Ask the server to stop after the last trial."""
    with connect(address, timeout) as sock:
        Channel(sock).send(QUIT)
