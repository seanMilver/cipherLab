"""The client side of a trial: connect, let the scenario run, record time, bytes and status."""

from __future__ import annotations

import errno
import os
import select
import socket
import sys
import time

from cipherlab.backends.base import AlgorithmBackend, BackendError
from cipherlab.simulation.measure import Randomness
from cipherlab.simulation.protocol import QUIT, Channel, ProtocolError
from cipherlab.simulation.scenario import ClientTrial, Scenario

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


def run_trial(backend: AlgorithmBackend, address: tuple[str, int], trial: int, *, scenario: Scenario,
              randomness: Randomness, timeout: float, memory: bool = False) -> dict:
    """One complete trial of ``scenario``. Returns timings, byte counts and a status, never keys.

    ``total`` is the whole trial as the client sees it, from its first operation to the
    server's last answer (for ML-KEM: client keygen + network + server encaps + client decaps).
    """
    record: dict = {"trial": trial, "status": "failed"}
    channels: list[Channel] = []

    def open_channel() -> Channel:
        if channels:
            raise ProtocolError("a trial uses one connection")
        channels.append(Channel(connect(address, timeout)))
        return channels[0]

    start = time.perf_counter_ns()
    try:
        problem = scenario.client(ClientTrial(backend, trial, randomness, memory, record, open_channel))
        if problem is None:
            record["status"] = "completed"
        else:
            record["error"] = problem
    except (socket.timeout, TimeoutError):
        record["status"] = "timed out"
    except (BackendError, ProtocolError, OSError) as exc:
        record["error"] = f"{type(exc).__name__}: {exc}"[:200]
    finally:
        for ch in channels:
            ch.sock.close()
    record["total"] = {"wall_ns": time.perf_counter_ns() - start}
    record["bytes_sent"] = channels[0].bytes_sent if channels else 0
    record["bytes_received"] = channels[0].bytes_received if channels else 0
    return record


def send_quit(address: tuple[str, int], timeout: float = 10.0) -> None:
    """Ask the server to stop after the last trial."""
    with connect(address, timeout) as sock:
        Channel(sock).send(QUIT)
