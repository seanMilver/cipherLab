"""The server side: waits for clients, runs encaps, confirms the key.

Run as its own process (``python -m cipherlab.simulation.server``) so client and
server do not share CPU time or memory measurements. It handles one connection
at a time, so trials do not disturb each other, and writes one JSON line per
trial to its log. The log holds timings and sizes only, never keys.
"""

from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
from pathlib import Path
from typing import IO

from cipherlab.backends.base import AlgorithmBackend, BackendError, run_checked
from cipherlab.simulation.measure import Randomness, measure
from cipherlab.simulation.protocol import CT, EK, ERR, FIN, OK, QUIT, Channel, ProtocolError, confirmation_tag

__all__ = ["serve", "handle"]


def serve(backend: AlgorithmBackend, listener: socket.socket, log: IO[str], *,
          randomness: Randomness, timeout: float, memory: bool = False) -> None:
    """Answer connections until a client sends QUIT."""
    log.write(json.dumps({"server": backend.info.as_dict(), "randomness": randomness.describe(),
                          "memory": memory}) + "\n")
    log.flush()
    while True:
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(timeout)
            record = handle(backend, Channel(conn), randomness=randomness, memory=memory)
        if record is None:
            return
        log.write(json.dumps(record) + "\n")
        log.flush()


def handle(backend: AlgorithmBackend, ch: Channel, *, randomness: Randomness, memory: bool) -> dict | None:
    """One trial from the server's side. Returns None when the client asked to stop."""
    record: dict = {"trial": None, "status": "failed"}
    try:
        kind, payload = ch.receive(EK, QUIT)
        if kind == QUIT:
            return None
        if len(payload) < 4:             # no room for the trial number
            ch.send(ERR, b"EK message too short")
            raise ProtocolError(f"EK message of {len(payload)} bytes is too short")
        record["trial"] = trial = struct.unpack(">I", payload[:4])[0]
        inputs = {"ek": payload[4:], "m": randomness.bytes(trial, "m")}
        try:
            out, record["encaps"] = measure(lambda: run_checked(backend, "encaps", inputs), memory=memory)
        except BackendError as exc:      # e.g. an invalid ek: tell the client, record why
            ch.send(ERR, f"encaps failed: {type(exc).__name__}".encode())
            record["error"] = f"encaps: {type(exc).__name__}"
            return record
        ch.send(CT, out["c"])
        _, tag = ch.receive(FIN)
        same = tag == confirmation_tag(out["k"])
        ch.send(OK, b"\x01" if same else b"\x00")
        record["status"] = "completed" if same else "failed"
        if not same:
            record["error"] = "key confirmation: different keys"
    except (socket.timeout, TimeoutError):
        record["status"] = "timed out"
    except (ProtocolError, OSError) as exc:
        record["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        record["bytes_received"], record["bytes_sent"] = ch.bytes_received, ch.bytes_sent
    return record


def main(argv: list[str] | None = None) -> int:
    from cipherlab.backends.registry import MLKEM_BACKENDS, make_mlkem_backend

    p = argparse.ArgumentParser(prog="cipherlab-server", description="ML-KEM-768 key-exchange server")
    p.add_argument("--backend", choices=MLKEM_BACKENDS, default="dsl")
    p.add_argument("--source", type=Path, help="DSL source file (dsl backend only)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=0, help="0 = any free port")
    p.add_argument("--log", type=Path, help="write one JSON line per trial here (default: stdout)")
    p.add_argument("--seed", type=int, help="derive m from this seed instead of os.urandom")
    p.add_argument("--timeout", type=float, default=60.0, help="seconds to wait for each client message")
    p.add_argument("--memory", action="store_true", help="also measure peak memory (slower)")
    args = p.parse_args(argv)

    backend = make_mlkem_backend(args.backend, args.source)   # compile before accepting clients
    with socket.create_server((args.host, args.port)) as listener:
        host, port = listener.getsockname()[:2]
        print(f"READY {host} {port}", flush=True)      # the experiment waits for this line
        log = open(args.log, "w", encoding="utf-8") if args.log else sys.stdout
        try:
            serve(backend, listener, log, randomness=Randomness(args.seed),
                  timeout=args.timeout, memory=args.memory)
        finally:
            if args.log:
                log.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
