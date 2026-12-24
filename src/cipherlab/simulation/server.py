"""The server side: waits for clients and plays the server's part of each trial.

Run as its own process (``python -m cipherlab.simulation.server``) so client and
server do not share CPU time or memory measurements. It handles one connection
at a time, so trials do not disturb each other, and writes one JSON line per
trial to its log. The log holds timings and sizes only, never keys.

What a trial is comes from the algorithm's scenario (for ML-KEM: run encaps on the
client's ek, send c, check the key confirmation); this module only does the transport.
"""

from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
from pathlib import Path
from typing import IO

from cipherlab.backends.base import AlgorithmBackend, BackendError
from cipherlab.simulation.measure import Randomness
from cipherlab.simulation.protocol import ERR, QUIT, Channel, ProtocolError
from cipherlab.simulation.scenario import Refused, Scenario, ServerTrial

__all__ = ["serve", "handle"]


def serve(backend: AlgorithmBackend, listener: socket.socket, log: IO[str], *, scenario: Scenario,
          randomness: Randomness, timeout: float, memory: bool = False) -> None:
    """Answer connections until a client sends QUIT."""
    log.write(json.dumps({"server": backend.info.as_dict(), "scenario": scenario.name,
                          "randomness": randomness.describe(), "memory": memory}) + "\n")
    log.flush()
    while True:
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(timeout)
            record = handle(backend, Channel(conn), scenario=scenario, randomness=randomness, memory=memory)
        if record is None:
            return
        log.write(json.dumps(record) + "\n")
        log.flush()


def handle(backend: AlgorithmBackend, ch: Channel, *, scenario: Scenario, randomness: Randomness,
           memory: bool) -> dict | None:
    """One trial from the server's side. Returns None when the client asked to stop."""
    record: dict = {"trial": None, "status": "failed"}
    try:
        kind, payload = ch.receive(scenario.opening, QUIT)
        if kind == QUIT:
            return None
        if len(payload) < 4:             # no room for the trial number
            ch.send(ERR, b"opening message too short")
            raise ProtocolError(f"opening message of {len(payload)} bytes is too short")
        record["trial"] = number = struct.unpack(">I", payload[:4])[0]
        problem = scenario.server(ServerTrial(backend, number, randomness, memory, record, ch), payload[4:])
        if problem is None:
            record["status"] = "completed"
        else:
            record["error"] = problem
    except Refused as exc:               # e.g. an invalid ek: the client was told with ERR
        record["error"] = str(exc)
    except (socket.timeout, TimeoutError):
        record["status"] = "timed out"
    except (ProtocolError, OSError) as exc:
        record["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        record["bytes_received"], record["bytes_sent"] = ch.bytes_received, ch.bytes_sent
    return record


def main(argv: list[str] | None = None) -> int:
    from cipherlab.algorithms import DEFAULT_ALGORITHM, get_algorithm

    p = argparse.ArgumentParser(prog="cipherlab-server", description="the server side of the client-server experiment")
    p.add_argument("--algorithm", default=DEFAULT_ALGORITHM, help=f"default {DEFAULT_ALGORITHM} (see: cipherlab algorithms)")
    p.add_argument("--backend", default="dsl", help="dsl, interpreter, or a reference such as openssl")
    p.add_argument("--source", type=Path, help="DSL source file (DSL backends only)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=0, help="0 = any free port")
    p.add_argument("--log", type=Path, help="write one JSON line per trial here (default: stdout)")
    p.add_argument("--seed", type=int, help="derive the random inputs from this seed instead of os.urandom")
    p.add_argument("--timeout", type=float, default=60.0, help="seconds to wait for each client message")
    p.add_argument("--memory", action="store_true", help="also measure peak memory (slower)")
    args = p.parse_args(argv)

    try:
        entry = get_algorithm(args.algorithm)
        scenario = entry.require_scenario()
        backend = entry.backend(args.backend, args.source)     # compile before accepting clients
    except (ValueError, BackendError) as exc:    # also a .cdsl file that does not compile
        p.error(str(exc))

    with socket.create_server((args.host, args.port)) as listener:
        host, port = listener.getsockname()[:2]
        print(f"READY {host} {port}", flush=True)      # the experiment waits for this line
        log = open(args.log, "w", encoding="utf-8") if args.log else sys.stdout
        try:
            serve(backend, listener, log, scenario=scenario, randomness=Randomness(args.seed),
                  timeout=args.timeout, memory=args.memory)
        finally:
            if args.log:
                log.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
