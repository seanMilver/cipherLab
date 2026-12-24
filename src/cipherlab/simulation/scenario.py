"""What one client-server trial is, kept apart from how it travels.

The transport is the same for every algorithm (client.py, server.py, protocol.py):
one TCP connection per trial, framed messages, timeouts, byte counts, the trial
number, ERR and QUIT, and the statistics afterwards. A :class:`Scenario` supplies
what depends on the algorithm: which operations run on which side, and which
messages carry their inputs and outputs. :mod:`.kem` is the scenario for key
encapsulation (ML-KEM); a signature scheme would add one for sign and verify.

Rules for a scenario:

* The client opens the trial with a message of type ``opening`` whose payload starts
  with ``trial.number_prefix``; the server side reads the trial number from it and
  hands the scenario the rest of the payload.
* Message types ``X`` (ERR) and ``Q`` (QUIT) are taken by the transport.
* Operations run through ``trial.run(operation, inputs)``, which measures them and
  records the timing under the operation's name; random inputs come from
  ``trial.random(name, n)``, so ``--seed`` makes a run repeatable.
* ``client`` and ``server`` return ``None`` when the trial worked, or a short reason
  when it did not. The reason goes into reports, so it never contains secret values.
"""

from __future__ import annotations

import struct
from typing import Callable, Protocol

from cipherlab.backends.base import AlgorithmBackend, AlgorithmSpec, BackendError, run_checked
from cipherlab.simulation.measure import Randomness, measure
from cipherlab.simulation.protocol import ERR, Channel

__all__ = ["ClientTrial", "Refused", "Scenario", "ServerTrial"]


class Refused(Exception):
    """The server's backend refused an operation (e.g. an invalid key); the client was told with ERR."""


class _Trial:
    def __init__(self, backend: AlgorithmBackend, number: int, randomness: Randomness, memory: bool, record: dict):
        self.backend = backend
        self.number = number
        self.randomness = randomness
        self.memory = memory
        self.record = record

    @property
    def spec(self) -> AlgorithmSpec:
        return self.backend.spec

    @property
    def number_prefix(self) -> bytes:
        """Starts the payload of the opening message: the trial number, 4 bytes big-endian."""
        return struct.pack(">I", self.number)

    def random(self, name: str, n: int = 32) -> bytes:
        return self.randomness.bytes(self.number, name, n)

    def run(self, operation: str, inputs: dict[str, bytes]) -> dict[str, bytes]:
        """Run one operation, checked and measured; its timing is recorded under its name."""
        out, self.record[operation] = measure(lambda: run_checked(self.backend, operation, inputs),
                                              memory=self.memory)
        return out


class ClientTrial(_Trial):
    def __init__(self, backend, number, randomness, memory, record, connect: Callable[[], Channel]):
        super().__init__(backend, number, randomness, memory, record)
        self._connect = connect

    def connect(self) -> Channel:
        """Open the trial's connection. Work done before this call is not network time."""
        return self._connect()


class ServerTrial(_Trial):
    def __init__(self, backend, number, randomness, memory, record, channel: Channel):
        super().__init__(backend, number, randomness, memory, record)
        self.channel = channel

    def run(self, operation: str, inputs: dict[str, bytes]) -> dict[str, bytes]:
        """As on the client, but a refused operation is reported to the client with ERR."""
        try:
            return super().run(operation, inputs)
        except BackendError as exc:
            self.channel.send(ERR, f"{operation} failed: {type(exc).__name__}".encode())
            raise Refused(f"{operation}: {type(exc).__name__}") from None


class Scenario(Protocol):
    name: str                                  # e.g. "kem"
    flow: str                                  # one line for reports
    opening: bytes                             # message type the client starts a trial with
    operations: tuple[tuple[str, str], ...]    # (operation, "client" or "server"), in the order they run

    def check(self, spec: AlgorithmSpec) -> None:
        """Raise ValueError, naming what is missing, if ``spec`` cannot play this scenario."""

    def client(self, trial: ClientTrial) -> str | None:
        """The client's side of one trial."""

    def server(self, trial: ServerTrial, payload: bytes) -> str | None:
        """The server's side, given the opening message's payload after the trial number."""
