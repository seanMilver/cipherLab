"""Timing, memory and randomness helpers shared by client and server.

* wall-clock time: ``time.perf_counter_ns`` -- real elapsed time, including waiting.
* CPU time: ``time.process_time_ns`` -- time this process actually computed.
* peak memory (optional): ``tracemalloc`` -- the most Python memory allocated during
  the operation. It slows the program down, so it is off unless asked for, and it
  only sees this process (OpenSSL's CLI runs in a child process, so it is not counted).
"""

from __future__ import annotations

import hashlib
import os
import time
import tracemalloc
from typing import Callable, TypeVar

__all__ = ["Randomness", "measure"]

T = TypeVar("T")


def measure(fn: Callable[[], T], *, memory: bool = False) -> tuple[T, dict[str, int]]:
    """Run ``fn`` once and return its result with wall_ns, cpu_ns and (if asked) peak_bytes."""
    if memory:
        if not tracemalloc.is_tracing():
            tracemalloc.start()
        tracemalloc.reset_peak()
        base = tracemalloc.get_traced_memory()[0]
    wall, cpu = time.perf_counter_ns(), time.process_time_ns()
    result = fn()
    stats = {"wall_ns": time.perf_counter_ns() - wall, "cpu_ns": time.process_time_ns() - cpu}
    if memory:
        stats["peak_bytes"] = tracemalloc.get_traced_memory()[1] - base
    return result, stats


class Randomness:
    """The random inputs of a trial (for ML-KEM: d and z on the client, m on the server).

    With no seed they come from the operating system (``os.urandom``), as in real
    use. With a seed they are derived from (seed, trial, name), so a run can be
    repeated exactly (NFR-03) -- client and server only need the same seed.
    """

    def __init__(self, seed: int | None = None):
        self.seed = seed

    def bytes(self, trial: int, name: str, n: int = 32) -> bytes:
        if self.seed is None:
            return os.urandom(n)
        return hashlib.shake_256(f"cipherlab:{self.seed}:{trial}:{name}".encode()).digest(n)

    def describe(self) -> str:
        return "os.urandom" if self.seed is None else f"derived from seed {self.seed}"
