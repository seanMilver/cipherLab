"""Run reference test cases against any backend and build a match report.

The runner only uses the uniform interface (:func:`run_checked`), so the same
suite runs unchanged against the DSL implementation or a reference library.

Every case ends with one status:

* ``match``            -- a known-answer case; every output equals the reference.
* ``behaviour passed`` -- a case built from bad input (e.g. a modified ciphertext);
  the implementation behaved as the standard requires, with the exact expected bytes.
* ``failed``           -- different output, an error, or a rejected input.
* ``not tested``       -- the backend has no such operation, or the case was left out
  (``limit``). Counted openly, never hidden.

The report never contains secret values (private keys, shared secrets, randomness):
a failure names the field and, for public fields only, where the bytes first differ.
"""

from __future__ import annotations

import json
import platform
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from cipherlab.backends.base import AlgorithmBackend, BackendError, OperationSpec, run_checked
from cipherlab.conformance.vectors import VectorCase, VectorSuite

__all__ = ["CaseResult", "MatchReport", "run_case", "run_suite", "STATUSES"]

MATCH, BEHAVIOUR, FAILED, NOT_TESTED = "match", "behaviour passed", "failed", "not tested"
STATUSES = (MATCH, BEHAVIOUR, FAILED, NOT_TESTED)


@dataclass(frozen=True)
class CaseResult:
    case: str            # e.g. "keyGen tc26"
    operation: str
    status: str
    detail: str = ""     # why it failed / was not tested; never secret values
    seconds: float = 0.0
    check: str = ""      # what was compared: "expected output" or "behaviour: <NIST's reason>"
    mismatch: tuple = () # per differing output: where it first differs; bytes only for public outputs


@dataclass
class MatchReport:
    algorithm: str
    backend: dict[str, object]
    reference: dict[str, object]
    environment: dict[str, str]
    started: str
    results: list[CaseResult] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        return {s: sum(r.status == s for r in self.results) for s in STATUSES}

    @property
    def ok(self) -> bool:
        """True when nothing failed. Not-tested cases do not make it false, but are reported."""
        return self.counts[FAILED] == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "algorithm": self.algorithm,
            "backend": self.backend,
            "reference": self.reference,
            "environment": self.environment,
            "started": self.started,
            "counts": self.counts,
            "results": [asdict(r) for r in self.results],
        }

    def write_json(self, path: Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")

    def to_text(self, *, all_cases: bool = False) -> str:
        """A short human-readable report: header, counts per group, and every non-match."""
        b = self.backend
        lines = [
            f"Match report: {self.algorithm}",
            f"  implementation : {b['name']} {b['version']} ({b['engine']})",
            f"  reference      : {self.reference['source']}",
            f"  version        : {self.reference['version']}",
            f"  run            : {self.started}, Python {self.environment['python']}, {self.environment['platform']}",
            "",
        ]
        groups: dict[str, dict[str, int]] = {}
        for r in self.results:
            g = groups.setdefault(r.case.split(" ")[0], dict.fromkeys(STATUSES, 0))
            g[r.status] += 1
        width = max(len(g) for g in groups) if groups else 5
        lines.append(f"  {'group':<{width}}  " + "  ".join(f"{s:>16}" for s in STATUSES))
        for name, g in groups.items():
            lines.append(f"  {name:<{width}}  " + "  ".join(f"{g[s]:>16}" for s in STATUSES))
        c = self.counts
        lines.append(f"  {'total':<{width}}  " + "  ".join(f"{c[s]:>16}" for s in STATUSES))
        shown = [r for r in self.results if all_cases or r.status not in (MATCH, BEHAVIOUR)]
        if shown:
            lines.append("")
            for cases, r in _runs(shown):
                lines.append(f"  {cases:<{width + 17}} {r.status:<16} {r.detail}")
        lines.append("")
        lines.append("RESULT: " + ("no failures" if self.ok else f"{c[FAILED]} FAILED"))
        return "\n".join(lines)


def run_suite(
    backend: AlgorithmBackend,
    suite: VectorSuite,
    *,
    limit: int | None = None,
    progress: Callable[[CaseResult], None] | None = None,
) -> MatchReport:
    """Run every case of ``suite`` on ``backend``.

    ``limit`` runs only the first N cases of each group (the DSL takes about a
    second per operation); the rest are reported as not tested.
    """
    if backend.spec.name != suite.algorithm:
        raise ValueError(f"suite is for {suite.algorithm}, backend implements {backend.spec.name}")
    report = MatchReport(
        algorithm=suite.algorithm,
        backend=backend.info.as_dict(),
        reference={"source": suite.source, "version": suite.version, "links": list(suite.links),
                   "cases": len(suite.cases)},
        environment={"python": platform.python_version(), "platform": platform.platform(terse=True)},
        started=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    seen: dict[str, int] = {}
    for case in suite.cases:
        seen[case.group] = seen.get(case.group, 0) + 1
        if case.operation not in backend.spec.operations:
            result = run_case(backend, case)            # reported as not tested: no such operation
        elif limit is not None and seen[case.group] > limit:
            result = CaseResult(case.label, case.operation, NOT_TESTED, f"left out (limit {limit} per group)",
                                check=_check(case))
        else:
            result = run_case(backend, case)
        report.results.append(result)
        if progress:
            progress(result)
    return report


WINDOW = 16   # bytes of a public output shown around the first difference


def _check(case: VectorCase) -> str:
    return f"behaviour: {case.note}" if case.kind == "behaviour" else "expected output"


def run_case(backend: AlgorithmBackend, case: VectorCase) -> CaseResult:
    op = backend.spec.operations.get(case.operation)
    if op is None:
        return CaseResult(case.label, case.operation, NOT_TESTED,
                          f"no {case.operation!r} operation in the {backend.spec.name} spec yet",
                          check=_check(case))
    start = time.perf_counter()
    try:
        got = run_checked(backend, case.operation, case.inputs)
    except BackendError as exc:   # InvalidInputError is a BackendError too
        return CaseResult(case.label, case.operation, FAILED,
                          f"{type(exc).__name__}: {_scrub(str(exc), case, op)}",
                          time.perf_counter() - start, check=_check(case))
    seconds = time.perf_counter() - start
    wrong = [(name, got.get(name), want) for name, want in case.expected.items() if got.get(name) != want]
    if wrong:
        return CaseResult(case.label, case.operation, FAILED,
                          "; ".join(_difference(op, *w) for w in wrong), seconds, check=_check(case),
                          mismatch=tuple(_mismatch(op, *w) for w in wrong))
    status = BEHAVIOUR if case.kind == "behaviour" else MATCH
    return CaseResult(case.label, case.operation, status, case.note if status == BEHAVIOUR else "", seconds,
                      check=_check(case))


def _runs(results: list[CaseResult]):
    """Join neighbouring results of one group with the same status and detail: "tc136-tc145 (10)"."""
    run: list[CaseResult] = []
    for r in [*results, None]:
        if run and (r is None or (r.case.split(" ")[0], r.status, r.detail) !=
                    (run[0].case.split(" ")[0], run[0].status, run[0].detail)):
            first, last = run[0].case, run[-1].case.split(" ")[1]
            yield (first if len(run) == 1 else f"{first}-{last} ({len(run)})"), run[0]
            run = []
        if r is not None:
            run.append(r)


def _first_difference(got: bytes, want: bytes) -> int:
    return next((i for i, (a, b) in enumerate(zip(got, want)) if a != b), min(len(got), len(want)))


def _is_secret(op: OperationSpec, name: str) -> bool:
    return any(f.name == name and f.secret for f in op.outputs)


def _difference(op: OperationSpec, name: str, got: bytes | None, want: bytes) -> str:
    if got is None:
        return f"{name} missing"
    if _is_secret(op, name):
        return f"{name} differs (secret, not shown)"
    return f"{name} differs from byte {_first_difference(got, want)} ({len(got)} vs {len(want)} bytes)"


def _mismatch(op: OperationSpec, name: str, got: bytes | None, want: bytes) -> dict[str, object]:
    """Where one output differs, for the GUI's failure details.

    For a public output also WINDOW bytes of both values, starting at the row of 8 bytes that
    holds the first difference. A secret output gets only its position, never its bytes.
    """
    item: dict[str, object] = {"output": name, "secret": _is_secret(op, name),
                               "expected_length": len(want), "actual_length": None if got is None else len(got)}
    if got is None:
        return item
    at = _first_difference(got, want)
    item["first_difference"] = at
    if not item["secret"]:
        start = at - at % 8
        item.update(offset=start, expected=want[start:start + WINDOW].hex(),
                    actual=got[start:start + WINDOW].hex())
    return item


def _scrub(message: str, case: VectorCase, op: OperationSpec) -> str:
    """Remove any secret input that an error message might repeat, then keep it short."""
    for f in op.inputs:
        value = case.inputs.get(f.name)
        if f.secret and value:
            for text in (value.hex(), value.hex().upper()):
                message = message.replace(text, "<secret>")
    return message if len(message) <= 200 else message[:197] + "..."
