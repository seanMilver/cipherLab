"""Entry point for the ``cipherlab`` command."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from cipherlab import __version__
from cipherlab.compiler.compiler import CompileError, compile_source
from cipherlab.frontend.parser import ParseError
from cipherlab.runtime.runtime import ExecutionError, execute


def _parse_hex_inputs(items: list[str]) -> dict[str, bytes]:
    values: dict[str, bytes] = {}
    for item in items:
        if "=" not in item:
            raise ExecutionError(f"Expected NAME=HEX, got {item!r}")
        name, value = item.split("=", 1)
        if name in values:
            raise ExecutionError(f"Input {name!r} was supplied more than once")
        try:
            values[name] = bytes.fromhex(value)
        except ValueError as exc:
            raise ExecutionError(f"Input {name!r} is not valid hexadecimal") from exc
    return values


def _run(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    try:
        module = compile_source(args.source.read_text(encoding="utf-8"))
        algorithm = module.algorithm(args.algorithm)
        outputs = execute(module, _parse_hex_inputs(args.input_hex), algorithm=algorithm.name)
    except (OSError, ParseError, CompileError, ExecutionError) as exc:
        parser.exit(2, f"cipherlab: error: {exc}\n")

    print(json.dumps({
        "algorithm": algorithm.name,
        "kind": algorithm.kind,
        "parameter_set": algorithm.parameter_set,
        "outputs": {name: {"hex": value.hex(), "bytes": len(value)} for name, value in outputs.items()},
    }, indent=2))
    return 0


def _conformance(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Run the ML-KEM-768 ACVP vectors against one implementation and print the match report."""
    from cipherlab.algorithms.mlkem import ML_KEM_768
    from cipherlab.backends import BackendError
    from cipherlab.conformance import load_mlkem_acvp, run_suite

    try:
        if args.backend == "openssl":
            from cipherlab.backends.openssl import OpenSSLMLKEM
            backend = OpenSSLMLKEM("ML-KEM-768")
        else:
            from cipherlab.backends.dsl import ML_KEM_EXAMPLE, ML_KEM_OPERATIONS, DSLBackend
            backend = DSLBackend(ML_KEM_768, args.source or ML_KEM_EXAMPLE, ML_KEM_OPERATIONS)
        suite = load_mlkem_acvp(args.vectors) if args.vectors else load_mlkem_acvp()
    except (OSError, ValueError, BackendError, ParseError, CompileError) as exc:
        parser.exit(2, f"cipherlab: error: {exc}\n")

    def progress(result) -> None:
        print(f"  {result.case:<28} {result.status:<16} {result.seconds:6.2f}s", flush=True)

    report = run_suite(backend, suite, limit=args.limit, progress=progress if args.verbose else None)
    print(report.to_text())
    if args.json:
        report.write_json(args.json)
        print(f"report written to {args.json}")
    return 0 if report.ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cipherlab", description="cipherLab toolchain")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subcommands = parser.add_subparsers(dest="command")

    run = subcommands.add_parser("run", help="compile and execute a .cdsl program")
    run.add_argument("source", type=Path, help="path to a .cdsl source file")
    run.add_argument("--algorithm", metavar="NAME",
                     help="which algorithm to run when the file defines several")
    run.add_argument("--input-hex", action="append", default=[], metavar="NAME=HEX",
                     help="provide a byte input as hexadecimal; repeat for multiple inputs")

    conf = subcommands.add_parser("conformance", help="run NIST ML-KEM-768 vectors and print a match report")
    conf.add_argument("--backend", choices=["dsl", "openssl"], default="dsl",
                      help="implementation to test (default: the DSL ML-KEM-768)")
    conf.add_argument("--source", type=Path, help="DSL source file (default: examples/ml_kem/ml_kem_768.cdsl)")
    conf.add_argument("--vectors", type=Path, help="ACVP fixture (default: tests/fixtures/ml_kem_768_acvp.json)")
    conf.add_argument("--limit", type=int, metavar="N", help="run only the first N cases of each group")
    conf.add_argument("--json", type=Path, metavar="FILE", help="also write the full report as JSON")
    conf.add_argument("-v", "--verbose", action="store_true", help="print each case as it finishes")

    args = parser.parse_args(argv)
    if args.command == "run":
        return _run(args, run)
    if args.command == "conformance":
        return _conformance(args, conf)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
