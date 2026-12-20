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

    args = parser.parse_args(argv)
    if args.command == "run":
        return _run(args, run)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
