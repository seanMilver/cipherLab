"""Entry point for the ``cipherlab`` command."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from cipherlab import __version__
from cipherlab.algorithms import DEFAULT_ALGORITHM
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


def _host_port(text: str) -> tuple[str, int]:
    host, _, port = text.rpartition(":")
    if not host or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise argparse.ArgumentTypeError(f"expected HOST:PORT (for example 127.0.0.1:5000), got {text!r}")
    return host, int(port)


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


def _algorithms(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """List the registered algorithms and what the pipeline can do with each."""
    from cipherlab.algorithms import algorithm_names, get_algorithm

    root = Path(__file__).resolve().parents[3]
    for name in algorithm_names():
        e = get_algorithm(name)
        try:
            source = e.source.resolve().relative_to(root).as_posix()
        except ValueError:
            source = str(e.source)
        scenario = f"{e.scenario.name} ({e.scenario.flow})" if e.scenario else "none (no simulate / netem)"
        print(f"{e.name}{'  (default)' if e.name == DEFAULT_ALGORITHM else ''}")
        print(f"  standard   : {e.spec.standard}, {e.spec.kind}")
        print(f"  program    : {source}")
        print(f"  operations : {', '.join(f'{op} -> {block}' for op, block in e.blocks.items())}")
        print(f"  backends   : {', '.join(e.backends)}")
        print(f"  vectors    : {'yes (cipherlab conformance)' if e.vectors else 'none (no conformance)'}")
        print(f"  scenario   : {scenario}")
    return 0


def _conformance(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Run an algorithm's reference vectors against one implementation and print the match report."""
    from cipherlab.algorithms import get_algorithm
    from cipherlab.backends import BackendError
    from cipherlab.conformance import run_suite

    try:
        entry = get_algorithm(args.algorithm)
        backend = entry.backend(args.backend, args.source)
        suite = entry.load_vectors(args.vectors)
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


def _simulate(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Run the client-server experiment and print its summary."""
    from cipherlab.backends import BackendError
    from cipherlab.simulation.experiment import run_experiment

    def progress(r: dict) -> None:
        label = "warm-up" if r["warmup"] else "trial"
        print(f"  {label} {r['trial']:<4} {r['status']:<10} {r['total']['wall_ns'] / 1e6:9.1f} ms", flush=True)

    try:
        report = run_experiment(args.backend, algorithm=args.algorithm, trials=args.trials, warmup=args.warmup, seed=args.seed,
                                timeout=args.timeout, memory=args.memory, source=args.source,
                                connect=args.connect, stop_server=args.stop_server, progress=progress if args.verbose else None)
    except (OSError, ValueError, RuntimeError, BackendError, ParseError, CompileError) as exc:
        parser.exit(2, f"cipherlab: error: {exc}\n")
    print(report.to_text())
    if args.json:
        report.write_json(args.json)
        print(f"results written to {args.json}")
    return 0 if report.summary["success_rate"] == 1.0 else 1


def _netem(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Run the client-server experiment once per network condition, in Docker."""
    from cipherlab.simulation.netem import CONDITIONS, netem_table, run_netem

    conditions = {}
    for item in (args.conditions.split(",") if args.conditions else CONDITIONS):
        name, _, custom = item.partition("=")
        if custom or name == "baseline":
            conditions[name] = custom.strip()
        elif name in CONDITIONS:
            conditions[name] = CONDITIONS[name]
        else:
            parser.exit(2, f"cipherlab: error: unknown condition {name!r}; known: {', '.join(CONDITIONS)},"
                           " or NAME=NETEM-ARGS\n")
    try:
        combined, out = run_netem(args.backend, conditions, algorithm=args.algorithm, trials=args.trials,
                                  warmup=args.warmup, seed=args.seed, timeout=args.timeout, out=args.out,
                                  echo=(lambda line: print(line, flush=True)) if args.verbose else None)
    except (OSError, RuntimeError, ValueError) as exc:
        parser.exit(2, f"cipherlab: error: {exc}\n")
    print(netem_table(combined))
    print(f"\nall reports in {out}")
    done = all(c["summary"]["success_rate"] == 1.0 for c in combined["conditions"].values())
    return 0 if done else 1


def _demo(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """The hackathon demo: spec -> reference tests -> client-server -> network conditions."""
    from cipherlab.backends import BackendError
    from cipherlab.demo import run_demo

    try:
        ok, _ = run_demo(args.backend, algorithm=args.algorithm, full=args.full, network=args.network,
                         out=args.out, pause=args.pause)
    except (OSError, RuntimeError, ValueError, BackendError) as exc:
        parser.exit(2, f"cipherlab: error: {exc}\n")
    return 0 if ok else 1


def _algorithm_options(p: argparse.ArgumentParser, *, source: bool = True) -> None:
    p.add_argument("--algorithm", default=DEFAULT_ALGORITHM, metavar="NAME",
                   help=f"default {DEFAULT_ALGORITHM} (see: cipherlab algorithms)")
    p.add_argument("--backend", default="dsl", help="dsl (the .cdsl program, default), interpreter (the same"
                   " program on the reference interpreter), or a reference such as openssl")
    if source:
        p.add_argument("--source", type=Path, help="another .cdsl file for the DSL backends (default: the"
                       " algorithm's own program)")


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

    subcommands.add_parser("algorithms", help="list the algorithms and what each one supports")

    conf = subcommands.add_parser("conformance", help="run an algorithm's reference vectors and print a match report")
    _algorithm_options(conf)
    conf.add_argument("--vectors", type=Path, help="vector file (default: the algorithm's own fixture)")
    conf.add_argument("--limit", type=int, metavar="N", help="run only the first N cases of each group")
    conf.add_argument("--json", type=Path, metavar="FILE", help="also write the full report as JSON")
    conf.add_argument("-v", "--verbose", action="store_true", help="print each case as it finishes")

    sim = subcommands.add_parser("simulate", help="run the client-server experiment over TCP")
    _algorithm_options(sim)
    sim.add_argument("--trials", type=int, default=30, help="measured trials (default 30, NFR-03 minimum)")
    sim.add_argument("--warmup", type=int, default=1, help="extra first trials left out of the statistics")
    sim.add_argument("--seed", type=int, help="derive the random inputs from this seed (repeatable) instead of os.urandom")
    sim.add_argument("--timeout", type=float, default=60.0, help="seconds to wait for each message (NFR-04)")
    sim.add_argument("--memory", action="store_true", help="also measure peak memory (slower)")
    sim.add_argument("--connect", type=_host_port, metavar="HOST:PORT", help="use a server that is already running")
    sim.add_argument("--stop-server", action="store_true", help="with --connect: stop that server at the end")
    sim.add_argument("--json", type=Path, metavar="FILE", help="also write every trial as JSON")
    sim.add_argument("-v", "--verbose", action="store_true", help="print each trial as it finishes")

    net = subcommands.add_parser("netem", help="run the experiment under network conditions (Docker + tc netem)")
    _algorithm_options(net, source=False)
    net.add_argument("--conditions", metavar="LIST",
                     help="comma-separated names (baseline, delay-20ms, ...) or NAME=NETEM-ARGS; default: all")
    net.add_argument("--trials", type=int, default=30)
    net.add_argument("--warmup", type=int, default=1)
    net.add_argument("--seed", type=int)
    net.add_argument("--timeout", type=float, default=60.0)
    net.add_argument("--out", type=Path, help="folder for the reports (default: benchmark_results/netem-...)")
    net.add_argument("-v", "--verbose", action="store_true")

    demo = subcommands.add_parser("demo", help="the joint demo: spec, reference tests, client-server, network")
    _algorithm_options(demo, source=False)
    demo.add_argument("--full", action="store_true", help="all NIST cases and 30 exchanges (minutes, not seconds)")
    demo.add_argument("--network", action="store_true", help="run three network conditions live in Docker")
    demo.add_argument("--pause", action="store_true", help="wait for Enter between steps")
    demo.add_argument("--out", type=Path, help="folder for the reports (default: benchmark_results/demo-...)")

    subcommands.add_parser("serve", help="run only the server (see: cipherlab serve --help)", add_help=False)

    if argv is None:
        import sys
        argv = sys.argv[1:]
    if argv[:1] == ["serve"]:
        from cipherlab.simulation.server import main as serve_main
        return serve_main(argv[1:])

    args = parser.parse_args(argv)
    if args.command == "demo":
        return _demo(args, demo)
    if args.command == "netem":
        return _netem(args, net)
    if args.command == "simulate":
        return _simulate(args, sim)
    if args.command == "run":
        return _run(args, run)
    if args.command == "conformance":
        return _conformance(args, conf)
    if args.command == "algorithms":
        return _algorithms(args, parser)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
