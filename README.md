# cryptoDSL

A domain-specific language for describing cryptographic algorithms, compiling them, running them, simulating client/server communication, and benchmarking their performance.

## Project layout

```
docs/                 Architecture, DSL specification, requirements, acceptance criteria
examples/             Example cryptoDSL programs
src/cryptodsl/
  cli/                Command-line interface
  frontend/           Lexer, parser, AST
  compiler/           Semantic checks and translation
  runtime/            Executes compiled algorithms
  algorithms/         Algorithm interfaces and library adapters
  simulation/         Client/server communication flow
  benchmarking/       Timing, memory and throughput measurements
tests/
  unit/               Unit tests
  integration/        End-to-end tests
  reference/          Checks against known reference outputs (test vectors)
  fixtures/           Shared test data
benchmark_configs/    Benchmark configuration files
scripts/              Helper scripts
```

## Getting started

```
python -m venv .venv
.venv\Scripts\activate        # Windows (macOS/Linux: source .venv/bin/activate)
pip install -e ".[dev]"
pytest
cryptodsl --help
```
