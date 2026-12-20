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

## Running a program

```
cryptodsl run examples/hello_crypto/sha3_digest.cdsl --input-hex message=68656c6c6f
```

This prints a JSON result with the algorithm metadata and each output (as hex, with its length in bytes). When a file defines several algorithms, pick one with `--algorithm NAME`. `python -m cryptodsl.cli run ...` works too.

A larger example, the ChaCha20 block function written entirely in the DSL (RFC 8439 test vector):

```
cryptodsl run examples/chacha20/chacha20_block.cdsl --input-hex key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f --input-hex counter=01000000 --input-hex nonce=000000090000004a00000000
```

The language itself (types, operators, statements) is described in [docs/dsl-spec.md](docs/dsl-spec.md).
