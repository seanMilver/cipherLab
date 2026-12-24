# cipherLab

A domain-specific language for describing cryptographic algorithms, compiling them, running them, simulating client/server communication, and benchmarking their performance.

## Project layout

```
docs/                 Architecture, DSL specification and guide, requirements, acceptance criteria
examples/             Example cipherLab programs
src/cipherlab/
  cli/                Command-line interface
  frontend/           Lexer, parser, AST
  compiler/           Semantic checks and translation to Python
  runtime/            Executes compiled algorithms
  algorithms/         Algorithm descriptions (operations, input/output names and sizes)
  backends/           Uniform backend interface; DSL and OpenSSL implementations of ML-KEM
  conformance/        Reference tests: ACVP vectors -> match report
  simulation/         Client/server experiment over TCP, measurements, network conditions
  benchmarking/       Timing, memory and throughput measurements
  gui/                The GUI's local web server (FastAPI); serves the screens built from web/
  demo.py             The end-to-end demo (`cipherlab demo`)
tests/
  unit/               Unit tests
  integration/        End-to-end tests
  reference/          Checks against known reference outputs (test vectors)
  fixtures/           Shared test data
web/                  The GUI's four screens (React, built with Vite)
specs/                Your own specs, made with "New spec" in the GUI
docker/               Pinned image for the network-conditions experiment
benchmark_configs/    Benchmark configuration files
benchmark_results/    Reports written by the experiments (not committed)
spec_versions/        Numbered copies kept by the GUI's "Save version" (not committed)
scripts/              Helper scripts
```

## Getting started

```
python -m venv .venv
.venv\Scripts\activate        # Windows (macOS/Linux: source .venv/bin/activate)
pip install -e ".[dev]"
pytest
cipherlab --help
```

## Running a program

```
cipherlab run examples/hello_crypto/sha3_digest.cdsl --input-hex message=68656c6c6f
```

This prints a JSON result with the algorithm metadata and each output (as hex, with its length in bytes). When a file defines several algorithms, pick one with `--algorithm NAME`. `python -m cipherlab.cli run ...` works too.

A larger example, the ChaCha20 block function written entirely in the DSL (RFC 8439 test vector):

```
cipherlab run examples/chacha20/chacha20_block.cdsl --input-hex key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f --input-hex counter=01000000 --input-hex nonce=000000090000004a00000000
```

The main example is [examples/ml_kem/ml_kem_768.cdsl](examples/ml_kem/ml_kem_768.cdsl): ML-KEM-768 (FIPS 203) with `KeyGen`, `Encaps`, `Decaps` and the two key checks. The random values are inputs, so a run is reproducible:

```
cipherlab run examples/ml_kem/ml_kem_768.cdsl --algorithm KeyGen --input-hex d=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f --input-hex z=202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
```

It is checked against NIST's ACVP test vectors. `pytest` runs all 80 of them.

Programs are translated to Python functions the first time they run
(`src/cipherlab/compiler/pygen.py`). The original interpreter is still there as the reference for
testing the translation; it is about 150 times slower.

New to the language? [docs/writing-specs.md](docs/writing-specs.md) is a guide from a first spec to turning a
standard's pseudocode into cipherLab, with the common errors and how to fix them; every example in it is
compiled and run by the tests. The exact rules (types, operators, statements) are in
[docs/dsl-spec.md](docs/dsl-spec.md).

## The GUI

Four screens, one for each step of the work: **1 Spec editor**, **2 Reference tests**,
**3 Network experiment**, **4 Results**, plus **Help**. They run in your browser, served by a small web
server on your own computer (127.0.0.1 only), and call the same functions as the commands below,
so the GUI and the CLI give the same results.

Once, to install (needs [Node.js](https://nodejs.org) 20 or newer for the build):

```
pip install -e ".[gui,dev]"
cd web
npm install
npm run build
cd ..
```

Then, every time:

```
cipherlab gui
```

It opens `http://127.0.0.1:8000` (`--port` for another port, `--no-browser` to open it yourself).
Rebuild the screens (`npm run build` in `web/`) after pulling changes to `web/`.

| Screen | What it does |
|---|---|
| 1 Spec editor | Edit `.cdsl` files from `examples/` and `specs/`. The compiler checks the text as you type and marks the error with its line and column. Lists the algorithm blocks and constants. **Quick run** executes one block on hex inputs (random, typed, or outputs of an earlier run), in a separate process stopped after 30 s. **Save version** writes the file only when it compiles and keeps a numbered copy with its SHA-256 in `spec_versions/`. |
| 2 Reference tests | Run the NIST ACVP vectors on `dsl`, `interpreter` or `openssl` and see each case. A failure shows where the bytes first differ (for public outputs only; secret outputs give only the position). Full runs are saved to `benchmark_results/conformance-<backend>-<time>/`. |
| 3 Network experiment | The key exchange with message sizes from the spec, a network profile or your own delay, jitter, loss and bandwidth (applied to each direction: a round trip of 100 ms is 50 ms each way), trials and timeout. Runs in Docker with tc netem, or on this computer without network conditions, in the background with progress. Optionally runs the baseline too, to compare. |
| 4 Results | Two views of the saved experiments. **Deep dive**: one experiment or up to six side by side, the first one the reference for every change; the numbers, the distribution, cumulative curve and trial-by-trial chart of a chosen measure, where the time goes, every trial (sortable, CSV), and traceability with the rows where the experiments differ marked: build and engine, the latest NIST run of that build, netem setting, Docker image, versions and the command that reproduces each. **Overview**: all experiments, filtered by implementation and network condition: a matrix of condition × implementation, the median and p95 of each experiment, and how much of each exchange is computing and how much is network; tick experiments to open them in the deep dive. |
| Help | The guides in `docs/`, shown as they are in the repository: using the GUI, writing specs, the language reference. |

Only one experiment runs at a time, and a running one cannot be stopped from the screen. If you
close `cipherlab gui` during a Docker run, remove what is left with `docker rm -f cipherlab-server`.

To work on the screens, run the server and Vite's development server side by side; the page then
reloads by itself when a file in `web/src/` changes:

```
cipherlab gui --no-browser        # terminal 1: the API on port 8000
cd web && npm run dev             # terminal 2: open http://localhost:5173
```

## Testing implementations and running experiments

Every implementation of an algorithm is wrapped as a *backend* with the same interface
(`src/cipherlab/backends/base.py`), so the reference tests and the experiments below run
unchanged on any of them. For ML-KEM-768 there are three:

| `--backend` | Implementation | Needs |
|---|---|---|
| `dsl` (default) | `examples/ml_kem/ml_kem_768.cdsl`, translated to Python (4-7 ms per operation) | nothing extra |
| `interpreter` | the same program on the slow reference interpreter (0.6-1 s per operation) | nothing extra |
| `openssl` | OpenSSL 3.5+ command-line tool, the reference implementation | `openssl` 3.5 or newer on `PATH`, or its path in the `CIPHERLAB_OPENSSL` environment variable (Git for Windows ships one in `C:\Program Files\Git\ucrt64\bin`) |

Reports never contain secret values (private keys, shared keys, random inputs), only names,
sizes, positions, times and counts.

### Reference tests: the match report

```
cipherlab conformance --backend dsl -v
cipherlab conformance --backend openssl --json report.json
```

Runs NIST's ACVP test cases for ML-KEM-768 (`tests/fixtures/ml_kem_768_acvp.json`, taken from
ACVP-Server v1.1.0.44) through the backend and compares every output byte for byte. Each case gets
one status:

| Status | Meaning |
|---|---|
| `match` | known-answer case: every output equals NIST's |
| `behaviour passed` | case built from bad input, handled as FIPS 203 requires: a modified ciphertext gives the implicit-rejection key with no error; an invalid key is reported invalid |
| `failed` | different output or an error; the report names the field and, for public fields, the first differing byte |
| `not tested` | the backend has no such operation, or the case was left out with `--limit N` |

Expected result for every backend: 65 match, 15 behaviour passed, 0 failed, 0 not tested.
The 20 key-check cases run the FIPS 203 input checks (`check_ek`, `check_dk`). Every backend also
applies them inside `encaps` and `decaps`, so an invalid key is refused, never used.
`--limit 2` runs two cases per group for a quick check. The exit code is 0 when nothing failed.

### Client-server experiment

```
cipherlab simulate --backend dsl -v
cipherlab simulate --backend openssl --trials 100 --seed 7 --json results.json
```

Starts a server process and runs key exchanges over TCP: the client generates a key pair and
sends `ek`; the server encapsulates and sends back `c`; the client decapsulates; then the client
sends a hash of its key and the server confirms it has the same one (the key itself is never sent).

Each trial records wall-clock time (`perf_counter_ns`) and CPU time (`process_time_ns`) of every
operation and of the whole exchange, bytes in each direction, and a status: `completed`, `failed`
or `timed out`. The summary gives the success rate and the median and 95th percentile of each time.

| Option | Default | |
|---|---|---|
| `--trials N` | 30 | measured trials |
| `--warmup N` | 1 | first trials run but left out of the statistics |
| `--seed N` | none (`os.urandom`) | derive d, z and m from a seed, so a run can be repeated exactly |
| `--timeout S` | 60 | seconds to wait for each message before a trial counts as timed out |
| `--memory` | off | also measure peak memory with `tracemalloc`; makes Python about 3x slower, so compare times only from runs without it |

To run the server on another machine, start it there and point the client at it:

```
cipherlab serve --backend dsl --host 0.0.0.0 --port 5000
cipherlab simulate --backend dsl --connect SERVER-ADDRESS:5000 --stop-server
```

Notes on the numbers: on Windows the CPU clock moves in steps of about 15.6 ms (the report prints
the measured step); the `openssl` backend starts an `openssl` process per operation, so its work is
in wall time but not in this process's CPU time.

### Network conditions (Docker)

```
cipherlab netem --backend openssl -v
cipherlab netem --backend dsl --conditions baseline,delay-100ms,loss-10% --trials 30
cipherlab netem --backend openssl --conditions "baseline,mine=delay 30ms loss 1%"
```

Needs Docker Desktop (with WSL2 on Windows) running. Builds the image in
`docker/simulation.Dockerfile` (base pinned by digest: Python 3.12, OpenSSL 3.5.10), starts a server
container and a client container on their own network, applies `tc netem` to the traffic each one
sends, and runs the client-server experiment once per condition. A condition therefore applies once
in each direction: `delay 20ms` means a round trip of 40 ms.

Built-in conditions: `baseline`, `delay-20ms`, `delay-100ms`, `jitter-50ms` (50 ms +/- 20 ms),
`loss-2%`, `loss-10%`, `rate-256kbit`; or `NAME=NETEM-ARGS` for your own. Results go to
`benchmark_results/netem-<backend>-<time>/`: a report per condition plus `combined.txt`, a table with
the median and p95 exchange time and the part of each exchange that was not computing (network,
resending, set-up). Each report records the image id, software versions and the netem settings
actually installed. All 7 conditions with 30 trials take about 2 minutes with
`openssl` or `dsl`.

### The demo

```
cipherlab demo --pause
```

One command from the specification to the report: (1) compile the ML-KEM-768 spec and list its
blocks, (2) show the backend and its operations, (3) the match report, (4) the client-server
experiment, (5) the network-conditions table. Everything is saved in
`benchmark_results/demo-<backend>-<time>/` with a `summary.md` that also records the git commit and
versions.

| Option | |
|---|---|
| (none) | quick: 2 NIST cases per group, 5 exchanges; a few seconds. Step 5 shows the latest saved `cipherlab netem` run made with the same engine |
| `--pause` | wait for Enter between steps |
| `--full` | all NIST cases and 30 exchanges |
| `--network` | run three conditions live in Docker (baseline, 100 ms delay, 10% loss) |
| `--backend openssl` | the same demo with OpenSSL, in a few seconds |

### Tests

`pytest` runs the fast tests (about 570, under a minute). Tests that need OpenSSL are skipped when it
is not found. `pytest -m slow` runs only the slow ones: the remaining NIST vectors on the
interpreter, and a Docker test that checks 20 ms of delay adds three round trips (skipped when
Docker is not running). The GUI tests are skipped when the `gui` packages are not installed. `pytest -m ""` runs everything.
