# Adding an algorithm

Every command (`conformance`, `simulate`, `serve`, `netem`, `demo`) finds an algorithm by name in
the registry (`src/cipherlab/algorithms/`) and asks it for what it needs. To add an algorithm you
write one **entry**; no command, report or test helper has to change.

```
cipherlab algorithms                                   # what is registered
cipherlab conformance --algorithm ML-DSA-65            # once the entry has vectors
cipherlab simulate    --algorithm ML-DSA-65            # once it has a scenario
cipherlab netem       --algorithm ML-DSA-65 --backend openssl
cipherlab demo        --algorithm ML-DSA-65
```

## What an entry holds

| Field | What it is | Needed for |
|---|---|---|
| `spec` | the operations, each with named inputs and outputs, exact byte sizes and `secret` flags (`AlgorithmSpec`) | everything |
| `source` | the `.cdsl` program | the `dsl` and `interpreter` backends |
| `blocks` | which `algorithm` block runs which operation, e.g. `{"keygen": "KeyGen"}` | the same |
| `vectors` | a function that reads the reference test cases into a `VectorSuite` | `conformance`, the demo |
| `references` | other implementations by backend name, e.g. `{"openssl": make_openssl}` | `--backend openssl` |
| `scenario` | what one client-server trial is | `simulate`, `serve`, `netem`, the demo |

Only `spec`, `source` and `blocks` are required. Without `vectors` there is no conformance run, and
without a `scenario` no client-server experiment; `cipherlab algorithms` says what is missing. The
backends `dsl` and `interpreter` exist for every entry.

ML-KEM-768 is the complete example: `src/cipherlab/algorithms/mlkem.py`.

## Steps, with ML-DSA-65 as the example

### 1. The program: `examples/ml_dsa/ml_dsa_65.cdsl`

One `algorithm` block per operation, e.g. `KeyGen`, `Sign`, `Verify`. **Randomness is an input**,
never generated inside the program (for ML-DSA: the key-generation seed and the signing randomness
`rnd`), so NIST's vectors can be replayed and `--seed` can repeat a run. Try each block with
`cipherlab run examples/ml_dsa/ml_dsa_65.cdsl --algorithm KeyGen --input-hex seed=...`.

### 2. The spec and the entry: `src/cipherlab/algorithms/mldsa.py`

```python
from pathlib import Path

from cipherlab.algorithms.registry import AlgorithmEntry
from cipherlab.backends.base import AlgorithmSpec, Field, OperationSpec

ML_DSA_65 = AlgorithmSpec(
    name="ML-DSA-65", family="ML-DSA", kind="signature", standard="FIPS 204",
    operations={
        "keygen": OperationSpec("keygen", (Field("seed", 32, secret=True),),
                                (Field("pk", 1952), Field("sk", 4032, secret=True))),
        "sign": OperationSpec("sign", (Field("sk", 4032, secret=True), Field("message", None),
                                       Field("rnd", 32, secret=True)), (Field("signature", 3309),)),
        "verify": OperationSpec("verify", (Field("pk", 1952), Field("message", None), Field("signature", 3309)),
                                (Field("valid", 1),)),
    },
)

ENTRIES = (
    AlgorithmEntry(
        spec=ML_DSA_65,
        source=Path(__file__).resolve().parents[3] / "examples" / "ml_dsa" / "ml_dsa_65.cdsl",
        blocks={"keygen": "KeyGen", "sign": "Sign", "verify": "Verify"},
        vectors=_acvp,                       # step 3
        references={"openssl": _openssl},    # step 4
        scenario=SIGN,                       # step 5
    ),
)
```

Then add the module to `BUILT_IN` in `src/cipherlab/algorithms/registry.py`:

```python
BUILT_IN = ("cipherlab.algorithms.mlkem", "cipherlab.algorithms.mldsa")
```

When the entry is made, the DSL backend checks that every block's inputs and outputs have the
names and sizes of its operation, and the scenario checks that the spec has what it needs. Both
name the exact mismatch.

If the standard requires an input check before an operation (as FIPS 203 does for ML-KEM keys),
add a check operation that returns one byte (1 valid, 0 invalid) and name it in `input_checks`;
the DSL backend then runs it first and refuses invalid input (see `encaps` in `mlkem.py`).

### 3. Reference vectors

Put NIST's ACVP file in `tests/fixtures/` and write a loader that turns each test case into a
`VectorCase(group, tc_id, operation, inputs, expected, kind)`: `kind="behaviour"` for cases built
from deliberately bad input (they must still give the exact expected bytes). `load_mlkem_acvp` in
`src/cipherlab/conformance/vectors.py` is a 30-line example. `run_suite` and the match report then
work unchanged.

### 4. A reference implementation (optional)

A class with `spec`, `info` (a `BackendInfo`) and `run(operation, inputs) -> outputs`. It is
registered as a function that builds it, so a missing tool does not break the import:

```python
def _openssl():
    from cipherlab.backends.openssl_mldsa import OpenSSLMLDSA   # e.g. genpkey / pkeyutl -sign / -verify
    return OpenSSLMLDSA("ML-DSA-65")
```

It gives differential tests on any input and a speed baseline. `backends/openssl.py` is the ML-KEM one.

### 5. A scenario: what one client-server trial is

**Another KEM** (same `keygen`, `encaps`, `decaps` operations) uses the existing `KEM` scenario from
`cipherlab.simulation.kem` as it is. It finds the public key, secret key, ciphertext and shared key
by matching field names between the operations, so other names than ML-KEM's work too.

**Another kind of algorithm** needs a scenario of its own: an object with

| Attribute / method | |
|---|---|
| `name`, `flow` | a short name and a one-line description, shown in reports |
| `opening` | the message type (one byte) the client starts each trial with; `X` and `Q` are taken |
| `operations` | `(operation, "client" or "server")` pairs, in the order they run |
| `check(spec)` | raise `ValueError` if the spec cannot play this scenario |
| `client(trial)`, `server(trial, payload)` | one trial; return `None` if it worked, or a short reason |

The transport does the rest: one connection per trial, framing, the trial number, timeouts, ERR
and QUIT, byte counts, statistics, merging the server's measurements. Inside a scenario,
`trial.run(op, inputs)` runs and measures an operation, `trial.random(name, n)` gives a random
input (repeatable with `--seed`), `trial.connect()` (client) and `trial.channel` (server) send and
receive messages. A sketch for signatures, where the server proves it holds a key:

```python
class SignScenario:
    name = "sign"
    flow = "challenge -> keygen + sign -> pk, signature -> verify"
    opening = b"H"
    operations = (("keygen", "server"), ("sign", "server"), ("verify", "client"))

    def check(self, spec):
        if missing := [op for op, _ in self.operations if op not in spec.operations]:
            raise ValueError(f"{spec.name}: the sign scenario needs {', '.join(missing)}")

    def client(self, trial):
        challenge = trial.random("message", 32)
        ch = trial.connect()
        ch.send(self.opening, trial.number_prefix + challenge)
        _, pk = ch.receive(b"P")
        _, signature = ch.receive(b"S")
        out = trial.run("verify", {"pk": pk, "message": challenge, "signature": signature})
        return None if out["valid"] == b"\x01" else "signature did not verify"

    def server(self, trial, challenge):
        keys = trial.run("keygen", {"seed": trial.random("seed")})
        sig = trial.run("sign", {"sk": keys["sk"], "message": challenge, "rnd": trial.random("rnd")})
        trial.channel.send(b"P", keys["pk"])
        trial.channel.send(b"S", sig["signature"])
        return None

SIGN = SignScenario()
```

`tests/unit/test_algorithms.py` registers a toy KEM and a toy hash exchange with its own scenario
and runs them through `conformance` and the experiment: a working example of steps 1-5.

### 6. Tests

* `tests/reference/test_<algorithm>_vectors.py`: every vector on both engines, like
  `test_ml_kem_768_vectors.py` (mark the interpreter's beyond the first few `slow`).
* A conformance test with the expected counts, like `test_conformance_mlkem.py`.
* With a reference backend: an agreement test on inputs outside the vectors.
* With a new scenario: a test that runs it with the server in a thread, like `test_algorithms.py`.

`netem` needs nothing extra: it runs `serve` and `simulate --algorithm ...` inside the containers.
