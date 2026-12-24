"""The algorithm registry: every command works for any registered algorithm.

Two toy algorithms that no pipeline code knows about are registered here and run through
conformance and the client-server experiment: a KEM with other field names (the existing
KEM scenario finds its fields by name), and a hash exchange with a scenario of its own.
"""

import io
import json
import socket
import threading
from dataclasses import replace

import pytest

from cipherlab.algorithms import AlgorithmEntry, algorithm_names, get_algorithm, make_backend, register, unregister
from cipherlab.algorithms.mlkem import ML_KEM_768
from cipherlab.backends import AlgorithmSpec, Field, OperationSpec
from cipherlab.cli.main import main
from cipherlab.conformance import VectorCase, VectorSuite
from cipherlab.simulation.client import send_quit
from cipherlab.simulation.experiment import add_server_log, run_experiment
from cipherlab.simulation.kem import KEM
from cipherlab.simulation.measure import Randomness
from cipherlab.simulation.server import serve

# A "KEM" with no security at all, only the shape: the key is r, the ciphertext r ^ pk.
TOY_KEM_SOURCE = """
algorithm KeyGen {
  kind = "kem"
  parameter_set = "Toy-KEM"
  input seed: [4][8]
  output pk: [4][8]
  output sk: [4][8]
  return seed, seed
}

algorithm Encaps {
  kind = "kem"
  parameter_set = "Toy-KEM"
  input pk: [4][8]
  input r: [4][8]
  output key: [4][8]
  output ct: [4][8]
  return r, r ^ pk
}

algorithm Decaps {
  kind = "kem"
  parameter_set = "Toy-KEM"
  input sk: [4][8]
  input ct: [4][8]
  output key: [4][8]
  return ct ^ sk
}
"""

TOY_KEM = AlgorithmSpec("Toy-KEM", "toy", "kem", "-", {
    "keygen": OperationSpec("keygen", (Field("seed", 4, secret=True),), (Field("pk", 4), Field("sk", 4, secret=True))),
    "encaps": OperationSpec("encaps", (Field("pk", 4), Field("r", 4, secret=True)),
                            (Field("key", 4, secret=True), Field("ct", 4))),
    "decaps": OperationSpec("decaps", (Field("sk", 4, secret=True), Field("ct", 4)), (Field("key", 4, secret=True),)),
})


def toy_vectors(path=None):
    return VectorSuite("Toy-KEM", "hand-made", "1", cases=(
        VectorCase("encaps", 1, "encaps", {"pk": bytes([1, 2, 3, 4]), "r": bytes([5] * 4)},
                   {"key": bytes([5] * 4), "ct": bytes([4, 7, 6, 1])}),
        VectorCase("decaps", 2, "decaps", {"sk": bytes([1, 2, 3, 4]), "ct": bytes([4, 7, 6, 1])},
                   {"key": bytes([5] * 4)}),
    ))


# A hash exchange: the server hashes the client's message, the client checks the digest.
TOY_HASH_SOURCE = """
algorithm Digest {
  kind = "hash"
  parameter_set = "Toy-Hash"
  input message: [16][8]
  output digest: [32][8]
  return sha3_256(message)
}

algorithm Check {
  kind = "hash"
  parameter_set = "Toy-Hash"
  input message: [16][8]
  input digest: [32][8]
  output valid: [8]
  let ok: [8] = 1
  if sha3_256(message) != digest { ok = 0 }
  return ok
}
"""

TOY_HASH = AlgorithmSpec("Toy-Hash", "toy", "hash", "-", {
    "digest": OperationSpec("digest", (Field("message", 16),), (Field("digest", 32),)),
    "check": OperationSpec("check", (Field("message", 16), Field("digest", 32)), (Field("valid", 1),)),
})


class HashScenario:
    name = "hash"
    flow = "message -> digest -> check"
    opening = b"M"
    operations = (("digest", "server"), ("check", "client"))

    def check(self, spec):
        if missing := [op for op, _ in self.operations if op not in spec.operations]:
            raise ValueError(f"needs {missing}")

    def client(self, trial):
        message = trial.random("message", 16)
        ch = trial.connect()
        ch.send(self.opening, trial.number_prefix + message)
        _, digest = ch.receive(b"D")
        out = trial.run("check", {"message": message, "digest": digest})
        return None if out["valid"] == b"\x01" else "digest did not check"

    def server(self, trial, payload):
        out = trial.run("digest", {"message": payload})
        trial.channel.send(b"D", out["digest"])
        return None


@pytest.fixture
def toys(tmp_path):
    (tmp_path / "toy_kem.cdsl").write_text(TOY_KEM_SOURCE, encoding="utf-8")
    (tmp_path / "toy_hash.cdsl").write_text(TOY_HASH_SOURCE, encoding="utf-8")
    kem = register(AlgorithmEntry(TOY_KEM, tmp_path / "toy_kem.cdsl",
                                  {"keygen": "KeyGen", "encaps": "Encaps", "decaps": "Decaps"},
                                  vectors=toy_vectors, scenario=KEM))
    hash_ = register(AlgorithmEntry(TOY_HASH, tmp_path / "toy_hash.cdsl", {"digest": "Digest", "check": "Check"},
                                    scenario=HashScenario()))
    yield kem, hash_
    unregister("Toy-KEM")
    unregister("Toy-Hash")


def serve_in_thread(entry):
    """A server for ``entry`` in a thread (a server process would not see test-only entries)."""
    listener = socket.create_server(("127.0.0.1", 0))
    log = io.StringIO()
    thread = threading.Thread(target=serve, args=(entry.backend("dsl"), listener, log), daemon=True,
                              kwargs={"scenario": entry.scenario, "randomness": Randomness(1), "timeout": 5})
    thread.start()
    return listener, thread, log


# -- the registry --------------------------------------------------------------------------
def test_ml_kem_768_is_built_in():
    entry = get_algorithm("ML-KEM-768")
    assert "ML-KEM-768" in algorithm_names()
    assert get_algorithm("ml-kem-768") is entry
    assert entry.backends == ("dsl", "interpreter", "openssl")
    assert entry.scenario is KEM and entry.vectors is not None
    assert entry.source.name == "ml_kem_768.cdsl"


def test_unknown_names_list_the_known_ones():
    with pytest.raises(ValueError, match="unknown algorithm 'ML-KEM-9'; choose one of: ML-KEM-768"):
        get_algorithm("ML-KEM-9")
    with pytest.raises(ValueError, match="unknown backend 'liboqs' for ML-KEM-768; choose one of: dsl, interpreter, openssl"):
        make_backend("ML-KEM-768", "liboqs")


def test_source_file_is_only_for_dsl_backends(tmp_path):
    with pytest.raises(ValueError, match="only used by the backends dsl, interpreter, not openssl"):
        make_backend("ML-KEM-768", "openssl", tmp_path / "x.cdsl")


def test_entry_is_checked_when_it_is_made(toys):
    with pytest.raises(ValueError, match="would hide the DSL backends"):
        replace(get_algorithm("ML-KEM-768"), references={"dsl": lambda: None})
    with pytest.raises(ValueError, match="Toy-Hash: the kem scenario needs the operation\\(s\\) keygen, encaps, decaps"):
        replace(toys[1], spec=TOY_HASH, scenario=KEM)
    with pytest.raises(ValueError, match="already registered"):
        register(toys[0])


def test_kem_scenario_finds_the_fields_by_name():
    roles = KEM.roles(ML_KEM_768)
    assert (roles.public, roles.secret, roles.ciphertext, roles.shared) == ("ek", "dk", "c", "k")
    roles = KEM.roles(TOY_KEM)
    assert (roles.public, roles.secret, roles.ciphertext, roles.shared) == ("pk", "sk", "ct", "key")
    # keygen gives two outputs that encaps takes: which one is the public key?
    ops = dict(TOY_KEM.operations)
    ops["encaps"] = OperationSpec("encaps", (Field("pk", 4), Field("sk", 4), Field("r", 4)), ops["encaps"].outputs)
    with pytest.raises(ValueError, match="cannot tell which field is the public key \\(candidates: pk, sk\\)"):
        KEM.roles(replace(TOY_KEM, operations=ops))


# -- the commands, on algorithms they have never heard of ----------------------------------
def test_cli_lists_the_registered_algorithms(toys, capsys):
    assert main(["algorithms"]) == 0
    out = capsys.readouterr().out
    assert "ML-KEM-768  (default)" in out and "backends   : dsl, interpreter, openssl" in out
    assert "Toy-KEM" in out and "Toy-Hash" in out and "vectors    : none (no conformance)" in out
    assert "scenario   : hash (message -> digest -> check)" in out


def test_conformance_runs_any_algorithm_with_vectors(toys, capsys):
    assert main(["conformance", "--algorithm", "Toy-KEM"]) == 0
    assert "Match report: Toy-KEM" in (out := capsys.readouterr().out) and "RESULT: no failures" in out
    assert main(["conformance", "--algorithm", "Toy-KEM", "--backend", "interpreter"]) == 0
    with pytest.raises(SystemExit):
        main(["conformance", "--algorithm", "Toy-Hash"])
    assert "Toy-Hash has no reference vectors registered" in capsys.readouterr().err


@pytest.mark.parametrize("name, sent, received, operations", [
    # EK 5+4+4, FIN 5+32 / CT 5+4, OK 5+1
    ("Toy-KEM", 50, 15, ("keygen", "encaps", "decaps")),
    # M 5+4+16 / D 5+32
    ("Toy-Hash", 25, 37, ("digest", "check")),
])
def test_experiment_runs_any_algorithm_with_a_scenario(toys, name, sent, received, operations):
    entry = get_algorithm(name)
    listener, thread, log = serve_in_thread(entry)
    with listener:
        report = run_experiment("dsl", algorithm=name, trials=3, warmup=1, seed=1, timeout=5,
                                connect=listener.getsockname()[:2], stop_server=True)
        thread.join(5)
    server_log = [json.loads(line) for line in log.getvalue().splitlines()]
    assert server_log[0]["scenario"] == entry.scenario.name
    add_server_log(report, server_log)       # a remote server's part arrives with its log, as in netem
    s = report.summary
    assert s["success_rate"] == 1.0 and s["trials"] == 3
    assert s["bytes"] == {"client -> server": sent, "server -> client": received}
    assert {f"{op} wall" for op in operations} | {"total wall", "other wall"} <= set(s["times_ms"])
    assert report.setup["scenario"] == entry.scenario.name
    assert all(t["server_status"] == "completed" for t in report.trials)


def test_report_text_follows_the_scenario(toys):
    entry = get_algorithm("Toy-Hash")
    listener, thread, _ = serve_in_thread(entry)
    with listener:
        report = run_experiment("dsl", algorithm="Toy-Hash", trials=1, warmup=0, seed=1, timeout=5,
                                connect=listener.getsockname()[:2])
        send_quit(listener.getsockname()[:2])
        thread.join(5)
    text = report.to_text()
    assert "Client-server experiment: Toy-Hash over TCP" in text
    assert "scenario       : hash (message -> digest -> check)" in text
    assert "digest is measured on the server; check and the whole exchange on the client." in text


def test_algorithm_without_a_scenario_cannot_simulate(toys, capsys):
    register(AlgorithmEntry(replace(TOY_HASH, name="Toy-NoScenario"), toys[1].source, toys[1].blocks))
    try:
        with pytest.raises(SystemExit):
            main(["simulate", "--algorithm", "Toy-NoScenario"])
        assert "Toy-NoScenario has no client-server scenario registered" in capsys.readouterr().err
    finally:
        unregister("Toy-NoScenario")
