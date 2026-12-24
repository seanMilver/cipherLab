"""Key encapsulation as a client-server trial: ML-KEM, or any KEM with the same three operations.

    client                                   server
      | --- EK   trial number (4) + ek -------> |   encaps(ek) -> k, c
      | <-- CT   c ---------------------------- |
      |  decaps(dk, c) -> k                     |
      | --- FIN  confirmation tag (32) -------> |   compare with own tag
      | <-- OK   1 = same key, 0 = different -- |

The shared key k never travels. FIN carries a hash of k (key confirmation, the
same idea as TLS's Finished message), so both sides learn whether the exchange
worked without revealing k. If the server cannot complete, it answers ERR.

The fields are found in the spec by name, so other KEMs work unchanged:

* public key  -- the keygen output that encaps takes (ML-KEM: ek)
* secret key  -- the keygen output that decaps takes (dk)
* ciphertext  -- the encaps output that decaps takes (c)
* shared key  -- the output that encaps and decaps both produce (k)

Every other input of keygen and encaps is randomness (ML-KEM: d and z on the client,
m on the server).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cipherlab.backends.base import AlgorithmSpec
from cipherlab.simulation.scenario import ClientTrial, ServerTrial

__all__ = ["CT", "EK", "FIN", "KEM", "OK", "KemScenario", "confirmation_tag"]

EK, CT, FIN, OK = b"E", b"C", b"F", b"O"


def confirmation_tag(k: bytes) -> bytes:
    """A hash of the shared key, safe to send: it reveals nothing about k itself."""
    return hashlib.sha3_256(b"cipherlab key confirmation" + k).digest()


@dataclass(frozen=True)
class KemRoles:
    public: str
    secret: str
    ciphertext: str
    shared: str


class KemScenario:
    name = "kem"
    flow = "keygen -> ek -> encaps -> c -> decaps, then key confirmation"
    opening = EK
    operations = (("keygen", "client"), ("encaps", "server"), ("decaps", "client"))

    def check(self, spec: AlgorithmSpec) -> None:
        self.roles(spec)

    def roles(self, spec: AlgorithmSpec) -> KemRoles:
        """Which field is the public key, secret key, ciphertext and shared key."""
        if missing := [op for op, _ in self.operations if op not in spec.operations]:
            raise ValueError(f"{spec.name}: the kem scenario needs the operation(s) {', '.join(missing)}")
        keygen, encaps, decaps = (spec.operations[op] for op, _ in self.operations)

        def names(fields) -> set[str]:
            return {f.name for f in fields}

        def one(role: str, found: set[str]) -> str:
            if len(found) != 1:
                raise ValueError(f"{spec.name}: the kem scenario cannot tell which field is the {role}"
                                 f" (candidates: {', '.join(sorted(found)) or 'none'})")
            return next(iter(found))

        roles = KemRoles(
            public=one("public key", names(keygen.outputs) & names(encaps.inputs)),
            secret=one("secret key", names(keygen.outputs) & names(decaps.inputs)),
            ciphertext=one("ciphertext", names(encaps.outputs) & names(decaps.inputs)),
            shared=one("shared key", names(encaps.outputs) & names(decaps.outputs)),
        )
        if extra := names(decaps.inputs) - {roles.secret, roles.ciphertext}:
            raise ValueError(f"{spec.name}: decaps takes input(s) the kem scenario cannot supply: {', '.join(sorted(extra))}")
        return roles

    def client(self, trial: ClientTrial) -> str | None:
        r = self.roles(trial.spec)
        keygen = trial.spec.operation("keygen")
        keys = trial.run("keygen", {f.name: trial.random(f.name, f.length or 32) for f in keygen.inputs})
        ch = trial.connect()
        ch.send(EK, trial.number_prefix + keys[r.public])
        _, c = ch.receive(CT)
        out = trial.run("decaps", {r.secret: keys[r.secret], r.ciphertext: c})
        ch.send(FIN, confirmation_tag(out[r.shared]))
        _, same = ch.receive(OK)
        return None if same == b"\x01" else "key confirmation: different keys"

    def server(self, trial: ServerTrial, payload: bytes) -> str | None:
        r = self.roles(trial.spec)
        encaps = trial.spec.operation("encaps")
        out = trial.run("encaps", {f.name: payload if f.name == r.public else trial.random(f.name, f.length or 32)
                                   for f in encaps.inputs})
        ch = trial.channel
        ch.send(CT, out[r.ciphertext])
        _, tag = ch.receive(FIN)
        same = tag == confirmation_tag(out[r.shared])
        ch.send(OK, b"\x01" if same else b"\x00")
        return None if same else "key confirmation: different keys"


KEM = KemScenario()
