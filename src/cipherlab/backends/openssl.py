"""Reference backend: ML-KEM through the OpenSSL 3.5+ command-line tool.

OpenSSL is driven through its CLI (one process per operation) rather than
bindings, so it needs nothing but an ``openssl`` binary. That makes it a
correctness reference, not a performance one: timings include process start-up.

Deterministic operations use OpenSSL's test hooks:
``genpkey -pkeyopt hexseed:<d||z>`` and ``pkeyutl -encap -pkeyopt hexikme:<m>``.
Raw keys are moved in and out by wrapping them in fixed DER prefixes
(SubjectPublicKeyInfo for ``ek``, PKCS#8 "expandedKey" form for ``dk``).

OpenSSL runs the FIPS 203 key checks itself whenever it loads a key, so
``check_ek`` and ``check_dk`` ask ``openssl pkey`` to load the key and report
whether it agreed, and ``encaps`` and ``decaps`` refuse an invalid key on their own.

Set ``CIPHERLAB_OPENSSL`` to choose a specific binary.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Mapping

from cipherlab.algorithms.mlkem import mlkem_spec

from .base import AlgorithmSpec, BackendError, BackendInfo, InvalidInputError

__all__ = ["OpenSSLMLKEM", "find_openssl"]

# id-alg-ml-kem-{512,768,1024}: 2.16.840.1.101.3.4.4.{1,2,3}
_OID = {"ML-KEM-512": "01", "ML-KEM-768": "02", "ML-KEM-1024": "03"}
_ALG_ID = "300b06096086480165030404{:s}"

_COMMON_LOCATIONS = (
    r"C:\Program Files\Git\ucrt64\bin\openssl.exe",
    r"C:\Program Files\Git\mingw64\bin\openssl.exe",
    r"C:\Program Files\Git\usr\bin\openssl.exe",
    r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
)


def find_openssl() -> str | None:
    """Locate an OpenSSL binary that supports ML-KEM (3.5 or later)."""
    candidates = [os.environ.get("CIPHERLAB_OPENSSL"), shutil.which("openssl"), *_COMMON_LOCATIONS]
    for path in candidates:
        if path and Path(path).is_file() and _version(path) >= (3, 5):
            return path
    return None


def _version(path: str) -> tuple[int, ...]:
    try:
        out = subprocess.run([path, "version"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ()
    match = re.search(r"OpenSSL (\d+)\.(\d+)\.(\d+)", out)
    return tuple(int(x) for x in match.groups()) if match else ()


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


class OpenSSLMLKEM:
    """ML-KEM-512/768/1024 implemented by OpenSSL."""

    def __init__(self, parameter_set: str = "ML-KEM-768", openssl: str | None = None):
        if parameter_set not in _OID:
            raise ValueError(f"unsupported parameter set {parameter_set!r}")
        self._exe = openssl or find_openssl()
        if not self._exe:
            raise BackendError("OpenSSL 3.5 or later not found; set CIPHERLAB_OPENSSL")
        self.parameter_set = parameter_set
        self.spec: AlgorithmSpec = mlkem_spec(parameter_set)
        self._alg_id = bytes.fromhex(_ALG_ID.format(_OID[parameter_set]))
        version = ".".join(map(str, _version(self._exe)))
        self.info = BackendInfo(
            name="openssl",
            version=version,
            engine="openssl-cli",
            details={"binary": self._exe, "note": "timings include process start-up"},
        )

    # -- AlgorithmBackend ---------------------------------------------------
    def run(self, operation: str, inputs: Mapping[str, bytes]) -> dict[str, bytes]:
        op = self.spec.operation(operation)
        op.check_inputs(inputs)
        with tempfile.TemporaryDirectory(prefix="cipherlab-ossl-") as tmp:
            outputs = getattr(self, f"_{operation}")(Path(tmp), inputs)
        op.check_outputs(outputs)
        return outputs

    # -- operations --------------------------------------------------------
    def _keygen(self, tmp: Path, x: Mapping[str, bytes]) -> dict[str, bytes]:
        dk_file, ek_file = tmp / "dk.der", tmp / "ek.der"
        seed = (x["d"] + x["z"]).hex()
        self._cli("genpkey", "-algorithm", self.parameter_set, "-pkeyopt", f"hexseed:{seed}",
                  "-outform", "DER", "-out", dk_file)
        self._cli("pkey", "-inform", "DER", "-in", dk_file, "-pubout", "-outform", "DER", "-out", ek_file)
        ek = ek_file.read_bytes()[-self.spec.operation("keygen").output("ek").length:]
        return {"ek": ek, "dk": self._expanded_dk(dk_file.read_bytes())}

    def _encaps(self, tmp: Path, x: Mapping[str, bytes]) -> dict[str, bytes]:
        ek_file, c_file, k_file = tmp / "ek.der", tmp / "c.bin", tmp / "k.bin"
        ek_file.write_bytes(self._spki(x["ek"]))
        self._cli("pkeyutl", "-encap", "-pubin", "-inkey", ek_file, "-keyform", "DER",
                  "-pkeyopt", f"hexikme:{x['m'].hex()}", "-out", c_file, "-secret", k_file,
                  bad_input=True)
        return {"k": k_file.read_bytes(), "c": c_file.read_bytes()}

    def _decaps(self, tmp: Path, x: Mapping[str, bytes]) -> dict[str, bytes]:
        dk_file, c_file, k_file = tmp / "dk.der", tmp / "c.bin", tmp / "k.bin"
        dk_file.write_bytes(self._pkcs8(x["dk"]))
        c_file.write_bytes(x["c"])
        self._cli("pkeyutl", "-decap", "-inkey", dk_file, "-keyform", "DER",
                  "-in", c_file, "-secret", k_file, bad_input=True)
        return {"k": k_file.read_bytes()}

    def _check_ek(self, tmp: Path, x: Mapping[str, bytes]) -> dict[str, bytes]:
        ek_file = tmp / "ek.der"
        ek_file.write_bytes(self._spki(x["ek"]))
        return {"valid": self._loads("-pubin", "-in", ek_file)}

    def _check_dk(self, tmp: Path, x: Mapping[str, bytes]) -> dict[str, bytes]:
        dk_file = tmp / "dk.der"
        dk_file.write_bytes(self._pkcs8(x["dk"]))
        return {"valid": self._loads("-in", dk_file)}

    # -- helpers -----------------------------------------------------------
    def _loads(self, *args: object) -> bytes:
        """One byte: 1 if OpenSSL loads the key, 0 if it refuses it."""
        try:
            self._cli("pkey", "-inform", "DER", *args, "-noout", bad_input=True)
        except InvalidInputError:
            return b"\x00"
        return b"\x01"

    def _spki(self, ek: bytes) -> bytes:
        return _tlv(0x30, self._alg_id + _tlv(0x03, b"\x00" + ek))

    def _pkcs8(self, dk: bytes) -> bytes:
        return _tlv(0x30, b"\x02\x01\x00" + self._alg_id + _tlv(0x04, _tlv(0x04, dk)))

    def _expanded_dk(self, pkcs8: bytes) -> bytes:
        n = self.spec.operation("keygen").output("dk").length
        marker = b"\x04" + _der_len(n)
        at = pkcs8.rfind(marker)
        if at < 0 or len(pkcs8) < at + len(marker) + n:
            raise BackendError("OpenSSL private key has no expanded dk; check ml-kem.output_formats")
        return pkcs8[at + len(marker): at + len(marker) + n]

    def _cli(self, *args: object, bad_input: bool = False) -> None:
        cmd = [self._exe, *map(str, args)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError) as exc:
            # Not str(exc): a timeout message repeats the command line, which holds secret seeds.
            raise BackendError(f"could not run OpenSSL {args[0]}: {type(exc).__name__}") from None
        if proc.returncode != 0:
            # Only the last line: OpenSSL errors never contain key material, but keep reports short.
            reason = (proc.stderr.strip().splitlines() or ["unknown error"])[-1]
            error = InvalidInputError if bad_input else BackendError
            raise error(f"OpenSSL {args[0]} rejected the operation: {reason}")
