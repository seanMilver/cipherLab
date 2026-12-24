"""Screen 1 (Spec editor, FR-01..FR-03): spec files, checking, quick runs and saved versions.

* Spec files are the ``.cdsl`` files under ``examples/`` and ``specs/`` (your own); no other
  file can be read or written from the screen.
* :func:`check_source` runs Sean's compiler (parse + semantic check) and returns either the
  algorithm blocks or the error with its line and column.
* :func:`quick_run` executes one algorithm in a separate process with a time limit, so a spec
  that loops forever cannot freeze the GUI (NFR-04).
* :func:`save_version` writes the file and keeps a numbered copy with its SHA-256 in
  ``spec_versions/`` (FR-01). The fingerprint is the same one the DSL backend reports as
  ``build-...``, so screens 2-4 show which version was tested (NFR-02).
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

__all__ = ["SpecError", "check_source", "list_specs", "new_spec", "quick_run", "read_spec", "save_version",
           "error_position"]

ROOT = Path(__file__).resolve().parents[3]
FOLDERS = ("examples", "specs")
TEMPLATE = '''# {name}: a new cipherLab spec. Inputs and outputs are byte strings.
algorithm {name} {{
  kind = "hash"
  parameter_set = "SHA3-256"

  input message: Bytes
  output digest: [32][8]

  return sha3_256(message)
}}
'''


class SpecError(ValueError):
    pass


def _fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------- files --

def _spec_path(root: Path, relative: str) -> Path:
    path = (root / relative).resolve()
    if path.suffix != ".cdsl" or not any(path.is_relative_to((root / f).resolve()) for f in FOLDERS):
        raise SpecError(f"{relative!r} is not a .cdsl file in {' or '.join(f + '/' for f in FOLDERS)}")
    return path


def _versions_file(root: Path, relative: str) -> Path:
    return root / "spec_versions" / relative.replace("/", "__").removesuffix(".cdsl") / "versions.json"


def _versions(root: Path, relative: str) -> list[dict]:
    f = _versions_file(root, relative)
    return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else []


def list_specs(root: Path = ROOT) -> list[dict]:
    found = []
    for folder in FOLDERS:
        for path in sorted((root / folder).rglob("*.cdsl")):
            relative = path.relative_to(root).as_posix()
            versions = _versions(root, relative)
            found.append({"path": relative, "name": path.name, "version": len(versions) or None})
    return found


def read_spec(relative: str, root: Path = ROOT) -> dict:
    path = _spec_path(root, relative)
    if not path.is_file():
        raise SpecError(f"no spec {relative!r}")
    text = path.read_text(encoding="utf-8")
    versions = _versions(root, relative)
    return {"path": relative, "source": text, "sha256": _fingerprint(text), "versions": versions,
            "saved_version": next((v["version"] for v in reversed(versions) if v["sha256"] == _fingerprint(text)), None)}


def new_spec(name: str, root: Path = ROOT) -> dict:
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,40}", name):
        raise SpecError("a spec name starts with a letter and has only letters, digits and _")
    relative = f"specs/{name.lower()}.cdsl"
    path = _spec_path(root, relative)
    if path.exists():
        raise SpecError(f"{relative} already exists")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(TEMPLATE.format(name=name[0].upper() + name[1:]), encoding="utf-8")
    return read_spec(relative, root)


def save_version(relative: str, source: str, root: Path = ROOT) -> dict:
    """Write the file and keep a numbered copy. Refused when the spec does not compile."""
    path = _spec_path(root, relative)
    checked = check_source(source)
    if not checked["ok"]:
        raise SpecError("fix the error before saving: " + checked["error"]["message"])
    versions = _versions(root, relative)
    folder = _versions_file(root, relative).parent
    folder.mkdir(parents=True, exist_ok=True)

    def keep(text: str, note: str) -> None:
        number = len(versions) + 1
        (folder / f"v{number}.cdsl").write_text(text, encoding="utf-8")
        versions.append({"version": number, "sha256": _fingerprint(text), "note": note,
                         "saved": datetime.now(timezone.utc).isoformat(timespec="seconds")})

    if not versions and path.is_file():     # the first save also keeps the file as it was
        keep(path.read_text(encoding="utf-8"), "as found before the first save")
    if not versions or versions[-1]["sha256"] != _fingerprint(source):
        keep(source, "saved from the spec editor")
    path.write_text(source, encoding="utf-8")
    _versions_file(root, relative).write_text(json.dumps(versions, indent=2), encoding="utf-8")
    return read_spec(relative, root)


# ---------------------------------------------------------------- checking --

_POSITION = re.compile(r" at line (\d+), column (\d+)")


def error_position(message: str) -> tuple[str, int | None, int | None]:
    """Take "at line 25, column 16" out of an error message: the text and the position.

    Semantic errors end with it; syntax errors have it before "; expected ...".

    The compiler gives the position only inside its message. If it ever gets line and column
    fields, this is the one place to change.
    """
    match = _POSITION.search(message)
    if not match:
        return message, None, None
    return message[: match.start()] + message[match.end():], int(match.group(1)), int(match.group(2))


def _byte_size(t) -> int | None:
    from cipherlab.compiler.types import bit_size
    bits = bit_size(t)
    return bits // 8 if bits is not None and bits % 8 == 0 else None


def _fields(pairs) -> list[dict]:
    return [{"name": name, "type": str(t), "bytes": _byte_size(t)} for name, t in pairs]


def check_source(source: str) -> dict:
    """Parse and check a spec. Either the algorithm blocks, or the first error and where it is."""
    from cipherlab.compiler.checker import CompileError
    from cipherlab.compiler.compiler import compile_source
    from cipherlab.frontend.ast import ConstDecl
    from cipherlab.frontend.parser import ParseError

    start = time.perf_counter()
    try:
        module = compile_source(source)
    except (ParseError, CompileError) as exc:
        text, line, column = error_position(str(exc))
        stage = "syntax" if isinstance(exc, ParseError) else "meaning"
        return {"ok": False, "seconds": time.perf_counter() - start, "algorithms": [], "constants": [],
                "error": {"stage": stage, "kind": "Syntax error" if stage == "syntax" else "Type or name error",
                          "message": text, "line": line, "column": column}}
    except RecursionError:
        return {"ok": False, "seconds": time.perf_counter() - start, "algorithms": [], "constants": [],
                "error": {"stage": "syntax", "kind": "Too deeply nested", "message": "the program nests too deeply",
                          "line": None, "column": None}}
    algorithms = []
    for a in module.algorithms.values():
        meta = {m.key: m.value for m in a.ast.metadata}
        algorithms.append({
            "name": a.name, "kind": a.kind, "parameter_set": meta.get("parameter_set", ""),
            "line": a.ast.span.line if a.ast.span else None,
            "inputs": _fields(a.input_types.items()), "outputs": _fields(a.outputs),
        })
    constants = []
    for item in module.ast.items:
        if isinstance(item, ConstDecl):
            value = getattr(item.value, "value", None)
            constants.append({"name": item.name, "value": value if isinstance(value, int) else None})
    return {"ok": True, "seconds": time.perf_counter() - start, "algorithms": algorithms,
            "constants": constants, "error": None, "sha256": _fingerprint(source)}


# --------------------------------------------------------------- quick run --

def quick_run(source: str, algorithm: str, inputs_hex: dict[str, str], timeout: float = 30.0) -> dict:
    """Run one algorithm on the given inputs in a separate Python process."""
    try:
        for name, value in inputs_hex.items():
            bytes.fromhex(value)
    except ValueError as exc:
        raise SpecError(f"input {name!r} is not hexadecimal: {exc}") from exc
    job = json.dumps({"source": source, "algorithm": algorithm, "inputs": inputs_hex})
    start = time.perf_counter()
    try:
        proc = subprocess.run([sys.executable, "-m", "cipherlab.gui.quickrun"], input=job, capture_output=True,
                              text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"stopped after {timeout:g} s (does the spec loop forever?)",
                "seconds": time.perf_counter() - start}
    try:
        result = json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"ok": False, "error": (proc.stderr or "the run gave no answer").strip()[-400:],
                "seconds": time.perf_counter() - start}
    result["process_seconds"] = time.perf_counter() - start
    return result
