"""Run one algorithm of a spec and print the outputs as JSON (used by the spec editor's quick run).

Started as a separate process by :func:`cipherlab.gui.specs.quick_run`, which can stop it if it
takes too long. Reads {"source", "algorithm", "inputs": {name: hex}} from standard input.
"""

import json
import sys
import time


def main() -> None:
    job = json.loads(sys.stdin.read())
    try:
        from cipherlab.compiler.compiler import compile_source
        from cipherlab.runtime.runtime import execute

        module = compile_source(job["source"])
        inputs = {name: bytes.fromhex(value) for name, value in job["inputs"].items()}
        start = time.perf_counter()
        outputs = execute(module, inputs, algorithm=job["algorithm"])
        seconds = time.perf_counter() - start
        print(json.dumps({"ok": True, "seconds": seconds, "outputs": {k: v.hex() for k, v in outputs.items()}}))
    except Exception as exc:   # the editor shows the reason
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}))


if __name__ == "__main__":
    main()
