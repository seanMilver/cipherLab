"""The local web server behind the CipherLab GUI.

The browser shows the four screens (built from ``web/`` with React). For every action it asks
this server over HTTP, and the server calls the same Python functions as the ``cipherlab``
command line. No logic is copied into the GUI, so the GUI and the CLI always give the same
results (NFR-02).

The server listens only on 127.0.0.1: nothing is reachable from other computers (NFR-06).
"""

from __future__ import annotations

import platform
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from cipherlab import __version__

STATIC = Path(__file__).parent / "static"   # where `npm run build` in web/ puts the screens

NOT_BUILT = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>CipherLab</title></head>
<body style="font-family:Segoe UI,Arial,sans-serif;padding:40px;color:#14213D">
<h2>The CipherLab screens are not built yet</h2>
<p>The server is running. To build the screens once, in the repository folder run:</p>
<pre>cd web
npm install
npm run build</pre>
<p>then reload this page. While developing the screens, use <code>npm run dev</code> in <code>web/</code> instead.</p>
</body></html>"""


def create_app() -> FastAPI:
    app = FastAPI(title="CipherLab", version=__version__)

    @app.get("/api/info")
    def info() -> dict:
        """What the top bar and status bar show: versions, commit and the backends to choose from."""
        from cipherlab.backends.registry import MLKEM_BACKENDS
        from cipherlab.demo import _git_commit

        return {
            "cipherlab": __version__,
            "git_commit": _git_commit(),
            "python": platform.python_version(),
            "project": "ML-KEM-768",
            "backends": list(MLKEM_BACKENDS),
        }

    if (STATIC / "index.html").is_file():
        app.mount("/assets", StaticFiles(directory=STATIC / "assets", check_dir=False), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def page(path: str):
            # React switches screens in the browser; every page address gets the same index.html.
            return FileResponse(STATIC / "index.html")
    else:
        @app.get("/{path:path}", include_in_schema=False)
        def not_built(path: str):
            return HTMLResponse(NOT_BUILT)

    return app


def main(host: str = "127.0.0.1", port: int = 8000, open_browser: bool = True) -> int:
    import threading
    import webbrowser

    import uvicorn

    url = f"http://{host}:{port}"
    print(f"CipherLab GUI on {url}  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(1.0, webbrowser.open, args=(url,)).start()
    uvicorn.run(create_app(), host=host, port=port, log_level="warning")
    return 0
