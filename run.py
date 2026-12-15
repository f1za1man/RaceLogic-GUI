"""RaceLogic GUI launcher.

Starts the FastAPI app with uvicorn and opens the dashboard. Run from the
project root:

    python run.py                 # http://127.0.0.1:8000
    python run.py --port 9000 --host 0.0.0.0

The server must be started from this directory so the ``backend`` package is
importable.
"""
from __future__ import annotations

import argparse
import sys
import webbrowser
from pathlib import Path
from threading import Timer

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))


def main() -> None:
    parser = argparse.ArgumentParser(description="RaceLogic GUI server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser tab")
    parser.add_argument("--reload", action="store_true", help="auto-reload on code changes (dev)")
    args = parser.parse_args()

    try:
        import uvicorn  # noqa: F401
    except ImportError:
        print("Dependencies are not installed. Run:  pip install -r requirements.txt")
        sys.exit(1)

    url = f"http://{'127.0.0.1' if args.host == '0.0.0.0' else args.host}:{args.port}/"
    if not args.no_browser:
        Timer(1.2, lambda: webbrowser.open(url)).start()

    print("=" * 60)
    print("  RaceLogic GUI — business-logic race condition scanner")
    print(f"  Dashboard: {url}")
    print(f"  API docs:  {url}api/docs")
    print("  Press CTRL+C to stop.")
    print("=" * 60)

    import uvicorn

    uvicorn.run("backend.app:app", host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
