"""AegisMesh application launcher."""

from __future__ import annotations

import argparse
import threading
import webbrowser

from backend.config import DEFAULT_DB_PATH, DEFAULT_HOST, DEFAULT_PORT
from backend.server import create_server


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="AegisMesh — Zero-Trust AI Agent Firewall & Cryptographic Audit Ledger"
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Bind port (default: 8080)")
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the web console in the default browser",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    port = args.port
    server = None
    for offset in range(10):
        try:
            server, _ = create_server(db_path=DEFAULT_DB_PATH, host=args.host, port=port + offset)
            port = port + offset
            break
        except OSError:
            continue

    if server is None:
        raise RuntimeError(f"Could not bind to any port in range {args.port}-{args.port + 9}")

    url = f"http://{args.host}:{port}"
    print(f"AegisMesh Zero-Trust Console running at {url}")
    print(f"SQLite Database: {DEFAULT_DB_PATH}")
    print("Press Ctrl+C to stop.")

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down AegisMesh...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
