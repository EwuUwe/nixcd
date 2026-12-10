#!/usr/bin/env python3
"""Minimal stateful HTTP test application for nixcd E2E VM tests."""

from __future__ import annotations

import argparse
import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


class CounterStore:
    def __init__(self, state_file: Path) -> None:
        self.state_file = state_file
        self.lock = threading.Lock()

    def read(self) -> int:
        with self.lock:
            return self._read_unlocked()

    def _read_unlocked(self) -> int:
        if not self.state_file.exists():
            return 0
        raw = self.state_file.read_text(encoding="utf-8").strip()
        return int(raw) if raw else 0

    def increment(self) -> int:
        with self.lock:
            current = self._read_unlocked()
            new_val = current + 1
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                dir=str(self.state_file.parent),
                prefix=f".{self.state_file.name}.",
                suffix=".tmp",
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(f"{new_val}\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_name, self.state_file)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
            return new_val


def make_handler(version: str, store: CounterStore) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send_json(200, {"version": version, "counter": store.read()})
            else:
                self._send_json(404, {"error": f"not found: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/increment":
                new_val = store.increment()
                self._send_json(200, {"version": version, "counter": new_val})
            else:
                self._send_json(404, {"error": f"not found: {path}"})

        def log_message(self, format: str, *args: Any) -> None:
            return

    return Handler


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def main() -> None:
    parser = argparse.ArgumentParser(description="Stateful test app for nixcd VM tests")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--version", default="v1")
    parser.add_argument("--state-file", default="/var/lib/hello-app/counter")
    args = parser.parse_args()

    store = CounterStore(Path(args.state_file))
    server = ReusableThreadingHTTPServer(
        (args.host, args.port), make_handler(args.version, store)
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
