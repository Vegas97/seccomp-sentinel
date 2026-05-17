#!/usr/bin/env python3
"""HTTP capture receiver for alert-mode scenario tests.

Listens on the given port. For every POST, appends the body bytes + a newline
to the output file (one POST body per line) and responds 200. For GET, responds
200 (used by readiness checks). Handles SIGTERM gracefully.

Usage: log-receiver.py <port> <output_file>

Design notes:
  - flush() + fsync() after every POST so the polling assertion can see writes
    immediately (avoids buffer-induced flake).
  - log_message() silenced; chatty access logs pollute scenario output.
  - Single-threaded HTTPServer is fine: sentinel batches alerts so requests
    arrive in series, not in parallel.
"""

import os
import signal
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class CaptureHandler(BaseHTTPRequestHandler):
    output_file = None

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        with open(self.output_file, "ab") as f:
            f.write(body)
            f.write(b"\n")
            f.flush()
            os.fsync(f.fileno())
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, fmt, *args):
        pass


def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <port> <output_file>", file=sys.stderr)
        sys.exit(2)

    port = int(sys.argv[1])
    output = sys.argv[2]

    # Truncate output file at start so each run starts clean.
    with open(output, "wb"):
        pass

    CaptureHandler.output_file = output
    server = HTTPServer(("127.0.0.1", port), CaptureHandler)

    # HTTPServer.shutdown() deadlocks when called from the same thread as
    # serve_forever(), so the signal handler exits the process directly
    # instead of trying to gracefully shut the server down. The OS reclaims
    # the listening socket on exit.
    def shutdown(signum, frame):
        sys.exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    server.serve_forever()


if __name__ == "__main__":
    main()
