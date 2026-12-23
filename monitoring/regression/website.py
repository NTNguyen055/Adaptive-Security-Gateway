"""Time the external probe against a disposable HTTPS fixture, never the public URL."""
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import ssl
import statistics
import subprocess
import sys
import tempfile
from threading import Thread
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "health"))
import collect


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/health/":
            self.send_error(404)
            return
        data = b'{"status":"healthy","checks":{"db":"ok","cache":"ok"}}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Page) as server:
        cert, key = (Path(tmp) / name for name in ("cert.pem", "key.pem"))
        subprocess.run([args.openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-days", "1", "-out", cert, "-keyout", key],
                       stderr=subprocess.PIPE, check=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        samples = []
        try:
            with patch.object(collect, "DOMAIN", f"127.0.0.1:{server.server_port}"), patch.dict(
                    os.environ, SSL_CERT_FILE=str(cert)):
                for _ in range(20):
                    started = time.thread_time()
                    lines = collect.website()
                    if "asg_website_success 1" not in lines:
                        raise RuntimeError(lines)
                    samples.append(1000 * (time.thread_time() - started))
            print(json.dumps({"checks": len(samples), "mean_client_cpu_ms": statistics.mean(samples),
                              "series": len(lines)}))
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
