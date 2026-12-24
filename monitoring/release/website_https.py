"""Expose only an allowlisted projection of the external readiness sample."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import re
import ssl


class Probe(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.client_address[0] != "10.0.1.223" or self.path != "/metrics":
            self.send_error(403)
            return
        with open("/run/website/asg_website.prom", "rb") as handle:
            rows = handle.read(4096).splitlines()
        result = []
        for key in (b"success", b"http_status_code", b"duration_seconds", b"checked_timestamp_seconds"):
            matches = [line for line in rows if re.fullmatch(
                rb"asg_website_"+key+rb" [0-9]{1,12}(?:[.][0-9]{1,9})?", line)]
            if len(matches) != 1:
                self.send_error(503)
                return
            result.extend(matches)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.end_headers()
        self.wfile.write(b"\n".join(result)+b"\n")

    def log_message(self, *args):
        pass


class Server(HTTPServer):
    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(4)
        return tls.wrap_socket(sock, server_side=True), addr


if __name__ == "__main__":
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/opt/asg-probe/export.crt", Path(os.environ["CREDENTIALS_DIRECTORY"])/"key")
    Server(("10.0.2.182", 9443), Probe).serve_forever()
