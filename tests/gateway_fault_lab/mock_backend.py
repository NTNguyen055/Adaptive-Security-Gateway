"""Disposable upstream. No Django, database, real credentials or login logic."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/profile/asg-behavior-unavailable/":
            self.respond(503)
            return
        self.respond()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b""
        # Synthetic outcomes for the behavioral lab only. Never reflect request headers.
        if self.path == "/doLogin/":
            if body == b"asg_behavior=failed":
                self.respond(302, "failed")
                return
            if body == b"asg_behavior=success":
                self.respond(302, "success")
                return
            if body == b"asg_behavior=csrf":
                internal = ("X-Login-Status", "X-Login-Accounting", "X-Login-Alert")
                self.respond(500 if any(name in self.headers for name in internal) else 403)
                return
        self.respond()

    def respond(self, status=200, login=None):
        print(f"FAULT_LAB_BACKEND {self.command} {self.path}", flush=True)
        body = b"FAULT LAB isolated upstream\n"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        if login is not None:
            self.send_header("X-Login-Status", login)
            self.send_header("X-Login-Accounting", "sync-v3")
            self.send_header("Location", "/login/")
        self.send_header("X-Fault-Lab-Upstream", "reached")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
