"""HTTP backend for the Compose example and lifecycle tests."""
import json
import os
import signal
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

service = os.environ["SERVICE"]
data = Path("/data")
ready_event = data / (service + ".ready-ns")
ready_event.unlink(missing_ok=True)
count_file = data / (service + ".count")
lock = threading.Lock()
small = (service + "\n").encode().ljust(128, b".")
chunk = b"w" * 32768


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *_args):
        pass

    def reply(self, status, body, mime="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Service", service)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path)
        if path.path == "/ready":
            if (data / (service + ".hold")).exists():
                return self.reply(503, b"waiting")
            with lock:
                if not ready_event.exists():
                    ready_event.write_text(str(time.time_ns()))
            return self.reply(200, b"ok")
        if path.path == "/small":
            return self.reply(200, small, "application/octet-stream")
        if path.path == "/stream":
            query = parse_qs(path.query)
            chunks = min(16384, max(1, int(query.get("chunks", ["512"])[0])))
            delay = min(1, max(0, float(query.get("delay", ["0.01"])[0])))
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(chunks * len(chunk)))
            self.end_headers()
            for _ in range(chunks):
                self.wfile.write(chunk)
                time.sleep(delay)
            return
        if path.path == "/auth" and self.headers.get("Authorization") != "Bearer fixture-token":
            return self.reply(401, b"invalid token")
        count = int(count_file.read_text()) if count_file.exists() else 0
        self.reply(200, json.dumps(dict(path=self.path, service=service, hostname=socket.gethostname(),
                                        auth=self.headers.get("Authorization"), count=count,
                                        received_ns=time.time_ns())).encode())

    def do_POST(self):
        if urlsplit(self.path).path != "/count":
            return self.reply(404, b"unknown")
        content = self.rfile.read(int(self.headers["Content-Length"]))
        with lock:
            count = int(count_file.read_text()) if count_file.exists() else 0
            count_file.write_text(str(count + 1))
        self.reply(201, json.dumps(dict(count=count + 1, body=content.decode())).encode())


class Server(ThreadingHTTPServer):
    request_queue_size = 128

    def handle_error(self, request, client_address):
        import sys
        if not isinstance(sys.exc_info()[1], (ConnectionResetError, BrokenPipeError)):
            super().handle_error(request, client_address)


def stop(*_args):
    if (data / (service + ".slow-stop")).exists():
        time.sleep(0.65)
    raise SystemExit(0)


signal.signal(signal.SIGTERM, stop)
with Server(("0.0.0.0", 8080), Handler) as http:
    if os.environ.get("FIXTURE_TLS") == "1":
        import ssl

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(["http/1.1"])
        context.load_cert_chain("/tls/cert.pem", "/tls/key.pem")
        with Server(("0.0.0.0", 8443), Handler) as https:
            https.socket = context.wrap_socket(https.socket, server_side=True)
            threading.Thread(target=https.serve_forever, daemon=True).start()
            http.serve_forever()
    else:
        http.serve_forever()
