"""Exercise dual listeners, host routing, middleware and WebSocket proxying locally."""

import argparse
import base64
import contextlib
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading

from lab import BIN, dump, poll, run

HOST = "127.0.0.1"
SITE = "gateway.test"
AUTHORIZATION = "Basic " + base64.b64encode(b"alice:password").decode()
WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
FIRST_EVENT = b"data: first\n\n"
SECOND_EVENT = b"data: second\n\n"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def write_json(self, obj, headers=()):
        data = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)


class DockerServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


class Docker(Handler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/v1.44/containers/json":
            self.write_json([{
                "Id": "1" * 64,
                "Labels": {
                    "com.docker.compose.project": "gateway-fixture",
                    "com.docker.compose.service": "echo",
                },
                "State": "running",
                "NetworkSettings": {"Networks": {"fixture-net": {"IPAddress": HOST}}},
            }])
        elif path == "/v1.44/events":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.flush()
            self.server.done.wait()
            self.close_connection = True
        else:
            self.send_error(404)


class Backend(Handler):
    def do_GET(self):
        self.server.received.append(self.path)
        if self.path == "/socket" and self.headers.get("Upgrade", "").lower() == "websocket":
            return self.echo_websocket()
        if self.path == "/media/track":
            return self.send_range()
        if self.path == "/media/events":
            return self.send_events()
        self.write_json({"path": self.path, "headers": dict(self.headers.items())})

    def send_range(self):
        if self.headers.get("Range") != "bytes=3-7":
            return self.send_error(416)
        body = b"0123456789abcdef"
        selected = body[3:8]
        self.send_response(206)
        self.send_header("Content-Type", "video/mp4")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Range", f"bytes 3-7/{len(body)}")
        self.send_header("Content-Length", str(len(selected)))
        self.end_headers()
        self.wfile.write(selected)

    def send_events(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        self.write_chunk(FIRST_EVENT)
        if self.server.release_events.wait(6):
            self.write_chunk(SECOND_EVENT)
        self.write_chunk(b"")

    def write_chunk(self, data):
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def do_POST(self):
        self.server.received.append(self.path)
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.write_json({"path": self.path, "headers": dict(self.headers.items()), "data": data.decode()},
                        [("Set-Cookie", "session=backend"), ("Set-Cookie", "theme=dark")])

    def echo_websocket(self):
        key = self.headers["Sec-WebSocket-Key"]
        response = hashlib.sha1((key + WEBSOCKET_GUID).encode()).digest()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(response).decode())
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        self.connection.settimeout(4)
        assert read_exact(self.rfile, 1) == b"\x81"
        header = read_exact(self.rfile, 1)[0]
        assert header & 0x80
        mask = read_exact(self.rfile, 4)
        message = bytes(b ^ mask[i % 4] for i, b in enumerate(read_exact(self.rfile, header & 0x7f)))
        self.wfile.write(bytes([0x81, len(message)]) + message)
        self.wfile.flush()


class Auth(Handler):
    def do_GET(self):
        headers = {name.lower(): value for name, value in self.headers.items()}
        self.server.received.append((self.command, self.path, headers))
        if self.path != "/check?fixed=1":
            self.send_error(404)
            return
        target = headers["x-forwarded-uri"].split("?", 1)[0]
        if target == "/allow":
            self.reply(200, headers=[
                ("X-Auth-User", "alice"), ("X-Other", "ignored"),
                ("Set-Cookie", "session=auth; Path=/; HttpOnly"),
                ("Set-Cookie", "other_auth=ignored"),
            ])
        elif target == "/anonymous":
            self.reply(204)
        elif target == "/redirect":
            self.reply(302, headers=[("Location", "/unexpected"), ("Set-Cookie", "csrf=state; Path=/")])
        elif target == "/denied":
            self.reply(401, b"sign in", [("WWW-Authenticate", "Basic realm=\"fixture\"")])
        elif target == "/large":
            self.reply(200, b"x" * 33)
        elif target == "/chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"11\r\n" + b"x" * 17 + b"\r\n11\r\n" + b"x" * 17 + b"\r\n0\r\n\r\n")
        elif target == "/timeout":
            self.server.done.wait(6)
            self.close_connection = True
        else:
            self.send_error(404)

    def reply(self, status, body=b"", headers=()):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


def read_exact(stream, count):
    data = stream.read(count)
    if len(data) != count:
        raise EOFError(f"expected {count} bytes, received {len(data)}")
    return data


@contextlib.contextmanager
def background(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            if hasattr(server, "done"):
                server.done.set()
            server.shutdown()
            thread.join()


def listener_ports():
    with socket.socket() as plain, socket.socket() as secure:
        plain.bind((HOST, 0))
        secure.bind((HOST, 0))
        return plain.getsockname()[1], secure.getsockname()[1]


def make_config(folder, plain_port, secure_port, backend_port, auth_port):
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-days", "1", "-subj", f"/CN={SITE}", "-addext",
        f"subjectAltName=IP:{HOST},DNS:{SITE}", "-out", folder / "cert.pem",
        "-keyout", folder / "key.pem")
    route = dict(group="always-on", service="echo", hosts=[SITE])
    config = folder / "gateway.json"
    dump(config, {
        "listen": f"{HOST}:{secure_port}",
        "http_listen": f"{HOST}:{plain_port}",
        "tls": {"cert": "cert.pem", "key": "key.pem"},
        "docker_socket": "docker.sock",
        "admin_socket": "admin.sock",
        "state_dir": "state",
        "project": "gateway-fixture",
        "network": "fixture-net",
        "groups": [{
            "name": "always-on",
            "tracking": False,
            "compose_only": True,
            "idle_ms": 1000,
            "wait_ms": 1800,
            "max_waiters": 2,
            "members": [{"service": "echo", "port": backend_port, "ready_path": "/ready"}],
        }],
        "routes": [
            dict(route, entrypoint="web", prefix="/app", middlewares=[{
                "type": "redirect_scheme", "scheme": "https", "port": str(secure_port),
            }]),
            dict(route, entrypoint="websecure", prefix="/app", forwarded_headers=True,
                 pass_host_header=True, middlewares=[
                    {"type": "headers", "custom_request_headers": {"x-fixture": "gateway"},
                     "custom_response_headers": {"x-gateway": "secure"}},
                    {"type": "basic_auth", "users": ["alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="],
                     "remove_header": True, "header_field": "x-remote-user"},
                    {"type": "strip_prefix", "prefixes": ["/app"]},
                ]),
            dict(route, entrypoint="web", prefix="/public", path_match="exact"),
            dict(route, entrypoint="websecure", prefix="/guarded", middlewares=[
                {"type": "strip_prefix", "prefixes": ["/guarded"]},
                {"type": "forward_auth", "address": f"http://{HOST}:{auth_port}/check?fixed=1",
                 "auth_request_headers": ["Cookie", "X-Inspected", "X-Auth-User"],
                 "auth_response_headers": ["X-Auth-User"],
                 "add_auth_cookies_to_response": ["session"], "max_response_body_size": 32},
                {"type": "add_prefix", "prefix": "/v1"},
            ]),
            dict(route, entrypoint="websecure", prefix="/replace", middlewares=[
                {"type": "replace_path", "path": "/replaced"},
            ]),
            dict(route, entrypoint="websecure", prefix="/media"),
        ],
    })
    return config


@contextlib.contextmanager
def proxy(binary, config):
    with (config.parent / "gateway.log").open("w") as log:
        child = subprocess.Popen([binary, "serve", config], stdout=log, stderr=subprocess.STDOUT)
        try:
            def ready():
                if child.poll() is not None:
                    raise RuntimeError(Path(log.name).read_text())
                status = subprocess.run([binary, "status", config], capture_output=True, timeout=2)
                return status.returncode == 0

            poll(ready)
            yield
        except Exception as error:
            error.add_note(Path(log.name).read_text())
            raise
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def request(port, path, *, method="GET", host=SITE, headers=None, tls=None, body=None):
    if tls is None:
        conn = http.client.HTTPConnection(HOST, port, timeout=4)
    else:
        conn = http.client.HTTPSConnection(HOST, port, context=tls, timeout=4)
    with contextlib.closing(conn):
        conn.request(method, path, body=body, headers={"Host": host, **(headers or {})})
        response = conn.getresponse()
        return response.status, response.headers, response.read()


def websocket(port, tls):
    key = base64.b64encode(bytes(range(16))).decode()
    with socket.create_connection((HOST, port), timeout=4) as raw:
        with tls.wrap_socket(raw, server_hostname=SITE) as conn:
            conn.sendall(
                f"GET /app/socket HTTP/1.1\r\nHost: {SITE}:{port}\r\n"
                f"Authorization: {AUTHORIZATION}\r\nConnection: Upgrade\r\n"
                "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Key: {key}\r\n\r\n".encode()
            )
            with conn.makefile("rb") as stream:
                status = stream.readline()
                assert status.startswith(b"HTTP/1.1 101 "), status
                headers = http.client.parse_headers(stream)
                expected = hashlib.sha1((key + WEBSOCKET_GUID).encode()).digest()
                assert headers["Sec-WebSocket-Accept"] == base64.b64encode(expected).decode(), headers
                assert headers["x-gateway"] == "secure", headers
                message, mask = b"echo fixture", b"test"
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(message))
                conn.sendall(bytes([0x81, 0x80 | len(payload)]) + mask + payload)
                assert read_exact(stream, 2 + len(message)) == bytes([0x81, len(message)]) + message


def http2(port, cert):
    curl = shutil.which("curl")
    if curl is None or "HTTP2" not in run(curl, "--version").split():
        print("Skipping HTTP/2 check because curl lacks HTTP/2 support")
        return False
    reply = run(curl, "--http2", "--silent", "--show-error", "--noproxy", "*",
                "--max-time", "4", "--cacert", cert, "--resolve", f"{SITE}:{port}:{HOST}",
                "--header", f"Authorization: {AUTHORIZATION}", "--write-out",
                "\n%{http_version} %{response_code}", f"https://{SITE}:{port}/app/h2")
    body, result = reply.rsplit("\n", 1)
    assert result == "2 200", reply
    assert json.loads(body)["path"] == "/h2", body
    return True


def check_forward_auth(secure, tls, auth, backend):
    backend.received.clear()
    status, headers, body = request(secure, "/guarded/allow?q=x%2Fy", method="POST",
        tls=tls, host=f"{SITE}:{secure}", body=b"original", headers={
            "Cookie": "session=client", "X-Inspected": "yes", "X-Unlisted": "backend only",
            "X-Auth-User": "forged", "X_Auth_User": "forged", "X.Auth.User": "forged",
            "X-Forwarded-For": "192.0.2.4", "X_Forwarded_Proto": "http",
            "X-Forwarded-Uri": "/forged", "X-Forwarded-Prefix": "/forged",
        })
    assert status == 200, (status, body)
    assert headers.get_all("Set-Cookie") == ["theme=dark", "session=auth; Path=/; HttpOnly"], headers
    response = json.loads(body)
    assert response["path"] == "/v1/allow?q=x%2Fy" and response["data"] == "original", response
    forwarded = {name.lower(): value for name, value in response["headers"].items()}
    assert forwarded["x-auth-user"] == "alice" and forwarded["x-unlisted"] == "backend only", forwarded
    assert not {"x_auth_user", "x.auth.user", "x-other"} & forwarded.keys(), forwarded
    method, target, probe = auth.received[0]
    assert (method, target) == ("GET", "/check?fixed=1")
    for name, expected in {
        "cookie": "session=client", "x-inspected": "yes", "host": f"{HOST}:{auth.server_port}",
        "x-forwarded-for": HOST, "x-forwarded-host": f"{SITE}:{secure}",
        "x-forwarded-proto": "https", "x-forwarded-port": str(secure), "x-forwarded-method": "POST",
        "x-forwarded-prefix": "/guarded", "x-forwarded-uri": "/allow?q=x%2Fy",
    }.items():
        assert probe.get(name) == expected, (name, probe)
    assert not {"x-auth-user", "x_unlisted", "x-unlisted", "content-length", "x_forwarded_proto"} & probe.keys(), probe
    status, _, body = request(secure, "/guarded/anonymous", tls=tls, headers={"X-Auth-User": "forged"})
    assert status == 200 and "x-auth-user" not in {name.lower() for name in json.loads(body)["headers"]}, body
    status, headers, _ = request(secure, "/guarded/redirect", tls=tls)
    assert status == 302 and headers["Location"] == f"http://{HOST}:{auth.server_port}/unexpected", headers
    assert headers.get_all("Set-Cookie") == ["csrf=state; Path=/"], headers
    status, headers, body = request(secure, "/guarded/denied", tls=tls)
    assert (status, headers["WWW-Authenticate"], body) == (401, 'Basic realm="fixture"', b"sign in")
    assert request(secure, "/guarded/large", tls=tls)[0] == 502
    assert request(secure, "/guarded/chunked", tls=tls)[0] == 502
    assert request(secure, "/guarded/timeout", tls=tls)[0] == 504
    assert len(auth.received) == 7 and all(target == "/check?fixed=1" for _, target, _ in auth.received)
    assert backend.received == ["/v1/allow?q=x%2Fy", "/v1/anonymous"], backend.received


def check_streams(secure, tls, backend):
    status, headers, body = request(secure, "/media/track", tls=tls, headers={"Range": "bytes=3-7"})
    assert (status, headers["Accept-Ranges"], headers["Content-Range"], body) == (
        206, "bytes", "bytes 3-7/16", b"34567"), (status, headers, body)
    with contextlib.closing(http.client.HTTPSConnection(HOST, secure, context=tls, timeout=4)) as conn:
        conn.request("GET", "/media/events", headers={"Host": SITE})
        response = conn.getresponse()
        assert response.status == 200 and response.headers["Content-Type"] == "text/event-stream"
        try:
            # The backend keeps the stream open until the client reads its first event.
            assert response.read(len(FIRST_EVENT)) == FIRST_EVENT
        finally:
            backend.release_events.set()
        assert response.read() == SECOND_EVENT


def acceptance(binary):
    with tempfile.TemporaryDirectory(prefix="routebell-gateway-") as directory:
        folder = Path(directory)
        with (background(ThreadingHTTPServer((HOST, 0), Backend)) as backend,
              background(ThreadingHTTPServer((HOST, 0), Auth)) as auth):
            backend.received = []
            backend.release_events = threading.Event()
            auth.received = []
            auth.done = threading.Event()
            docker = DockerServer(str(folder / "docker.sock"), Docker)
            docker.done = threading.Event()
            with background(docker):
                plain, secure = listener_ports()
                config = make_config(folder, plain, secure, backend.server_port, auth.server_port)
                tls = ssl.create_default_context(cafile=folder / "cert.pem")
                with proxy(binary, config):
                    status, headers, _ = request(plain, "/app/a?q=1", method="POST")
                    assert (status, headers["Location"]) == (307, f"https://{SITE}:{secure}/app/a?q=1")
                    assert request(plain, "/app/a", host="other.test")[0] == 404
                    assert request(plain, "/application")[0] == 404
                    assert request(plain, "/public/sub")[0] == 404
                    assert request(secure, "/public", tls=tls)[0] == 404
                    status, headers, _ = request(secure, "/app/a", tls=tls)
                    assert status == 401 and headers["WWW-Authenticate"] and headers["x-gateway"] == "secure"
                    assert backend.received == [], backend.received
                    assert request(plain, "/public")[0] == 200
                    status, headers, body = request(secure, "/app/spaced%20path?q=x%2Fy", tls=tls,
                        host=f"{SITE.upper()}:{secure}", headers={
                            "Authorization": AUTHORIZATION,
                            "X-Forwarded-Prefix": "/forged",
                            "X-Forwarded-For": "192.0.2.4",
                            "X-Forwarded-Proto": "http",
                            "X_Remote_User": "forged",
                        })
                    assert status == 200 and headers["x-gateway"] == "secure", (status, body)
                    received = json.loads(body)
                    assert received["path"] == "/spaced%20path?q=x%2Fy", received
                    forwarded = {name.lower(): value for name, value in received["headers"].items()}
                    for name, expected in {
                        "host": f"{SITE.upper()}:{secure}",
                        "x-forwarded-for": HOST,
                        "x-forwarded-host": f"{SITE.upper()}:{secure}",
                        "x-forwarded-port": str(secure),
                        "x-forwarded-proto": "https",
                        "x-forwarded-prefix": "/app",
                        "x-remote-user": "alice",
                        "x-fixture": "gateway",
                    }.items():
                        assert forwarded.get(name) == expected, (name, forwarded)
                    assert "authorization" not in forwarded and "x_remote_user" not in forwarded, forwarded
                    websocket(secure, tls)
                    expected = ["/public", "/spaced%20path?q=x%2Fy", "/socket"]
                    if http2(secure, folder / "cert.pem"):
                        expected.append("/h2")
                    status, _, body = request(secure, "/replace/a%20b?q=%2f", tls=tls,
                        headers={"X-Replaced-Path": "/forged", "X_Replaced_Path": "/forged"})
                    replaced = json.loads(body)
                    forwarded = {name.lower(): value for name, value in replaced["headers"].items()}
                    assert (status, replaced["path"], forwarded.get("x-replaced-path")) == (
                        200, "/replaced?q=%2f", "/replace/a%20b"), replaced
                    assert "x_replaced_path" not in forwarded, forwarded
                    expected.append("/replaced?q=%2f")
                    assert backend.received == expected, backend.received
                    check_forward_auth(secure, tls, auth, backend)
                    check_streams(secure, tls, backend)
    print("Gateway acceptance passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=BIN)
    acceptance(parser.parse_args().binary.resolve())
