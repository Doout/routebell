"""Compare Routebell with Traefik 3.6.16 using isolated loopback listeners."""

import argparse
import base64
import contextlib
import hashlib
import http.client
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import textwrap

from gateway_acceptance import Backend, HOST, background, proxy
from lab import BIN, ROOT, dump, poll, run

TRAEFIK = "traefik:v3.6.16@sha256:f79c88ed5252ae1e31c757a9796d751461ddb502437b8d8526db9e12605a82eb"
EXACT = "app.parity.test"
WILDCARD_HOST = "wild.parity.test"


def listener_ports():
    with contextlib.ExitStack() as stack:
        listeners = [stack.enter_context(socket.socket()) for _ in range(4)]
        for listener in listeners:
            listener.bind((HOST, 0))
        return [listener.getsockname()[1] for listener in listeners]


def make_certificates(root):
    stored, fingerprints = [], {}
    trust = root / "ca.pem"
    for name, host, san in [
        ("wildcard", WILDCARD_HOST, "*.parity.test"),
        ("exact", EXACT, EXACT),
    ]:
        cert, key = root / f"{name}.pem", root / f"{name}.key"
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-days", "2", "-subj", f"/CN={san}", "-addext", f"subjectAltName=DNS:{san}",
            "-out", cert, "-keyout", key)
        stored.append({
            "domain": {"main": san}, "Store": "default",
            "certificate": base64.b64encode(cert.read_bytes()).decode(),
            "key": base64.b64encode(key.read_bytes()).decode(),
        })
        with trust.open("ab") as bundle:
            bundle.write(cert.read_bytes())
        fingerprints[host] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    source = root / "acme.json"
    dump(source, {"fixture": {"Certificates": stored}})
    source.chmod(0o600)
    return source, trust, fingerprints


def candidate_config(root, listeners, backend_port):
    plain, secure = listeners
    config = root / "routebell.json"
    route = dict(group="backend", entrypoint="websecure", path_match="prefix",
                 forwarded_headers=True, pass_host_header=True)
    upstream = f"http://{HOST}:{backend_port}"
    dump(config, {
        "listen": f"{HOST}:{secure}", "http_listen": f"{HOST}:{plain}",
        "http_redirect": {"port": 443, "permanent": True}, "normalize_paths": True,
        "tls": {"imported": "imported.json"},
        "admin_socket": "admin.sock", "state_dir": "state", "tracking": False,
        "groups": [{
            "name": "backend", "idle_ms": 60000, "wait_ms": 300000, "max_waiters": 64,
            "members": [{"service": name, "upstream": upstream} for name in ("base", "api")],
        }],
        "routes": [
            dict(route, service="base", hosts=[EXACT, WILDCARD_HOST], prefix="/"),
            dict(route, service="api", hosts=[EXACT], prefix="/api", priority=100, middlewares=[
                {"type": "strip_prefix", "prefixes": ["/api"]}, {"type": "add_prefix", "prefix": "/v1"},
            ]),
        ],
    })
    return config


@contextlib.contextmanager
def traefik(root, listeners, backend_port):
    (root / "dynamic.toml").write_text(textwrap.dedent(f"""\
        [http.routers.base]
          entryPoints = ["websecure"]
          rule = "Host(`{EXACT}`)"
          service = "echo"
        [http.routers.base.tls]
        [http.routers.wildcard]
          entryPoints = ["websecure"]
          rule = "Host(`{WILDCARD_HOST}`)"
          service = "echo"
        [http.routers.wildcard.tls]
        [http.routers.api]
          entryPoints = ["websecure"]
          rule = "Host(`{EXACT}`) && PathPrefix(`/api`)"
          priority = 100
          service = "echo"
          middlewares = ["strip", "add"]
        [http.routers.api.tls]
        [http.middlewares.strip.stripPrefix]
          prefixes = ["/api"]
        [http.middlewares.add.addPrefix]
          prefix = "/v1"
        [[http.services.echo.loadBalancer.servers]]
          url = "http://{HOST}:{backend_port}"
        [[tls.certificates]]
          certFile = "/fixture/wildcard.pem"
          keyFile = "/fixture/wildcard.key"
        [[tls.certificates]]
          certFile = "/fixture/exact.pem"
          keyFile = "/fixture/exact.key"
        """))
    plain, secure = listeners
    container = run("docker", "run", "--detach", "--network", "host",
                    "--mount", f"type=bind,source={root},target=/fixture,readonly", TRAEFIK,
                    f"--entrypoints.web.address={HOST}:{plain}",
                    f"--entrypoints.websecure.address={HOST}:{secure}",
                    "--entrypoints.web.http.redirections.entrypoint.to=:443",
                    "--entrypoints.web.http.redirections.entrypoint.scheme=https",
                    "--entrypoints.web.http.redirections.entrypoint.permanent=true",
                    "--providers.file.filename=/fixture/dynamic.toml")
    try:
        yield
    except Exception as error:
        logs = subprocess.run(["docker", "logs", container], text=True, capture_output=True)
        error.add_note(logs.stdout + logs.stderr)
        raise
    finally:
        run("docker", "rm", "-f", container)


def request(port, host, path, tls=None):
    conn = http.client.HTTPConnection(host, timeout=3)
    with contextlib.closing(conn):
        conn.sock = socket.create_connection((HOST, port), timeout=3)
        fingerprint = None
        if tls:
            conn.sock = tls.wrap_socket(conn.sock, server_hostname=host)
            fingerprint = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        conn.request("GET", path, headers={"Host": host, "Connection":"close", "Accept-Encoding":"identity"})
        response = conn.getresponse()
        return response.status, response.headers, response.read(), fingerprint


def verify(reference, candidate, config, trust, fingerprints):
    context = ssl.create_default_context(cafile=trust)

    def ready():
        try:
            return request(reference[1], EXACT, "/", context)[0] == 200
        except (OSError, http.client.HTTPException):
            return False

    poll(ready)
    paths = config.parent / "paths.json"
    dump(paths, {"base": "/?probe=1", "api": "/api?probe=1"})
    canary = subprocess.run([
        sys.executable, ROOT / "scripts/endpoint_canary.py", config,
        "--reference", f"{HOST}:{reference[1]}", "--candidate", f"{HOST}:{candidate[1]}",
        "--reference-http", f"{HOST}:{reference[0]}", "--candidate-http", f"{HOST}:{candidate[0]}",
        "--ca-file", trust, "--paths", paths,
    ], check=False)
    for side, (plain, secure) in [("reference", reference), ("candidate", candidate)]:
        for host, incoming, expected, forwarded_prefix in [
            (EXACT, "/", "/", None),
            (EXACT, "/api", "/v1", "/api"),
            (EXACT, "/api/", "/v1/", "/api"),
            (EXACT, "/api/items", "/v1/items", "/api"),
            (EXACT, "/apiary", "/v1/ary", "/api"),
            (EXACT, "/api/items?a=%2F&b=2", "/v1/items?a=%2F&b=2", "/api"),
            (WILDCARD_HOST, "/api/items?q=1", "/api/items?q=1", None),
        ]:
            status, _, body, fingerprint = request(secure, host, incoming, context)
            assert status == 200, (side, host, incoming, status, body)
            echo = json.loads(body)
            assert echo["path"] == expected, (side, incoming, echo["path"], expected)
            headers = {name.lower(): value for name, value in echo["headers"].items()}
            assert headers.get("host") == host, (side, incoming, headers)
            assert headers.get("x-forwarded-prefix") == forwarded_prefix, (side, incoming, headers)
            assert fingerprint == fingerprints[host], (side, host, fingerprint)
            print(json.dumps(dict(side=side, host=host, path=incoming, upstream_path=echo["path"],
                                  forwarded_prefix=forwarded_prefix, leaf_sha256=fingerprint)))
        status, headers, _, _ = request(plain, EXACT, "/api/items?a=%2F&b=2")
        assert status == 301 and headers["Location"] == f"https://{EXACT}/api/items?a=%2F&b=2", (
            side, status, headers["Location"],
        )
        print(json.dumps(dict(side=side, redirect=status, location=headers["Location"],
                              content_type=headers.get("Content-Type"))))
    assert canary.returncode == 0, "endpoint canary found a difference"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=BIN)
    args = parser.parse_args()
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory(prefix="routebell-traefik-parity-") as temp:
        root = Path(temp)
        backend = ThreadingHTTPServer((HOST, 0), Backend)
        backend.received = []
        with background(backend):
            reference_http, reference_https, candidate_http, candidate_https = listener_ports()
            reference = reference_http, reference_https
            candidate = candidate_http, candidate_https
            source, trust, fingerprints = make_certificates(root)
            config = candidate_config(root, candidate, backend.server_port)
            run(binary, "cert", "import-traefik", config, source)
            with traefik(root, reference, backend.server_port), proxy(binary, config):
                verify(reference, candidate, config, trust, fingerprints)


if __name__ == "__main__":
    main()
