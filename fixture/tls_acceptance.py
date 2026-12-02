"""Issue and renew a Routebell wildcard certificate against local Pebble."""
import argparse
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, build_opener

from lab import ROOT, dump, poll, run

PEBBLE = "ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef"
HOST = "127.0.0.1"
DOMAIN = "routebell.test"
RECORD = "_acme-challenge." + DOMAIN
ZONE = "0123456789abcdef0123456789abcdef"
RECORDS = f"/client/v4/zones/{ZONE}/dns_records"
TOKEN = "fixture-token"


class Records:
    def __init__(self):
        self.lock = threading.Lock()
        self.active = {}
        self.created = 0
        self.deleted = 0
        self.queried = set()
        self.dns_requests = 0

    def complete(self, count):
        with self.lock:
            return (
                not self.active
                and self.created == self.deleted == count
                and len(self.queried) == count
            )

    def summary(self):
        with self.lock:
            return dict(created=self.created, deleted=self.deleted, read_by_dns=len(self.queried),
                        dns_requests=self.dns_requests, remaining=len(self.active))


class Cloudflare(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def reply(self, status, result):
        data = json.dumps({"success": status == 200, "result": result}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def authorized(self):
        if self.headers.get("Authorization") == f"Bearer {TOKEN}":
            return True
        self.reply(401, None)
        return False

    def do_POST(self):
        if not self.authorized():
            return
        if urlsplit(self.path).path != RECORDS:
            return self.reply(404, None)
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if not (
            data.get("type") == "TXT"
            and data.get("name") == RECORD
            and re.fullmatch(r'"[A-Za-z0-9_-]{43}"', data.get("content", ""))
        ):
            return self.reply(400, None)
        records = self.server.records
        with records.lock:
            records.created += 1
            data["id"] = f"{records.created:032x}"
            records.active[data["id"]] = data
        self.reply(200, data)

    def do_DELETE(self):
        if not self.authorized():
            return
        path = urlsplit(self.path).path
        prefix = RECORDS + "/"
        if not path.startswith(prefix):
            return self.reply(404, None)
        record_id = path.removeprefix(prefix)
        records = self.server.records
        with records.lock:
            found = records.active.pop(record_id, None)
            if found:
                records.deleted += 1
        self.reply(200, {"id": record_id}) if found else self.reply(404, None)


def dns_response(request, records):
    # Pebble sends one ordinary DNS question with uncompressed labels.
    offset = 12
    labels = []
    while (length := request[offset]) != 0:
        offset += 1
        labels.append(request[offset:offset + length].decode("ascii"))
        offset += length
    qtype, qclass = struct.unpack_from("!HH", request, offset + 1)
    query_name = ".".join(labels).lower()
    answers = []
    if (qtype, qclass) == (16, 1) and query_name == RECORD:
        with records.lock:
            records.dns_requests += 1
            for record_id, record in records.active.items():
                value = record["content"][1:-1].encode()
                # The answer owner points to the question name at byte 12.
                answers.append(struct.pack("!HHHIHB", 0xc00c, 16, 1, 60, len(value) + 1, len(value)) + value)
                records.queried.add(record_id)
    header = request[:2] + struct.pack("!HHHHH", 0x8580, 1, len(answers), 0, 0)
    return header + request[12:offset + 5] + b"".join(answers)


class DnsOverUdp(socketserver.BaseRequestHandler):
    def handle(self):
        request, sock = self.request
        sock.sendto(dns_response(request, self.server.records), self.client_address)


class DnsOverTcp(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        while length := self.rfile.read(2):
            request = self.rfile.read(int.from_bytes(length, "big"))
            response = dns_response(request, self.server.records)
            self.wfile.write(struct.pack("!H", len(response)) + response)


@contextlib.contextmanager
def background(server, records):
    with server:
        server.records = records
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()


def fresh_ports(count):
    with contextlib.ExitStack() as stack:
        reservations = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in reservations:
            sock.bind((HOST, 0))
        return [sock.getsockname()[1] for sock in reservations]


@contextlib.contextmanager
def pebble(folder, dns_port):
    directory_port, management_port = fresh_ports(2)
    transport_root = folder / "pebble-transport-root.pem"
    root_key = folder / "pebble-transport-root.key"
    transport_cert = folder / "pebble-server.pem"
    transport_key = folder / "pebble-server.key"
    transport_csr = folder / "pebble-server.csr"
    extensions = folder / "pebble-server-extensions"
    log = folder / "pebble.log"
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-sha256", "-days", "1", "-subj", "/CN=Routebell acceptance transport CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", root_key, "-out", transport_root)
    run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-sha256", "-subj", "/CN=Routebell acceptance ACME",
        "-keyout", transport_key, "-out", transport_csr)
    extensions.write_text(f"subjectAltName=IP:{HOST}\nbasicConstraints=critical,CA:FALSE\n")
    run("openssl", "x509", "-req", "-in", transport_csr, "-CA", transport_root,
        "-CAkey", root_key, "-set_serial", "1", "-days", "1", "-extfile", extensions,
        "-out", transport_cert)
    dump(folder / "pebble.json", {"pebble": {
        "listenAddress": f"{HOST}:{directory_port}",
        "managementListenAddress": f"{HOST}:{management_port}",
        "certificate": "/fixture/pebble-server.pem",
        "privateKey": "/fixture/pebble-server.key",
        "httpPort": 5002,
        "tlsPort": 5001,
        "keyAlgorithm": "ecdsa",
        "retryAfter": {"authz": 1, "order": 1},
    }})
    name = "routebell-pebble-" + folder.name
    # With host networking, Pebble and every fixture endpoint bind only to loopback.
    with log.open("w") as out:
        child = subprocess.Popen([
            "docker", "run", "--rm", "--name", name, "--network", "host",
            "--volume", f"{folder}:/fixture:ro",
            "--env", "PEBBLE_VA_NOSLEEP=1", "--env", "PEBBLE_AUTHZREUSE=0",
            "--env", "PEBBLE_WFE_NONCEREJECT=0", PEBBLE,
            "-config", "/fixture/pebble.json", "-dnsserver", f"{HOST}:{dns_port}",
        ], stdout=out, stderr=out)
        try:
            directory = f"https://{HOST}:{directory_port}/dir"
            context = ssl.create_default_context(cafile=transport_root)
            opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))

            def ready():
                if child.poll() is not None:
                    raise RuntimeError(f"Pebble exited with status {child.returncode}")
                try:
                    with opener.open(directory, timeout=1) as reply:
                        return "newOrder" in json.load(reply)
                except OSError:
                    return False

            poll(ready, 30)
            with opener.open(f"https://{HOST}:{management_port}/roots/0", timeout=3) as reply:
                trust = folder / "pebble-issuance-root.pem"
                trust.write_bytes(reply.read())
            yield directory, transport_root, trust
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=10)
            stop(child)


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


@contextlib.contextmanager
def proxy(binary, config, env, log):
    with log.open("ab") as out:
        child = subprocess.Popen([binary, "serve", config], stdout=out, stderr=out, env=env)
        try:
            yield child
        finally:
            stop(child)


def ingress_certificates(port, context, hostnames):
    peer_certificates = []
    expected_names = {"*." + DOMAIN, DOMAIN}
    for hostname in hostnames:
        with socket.create_connection((HOST, port), timeout=2) as local, \
                context.wrap_socket(local, server_hostname=hostname) as tls:
            assert set(tls.getpeercert()["subjectAltName"]) == {
                ("DNS", name) for name in expected_names
            }
            peer_certificates.append(tls.getpeercert(binary_form=True))
            tls.sendall(f"GET /certificate-check HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n".encode())
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                assert response.status == 404
    return peer_certificates


def wait_for_certificate(child, port, context, hostnames, previous=None):
    def current():
        if child.poll() is not None:
            raise RuntimeError(f"Routebell exited with status {child.returncode}")
        try:
            certs = ingress_certificates(port, context, hostnames)
        except (OSError, http.client.HTTPException):
            return None
        if all(cert == certs[0] for cert in certs) and certs[0] != previous:
            return certs[0]

    return poll(current, 60)


def acceptance(binary, folder):
    records = Records()
    hostnames = ["api." + DOMAIN, "dashboard." + DOMAIN, DOMAIN]
    with contextlib.ExitStack() as stack:
        dns_port = stack.enter_context(background(socketserver.ThreadingTCPServer((HOST, 0), DnsOverTcp), records))
        stack.enter_context(background(socketserver.UDPServer((HOST, dns_port), DnsOverUdp), records))
        cf_port = stack.enter_context(background(ThreadingHTTPServer((HOST, 0), Cloudflare), records))
        directory, transport_root, trust = stack.enter_context(pebble(folder, dns_port))
        port, = fresh_ports(1)
        env = os.environ.copy()
        renew = "ROUTEBELL_FIXTURE_RENEW_AFTER_SECS"
        env.pop(renew, None)
        env.update(
            ROUTEBELL_FIXTURE_ACME_DIRECTORY=directory,
            ROUTEBELL_FIXTURE_ACME_ROOT=str(transport_root),
            ROUTEBELL_FIXTURE_CLOUDFLARE_ADDR=f"{HOST}:{cf_port}",
            ROUTEBELL_TEST_CF_TOKEN=TOKEN,
        )
        config = folder / "routebell.json"
        dump(config, dict(
            listen=f"{HOST}:{port}", admin_socket="admin.sock", state_dir="state",
            project="routebell-" + folder.name, network="fixture", tracking=False,
            groups=[dict(name="fixture", idle_ms=1000, wait_ms=1000, max_waiters=1,
                         members=[dict(service="fixture", port=8080, ready_path="/ready")])],
            routes=[dict(prefix="/fixture", group="fixture", service="fixture")],
            tls=dict(acme=dict(domain=DOMAIN, include_apex=True, email="operator@" + DOMAIN,
                               cloudflare_zone_id=ZONE, cloudflare_token_env="ROUTEBELL_TEST_CF_TOKEN")),
        ))
        context = ssl.create_default_context(cafile=trust)
        log = folder / "routebell.log"
        ca_log = folder / "pebble.log"

        def acme_requests():
            return ca_log.read_text().count(" -> calling handler()")

        def check_idle_handshakes(expected, count):
            before = acme_requests()
            dns_before = records.summary()
            assert all(cert == expected for cert in ingress_certificates(port, context, hostnames))
            assert acme_requests() == before, "handshakes contacted the ACME issuer"
            assert records.summary() == dns_before, "handshakes contacted Cloudflare or DNS"
            assert records.complete(count), "handshakes changed challenge records"

        try:
            with proxy(binary, config, {**env, renew: "10"}, log) as child:
                first = wait_for_certificate(child, port, context, hostnames)
                poll(lambda: records.complete(2), 5)
                check_idle_handshakes(first, 2)
                renewed = wait_for_certificate(child, port, context, hostnames, previous=first)
                poll(lambda: records.complete(4), 5)
                check_idle_handshakes(renewed, 4)
            requests_before_restart = acme_requests()
            env.pop("ROUTEBELL_TEST_CF_TOKEN")
            with proxy(binary, config, env, log) as child:
                restarted = wait_for_certificate(child, port, context, hostnames)
                assert restarted == renewed, "restart must load the renewed identity from disk"
                check_idle_handshakes(restarted, 4)
            assert acme_requests() == requests_before_restart, "restart contacted the issuer"
            assert ca_log.read_text().count("accounts in memory") == 1
            cache = folder / "state" / "acme" / "fixture" / DOMAIN
            for name in ("account.json", "wildcard-and-apex.json"):
                assert (cache / name).stat().st_mode & 0o777 == 0o600
        except Exception as error:
            raise RuntimeError(f"TLS acceptance failed with Cloudflare records {records.summary()}") from error
        return {
            "hostnames": hostnames,
            "initial_sha256": hashlib.sha256(first).hexdigest(),
            "renewed_sha256": hashlib.sha256(renewed).hexdigest(),
            "restarted_sha256": hashlib.sha256(restarted).hexdigest(),
            "dns_records": records.summary(),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/release/routebell")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="routebell-tls-") as tmp:
        folder = Path(tmp)
        try:
            result = acceptance(args.binary.resolve(), folder)
        except Exception:
            for log in sorted(folder.glob("*.log")):
                print(f"{log.name}\n{log.read_text()[-8000:]}", file=sys.stderr)
            raise
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
