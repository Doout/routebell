"""Generate an isolated Compose project, a Routebell config, and a localhost TLS identity."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API_IMAGE = "python:3.12.9-alpine3.21@sha256:28b8a72c4e0704dd2048b79830e692e94ac2d43d30c914d54def6abf74448a4e"
BIN = Path(os.environ.get("ROUTEBELL_BIN", ROOT / "target/release/routebell")).resolve()
PORT = int(os.environ.get("ROUTEBELL_FIXTURE_PORT", "18443"))
if not 1024 <= PORT <= 65535:
    raise ValueError("fixture port must be between 1024 and 65535")


def run(*args, **kwargs):
    return subprocess.run([str(a) for a in args], text=True, check=True, capture_output=True, **kwargs).stdout.strip()


def poll(fn, seconds=10):
    end = time.monotonic() + seconds
    while True:
        value = fn()
        if value:
            return value
        if time.monotonic() > end:
            raise TimeoutError(f"condition took over {seconds}s")
        time.sleep(.03)


def dump(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


class Lab:
    def __init__(self, folder, multi=False):
        self.dir = Path(folder).resolve()
        self.dir.mkdir(exist_ok=True, parents=True)
        # Path-derived names keep copies of the fixture and other Compose projects separate.
        suffix = hashlib.sha256(str(self.dir).encode()).hexdigest()[:12]
        self.project = "routebell-m1-" + suffix
        self.network = self.project + "-net"
        self.data = self.dir / "data"
        self.data.mkdir(exist_ok=True)
        self.cert = self.dir / "cert.pem"
        self.key = self.dir / "key.pem"
        self.compose_file = self.dir / "compose.json"
        self.config = self.dir / "routebell.json"
        self.multi = multi
        self.groups = {"warehouse": [("catalog-api", "/catalog"), ("inventory-api", "/inventory")]}
        if multi:
            self.groups.update({"orders": [("orders-api", "/orders")], "billing": [("billing-api", "/billing")]})

    def generate(self, tracking=True, idle_ms=1100, wait_ms=4000, max_waiters=2, tcp_nodelay=True,
                 *, backend_tls=False, ingress_tls=True):
        if not self.cert.exists() or not self.key.exists():
            run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes",
                "-days", "30", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                "-keyout", self.key, "-out", self.cert)
            self.key.chmod(0o600)
        services, groups, routes = {}, [], []
        for name, entries in self.groups.items():
            members = []
            for svc, prefix in entries:
                services[svc] = {
                    "image": API_IMAGE, "command": ["python", "/fixture/api.py"],
                    "environment": {"SERVICE": svc}, "volumes": [f"{ROOT}/fixture/api.py:/fixture/api.py:ro", f"{self.data}:/data"],
                    "restart": "no", "labels": {"io.routebell.group": name},
                    "logging": {"driver": "none"}}
                if backend_tls:
                    services[svc]["environment"]["FIXTURE_TLS"] = "1"
                    services[svc]["volumes"] += [f"{self.cert}:/tls/cert.pem:ro", f"{self.key}:/tls/key.pem:ro"]
                members.append(dict(service=svc, port=8080, ready_path="/ready",
                                    depends_on=["catalog-api"] if svc == "inventory-api" else []))
                routes.append(dict(prefix=prefix, group=name, service=svc, strip_prefix=True))
            groups.append(dict(name=name, idle_ms=idle_ms, wait_ms=wait_ms, max_waiters=max_waiters, members=members))
        services["bystander"] = {"image": API_IMAGE, "command": ["sleep", "86400"], "restart": "no"}
        dump(self.compose_file, {"name": self.project, "networks": {"default": {"name": self.network}}, "services": services})
        tls = dict(cert=str(self.cert), key=str(self.key)) if ingress_tls else None
        dump(self.config, dict(listen=f"127.0.0.1:{PORT}", tcp_nodelay=tcp_nodelay, tls=tls,
                               admin_socket=str(self.dir / "admin.sock"), state_dir=str(self.dir / "intent"),
                               project=self.project, network=self.network, tracking=tracking, groups=groups, routes=routes))

    @property
    def members(self):
        return [svc for entries in self.groups.values() for svc, _ in entries]

    def compose(self, *args):
        return run("docker", "compose", "-p", self.project, "-f", self.compose_file, *args)

    def cid(self, service):
        cid = self.compose("ps", "-qa", service)
        if not cid or "\n" in cid:
            raise RuntimeError("expected one container for " + service)
        return cid

    def inspect(self, service):
        return json.loads(run("docker", "inspect", self.cid(service)))[0]

    def ctl(self, verb, *args, binary=BIN):
        return run(binary, verb, self.config, *args)

    def status(self, *, binary=BIN):
        return json.loads(self.ctl("status", binary=binary))

    def tls(self):
        ctx = ssl.create_default_context(cafile=str(self.cert))
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["http/1.1"])
        return ctx

    @contextlib.contextmanager
    def proxy(self, *, binary=BIN, env=None, log_path=None, cpus=None):
        capture = (self.dir / "proxy.log").open("a+b") if log_path is None else tempfile.TemporaryFile()
        with capture as log:
            command = [binary, "serve", self.config]
            if cpus is not None:
                command = ["taskset", "-c", cpus, *command]
            p = subprocess.Popen(command, env=env, stdout=log, stderr=log)
            try:
                def online():
                    if p.poll() is not None:
                        size = log.seek(0, os.SEEK_END)
                        log.seek(max(0, size - 2000))
                        detail = log.read().decode(errors="replace")
                        raise RuntimeError(f"{binary} exited with {p.returncode}\n{detail}".rstrip())
                    try:
                        return self.status(binary=binary)
                    except (OSError, subprocess.SubprocessError):
                        return None
                poll(online, 20)
                yield p.pid
            finally:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
                if log_path is not None and log.seek(0, os.SEEK_END):
                    log.seek(0)
                    with log_path.open("wb") as output:
                        shutil.copyfileobj(log, output)

    @contextlib.contextmanager
    def exclusive(self):
        with (self.dir / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["create", "up", "down", "config"])
    args = parser.parse_args()
    lab = Lab(ROOT / "fixture/.run/manual")
    lab.generate()
    if args.action in ("create", "up", "down"):
        cmd = {"create": ["create"], "up": ["up", "-d", *lab.members], "down": ["down"]}[args.action]
        print(lab.compose(*cmd))
    print(lab.config)
