"""Run inside an isolated Linux Engine with routebell:managed-e2e loaded."""

import concurrent.futures
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from topology import render

ROOT = Path(os.environ.get("ROUTEBELL_TEST_DIR", "/tmp/routebell-network-e2e"))
ROOT.mkdir(exist_ok=True)
os.chdir(ROOT)
NET = "172.30.91."
GATEWAY = NET + "1"
NAMES = ("catalog", "search", "storage")
port = 8081
image = "routebell:managed-e2e"
fixture_image = "python:3.13-slim-bookworm"
driver = Path(__file__).with_name("driver.py").resolve()


def save(name, obj):
    Path(name).write_text(json.dumps(obj, indent=2))


def run(*args):
    return subprocess.check_output(args, text=True, timeout=90).strip()


def compose(*args):
    return run(
        "docker", "compose", "-f", "compose.json", "-f", "compose.network.json", *args
    )


def state(name):
    return run(
        "docker", "inspect", "-f", "{{.State.Status}}", compose("ps", "-aq", name)
    )


def asleep(names):
    for _ in range(100):
        if all(state(n) == "exited" for n in names):
            return
        time.sleep(0.1)
    raise AssertionError("expected stopped services")


def check(name, addr=None, hold=0, caller="client"):
    script = """import socket,ssl,sys,time
s=socket.create_connection((sys.argv[1],8081),8)
s.settimeout(12)
tls = sys.argv[2] == "search"
if tls:
 s = ssl.create_default_context(cafile="/test.crt").wrap_socket(s,server_hostname="search")
f=s.makefile('rb')
assert f.readline().strip().decode()==sys.argv[2]
time.sleep(float(sys.argv[3]))
s.sendall(b'ping')
if tls:
 assert f.read(4)==b'ping'
else:
 s.shutdown(socket.SHUT_WR)
 assert f.read()==b'ping' 
"""
    compose(
        "exec", "-T", caller, "python3", "-c", script, addr or name, name, str(hold)
    )


def status():
    return json.loads(
        compose(
            "exec",
            "-T",
            "routebell",
            "routebell",
            "status",
            "/etc/routebell/config.json",
        )
    )["groups"]


def main():
    if not Path("test.crt").exists():
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=search",
                "-addext",
                "subjectAltName=DNS:search",
                "-keyout",
                "test.key",
                "-out",
                "test.crt",
            ],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        os.chown("test.key", 65532, 65532)
    services = {}
    for name in NAMES:
        services[name] = {
            "image": fixture_image,
            "entrypoint": [
                "python3",
                "-uc",
                """
import socketserver,ssl,sys
class Echo(socketserver.StreamRequestHandler):
 def handle(self):
  self.wfile.write((sys.argv[1]+"\\n").encode())
  self.wfile.write(self.rfile.read(4) if sys.argv[1] == "search" else self.rfile.read())
class Server(socketserver.ThreadingTCPServer): allow_reuse_address=True
server=Server(("0.0.0.0",8081),Echo)
if sys.argv[1]=="search":
 ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
 ctx.load_cert_chain("/test.crt","/test.key")
 server.socket=ctx.wrap_socket(server.socket,server_side=True)
server.serve_forever()
""",
                name,
            ],
            "labels": {
                "io.routebell.network.port": str(port),
                "io.routebell.network.idle-ms": "1600",
            },
            "healthcheck": {
                "test": [
                    "CMD",
                    "python3",
                    "-c",
                    "import socket;socket.create_connection(('127.0.0.1',8081),1).close()",
                ],
                "interval": "1s",
                "timeout": "1s",
                "retries": 5,
            },
        }
    services["catalog"]["depends_on"] = {"storage": {"condition": "service_started"}}
    services["storage"]["labels"]["io.routebell.network.group"] = "catalog"
    services["client"] = {
        "image": fixture_image,
        "entrypoint": ["sleep", "infinity"],
        "restart": "unless-stopped",
    }
    for client in ("client", "catalog", "search"):
        services[client]["volumes"] = ["./test.crt:/test.crt:ro"]
    services["search"]["volumes"].append("./test.key:/test.key:ro")
    services["routebell"] = {
        "image": image,
        "network_mode": "host",
        "restart": "unless-stopped",
        "group_add": [str(os.stat("/var/run/docker.sock").st_gid)],
        "volumes": [
            "./config.json:/etc/routebell/config.json:ro",
            "/var/run/docker.sock:/var/run/docker.sock:ro",
        ],
    }
    overlay, groups, routes, driver_config, records, _ = render(
        "rbnettest", services, NET + "0/24", {}
    )
    save("compose.json", {"name": "rbnettest", "services": services})
    save("compose.network.json", overlay)
    mappings = driver_config["services"]
    save(
        "config.json",
        {
            "listen": "127.0.0.1:18880",
            "admin_socket": "/tmp/admin.sock",
            "state_dir": "/tmp/state",
            "project": "rbnettest",
            "network": "rbnettest",
            "groups": groups,
            "routes": [],
            "tcp_routes": routes,
        },
    )
    save("driver.json", driver_config)
    Path("dns.conf").write_text(
        "\n".join(
            [
                "no-resolv",
                "no-hosts",
                "bind-dynamic",
                "except-interface=lo",
                f"listen-address={GATEWAY}",
                *records,
            ]
        )
        + "\n"
    )
    if "--prepare" in sys.argv:
        return
    if Path("/run/docker/plugins/routebell.sock").exists():
        raise RuntimeError("run this fixture on a fresh disposable Docker Engine")
    # No plugin, bridge or workload exists yet. The host-network proxy can boot first.
    first = run(
        "docker",
        "run",
        "-d",
        "--network",
        "host",
        "--group-add",
        str(os.stat("/var/run/docker.sock").st_gid),
        "-v",
        "/var/run/docker.sock:/var/run/docker.sock:ro",
        "-v",
        str(ROOT / "config.json") + ":/etc/routebell/config.json:ro",
        image,
    )
    try:
        for attempt in range(40):
            ready = subprocess.run(
                [
                    "docker",
                    "exec",
                    first,
                    "routebell",
                    "status",
                    "/etc/routebell/config.json",
                ],
                check=False,
                capture_output=True,
            )
            if ready.returncode == 0:
                break
            time.sleep(0.15)
        else:
            raise RuntimeError("proxy did not start before its network")
    finally:
        run("docker", "rm", "-f", first)
    plugin = subprocess.Popen([sys.executable, str(driver), "driver.json"])
    dns = None
    try:
        for _ in range(100):
            if Path("/run/docker/plugins/routebell.sock").is_socket():
                break
            time.sleep(0.05)
        compose("up", "-d", "client", *NAMES)
        dns = subprocess.Popen(
            ["dnsmasq", "--keep-in-foreground", "--conf-file=" + str(ROOT / "dns.conf")]
        )

        def resolve(name):
            return compose(
                "exec",
                "-T",
                "client",
                "python3",
                "-c",
                "import socket,sys;print(socket.gethostbyname(sys.argv[1]))",
                name,
            )

        cached = resolve("catalog")
        assert cached == mappings[0][0]
        compose("stop", "-t", "1", *NAMES)
        compose("up", "-d", "routebell")
        assert resolve("catalog") == cached and resolve("search") == mappings[1][0]
        check("catalog", cached, 3)
        assert state("search") == "exited"
        assert state("storage") == "running"
        check("search", hold=4, caller="catalog")
        asleep(NAMES)
        before = status()["search"]["wakes"]
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            list(pool.map(check, ["search"] * 4))
        assert status()["search"]["wakes"] == before + 1
        assert state("catalog") == "exited" and state("storage") == "exited"
        asleep(NAMES)
        compose("up", "-d", "--no-deps", "--force-recreate", "catalog")
        assert resolve("catalog") == cached
        asleep(NAMES)
        compose("restart", "routebell")
        check("catalog", cached)
        asleep(NAMES)
        compose(
            "exec",
            "-T",
            "routebell",
            "routebell",
            "maintenance",
            "/etc/routebell/config.json",
            "search",
        )
        denied = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                "compose.json",
                "-f",
                "compose.network.json",
                "exec",
                "-T",
                "client",
                "python3",
                "-c",
                "import socket; s=socket.create_connection(('search',8081),3);s.settimeout(4);assert s.recv(1)==b''",
            ],
            check=False,
            capture_output=True,
        )
        assert denied.returncode == 0 and state("search") == "exited"
        compose(
            "exec",
            "-T",
            "routebell",
            "routebell",
            "resume",
            "/etc/routebell/config.json",
            "search",
        )
        compose("rm", "-f", "search")
        compose(
            "exec",
            "-T",
            "client",
            "python3",
            "-c",
            "import socket; s=socket.create_connection(('search',8081),3); s.settimeout(5); assert s.recv(1)==b''",
        )
        assert not compose("ps", "-aq", "search")
        assert state("catalog") == "exited" and state("storage") == "exited"
        # A client from Docker's ordinary bridge must not be able to use the relay.
        run(
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "python3",
            fixture_image,
            "-c",
            f"import socket; s=socket.socket(); s.settimeout(1); assert s.connect_ex(('{GATEWAY}',{mappings[0][2]})) != 0",
        )
        print(
            "PASS: stopped DNS, cached IP, two same-port destinations, server-first TCP, half-close, idle guard, concurrent wake, recreation and proxy restart",
            flush=True,
        )
    finally:
        if dns:
            dns.terminate()
            dns.wait()
        try:
            print(compose("logs", "--tail", "10", "routebell"))
            compose("down", "-t", "1")
        finally:
            plugin.terminate()
            plugin.wait()


def verify_boot():
    assert all(state(n) in ("exited", "created") for n in NAMES)
    cache = Path("cached-catalog-ip")
    if not cache.exists():
        cache.write_text(
            compose(
                "exec",
                "-T",
                "client",
                "python3",
                "-c",
                "import socket; print(socket.gethostbyname('catalog'))",
            )
        )
    check("catalog", cache.read_text(), 2)
    assert state("storage") == "running" and state("search") in ("created", "exited")
    asleep(["catalog", "storage"])
    check("search")
    asleep(NAMES)
    print(
        "PASS cold wake on boot",
        Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    )


if __name__ == "__main__":
    if "--boot-check" in sys.argv:
        verify_boot()
    else:
        main()
