"""Single-network Linux Docker remote-driver prototype for the managed network E2E."""

import fcntl
import http.server
import ipaddress
import json
import os
import re
import signal
import socketserver
import subprocess
import sys
from pathlib import Path

CONFIG_PATH = Path(sys.argv[1]).resolve()
STATE = CONFIG_PATH.with_suffix(".network-id")
CONFIG = json.loads(CONFIG_PATH.read_text())
POOL = ipaddress.IPv4Network(CONFIG["subnet"])
GATEWAY = ipaddress.IPv4Address(CONFIG["gateway"])
PORTS = [
    (ipaddress.IPv4Address(addr), int(port), int(relay))
    for addr, port, relay in CONFIG["services"]
]
if GATEWAY not in POOL or any(
    addr not in POOL or addr == GATEWAY or not (0 < port < 65536 and 0 < relay < 65536)
    for addr, port, relay in PORTS
):
    raise ValueError("invalid managed network addresses or ports")


def cmd(*args, check=True):
    return subprocess.run(args, text=True, check=check, capture_output=True, timeout=5)


def rule(action, br, addr, port, relay):
    return cmd(
        "iptables",
        "-w",
        "2",
        "-t",
        "nat",
        action,
        "PREROUTING",
        "-i",
        br,
        "-d",
        str(addr),
        "-p",
        "tcp",
        "--dport",
        str(port),
        "-j",
        "DNAT",
        "--to-destination",
        f"{GATEWAY}:{relay}",
        check=False,
    )


def ident(req, key):
    value = req[key]
    if not re.fullmatch("[a-f0-9]{64}", value):
        raise ValueError("invalid Docker identifier")
    return value


def isolation(br, install):
    # A single jump scopes host-input filtering to this driver-owned bridge.
    chain = "RB-" + br

    def ipt(*args, check=True):
        return cmd("iptables", "-w", "2", *args, check=check)

    hooks = [
        ("INPUT", "-i", br, "-j", chain),
        ("FORWARD", "-i", br, "-j", "DROP"),
        ("FORWARD", "-o", br, "-j", "DROP"),
    ]
    for proto, port in [("udp", 53), ("tcp", 53), *(("tcp", r) for _, _, r in PORTS)]:
        hooks.append(
            (
                "INPUT",
                "!",
                "-i",
                br,
                "-d",
                str(GATEWAY),
                "-p",
                proto,
                "--dport",
                str(port),
                "-j",
                "DROP",
            )
        )
    if install:
        if ipt("-S", chain, check=False).returncode:
            ipt("-N", chain)
        rules = [
            ("-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
        ]
        for proto, port in [
            ("udp", 53),
            ("tcp", 53),
            *(("tcp", relay) for _, _, relay in PORTS),
        ]:
            rules.append(
                ("-d", str(GATEWAY), "-p", proto, "--dport", str(port), "-j", "ACCEPT")
            )
        rules.append(("-j", "DROP"))
        for rule_spec in rules:
            if ipt("-C", chain, *rule_spec, check=False).returncode:
                ipt("-A", chain, *rule_spec)
        for hook in hooks:
            if ipt("-C", *hook, check=False).returncode:
                ipt("-I", *hook)
    else:
        for hook in hooks:
            if not ipt("-C", *hook, check=False).returncode:
                ipt("-D", *hook)
        if not ipt("-S", chain, check=False).returncode:
            ipt("-F", chain)
            ipt("-X", chain)


def setup_bridge(nid):
    if not re.fullmatch("[a-f0-9]{64}", nid):
        raise ValueError("invalid saved network identifier")
    bridge = "rbn" + nid[:12]
    if not Path("/sys/class/net", bridge).exists():
        mac = "02:" + ":".join(nid[i : i + 2] for i in range(0, 10, 2))
        cmd("ip", "link", "add", bridge, "address", mac, "type", "bridge")
        cmd("ip", "link", "set", bridge, "alias", "routebell:" + nid)
    elif (
        Path("/sys/class/net", bridge, "ifalias").read_text().strip()
        != "routebell:" + nid
    ):
        raise ValueError("bridge name is already in use")
    isolation(bridge, True)
    cmd("ip", "addr", "replace", f"{GATEWAY}/{POOL.prefixlen}", "dev", bridge)
    cmd("ip", "link", "set", bridge, "up")
    for addr, port, relay in PORTS:
        if rule("-C", bridge, addr, port, relay).returncode:
            rule("-A", bridge, addr, port, relay).check_returncode()


def remove_bridge(nid):
    bridge = "rbn" + nid[:12]
    link = Path("/sys/class/net", bridge)
    if link.exists() and (link / "ifalias").read_text().strip() != "routebell:" + nid:
        raise ValueError("bridge ownership changed")
    for addr, port, relay in PORTS:
        if not rule("-C", bridge, addr, port, relay).returncode:
            rule("-D", bridge, addr, port, relay).check_returncode()
    if Path("/sys/class/net", bridge).exists():
        cmd("ip", "link", "del", bridge)
    isolation(bridge, False)
    STATE.unlink(missing_ok=True)


def dispatch(op, req):
    if op == "Plugin.Activate":
        return {"Implements": ["NetworkDriver"]}
    if op == "NetworkDriver.GetCapabilities":
        return {"Scope": "local", "ConnectivityScope": "local"}
    nid = ident(req, "NetworkID")
    bridge = "rbn" + nid[:12]
    if op != "NetworkDriver.CreateNetwork" and (
        not STATE.exists() or STATE.read_text() != nid
    ):
        raise ValueError("unknown managed network")
    if op == "NetworkDriver.CreateNetwork":
        (data,) = req["IPv4Data"]
        if (
            data["Pool"] != str(POOL)
            or data["Gateway"].split("/")[0] != str(GATEWAY)
            or req.get("IPv6Data")
        ):
            raise ValueError("unexpected IPAM configuration")
        if STATE.exists() and STATE.read_text() != nid:
            raise ValueError("this driver is configured for one network")
        temp = STATE.with_suffix(".new")
        temp.write_text(nid)
        temp.replace(STATE)
        try:
            setup_bridge(nid)
        except Exception:
            remove_bridge(nid)
            raise
    elif op == "NetworkDriver.DeleteNetwork":
        remove_bridge(nid)
    else:
        eid = ident(req, "EndpointID")
        host, peer = "rbh" + eid[:12], "rbp" + eid[:12]
        if op == "NetworkDriver.CreateEndpoint":
            addr = ipaddress.IPv4Interface(req["Interface"]["Address"])
            if addr.network != POOL:
                raise ValueError("unexpected endpoint address")
            cmd("ip", "link", "add", host, "type", "veth", "peer", "name", peer)
            try:
                cmd("ip", "link", "set", host, "alias", f"{eid} {addr.ip}")
                cmd("ip", "link", "set", host, "master", bridge)
                cmd("bridge", "link", "set", "dev", host, "isolated", "on")
                cmd("ip", "link", "set", host, "up")
                mac = req["Interface"].get("MacAddress")
                if mac:
                    cmd("ip", "link", "set", peer, "address", mac)
                return {
                    "Interface": {}
                    if mac
                    else {
                        "MacAddress": Path("/sys/class/net", peer, "address")
                        .read_text()
                        .strip()
                    }
                }
            except Exception:
                cmd("ip", "link", "del", host)
                raise
        if op == "NetworkDriver.Join":
            owner, own = Path("/sys/class/net", host, "ifalias").read_text().split()
            if owner != eid:
                raise ValueError("endpoint ownership changed")
            routes = [
                {"Destination": f"{addr}/32", "RouteType": 0, "NextHop": str(GATEWAY)}
                for addr in sorted({a for a, _, _ in PORTS})
                if str(addr) != own
            ]
            return {
                "InterfaceName": {"SrcName": peer, "DstPrefix": "eth"},
                "StaticRoutes": routes,
                "DisableGatewayService": True,
            }
        if (
            op == "NetworkDriver.DeleteEndpoint"
            and Path("/sys/class/net", host).exists()
        ):
            if Path("/sys/class/net", host, "ifalias").read_text().split()[:1] != [eid]:
                raise ValueError("endpoint ownership changed")
            cmd("ip", "link", "del", host)
        elif op == "NetworkDriver.EndpointOperInfo":
            return {"Value": {}}
        elif op not in {
            "NetworkDriver.Leave",
            "NetworkDriver.DeleteEndpoint",
            "NetworkDriver.ProgramExternalConnectivity",
            "NetworkDriver.RevokeExternalConnectivity",
        }:
            raise ValueError("unsupported driver operation")
    return {}


class Handler(http.server.BaseHTTPRequestHandler):
    def address_string(self):
        return "docker"

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= 65536:
                raise ValueError("invalid request length")
            reply = dispatch(
                self.path.strip("/"), json.loads(self.rfile.read(length) or "{}")
            )
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            subprocess.SubprocessError,
        ) as exc:
            reply = {"Err": str(exc)}
            print(self.path, repr(exc), file=sys.stderr, flush=True)
        body = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.docker.plugins.v1.1+json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    os.umask(0o077)
    sock = Path("/run/docker/plugins/routebell.sock")
    sock.parent.mkdir(parents=True, exist_ok=True)
    lock = sock.with_suffix(".lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if sock.is_socket():
        sock.unlink()
    if STATE.exists():
        setup_bridge(STATE.read_text())

    def stop(signum, frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)
    with socketserver.UnixStreamServer(str(sock), Handler) as server:
        try:
            server.serve_forever()
        finally:
            sock.unlink(missing_ok=True)
