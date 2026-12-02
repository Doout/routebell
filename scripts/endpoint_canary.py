#!/usr/bin/env python3
"""Compare read-only requests through two ingress addresses using the candidate's route inventory."""
import argparse
import hashlib
import http.client
import ipaddress
import json
import socket
import ssl
import sys
from pathlib import Path
from urllib.parse import urlsplit


def address(value):
    try:
        parsed = urlsplit("//" + value)
        if not parsed.port or parsed.path or parsed.username or parsed.query or parsed.fragment:
            raise ValueError
        return str(ipaddress.ip_address(parsed.hostname)), parsed.port
    except (ValueError, TypeError) as error:
        raise argparse.ArgumentTypeError("use IP:port or [IPv6]:port") from error


def sample(endpoint, host, path, context, timeout):
    # The reference and candidate receive identical Host and SNI, regardless of their bind ports.
    conn = http.client.HTTPConnection(host, timeout=timeout)
    try:
        conn.sock = socket.create_connection(endpoint, timeout=timeout)
        leaf = None
        if context:
            conn.sock = context.wrap_socket(conn.sock, server_hostname=host)
            leaf = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        conn.request("GET", path, headers={"Host": host, "Connection": "close", "Accept-Encoding": "identity"})
        reply = conn.getresponse()
        headers = {key: reply.getheader(key) for key in ("Location", "WWW-Authenticate", "Content-Type")}
        return reply.status, headers, leaf
    finally:
        conn.close()


def compare(endpoints, host, path, context, timeout, redirect=False):
    samples = []
    for side, endpoint in zip(("reference", "candidate"), endpoints):
        try:
            samples.append(sample(endpoint, host, path, context, timeout))
        except (OSError, http.client.HTTPException, ValueError) as error:
            return {"result": "failed", "side": side, "error": str(error)}
    (old_status, old_headers, old_cert), (new_status, new_headers, new_cert) = samples
    diff = [key for key in old_headers if new_headers[key] != old_headers[key]]
    result = {"reference": old_status, "candidate": new_status}
    if context:
        result["same_leaf"] = new_cert == old_cert
    if diff:
        result["differing_headers"] = diff
    if old_status != new_status or diff or old_cert != new_cert:
        result["result"] = "different"
    elif old_status >= 500 or old_status in (404, 405):
        result["result"] = "inconclusive"
    elif redirect and (old_status not in (301, 302, 307, 308) or not (old_headers["Location"] or "").startswith("https://")):
        result["result"] = "unexpected_redirect"
    elif old_status >= 400 and old_status not in (401, 403):
        result["result"] = "inconclusive"
    else:
        result["result"] = "matched"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--reference", type=address, required=True, help="reference HTTPS address")
    parser.add_argument("--candidate", type=address, required=True, help="candidate HTTPS address")
    parser.add_argument("--reference-http", type=address)
    parser.add_argument("--candidate-http", type=address)
    parser.add_argument("--paths", type=Path, help="JSON object mapping service names to read-only paths")
    parser.add_argument("--ca-file")
    parser.add_argument("--timeout", type=float, default=10)
    args = parser.parse_args()
    if not 0 < args.timeout <= 300:
        parser.error("timeout must be within 300 seconds")
    config = json.loads(args.config.read_text())
    paths = json.loads(args.paths.read_text()) if args.paths else {}
    if bool(args.reference_http) != bool(args.candidate_http):
        parser.error("specify both HTTP endpoints")
    if config.get("http_redirect") and not args.reference_http:
        parser.error("this configuration has an HTTP redirect; specify both HTTP endpoints")
    context = ssl.create_default_context(cafile=args.ca_file)
    context.set_alpn_protocols(["http/1.1"])
    results = []
    for route in config["routes"]:
        service = route["service"]
        path = paths.get(service, route["prefix"])
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or any(ord(c) < 32 for c in path):
            parser.error("invalid probe path")
        # A path override must still exercise the route it was given for.
        clean = path.split("?", 1)[0]
        prefix = route["prefix"]
        kind = route.get("path_match", "segment")
        matches = clean == prefix if kind == "exact" else clean.startswith(prefix) if kind == "prefix" else prefix == "/" or clean == prefix or clean.startswith(prefix + "/")
        if not matches:
            parser.error(f"probe path falls outside route for {service}")
        hosts = route.get("hosts", [])
        if not hosts:
            results.append({"service": service, "result": "requires_hostname"})
            continue
        for host in hosts:
            secure = route.get("entrypoint") != "web" and bool(config.get("tls"))
            endpoints = (args.reference, args.candidate) if secure else (args.reference_http, args.candidate_http)
            if not endpoints[0]:
                parser.error("plaintext routes require both HTTP endpoints")
            row = dict(service=service, host=host, path=path.split("?", 1)[0], scheme="https" if secure else "http")
            results.append(row | compare(endpoints, host, path, context if secure else None, args.timeout))
            if secure and config.get("http_redirect"):
                results.append(dict(row, scheme="http") | compare((args.reference_http, args.candidate_http), host, path, None, args.timeout, redirect=True))
    for row in results:
        print(json.dumps(row))
    matched = sum(row["result"] == "matched" for row in results)
    print(f"{matched}/{len(results)} comparisons matched", file=sys.stderr)
    return int(not results or matched != len(results))


if __name__ == "__main__":
    sys.exit(main())
