#!/usr/bin/env python3
"""Serve Routebell metrics from the local system journal on IPv4 loopback."""
import argparse
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import re
import subprocess
import threading
from urllib.parse import parse_qs, urlsplit

ROUTES = {"/v1/metrics/" + view: view for view in ("calls", "traffic", "summary")}
MAX_SCAN = 10000


def number(params, key, default, maximum):
    raw = params.get(key, [str(default)])[0]
    if not raw.isascii() or not raw.isdecimal() or len(raw) > 8:
        raise ValueError(f"invalid {key}")
    value = int(raw)
    if not 1 <= value <= maximum:
        raise ValueError(f"{key} must be between 1 and {maximum}")
    return value


def options(view, query):
    params = parse_qs(query, keep_blank_values=True, strict_parsing=True, max_num_fields=3) if query else {}
    allowed = {"seconds", "service"}
    if view != "summary":
        allowed.add("limit")
    if params.keys() - allowed or any(len(v) != 1 for v in params.values()):
        raise ValueError("unknown or repeated query parameter")
    service = params.get("service", [None])[0]
    if service is not None and not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", service):
        raise ValueError("invalid service")
    return number(params, "seconds", 900, 86400), service, number(params, "limit", 100, 1000)


def journal(seconds):
    # journalctl applies the time, tag and count bounds before returning data.
    cmd = ["journalctl", "--no-pager", "--reverse", "-n", str(MAX_SCAN + 1),
           "--since", f"{seconds} seconds ago", "-t", "routebell", "-t", "routebell-wire",
           "--output-fields=MESSAGE", "-o", "json"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE) as process:
        try:
            for line in process.stdout:
                yield line
            if process.wait() != 0:
                raise OSError("journal read failed")
        finally:
            if process.poll() is None:
                process.terminate()


def percentile(values, p):
    return sorted(values)[math.ceil(len(values) * p) - 1] if values else None


def summary(service, state, rows):
    headers = [r["headers_us"] for r in rows if r.get("headers_us") is not None]
    elapsed = [r["elapsed_us"] for r in rows if r["complete"]]
    return dict(service=service, state=state, calls=len(rows),
                errors_5xx=sum((r["status"] or 0) >= 500 for r in rows),
                incomplete=sum(not r["complete"] for r in rows),
                headers_p50_us=percentile(headers, .5), headers_p95_us=percentile(headers, .95),
                elapsed_p95_us=percentile(elapsed, .95),
                input_bytes=sum(r["input_bytes"] for r in rows),
                output_bytes=sum(r["output_bytes"] for r in rows))


def report(view, seconds, service, limit, lines):
    groups = defaultdict(list)
    data = []
    truncated = False
    for i, line in enumerate(lines):
        if i == MAX_SCAN:
            truncated = True
            break
        try:
            entry = json.loads(line)
            r = json.loads(entry["MESSAGE"])
            at_us = int(entry["__REALTIME_TIMESTAMP"])
        except (ValueError, KeyError, TypeError):
            continue
        if not isinstance(r, dict):
            continue
        event = r.get("event")
        name = r.get("service", "host-ports")
        if service is not None and name != service:
            continue
        if view == "traffic":
            if event not in ("wire_traffic", "http_traffic") or r["interval_us"] <= 0:
                continue
            r.update(service=name, input_Bps=r["input_bytes"] * 1e6 / r["interval_us"],
                     output_Bps=r["output_bytes"] * 1e6 / r["interval_us"])
        elif event != "http_request":
            continue
        if view == "summary":
            groups[name, r["state"]].append(r)
        elif len(data) == limit:
            truncated = True
            break
        else:
            data.append({"at_unix_us": at_us, **r})
    if view == "summary":
        data = [summary(*key, rows) for key, rows in sorted(groups.items())]
    return {"seconds": seconds, "truncated": truncated, view: data}


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, data):
        payload = json.dumps(data, separators=(",", ":")).encode() + b"\n"
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        port = self.server.server_port
        hosts = {"localhost", "127.0.0.1", f"localhost:{port}", f"127.0.0.1:{port}"}
        values = self.headers.get_all("Host", [])
        if len(values) != 1 or values[0] not in hosts:
            return self.reply(403, {"error": "local Host required"})
        try:
            path = urlsplit(self.path)
        except ValueError:
            return self.reply(400, {"error": "invalid URL"})
        view = ROUTES.get(path.path)
        if not view or path.netloc or path.scheme:
            return self.reply(404, {"error": "unknown endpoint"})
        try:
            seconds, service, limit = options(view, path.query)
        except ValueError as error:
            return self.reply(400, {"error": str(error)})
        if not self.server.readers.acquire(blocking=False):
            return self.reply(503, {"error": "metrics queries busy"})
        try:
            rows = journal(seconds)
            try:
                result = report(view, seconds, service, limit, rows)
            finally:
                rows.close()
        except (OSError, subprocess.SubprocessError):
            return self.reply(503, {"error": "journal unavailable"})
        finally:
            self.server.readers.release()
        self.reply(200, result)


class MetricsServer(ThreadingHTTPServer):
    def __init__(self, port):
        super().__init__(("127.0.0.1", port), Handler)
        self.readers = threading.BoundedSemaphore(2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9187)
    with MetricsServer(parser.parse_args().port) as server:
        server.serve_forever()
