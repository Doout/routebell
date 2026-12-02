"""Test container startup, idle shutdown and recovery through the proxy."""
import argparse
import concurrent.futures
import http.client
import json
import socket
import struct
import time
import tempfile
from pathlib import Path

from lab import PORT, ROOT, Lab, dump, poll, run


class Checks:
    def __init__(self, lab):
        self.lab = lab
        self.tls = lab.tls()
        self.results = {}

    def connection(self):
        return http.client.HTTPSConnection("127.0.0.1", PORT, timeout=7, context=self.tls)

    def request(self, path, method="GET", body=None):
        start = time.monotonic_ns()
        c = self.connection()
        try:
            c.request(method, path, body=body, headers={"Authorization": "Bearer fixture-token"})
            res = c.getresponse()
            data = res.read()
            return res.status, data, (time.monotonic_ns() - start) / 1e6
        finally:
            c.close()

    def group(self):
        return self.lab.status()["groups"]["warehouse"]

    def state(self, value):
        return poll(lambda: self.group()["state"] == value, 12)

    def waiters(self, count, seconds=2):
        return poll(lambda: self.group()["waiters"] == count, seconds)

    def first_wake(self):
        started = time.time_ns()
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            fut = [pool.submit(self.request, "/" + name + "/auth?probe=1") for name in ["catalog", "inventory"]]
            responses = [f.result() for f in fut]
        group = self.group()
        assert group["wakes"] == 1, group
        for svc, (code, body, _) in zip(self.lab.members, responses):
            parsed = json.loads(body)
            assert (code, parsed["service"], parsed["path"], parsed["auth"]) == (
                200, svc, "/auth?probe=1", "Bearer fixture-token"), (code, body)
        ended = time.time_ns()
        events = run("docker", "events", "--since", f"{started / 1e9:.9f}", "--until", f"{ended / 1e9:.9f}",
                     "--filter", "type=container", "--filter", "event=start", "--filter",
                     "label=com.docker.compose.project=" + self.lab.project, "--format", "{{json .}}")
        starts = {}
        for line in events.splitlines():
            e = json.loads(line)
            name = e["Actor"]["Attributes"]["com.docker.compose.service"]
            starts.setdefault(name, []).append(e["timeNano"])
        assert {s: len(ts) for s, ts in starts.items()} == {s: 1 for s in self.lab.members}, starts
        evidence = []
        for svc, (code, body, elapsed_ms) in zip(self.lab.members, responses):
            ready_ns = int((self.lab.data / (svc + ".ready-ns")).read_text())
            arrived_ns = json.loads(body)["received_ns"]
            evidence.append(dict(service=svc, status=code, client_elapsed_ms=elapsed_ms,
                start_event_ms=(starts[svc][0] - started) / 1e6, first_ready_probe_ms=(ready_ns - started) / 1e6,
                backend_received_ms=(arrived_ns - started) / 1e6, client_start_epoch_ns=started,
                docker_start_epoch_ns=starts[svc][0], first_ready_epoch_ns=ready_ns, backend_received_epoch_ns=arrived_ns))
        self.results["cold_concurrent_auth_rewrite"] = dict(responses=evidence, group=group, start_events=starts)
        before = self.lab.status()["counters"]
        for _ in range(12):
            assert self.request("/inventory/small")[0] == 200
        after = self.lab.status()["counters"]
        delta = {k: after[k] - before[k] for k in before}
        assert all(delta[k] == 0 for k in ("docker_calls", "management_rpcs", "persistent_writes")), delta
        assert delta["forwarded"] == 12, delta
        self.results["warm_counters"] = delta

    def post_and_queue(self):
        self.state("asleep")
        count = self.lab.data / "catalog-api.count"
        before = int(count.read_text()) if count.exists() else 0
        code, body, elapsed = self.request("/catalog/count", "POST", "persist once")
        assert code == 201 and json.loads(body) == {"count": before + 1, "body": "persist once"}, (code, body)
        assert int(count.read_text()) == before + 1
        self.results["cold_post"] = dict(before=before, after=int(count.read_text()), elapsed_ms=elapsed)
        self.state("asleep")
        hold = self.lab.data / "inventory-api.hold"
        hold.touch()
        c = self.connection()
        try:
            c.request("GET", "/inventory/auth")
            self.waiters(1)
            # A ready dependency can serve callers while inventory's probe is blocked.
            assert self.request("/catalog/auth")[0] == 200
            self.waiters(1)
            c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            c.close()
            t = time.monotonic()
            self.waiters(0, 1.5)
            self.results["cancelled_waiter_release_ms"] = (time.monotonic() - t) * 1000
            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                waiting = [pool.submit(self.request, "/inventory/auth") for _ in range(2)]
                self.waiters(2)
                code, body, elapsed = self.request("/inventory/auth")
                assert code == 429 and elapsed < 1500 and body, (code, body, elapsed)
                errors = [f.result() for f in waiting]
            for status, text, ms in errors:
                assert status in (503, 504) and text and ms <= 4750, (status, text, ms)
            self.results["queue_and_readiness"] = dict(full_http=code, full_ms=elapsed,
                    failed=[dict(code=s, text=t.decode(), ms=m) for s, t, m in errors])
        finally:
            c.close()
            hold.unlink(missing_ok=True)
        recovered = self.request("/inventory/auth")
        assert recovered[0] == 200, recovered
        self.results["readiness_recovery_http"] = recovered[0]

    def stream_and_race(self):
        c = self.connection()
        try:
            c.request("GET", "/catalog/stream?chunks=900&delay=0.01")
            r = c.getresponse()
            assert r.status == 200 and len(r.read(1024)) == 1024
            time.sleep(2.1)  # idle policy is 1.1 seconds
            group = self.group()
            assert group["active"] == 1 and group["state"] == "awake", group
            assert all(self.lab.inspect(s)["State"]["Running"] for s in self.lab.members)
            self.results["stream_held"] = dict(open_s=2.1, state=group["state"], active=group["active"])
            r.close()
        finally:
            c.close()
        self.state("asleep")
        self.results["after_disconnect"] = self.group()["state"]
        slow = self.lab.data / "inventory-api.slow-stop"
        slow.touch()
        try:
            assert self.request("/inventory/auth")[0] == 200
            self.state("stopping")
            code, body, elapsed = self.request("/inventory/auth")
            assert code == 200 and elapsed < 4100, (code, body, elapsed)
            self.results["stop_race"] = dict(code=code, elapsed_ms=elapsed)
        finally:
            slow.unlink(missing_ok=True)

    def restart_replace(self):
        with self.lab.proxy():
            self.state("asleep")
            assert all(not self.lab.inspect(s)["State"]["Running"] for s in self.lab.members)
            assert self.request("/inventory/auth")[0] == 200
            self.lab.ctl("maintenance", "warehouse")
            self.state("maintenance")
        with self.lab.proxy():
            self.state("maintenance")
            res = self.request("/catalog/auth")
            assert res[0] == 503 and b"maintenance" in res[1].lower(), res
            assert all(not self.lab.inspect(s)["State"]["Running"] for s in self.lab.members)
            self.lab.ctl("resume", "warehouse")
            res = self.request("/catalog/auth")
            assert res[0] == 200, res
            old = json.loads(res[1])["hostname"]
            self.lab.compose("up", "-d", "--force-recreate", "--no-deps", "catalog-api")
            new = self.lab.inspect("catalog-api")["Config"]["Hostname"]
            assert old != new, (old, new)
            def replacement():
                code, body, _ = self.request("/catalog/auth")
                return code == 200 and json.loads(body)["hostname"] == new
            poll(replacement, 7)
            self.results["restarts"] = dict(auto_woke=True, maintenance_http=503, resumed_http=200)
            self.results["recreate"] = dict(previous=old, replacement=new)

    def run(self):
        self.lab.compose("create")
        # Give the unenrolled service a real exited state, then compare its timestamps.
        bystander_id = self.lab.cid("bystander")
        run("docker", "start", bystander_id)
        run("docker", "stop", "-t", "0", bystander_id)
        before = self.lab.inspect("bystander")
        with self.lab.proxy():
            self.state("asleep")
            self.first_wake()
            self.post_and_queue()
            self.stream_and_race()
            self.state("asleep")
        self.restart_replace()
        after = self.lab.inspect("bystander")
        assert before["Id"] == after["Id"] and before["State"] == after["State"]
        self.results["unrelated_exited_container"] = dict(id=after["Id"], state=after["State"]["Status"],
                                                         finished_at=after["State"]["FinishedAt"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, default=ROOT / "fixture/results/acceptance.json")
    args = p.parse_args()
    folder = ROOT / "fixture/.run"
    folder.mkdir(parents=True, exist_ok=True)
    lab = Lab(tempfile.mkdtemp(prefix="acceptance-", dir=folder))
    lab.generate()
    with lab.exclusive():
        checks = Checks(lab)
        try:
            checks.run()
            checks.results["passed"] = True
        finally:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            dump(args.output, checks.results)
            lab.compose("down")
    print(args.output)
    print(json.dumps(checks.results, indent=2))


if __name__ == "__main__":
    main()
