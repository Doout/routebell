"""Exercise the release image on a Linux Docker host with the local Engine socket."""
import argparse
import json
import os
import subprocess
import tempfile
import time
import uuid
from pathlib import Path


def main(image):
    project = "directwake" + uuid.uuid4().hex[:10]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        member = {"service": "catalog", "project": project, "network": project + "_default",
                  "port": 8081, "ready_path": "/LICENSE"}
        config = {"listen": "0.0.0.0:8080", "admin_socket": "/tmp/admin.sock", "state_dir": "/tmp/state",
                  "request_metrics": True,
                  "groups": [{"name": "test", "compose_only": True, "tracking": False,
                              "idle_ms": 1000, "wait_ms": 5000, "max_waiters": 4, "members": [member]}],
                  "routes": [{"prefix": "/", "group": "test", "service": "catalog"}]}
        (root / "config.json").write_text(json.dumps(config))
        (root / "LICENSE").write_text("Routebell fixture\n")
        fixture_image = "python:3.13-slim-bookworm"
        backend = {"image": fixture_image, "volumes": ["./LICENSE:/www/LICENSE:ro"], "entrypoint": ["python3", "-m", "http.server", "8081",
                   "--directory", "/www"],
                   "labels": {"io.routebell.direct.port": "8081", "io.routebell.direct.idle-ms": "1500"}}
        watcher = {"image": image, "environment": {"ROUTEBELL_HOST_PROC": "/host/proc", "ROUTEBELL_DIRECT_PROJECT": project},
                   "group_add": [str(os.stat("/var/run/docker.sock").st_gid)],
                   "volumes": ["/var/run/docker.sock:/var/run/docker.sock:ro", "/proc:/host/proc:ro",
                               "./config.json:/etc/routebell/config.json:ro"]}
        client = {"image": fixture_image, "entrypoint": ["sleep", "120"]}
        (root / "compose.json").write_text(json.dumps({"services": {"watcher": watcher, "catalog": backend, "client": client}}))
        cmd = ["docker", "compose", "-p", project, "-f", str(root / "compose.json")]

        def compose(*args):
            return subprocess.check_output([*cmd, *args], text=True, timeout=45).strip()

        def wait(paused):
            cid = compose("ps", "-a", "-q", "catalog")
            until = time.monotonic() + 15
            while time.monotonic() < until:
                state = subprocess.check_output(["docker", "inspect", "-f", "{{.State.Paused}}", cid], text=True).strip()
                if (state == "true") == paused:
                    return
                time.sleep(.1)
            raise RuntimeError(f"expected paused={paused}")

        try:
            compose("up", "-d")
            for url in ("http://catalog:8081/LICENSE", "http://watcher:8080/LICENSE"):
                wait(True)
                # Container state becomes observable before Docker delivers the event.
                time.sleep(.5)
                script = "import sys,urllib.request; assert urllib.request.urlopen(sys.argv[1],timeout=4).status == 200"
                compose("exec", "-T", "client", "python3", "-c", script, url)
                wait(False)
                print("HTTP 200 from sleeping service via", url)
                if "catalog:" in url:
                    compose("up", "-d", "--force-recreate", "--no-deps", "catalog")
            # Allow the body to drain into the metrics writer.
            until = time.monotonic() + 3
            while time.monotonic() < until:
                rows = compose("logs", "--no-log-prefix", "watcher").splitlines()
                calls = [json.loads(row) for row in rows if row.startswith("{")]
                if any(r.get("event") == "http_request" and r["state"] == "warm"
                       and r["status"] == 200 and r["output_bytes"] > 0 for r in calls):
                    print("Paused backend request", next(r for r in calls if r.get("state") == "warm"))
                    break
                time.sleep(.1)
            else:
                raise RuntimeError("Expected a completed warm request")
            wait(True)
            compose("stop", "watcher")
            wait(False)

            # The same enrolled backend must remain running even with direct labels present.
            config["groups"][0]["observe_only"] = True
            (root / "config.json").write_text(json.dumps(config))
            compose("start", "watcher")
            def observation_actions():
                rows = compose("logs", "--no-log-prefix", "watcher").splitlines()
                return [r["action"] for r in (json.loads(row) for row in rows if row.startswith("{"))
                        if r.get("event") == "lifecycle" and r["group"] == "test"]

            until = time.monotonic() + 10
            while "would_sleep" not in observation_actions():
                if time.monotonic() >= until:
                    raise RuntimeError("Expected observe-only idle transition")
                time.sleep(.2)
            cid = compose("ps", "-q", "catalog")
            def backend_state():
                return subprocess.check_output(["docker", "inspect", "-f",
                    "{{.State.Status}} {{.State.StartedAt}}", cid], text=True).strip()
            before = backend_state()
            assert before.startswith("running "), before
            compose("exec", "-T", "client", "python3", "-c", script, "http://watcher:8080/LICENSE")
            assert backend_state() == before
            assert observation_actions().count("would_wake") == 1
            print("Observe-only recorded sleep and wake while the backend stayed running")
        except Exception:
            print(compose("logs", "--tail", "40", "watcher"))
            raise
        finally:
            compose("down", "-t", "1")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    main(parser.parse_args().image)
