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
        member = {"service": "prowlarr", "project": project, "network": project + "_default",
                  "port": 9696, "ready_path": "/LICENSE"}
        config = {"listen": "0.0.0.0:8080", "admin_socket": "/tmp/admin.sock", "state_dir": "/tmp/state",
                  "groups": [{"name": "test", "compose_only": True, "tracking": False,
                              "idle_ms": 1000, "wait_ms": 5000, "max_waiters": 4, "members": [member]}],
                  "routes": [{"prefix": "/", "group": "test", "service": "prowlarr"}]}
        (root / "config.json").write_text(json.dumps(config))
        backend = {"image": image, "entrypoint": ["python3", "-m", "http.server", "9696",
                   "--directory", "/usr/share/doc/routebell"],
                   "labels": {"io.routebell.direct.port": "9696", "io.routebell.direct.idle-ms": "1500"}}
        watcher = {"image": image, "environment": {"ROUTEBELL_HOST_PROC": "/host/proc", "ROUTEBELL_DIRECT_PROJECT": project},
                   "group_add": [str(os.stat("/var/run/docker.sock").st_gid)],
                   "volumes": ["/var/run/docker.sock:/var/run/docker.sock:ro", "/proc:/host/proc:ro",
                               "./config.json:/etc/routebell/config.json:ro"]}
        client = {"image": image, "entrypoint": ["sleep", "120"]}
        (root / "compose.json").write_text(json.dumps({"services": {"watcher": watcher, "prowlarr": backend, "client": client}}))
        cmd = ["docker", "compose", "-p", project, "-f", str(root / "compose.json")]

        def compose(*args):
            return subprocess.check_output([*cmd, *args], text=True, timeout=45).strip()

        def wait(paused):
            cid = compose("ps", "-a", "-q", "prowlarr")
            until = time.monotonic() + 15
            while time.monotonic() < until:
                state = subprocess.check_output(["docker", "inspect", "-f", "{{.State.Paused}}", cid], text=True).strip()
                if (state == "true") == paused:
                    return
                time.sleep(.1)
            raise RuntimeError(f"expected paused={paused}")

        try:
            compose("up", "-d")
            for url in ("http://prowlarr:9696/LICENSE", "http://watcher:8080/LICENSE"):
                wait(True)
                script = "import sys,urllib.request; assert urllib.request.urlopen(sys.argv[1],timeout=4).status == 200"
                compose("exec", "-T", "client", "python3", "-c", script, url)
                wait(False)
                print("HTTP 200 from sleeping service via", url)
                if "prowlarr:" in url:
                    compose("up", "-d", "--force-recreate", "--no-deps", "prowlarr")
            wait(True)
            compose("stop", "watcher")
            wait(False)
        except Exception:
            print(compose("logs", "--tail", "40", "watcher"))
            raise
        finally:
            compose("down", "-t", "1")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    main(parser.parse_args().image)
