"""Exercise the Docker candidate exporter offline against a synthetic server topology."""

import argparse
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SENSITIVE = "fixture-secret-that-must-not-escape"

FAKE_DOCKER = """#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

records = json.loads(Path(os.environ["DOCKER_CANDIDATE_FIXTURE"]).read_text())
command, *args = sys.argv[1:]
if command == "ps":
    assert args[:3] == ["--no-trunc", "--format", "{{.ID}}"]
    filtered = args[5].removeprefix("label=com.docker.compose.project=") if "--filter" in args else None
    for record in records:
        if filtered and record["labels"].get("com.docker.compose.project") != filtered:
            continue
        if "--all" in args or record["running"]:
            print(record["id"])
elif command == "compose":
    assert args[:1] == ["-f"] and args[2:] == ["config", "--format", "json"]
    print(Path(args[1]).read_text())
elif command == "inspect":
    assert args[:3] == ["--type", "container", "--format"]
    template = args[3]
    assert ".Config.Labels" in template and ".NetworkSettings.Networks" in template
    assert ".Config.Env" not in template and ".HostConfig" not in template
    by_id = {record["id"]: record for record in records}
    for identifier in args[4:]:
        record = by_id[identifier]
        print(json.dumps([identifier, record["labels"], record["networks"] + [None]]))
else:
    sys.exit(91)
"""


def records():
    result = []
    for index in range(12):
        project = f"project-{index // 2}"
        service = f"backend-{index}"
        router = f"traefik.http.routers.site-{index}"
        backend = f"traefik.http.services.site-{index}"
        labels = {
            "com.docker.compose.project": project,
            "com.docker.compose.service": service,
            "com.example.private": SENSITIVE,
            "traefik.enable": "true",
            f"{router}.rule": f"Host(`site-{index}.example.test`)",
            f"{router}.entrypoints": "websecure",
            f"{router}.tls.certresolver": "cloudflare",
            f"{backend}.loadbalancer.server.port": str(8000 + index),
            f"{router}.service": f"site-{index}",
        }
        if index == 0:
            labels.update({
                f"{router}.tls.domains[0].main": "example.test",
                f"{router}.tls.domains[0].sans": "*.example.test",
            })
        if index == 1:
            labels.update({
                "traefik.http.routers.shared-api.rule": "Host(`site-0.example.test`) && PathPrefix(`/api`)",
                "traefik.http.routers.shared-api.tls.certresolver": "cloudflare",
                "traefik.http.routers.shared-api.tls.domains.0.main": "*.example.test",
                "traefik.http.routers.shared-api.service": "site-1",
                "traefik.http.routers.shared-api.middlewares": "strip-api,add-v1",
                "traefik.http.middlewares.strip-api.stripprefix.prefixes": "/api",
                "traefik.http.middlewares.add-v1.addprefix.prefix": "/v1",
            })
        result.append({
            "id": f"{index + 1:064x}",
            "labels": labels,
            "networks": ["web", f"{project}_default"],
            "running": index != 11,
        })
    result.append({
        "id": f"{100:064x}",
        "labels": {"traefik.enable": "false", "test.unrelated.secret": SENSITIVE},
        "networks": ["web"],
        "running": True,
    })
    return result


def write_json(path, value):
    path.write_text(json.dumps(value))


def check(binary):
    with tempfile.TemporaryDirectory(prefix="routebell-candidate-fixture-") as temp:
        folder = Path(temp)
        docker = folder / "docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o700)
        raw_path = folder / "docker.json"
        tls_path = folder / "tls.json"
        topology = records()
        acme = {"acme": {
            "domain": "example.test", "include_apex": True,
            "email": "operator@example.test", "cloudflare_zone_id": "0" * 32,
            "cloudflare_token_env": "CLOUDFLARE_DNS_API_TOKEN",
        }}

        def export(source, tls=acme, options=(), error=None):
            write_json(raw_path, source)
            write_json(tls_path, tls)
            cmd = [str(binary), "migrate", "docker",
                   "--docker", str(docker), "--exposed-by-default=false", "--provider-network", "web",
                   "--resolver", "cloudflare", "--tls", str(tls_path), "--accept-tls-domains", *options]
            completed = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30,
                                       env={**os.environ, "DOCKER_CANDIDATE_FIXTURE": str(raw_path),
                                            "CLOUDFLARE_DNS_API_TOKEN": SENSITIVE})
            assert SENSITIVE not in completed.stdout + completed.stderr
            if error is not None:
                assert completed.returncode and not completed.stdout and error in completed.stderr, completed
                return None
            assert completed.returncode == 0, completed.stderr
            return json.loads(completed.stdout)

        candidate = export(topology, options=("--https-redirect-port", "443",
                                               "--request-read-timeout-ms", "1800000", "--access-log"))
        assert len(candidate["routes"]) == 13
        assert len({host for route in candidate["routes"] for host in route["hosts"]}) == 12
        members = [member for group in candidate["groups"] for member in group["members"]]
        assert len({member["project"] for member in members}) == 6
        assert all(member["network"] == "web" for member in members)
        assert candidate["listen"] == "127.0.0.1:18443" and candidate["http_listen"] == "127.0.0.1:18080"
        assert candidate["http_redirect"] == {"port": 443, "permanent": True}
        assert (candidate["request_read_timeout_ms"], candidate["route_timeout_ms"]) == (1800000, 0)
        assert candidate["access_log"] and not candidate["tracking"]
        api = next(route for route in candidate["routes"] if route["prefix"] == "/api")
        assert api["middlewares"] == [{"type": "strip_prefix", "prefixes": ["/api"]},
                                       {"type": "add_prefix", "prefix": "/v1"}]

        running = export(topology, options=("--running-only",))
        assert len(running["routes"]) == 12 and all(route["hosts"] != ["site-11.example.test"]
                                                     for route in running["routes"])
        single = export(topology[:2])
        assert len(single["routes"]) == 3 and single["project"] == "project-0"
        mixed = copy.deepcopy(topology)
        labels = mixed[-2]["labels"]
        labels.pop("traefik.http.routers.site-11.tls.certresolver")
        labels["traefik.http.routers.site-11.entrypoints"] = "web"
        assert any(route["entrypoint"] == "web" for route in export(mixed)["routes"])
        export(mixed, options=("--https-redirect-port", "443"),
               error="global HTTPS redirect would shadow an explicitly migrated plaintext router")

        no_apex = copy.deepcopy(acme)
        no_apex["acme"]["include_apex"] = False
        export(topology, tls=no_apex, error="target TLS does not cover example.test")
        deep = copy.deepcopy(topology)
        deep[0]["labels"]["traefik.http.routers.site-0.rule"] = "Host(`deep.site-0.example.test`)"
        export(deep, error="target TLS does not cover deep.site-0.example.test")
        wildcard = copy.deepcopy(topology)
        wildcard[0]["labels"]["traefik.http.routers.site-0.tls.domains[0].sans"] = "*.nested.example.test"
        export(wildcard, error="target TLS does not cover *.nested.example.test")

        duplicate = copy.deepcopy(topology[0])
        duplicate["id"] = f"{200:064x}"
        duplicate["running"] = False
        export(topology + [duplicate], error="project-0/backend-0 has 2 containers")
        duplicate_router = copy.deepcopy(topology)
        duplicate_router[2]["labels"]["traefik.http.routers.site-0.rule"] = "Host(`other.example.test`)"
        export(duplicate_router, error="Docker-provider routers name also defined")
        for label in ("sablier.group", "io.routebell.group", "io.wayproxy.group"):
            disabled = copy.deepcopy(topology)
            disabled[-1]["labels"][label] = SENSITIVE
            export(disabled, error="lifecycle labels requiring explicit migration")
        credentials = copy.deepcopy(topology)
        credentials[0]["labels"]["traefik.http.middlewares.auth.basicauth.users"] = SENSITIVE
        export(credentials, error="middleware labels requiring separate reviewed migration")
        absent_network = copy.deepcopy(topology)
        absent_network[0]["networks"].remove("web")
        export(absent_network, error="Routebell rejected routing labels in Compose project project-0")

        # Reuse the routed member even in a single project. Include an unexposed,
        # stopped dependency when the regular inventory selects running containers.
        lifecycle = folder / "compose.json"
        base = "io.routebell.lifecycle."
        database = {"id": f"{201:064x}", "labels": {"com.docker.compose.project": "project-0",
                    "com.docker.compose.service": "db"}, "networks": ["private"], "running": False}
        services = {"backend-0": {"labels": {base+"group": "app", base+"idle-action": "stop",
                    base+"observe-only": "true", base+"ready-path": "/ready"}, "depends_on": {"db": {}}},
                    "db": {"labels": {base+"group": "app", base+"port": "5432",
                                     base+"member-idle-action": "pause"}}}
        write_json(lifecycle, {"name":"project-0", "services":services})
        flags = ("--running-only", "--lifecycle-compose", str(lifecycle))
        generated = export([topology[0], database], options=flags)
        group, = generated["groups"]
        assert generated["tracking"] and generated["routes"][0]["group"] == "app"
        assert group["observe_only"] and group["idle_action"] == "stop"
        api, db = group["members"]
        assert api["service"] == "backend-0" and api["depends_on"] == [db["service"]]
        assert (db["idle_action"], db["port"], db["network"]) == ("pause", 5432, "private")
        services["db"]["labels"][base+"observe-only"] = "false"
        write_json(lifecycle, {"name":"project-0", "services":services})
        export([topology[0], database], options=flags, error="conflicting observe-only")

        manual = {"cert": "cert.pem", "key": "key.pem"}
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-days", "1", "-subj", "/CN=fixture.test", "-addext",
                        "subjectAltName=DNS:*.example.test,DNS:example.test",
                        "-out", str(folder / manual["cert"]), "-keyout", str(folder / manual["key"])],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=10)
        static = export(topology, tls=manual)
        assert static["tls"] == {key: str(folder / value) for key, value in manual.items()}
        export(deep, tls=manual, error="target TLS does not cover deep.site-0.example.test")

    print("Docker candidate acceptance passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/debug/routebell")
    check(parser.parse_args().binary.resolve())
