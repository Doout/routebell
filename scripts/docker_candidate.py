#!/usr/bin/env python3
"""Export a private Routebell candidate from a local Traefik Docker label snapshot."""

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import json
import os
from pathlib import Path

from compose_lifecycle import apply_groups
import re
import shutil
import subprocess
import sys
import tempfile


IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
CONTAINER_ID = re.compile(r"[a-f0-9]{64}\Z")
DOCKER_OBJECT = re.compile(r"traefik\.http\.(routers|services|middlewares)\.([^.]+)\.")
TLS_DOMAIN = re.compile(r"traefik\.http\.routers\.[^.]+\.tls\.domains(?:\.[0-9]+|\[[0-9]+\])\.(main|sans)\Z")
MIDDLEWARE_TYPE = re.compile(r"traefik\.http\.middlewares\.[^.]+\.([^.]+)\.")
SAFE_MIDDLEWARES = {"stripprefix", "addprefix", "replacepath", "redirectscheme"}
TLS_FIELDS = re.compile(r"traefik\.http\.routers\.[^.]+\.tls\Z")
TRUE = {"true", "True", "TRUE", "1", "t", "T"}
FALSE = {"false", "False", "FALSE", "0", "f", "F"}
# Ask Docker for only labels and network names. Never request the inspect document.
INSPECT_FORMAT = (
    "[{{json .Id}},{{json .Config.Labels}},"
    "[{{range $name, $net := .NetworkSettings.Networks}}{{json $name}},{{end}}null]]"
)


class ExportError(Exception):
    pass


@dataclass
class Snapshot:
    project: str
    service: str
    networks: tuple[str, ...]
    labels: dict[str, str]


def command(args, failure, *, data=None):
    try:
        result = subprocess.run(
            args, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=False, timeout=45,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise ExportError(failure) from None
    if result.returncode:
        raise ExportError(failure)
    return result.stdout


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def parse_json(data, failure):
    try:
        return json.loads(data, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError, RecursionError):
        raise ExportError(failure) from None


def listed_ids(docker, running_only, project=None):
    args = [docker, "ps", "--no-trunc", "--format", "{{.ID}}"]
    if not running_only:
        args.append("--all")
    if project is not None:
        args.extend(("--filter", f"label=com.docker.compose.project={project}"))
    identifiers = command(args, "Docker could not list containers").decode("ascii", errors="replace").splitlines()
    if any(not CONTAINER_ID.fullmatch(value) for value in identifiers) or len(set(identifiers)) != len(identifiers):
        raise ExportError("Docker returned an invalid container ID list")
    return set(identifiers)


def parse_record(data, requested):
    record = parse_json(data, "Docker returned invalid projected inspect JSON")
    if not isinstance(record, list) or len(record) != 3:
        raise ExportError("Docker returned unexpected inspect fields")
    container, labels, networks = record
    if not isinstance(container, str) or container not in requested:
        raise ExportError("Docker inspect did not match the selected container IDs")
    if labels is None:
        labels = {}
    if not isinstance(labels, dict) or any(not isinstance(value, str) for value in labels.values()):
        raise ExportError("Docker returned invalid container labels")
    if not isinstance(networks, list) or networks[-1:] != [None] or any(
        not isinstance(value, str) or not IDENTIFIER.fullmatch(value) for value in networks[:-1]
    ):
        raise ExportError("Docker returned invalid network membership")
    if any(label.lower().startswith(("sablier.", "sablierapp.dev/"))
           or label in {"io.routebell.group", "io.wayproxy.group"}
           for label in labels):
        raise ExportError(f"container {container[:12]} has lifecycle labels requiring explicit migration")

    routing = {}
    for key, value in labels.items():
        key = key.lower()
        if not key.startswith("traefik."):
            continue
        if key in routing:
            raise ExportError(f"container {container[:12]} has duplicate case-insensitive Traefik labels")
        routing[key] = value
    exposed = routing.get("traefik.enable", "false")
    if exposed not in TRUE | FALSE:
        raise ExportError(f"container {container[:12]} has an invalid traefik.enable label")
    enabled = exposed in TRUE
    project = labels.get("com.docker.compose.project")
    service = labels.get("com.docker.compose.service")
    one_off = labels.get("com.docker.compose.oneoff", "false").lower() == "true"
    if one_off or not project or not service:
        if enabled:
            raise ExportError(f"container {container[:12]} is exposed without ordinary Compose service labels")
        return container, None
    if not IDENTIFIER.fullmatch(project) or not IDENTIFIER.fullmatch(service):
        if enabled:
            raise ExportError(f"container {container[:12]} has invalid Compose project or service labels")
        return container, None
    if enabled:
        for label in routing:
            middleware = MIDDLEWARE_TYPE.match(label)
            if middleware and middleware[1] not in SAFE_MIDDLEWARES:
                raise ExportError(f"{project}/{service} has middleware labels requiring separate reviewed migration")
    return container, Snapshot(project, service, tuple(networks[:-1]), routing if enabled else {})


def snapshot(docker, running_only, lifecycle_projects=()):
    def selection():
        ids = listed_ids(docker, running_only)
        if running_only:
            for project in lifecycle_projects:
                ids.update(listed_ids(docker, False, project))
        return ids

    selected = selection()
    records = {}
    order = sorted(selected)
    for offset in range(0, len(order), 128):
        batch = order[offset:offset + 128]
        raw = command([docker, "inspect", "--type", "container", "--format", INSPECT_FORMAT, *batch],
                      "Docker could not inspect the selected containers")
        for line in raw.splitlines():
            identifier, record = parse_record(line, batch)
            if identifier in records:
                raise ExportError("Docker returned a duplicate container inspection")
            records[identifier] = record
    if set(records) != selected or selection() != selected:
        raise ExportError("Docker containers changed while reading the snapshot; retry the export")
    return [record for record in records.values() if record is not None]


def project_inputs(records):
    counts = Counter((record.project, record.service) for record in records)
    projects = defaultdict(dict)
    owners = {}
    for record in records:
        if not record.labels:
            continue
        project, service = record.project, record.service
        if counts[project, service] != 1:
            raise ExportError(f"{project}/{service} has {counts[project, service]} containers in the snapshot")
        for key in record.labels:
            match = DOCKER_OBJECT.match(key)
            if match:
                kind, name = match.groups()
                owner = owners.setdefault((kind, name), (project, service))
                if owner != (project, service):
                    raise ExportError(f"{project}/{service} has a Docker-provider {kind} name also defined by {owner[0]}/{owner[1]}")
        projects[project][service] = {
            "labels": record.labels,
            "networks": {network: None for network in record.networks},
            "scale": counts[project, service],
        }
    if not projects:
        raise ExportError("no explicitly exposed Compose services found")
    return {
        project: {
            "name": project,
            "services": services,
            "networks": {
                network: {"name": network}
                for spec in services.values()
                for network in spec["networks"]
            },
        }
        for project, services in projects.items()
    }


def required_domains(project):
    domains = set()
    secure = False
    for service in project["services"].values():
        for label, value in service["labels"].items():
            match = TLS_DOMAIN.fullmatch(label)
            if match:
                secure = True
                values = [value] if match[1] == "main" else [part.strip() for part in value.split(",")]
                domains.update(dns_name(name) for name in values)
            elif TLS_FIELDS.fullmatch(label) and value in TRUE:
                secure = True
            elif label.startswith("traefik.http.routers.") and label.endswith(".tls.certresolver"):
                secure = True
    return secure, domains


def dns_name(value):
    if not isinstance(value, str):
        raise ExportError("invalid DNS identifier in source or target TLS configuration")
    value = value.lower()
    bare = value.removeprefix("*.")
    label = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
    if len(bare) > 253 or not all(label.fullmatch(part) for part in bare.split(".")):
        raise ExportError("invalid DNS identifier in source or target TLS configuration")
    return value


def covered(name, names):
    if name in names:
        return True
    left, dot, suffix = name.partition(".")
    return left != "*" and bool(dot) and f"*.{suffix}" in names


def absolutize_tls(path):
    try:
        raw = path.read_bytes()
    except OSError:
        raise ExportError("cannot read the target TLS JSON file") from None
    tls = parse_json(raw, "invalid target TLS JSON")
    if not isinstance(tls, dict):
        raise ExportError("target TLS JSON must contain a Routebell TLS object")

    def normalize(obj, fields):
        for field in fields:
            if field not in obj or obj[field] is None:
                continue
            value = obj[field]
            if not isinstance(value, str) or not value or "\x00" in value:
                raise ExportError("invalid path in target TLS JSON")
            obj[field] = str(path.parent / value)

    normalize(tls, ("cert", "key", "imported"))
    if "certificates" in tls:
        pairs = tls["certificates"]
        if not isinstance(pairs, list) or not all(isinstance(pair, dict) for pair in pairs):
            raise ExportError("invalid certificate pairs in target TLS JSON")
        for pair in pairs:
            normalize(pair, ("cert", "key"))
    return tls


def certificate_names(openssl, *, certificate=None, chain=None):
    args = [openssl, "x509", "-noout", "-ext", "subjectAltName", "-checkend", "0"]
    if certificate is not None:
        args.extend(("-in", certificate))
    output = command(args, "a configured TLS certificate is expired or invalid", data=chain)
    names = set()
    for value in re.findall(rb"(?:^|[\s,])DNS:([^\s,]+)", output):
        try:
            names.add(dns_name(value.decode("ascii")))
        except UnicodeError:
            raise ExportError("a target certificate has an invalid DNS identifier") from None
    return names


def tls_names(tls):
    acme = tls.get("acme")
    if acme is not None:
        if not isinstance(acme, dict):
            raise ExportError("invalid ACME object in target TLS JSON")
        domain = dns_name(acme.get("domain"))
        if domain.startswith("*."):
            raise ExportError("target ACME domain must be the base DNS name")
        return {f"*.{domain}", domain} if acme.get("include_apex", False) else {f"*.{domain}"}
    openssl = shutil.which("openssl")
    if openssl is None:
        print("Static TLS coverage must be verified by the canary because OpenSSL is unavailable.", file=sys.stderr)
        return None
    try:
        if "imported" in tls:
            raw = Path(tls["imported"]).read_bytes()
            identities = parse_json(raw, "invalid Routebell certificate bundle")
            if not isinstance(identities, list) or not identities:
                raise ExportError("Routebell certificate bundle contains no certificates")
            chains = [identity.get("chain") if isinstance(identity, dict) else None for identity in identities]
            if any(not isinstance(chain, str) for chain in chains):
                raise ExportError("invalid certificate chain in Routebell bundle")
            return set().union(*(certificate_names(openssl, chain=chain.encode()) for chain in chains))
        pairs = tls.get("certificates", [tls])
        names = set()
        for pair in pairs:
            path = Path(pair["cert"])
            path.stat()
            names.update(certificate_names(openssl, certificate=path))
        return names
    except FileNotFoundError:
        print("Static TLS coverage must be verified by the canary because a certificate file is missing.", file=sys.stderr)
        return None
    except (OSError, KeyError, TypeError, UnicodeError):
        raise ExportError("cannot read configured TLS certificates") from None


def write_private(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as output:
        json.dump(data, output)


def export(args):
    specs = {}
    for compose in args.lifecycle_compose:
        raw = command([args.docker, "compose", "-f", compose, "config", "--format", "json"],
                      "could not resolve lifecycle Compose labels")
        model = parse_json(raw, "invalid lifecycle Compose model")
        project = model["name"]
        if not IDENTIFIER.fullmatch(project) or project in specs:
            raise ExportError("invalid or duplicate lifecycle Compose project")
        specs[project] = model["services"]
    records = snapshot(args.docker, args.running_only, specs)
    projects = project_inputs(records)
    tls = absolutize_tls(args.tls)
    expected_domains = set()
    candidates = []
    with tempfile.TemporaryDirectory(prefix="routebell-docker-candidate-") as directory:
        folder = Path(directory)
        tls_path = folder / "tls.json"
        write_private(tls_path, tls)
        for index, (project, data) in enumerate(sorted(projects.items())):
            secure, domains = required_domains(data)
            expected_domains.update(domains)
            input_path = folder / f"source-{index}.json"
            candidate = folder / f"candidate-{index}.json"
            write_private(input_path, data)
            options = ["--exposed-by-default=false", "--provider-network", args.provider_network,
                       "--resolver", args.resolver, "--accept-tls-domains"]
            if secure:
                options.extend(("--tls", tls_path))
            raw = command([args.routebell, "migrate", "export", input_path, *options],
                          f"Routebell rejected routing labels in Compose project {project}")
            config = parse_json(raw, "Routebell export did not return JSON")
            write_private(candidate, config)
            candidates.append(candidate)
        if len(candidates) > 1:
            raw = command([args.routebell, "migrate", "merge", *candidates],
                          "Routebell could not merge the projects; review their service names and route overlap")
            config = parse_json(raw, "Routebell merge did not return JSON")

    if not isinstance(config, dict) or not config.get("tls"):
        raise ExportError("source snapshot has no HTTPS routes for the required target TLS configuration")
    routes = config["routes"]
    for route in routes:
        hosts = route["hosts"]
        if route["entrypoint"] == "websecure" and not hosts:
            raise ExportError("cannot verify TLS coverage for an HTTPS router without a Host rule")
        expected_domains.update(dns_name(host) for host in hosts)
    names = tls_names(tls)
    if names is not None:
        missing = sorted(name for name in expected_domains if not covered(name, names))
        if missing:
            raise ExportError("target TLS does not cover " + ", ".join(missing))
    if "acme" not in tls:
        print("Verify the served certificate, chain and SNI for all route names at the canary.", file=sys.stderr)

    if args.https_redirect_port is not None:
        if any(route["entrypoint"] == "web" for route in routes):
            raise ExportError("global HTTPS redirect would shadow an explicitly migrated plaintext router")
        config.setdefault("http_listen", "127.0.0.1:18080")
        config["http_redirect"] = {"port": args.https_redirect_port, "permanent": True}
    if args.request_read_timeout_ms is not None:
        config["request_read_timeout_ms"] = args.request_read_timeout_ms
        config["route_timeout_ms"] = 0
    if args.access_log:
        config["access_log"] = True
    try:
        apply_groups(config, specs, records)
    except ValueError as error:
        raise ExportError(str(error)) from None
    return config


def integer_in_range(limit):
    def parse(text):
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError("expected an integer") from None
        if not 1 <= value <= limit:
            raise argparse.ArgumentTypeError(f"expected a value between 1 and {limit}")
        return value
    return parse


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--routebell", required=True, help="Path or command name of the built Routebell binary.")
    parser.add_argument("--docker", default="docker", help="Docker CLI command (default: docker).")
    parser.add_argument("--exposed-by-default", choices=["false"], required=True,
                        help="Confirm the source Docker provider sets exposedByDefault=false.")
    parser.add_argument("--provider-network", required=True, help="Source Docker provider default network.")
    parser.add_argument("--resolver", required=True, help="Name of the source Traefik certificate resolver.")
    parser.add_argument("--tls", type=Path, required=True, help="Absolute path to the target Routebell TLS JSON.")
    parser.add_argument("--accept-tls-domains", action="store_true", required=True,
                        help="Acknowledge that certificates are now managed through the target TLS configuration.")
    parser.add_argument("--lifecycle-compose", type=Path, action="append", default=[],
                        help="Read Routebell lifecycle labels from a Compose file and include its stopped services.")
    parser.add_argument("--running-only", action="store_true", help="Exclude exited containers from this snapshot.")
    parser.add_argument("--https-redirect-port", type=integer_in_range(65535),
                        help="Enable a loopback HTTP listener with a permanent redirect to this HTTPS port.")
    parser.add_argument("--request-read-timeout-ms", type=integer_in_range(86_400_000),
                        help="Set the request read timeout and disable the route-wide deadline.")
    parser.add_argument("--access-log", action="store_true", help="Enable Routebell access logging.")
    args = parser.parse_args()
    if not args.tls.is_absolute():
        parser.error("--tls requires an absolute path")
    if not IDENTIFIER.fullmatch(args.provider_network):
        parser.error("invalid source provider network name")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", args.resolver):
        parser.error("invalid source resolver name")
    try:
        candidate = export(args)
        output = json.dumps(candidate, indent=2) + "\n"
        sys.stdout.write(output)
    except ExportError as error:
        print(f"Export blocked: {error}", file=sys.stderr)
        return 1
    except (OSError, KeyError, TypeError, ValueError):
        print("Export blocked: could not read or validate the migration inputs", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
