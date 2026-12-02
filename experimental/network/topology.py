"""Render the IPv4 pilot topology from resolved Compose services and their labels."""

import argparse
import fcntl
import ipaddress
import json
import os
import re
from pathlib import Path


def render(project, services, subnet, reservations):
    pool = ipaddress.IPv4Network(subnet)
    if pool.prefixlen != 24 or not any(
        pool.subnet_of(ipaddress.IPv4Network(block))
        for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise ValueError("choose a private /24 for the managed network")
    prefix = "io.routebell.network."
    selected = {}
    for name, service in sorted(services.items()):
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", name):
            raise ValueError("invalid Compose service name")
        if service.get("network_mode") == "host":
            continue
        if service.get("network_mode") or set(service.get("networks", {})) - {
            "default"
        }:
            raise ValueError(f"{name} requires single-network attachment")
        if service.get("ports") or service.get("dns"):
            raise ValueError(f"{name} has published ports or an existing resolver")
        network = (service.get("networks") or {}).get("default") or {}
        if network:
            raise ValueError(f"{name} has explicit endpoint options")
        labels = {
            k[len(prefix) :]: v
            for k, v in service.get("labels", {}).items()
            if k.startswith(prefix)
        }
        if labels:
            if "port" not in labels or labels.keys() - {
                "port",
                "group",
                "idle-ms",
                "idle-action",
                "ready-path",
            }:
                raise ValueError(f"{name} has incomplete or unknown network labels")
            selected[name] = labels
    if not selected:
        raise ValueError("no labeled Compose services")
    if len(set(reservations.values())) != len(reservations) or any(
        type(i) is not int or not 2 <= i < 128 for i in reservations.values()
    ):
        raise ValueError("invalid saved service reservations")
    slots = dict(reservations)
    available = iter(i for i in range(2, 128) if i not in slots.values())
    for name in selected:
        if name not in slots:
            slot = next(available, None)
            if slot is None:
                raise ValueError("managed address pool exhausted")
            slots[name] = slot
    gateway = str(pool[1])
    groups, tcp, mappings, records = {}, [], [], []
    endpoints = {
        name: {"dns": [gateway]}
        for name, s in services.items()
        if s.get("network_mode") != "host"
    }
    for name, labels in selected.items():
        index = slots[name]
        addr, port, relay = str(pool[index]), int(labels["port"]), 18080 + index
        if not 0 < port < 65536:
            raise ValueError(f"invalid TCP port for {name}")
        group = labels.get("group", name)
        policy = (int(labels.get("idle-ms", 300000)), labels.get("idle-action", "stop"))
        if not 0 < policy[0] <= 86400000 or policy[1] not in ("pause", "stop"):
            raise ValueError(f"invalid idle policy for {name}")
        g = groups.setdefault(
            group,
            {
                "name": group,
                "idle_ms": policy[0],
                "idle_action": policy[1],
                "compose_only": True,
                "max_waiters": 64,
                "wait_ms": 30000,
                "members": [],
            },
        )
        if (g["idle_ms"], g["idle_action"]) != policy:
            raise ValueError(f"conflicting idle policies in group {group}")
        deps = list(services[name].get("depends_on", {}))
        if any(d not in selected or selected[d].get("group", d) != group for d in deps):
            raise ValueError(f"{name} requires a dependency outside its group")
        member = {
            "service": name,
            "project": project,
            "network": project,
            "port": port,
            "depends_on": deps,
        }
        if "ready-path" in labels:
            member["ready_path"] = labels["ready-path"]
        else:
            member["docker_health"] = True
        g["members"].append(member)
        endpoints[name]["networks"] = {"default": {"ipv4_address": addr}}
        tcp.append({"listen": f"{gateway}:{relay}", "service": name})
        mappings.append([addr, port, relay])
        records.append(f"host-record={name},{addr}")
    network = {
        "name": project,
        "driver": "routebell",
        "ipam": {
            "config": [
                {
                    "subnet": str(pool),
                    "ip_range": str(list(pool.subnets(prefixlen_diff=1))[1]),
                    "gateway": gateway,
                }
            ]
        },
    }
    return (
        {"services": endpoints, "networks": {"default": network}},
        list(groups.values()),
        tcp,
        {"subnet": str(pool), "gateway": gateway, "services": mappings},
        records,
        slots,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "compose_json", type=Path, help="docker compose config --format json output"
    )
    parser.add_argument(
        "directory", type=Path, help="owned output directory for this project"
    )
    parser.add_argument("--subnet", required=True)
    args = parser.parse_args()
    source = json.loads(args.compose_json.read_text())
    directory = args.directory
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = (directory / ".lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX)
    state = directory / "reservations.json"
    identity = {"project": source["name"], "subnet": args.subnet}
    previous = (
        json.loads(state.read_text()) if state.exists() else {**identity, "slots": {}}
    )
    if any(previous[k] != v for k, v in identity.items()):
        raise ValueError("saved reservations belong to a different project or subnet")
    overlay, groups, tcp, driver, records, slots = render(
        source["name"], source["services"], args.subnet, previous["slots"]
    )
    files = {
        "reservations.json": {**identity, "slots": slots},
        "compose.network.json": overlay,
        "routes.json": {"groups": groups, "tcp_routes": tcp},
        "driver.json": driver,
    }
    for name, data in files.items():
        tmp = directory / (name + ".tmp")
        tmp.write_text(json.dumps(data, indent=2) + "\n")
        os.replace(tmp, directory / name)
    (directory / "dns.conf").write_text(
        "\n".join(
            [
                "no-resolv",
                "no-hosts",
                "bind-dynamic",
                "except-interface=lo",
                f"listen-address={driver['gateway']}",
                *records,
            ]
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
