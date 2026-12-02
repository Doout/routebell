"""Add lifecycle groups declared by labels in resolved Docker Compose files."""
from collections import defaultdict


PREFIX = "io.routebell.lifecycle."


def apply_groups(config, specs, records):
    if not specs:
        return

    running_groups = {
        (member["project"], member.get("compose_service", member["service"])): (group, member)
        for group in config["groups"] for member in group["members"]
        if "project" in member
    }
    containers = defaultdict(list)
    for record in records:
        containers[record.project, record.service].append(record.networks)

    additions = {}
    route_groups = {}
    replaced = set()
    service_names = {m["service"] for g in config["groups"] for m in g["members"]}
    for project, services in specs.items():
        enrolled = {}
        for name, service in services.items():
            labels = {k.removeprefix(PREFIX): v for k, v in service.get("labels", {}).items()
                      if k.startswith(PREFIX)}
            if labels:
                enrolled[name] = (service, labels)
        aliases = {}
        for name, (_, labels) in enrolled.items():
            key = (project, name)
            if len(containers[key]) != 1:
                raise ValueError(f"{project}/{name} must have exactly one Compose container")
            if key in running_groups:
                aliases[name] = running_groups[key][1]["service"]
            else:
                alias = f"{project}.{name}"
                if alias in service_names:
                    raise ValueError(f"duplicate Routebell service name {alias}")
                aliases[name] = alias
                service_names.add(alias)

        for name, (service, labels) in enrolled.items():
            unknown = labels.keys() - {"group", "observe-only", "idle-ms", "wait-ms", "stop-timeout-secs", "port", "idle-action", "member-idle-action", "ready-path", "resume-ready-path"}
            if unknown or not labels.get("group"):
                raise ValueError(f"{project}/{name} has invalid Routebell lifecycle labels")
            group_name = labels["group"]
            key = (project, name)
            group = additions.setdefault(group_name, {
                "name": group_name, "compose_only": True, "tracking": True, "max_waiters": 64,
                "members": [],
            })
            for label, field in (("idle-ms", "idle_ms"), ("wait-ms", "wait_ms")):
                if label in labels:
                    value = int(labels[label])
                    if group.setdefault(field, value) != value:
                        raise ValueError(f"conflicting {label} labels for {group_name}")
            if "observe-only" in labels:
                mode = labels["observe-only"].lower()
                if mode not in {"true", "false"} or group.setdefault("observe_only", mode == "true") != (mode == "true"):
                    raise ValueError(f"invalid or conflicting observe-only labels for {group_name}")
            if "idle-action" in labels:
                action = labels["idle-action"]
                if action not in {"pause", "stop"} or group.setdefault("idle_action", action) != action:
                    raise ValueError(f"invalid or conflicting idle-action labels for {group_name}")
            old = running_groups.get(key)
            if old:
                previous, member = old
                if len(previous["members"]) != 1:
                    raise ValueError(f"{project}/{name} requires an individual migrated group")
                replaced.add(previous["name"])
                route_groups[previous["name"]] = group_name
                network, port = member["network"], member["port"]
            else:
                (networks,) = containers[key]
                if len(networks) != 1 or "port" not in labels:
                    raise ValueError(f"{project}/{name} requires one Docker network and a lifecycle port")
                (network,) = networks
                port = int(labels["port"])
            dependencies = []
            for dependency in service.get("depends_on", {}):
                if dependency not in enrolled or enrolled[dependency][1]["group"] != group_name:
                    raise ValueError(f"{project}/{name} depends on {dependency} outside its lifecycle group")
                dependencies.append(aliases[dependency])
            member = {"service": aliases[name], "compose_service": name, "project": project,
                      "network": network, "port": port, "depends_on": dependencies}
            if "ready-path" in labels:
                member["ready_path"] = labels["ready-path"]
            else:
                member["docker_health"] = True
            if "stop-timeout-secs" in labels:
                member["stop_timeout_secs"] = int(labels["stop-timeout-secs"])
            if "resume-ready-path" in labels:
                member["resume_ready_path"] = labels["resume-ready-path"]
            if "member-idle-action" in labels:
                action = labels["member-idle-action"]
                if action not in {"pause", "stop"}:
                    raise ValueError(f"invalid member-idle-action label for {project}/{name}")
                member["idle_action"] = action
            group["members"].append(member)

    if not additions:
        return
    groups = [group for group in config["groups"] if group["name"] not in replaced]
    if additions.keys() & {group["name"] for group in groups}:
        raise ValueError("a lifecycle group name conflicts with an existing route group")
    for group in additions.values():
        group.setdefault("idle_ms", 600_000)
        group.setdefault("wait_ms", 120_000)
    for route in config["routes"]:
        if route["group"] in route_groups:
            route["group"] = route_groups[route["group"]]
    config["groups"] = groups + list(additions.values())
    config["tracking"] = True
