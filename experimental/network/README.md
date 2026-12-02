# Managed networks

On a Routebell network, a TCP connection to `catalog:80` can wake a stopped `catalog` container. The service keeps its reserved IPv4 address, so callers can also reconnect using a cached address. Routebell starts the service and its dependencies, waits for readiness, then forwards the connection. TLS terminates at the application.

This experimental driver supports one internal IPv4 network on one Linux host and one TCP port per service. Use it for stacks that can run without internet access, published ports, or UDP application traffic.

## Compose configuration

Add network labels to each service Routebell should wake:

```yaml
services:
  catalog:
    image: nginx:alpine
    labels:
      io.routebell.network.port: "80"
      io.routebell.network.ready-path: "/"
```

| Label under `io.routebell.network.` | Meaning |
| --- | --- |
| `port` | Required. TCP port the application listens on. |
| `ready-path` | HTTP path to check after wake. Omit it if the container has a Docker health check. |
| `idle-ms` | Idle time before sleep. Defaults to `300000` (five minutes). |
| `idle-action` | `stop` (default) or `pause`. |
| `group` | Defaults to the service name. Put each service and its `depends_on` dependencies in the same group with the same idle policy. |

## Generate the network files

From the repository root, point `-f` at your Compose file and choose an unused private `/24` subnet.

```sh
umask 077
mkdir -p .routebell
docker compose -f compose.yaml config --format json > .routebell/compose.json
python3 experimental/network/topology.py .routebell/compose.json .routebell --subnet 172.30.91.0/24
```

Run `driver.py` on the Docker host with `.routebell/driver.json` as its argument. It listens on a root-only Docker plugin socket. Point dnsmasq at `.routebell/dns.conf` and add the groups and TCP routes from `.routebell/routes.json` to Routebell's configuration. Keep Routebell running on the host or in a container with host networking.

Pass `-f compose.yaml -f .routebell/compose.network.json` whenever Compose creates or recreates the stack. Rerun the generator after changing the topology. Keep `reservations.json` across runs so cached addresses keep pointing to the same service. For reboot recovery, also preserve the driver's `driver.network-id` file and start the driver before Docker.

For a working setup in a disposable Docker Engine, see the [end-to-end test](test-in-docker.sh) and its [stack configuration](e2e.py).
