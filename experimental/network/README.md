# Managed network pilot

The Linux driver gives an enrolled service a reserved IPv4 address on a dedicated Compose network. Other endpoints route connections to that address through the gateway. Routebell accepts TCP, starts the destination and its dependencies through Docker, waits for readiness, and relays both directions. A live stream holds both its managed caller and destination awake. TLS passes through to the application.

Docker supplies the network name records while the container runs. A network-local DNS resolver serves the same addresses for stopped services. Isolated bridge ports and destination-specific forwarding rules keep the gateway in the path. Routebell can run in Docker with host networking before the application network exists.

## Run the end-to-end test

From the repository root, build the image for your Docker host and run the test. The script starts a disposable privileged Docker Engine with a Unix-only API, installs the driver inside it, and removes the engine and its volume on exit.

```sh
docker build -t routebell:managed-e2e .
experimental/network/test-in-docker.sh routebell:managed-e2e
```

The fixture exercises three applications on the same port, cold DNS and cached addresses, dependency startup, server-first TCP, TLS certificate verification, half-close, traffic initiated by a managed service, overlapping wakes, idle shutdown, maintenance, Compose recreation and proxy restart.

## Compose configuration

Select services with `io.routebell.network.port`. The default policy stops the service after five idle minutes. Optional labels are `io.routebell.network.group`, `io.routebell.network.idle-ms`, `io.routebell.network.idle-action` and `io.routebell.network.ready-path`. Configure a Docker health check when omitting the readiness path. Place Compose startup dependencies in the same Routebell group.

```sh
docker compose config --format json > /path/to/private/compose.json
python3 experimental/network/topology.py /path/to/private/compose.json /path/to/private/network --subnet 172.30.91.0/24
```

Choose an unused private /24. The output contains a Compose overlay, Routebell group and TCP route definitions, driver configuration and dnsmasq records. Preserve the reservations file across renders. Removed services retain their reservations so an old client address cannot silently point to another service. Apply the overlay whenever Compose creates the stack. The end-to-end fixture shows how these files fit together.

The driver runs in the Docker host's network namespace and listens on a root-only Docker plugin socket. For reboot testing, start it as a host service before Docker, with its configuration and saved network ID on persistent storage. Start dnsmasq with the generated configuration and give the gateway a restart policy. On a disposable systemd host, the fixture's `--prepare` writes the test stack without starting it. Set `ROUTEBELL_TEST_DIR` to a persistent test directory, create the three workload containers, start the client and gateway, and run `e2e.py --boot-check` before and after reboot. That check persists the address obtained on the first boot.

## Coverage

This pilot handles one single-host, IPv4, internal network and one configured TCP port per service. The network has no default egress route. UDP application traffic, IPv6, published ports, multiple attached networks and external egress require additional implementation and tests. Topology changes currently require re-rendering and reapplying the configuration. Use an isolated host for evaluation.
