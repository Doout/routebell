# Routebell

Routebell is a Rust reverse proxy for HTTP, HTTPS and WebSocket traffic. It can stop a group of Docker Compose containers when the group goes idle. The next request starts the containers in dependency order and waits for its backend to pass its readiness check. For always-on services, Routebell can forward to a running container or a fixed upstream URL.

## Build

Install Rust with rustup, then build Routebell. Cargo fetches the pinned Wayframe dependency.

```sh
git clone https://github.com/Doout/routebell.git
cd routebell
cargo build --locked --release
```

## Run the image

GitHub Actions publishes a Linux amd64 image for each commit on `main` as
`ghcr.io/doout/routebell:sha-<full-commit-sha>`. Mount your configuration at
`/etc/routebell/config.json`. Mount any referenced certificate files and a
writable state directory. Routes to Docker containers also need access to
the Docker socket and to the upstream container networks.

## Try it with Docker Compose

Use a Linux host with Docker Engine API 1.44 or newer, the Compose plugin, Python 3.12+, OpenSSL and curl. Routebell needs access to the Docker socket and the containers' network.

The example puts `catalog-api` and `inventory-api` in a group called `warehouse`. It creates the containers in a stopped state and writes the proxy configuration to `fixture/.run/manual/routebell.json`.

```sh
python3 fixture/lab.py create
config=fixture/.run/manual/routebell.json
target/release/routebell check "$config"
target/release/routebell serve "$config"
```

From a second terminal in the Routebell checkout, request inventory. Routebell starts catalog first because inventory depends on it.

```sh
curl --cacert fixture/.run/manual/cert.pem https://127.0.0.1:18443/inventory/small
target/release/routebell status fixture/.run/manual/routebell.json
```

After the last request finishes, the group can stop once it has been idle for 1.1 seconds. To clean up, stop the proxy with Ctrl-C and run `python3 fixture/lab.py down`.

## License

[Apache 2.0](LICENSE).
