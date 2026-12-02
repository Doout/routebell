#!/bin/sh
# Exercise the remote driver inside a disposable Docker Engine.
set -eu
image=${1:?pass a locally built Routebell image}
engine=$(docker create --privileged --entrypoint dockerd docker:29-dind \
    --host=unix:///var/run/docker.sock --storage-driver=vfs)
trap 'docker rm --force --volumes "$engine" >/dev/null' EXIT
docker start "$engine" >/dev/null
for attempt in $(seq 1 45); do
    if docker exec "$engine" docker info >/dev/null 2>&1; then break; fi
    sleep 1
done
docker exec "$engine" docker info >/dev/null
docker exec "$engine" apk add --no-cache python3 iproute2 dnsmasq openssl
docker cp "$(dirname "$0")" "$engine:/opt/routebell-network"
docker pull python:3.13-slim-bookworm >/dev/null
docker save "$image" python:3.13-slim-bookworm | docker exec -i "$engine" docker load
docker exec "$engine" docker tag "$image" routebell:managed-e2e
docker exec "$engine" python3 /opt/routebell-network/e2e.py
