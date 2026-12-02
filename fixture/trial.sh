#!/bin/sh
# Exercise simulated and real sleep on one disposable backend.
set -eu
image=${1:?provide the Routebell image}
project="routebell-trial-$$"
network="${project}_default"
docker network create "$network" >/dev/null
backend=
proxy=
cleanup() {
    if [ -n "$proxy" ]; then docker rm -f "$proxy" >/dev/null; fi
    if [ -n "$backend" ]; then docker rm -f "$backend" >/dev/null; fi
    docker network rm "$network" >/dev/null
}
trap cleanup EXIT
backend=$(docker run -d --network "$network" --network-alias backend \
    --label "com.docker.compose.project=$project" --label "com.docker.compose.service=backend" python:3.13-slim-bookworm \
    sh -ec 'echo trial-body >/tmp/test; exec python3 -m http.server 8000 --directory /tmp')
initial=$(docker inspect -f '{{.State.StartedAt}}' "$backend")
proxy=$(docker run -d --network "$network" -p 127.0.0.1::8080 "$image" try http://backend:8000 \
    --listen 0.0.0.0:8080 --idle-ms 250)
address=$(docker port "$proxy" 8080/tcp)
wait_for_event() {
    for attempt in $(seq 1 50); do
        if docker logs "$proxy" 2>&1 | grep -q "\"action\":\"$1\""; then return 0; fi
        sleep 0.2
    done
    docker logs "$proxy" >&2
    return 1
}
wait_for_event would_sleep
test "$(curl --retry 5 --retry-all-errors -fsS "http://$address/test")" = trial-body
wait_for_event would_wake
test "$(docker inspect -f '{{.State.Status}} {{.State.StartedAt}}' "$backend")" = "running $initial"

for action in pause stop; do
    docker rm -f "$proxy" >/dev/null
    proxy=$(docker run -d --network "$network" -p 127.0.0.1::8080 \
        --group-add "$(stat -c %g /var/run/docker.sock)" \
        -v /var/run/docker.sock:/var/run/docker.sock:ro "$image" try http://backend:8000 \
        --listen 0.0.0.0:8080 --action "$action" --project "$project" --network "$network" \
        --ready-path /test --idle-ms 1500)
    address=$(docker port "$proxy" 8080/tcp)
    wait_for_event slept
    state=paused
    if [ "$action" = stop ]; then state=exited; fi
    test "$(docker inspect -f '{{.State.Status}}' "$backend")" = "$state"
    test "$(curl -fsS --max-time 35 "http://$address/test")" = trial-body
    test "$(docker inspect -f '{{.State.Status}}' "$backend")" = running
done
