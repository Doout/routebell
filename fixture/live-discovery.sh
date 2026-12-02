#!/usr/bin/env bash
# Start the proxy before the application project exists. Only recreate the app.
set -euo pipefail
image=${1:?pass the built image}
dir=$(mktemp -d)
project="discover$$"
export edge="${project}_edge"
proxy="${project}-proxy"
compose=(docker compose -p "$project" -f "$dir/compose.yaml")
peer=(docker compose -p "${project}peer" -f "$dir/peer.yaml")
cleanup() {
    if (( $? != 0 )); then docker logs --tail 60 "$proxy" >&2 || true; fi
    "${peer[@]}" down -t 1 >/dev/null 2>&1 || true
    "${compose[@]}" down -t 1 >/dev/null 2>&1 || true
    docker rm -f "$proxy" >/dev/null 2>&1 || true
    docker network rm "$edge" >/dev/null 2>&1 || true
    rm -rf "$dir"
}
trap cleanup EXIT
docker network create "$edge" >/dev/null
cat > "$dir/config.json" <<'JSON'
{"listen":"0.0.0.0:8080","admin_socket":"/tmp/admin.sock","state_dir":"/tmp/state","docker_discovery":true}
JSON
cat > "$dir/compose.yaml" <<'YAML'
services:
  catalog:
    image: python:3.13-slim-bookworm
    init: true
    entrypoint: [sh, -ec, 'echo discovered > /tmp/check; exec python3 -m http.server 8000 --directory /tmp']
    depends_on: [cache]
    labels:
      io.routebell.lifecycle.group: app
      io.routebell.lifecycle.idle-ms: "1600"
      io.routebell.lifecycle.idle-action: stop
      io.routebell.lifecycle.ready-path: /check
      traefik.enable: "true"
      traefik.http.routers.catalog.rule: 'Host(`catalog.test`)'
      traefik.http.services.catalog.loadbalancer.server.port: "8000"
  cache:
    image: python:3.13-slim-bookworm
    init: true
    entrypoint: [python3, -m, http.server, "8001"]
    labels:
      io.routebell.lifecycle.group: app
      fixture.role: cache
      io.routebell.lifecycle.port: "8001"
      io.routebell.lifecycle.member-idle-action: pause
      io.routebell.lifecycle.ready-path: /
  other:
    image: python:3.13-slim-bookworm
    command: [sleep, infinity]
networks:
  default:
    external: true
    name: ${edge}
YAML
docker run -d --name "$proxy" --network "$edge" -p 127.0.0.1::8080 \
    --group-add "$(stat -c %g /var/run/docker.sock)" -v /var/run/docker.sock:/var/run/docker.sock:ro \
    -v "$dir/config.json:/etc/routebell/config.json:ro" "$image" >/dev/null
cp "$dir/compose.yaml" "$dir/original.yaml"
start=$(docker inspect -f '{{.State.StartedAt}}' "$proxy")
url="http://$(docker port "$proxy" 8080/tcp)/check"
call() { curl -sS --max-time 10 -H "Host: $1" -o "$dir/body" -w '%{http_code}' "$url"; }
wait_response() {
    for _ in {1..80}; do
        if [[ $(call "$1") == "$2" ]]; then return; fi
        sleep .15
    done
    echo "Expected $1 to return $2" >&2; return 1
}
state() { docker inspect -f '{{.State.Status}}' "$1"; }
wait_sleep() {
    for _ in {1..80}; do
        if [[ $(state "$catalog") == exited && $(state "$cache") == paused ]]; then return; fi
        sleep .15
    done
    echo 'Expected stopped catalog and paused cache' >&2; return 1
}
wait_response catalog.test 404
"${compose[@]}" up -d
catalog=$("${compose[@]}" ps -aq catalog)
cache=$("${compose[@]}" ps -aq cache)
other=$("${compose[@]}" ps -aq other)
other_start=$(docker inspect -f '{{.State.StartedAt}}' "$other")
wait_response catalog.test 200
wait_sleep
test "$(call catalog.test)" = 200
test "$(cat "$dir/body")" = discovered
test "$(state "$catalog")/$(state "$cache")" = running/running
docker exec "$proxy" routebell status /etc/routebell/config.json | jq -e --arg g "$project.app" '.groups[$g].wakes >= 1'
# Identical service and group names in a second project are independent.
sed 's/catalog\.test/peer.test/' "$dir/compose.yaml" > "$dir/peer.yaml"
wait_sleep
"${peer[@]}" up -d
wait_response peer.test 200
test "$(state "$catalog")/$(state "$cache")" = exited/paused
"${peer[@]}" down -t 1
wait_response peer.test 404
test "$(call catalog.test)" = 200
# A new immutable ID carries the edited host rule and idle policy.
sed -i 's/catalog\.test/replacement.test/;s/idle-action: stop/idle-action: pause/' "$dir/compose.yaml"
"${compose[@]}" up -d
old=$catalog
catalog=$("${compose[@]}" ps -aq catalog)
test "$old" != "$catalog"
wait_response catalog.test 404
wait_response replacement.test 200
for _ in {1..80}; do [[ $(state "$catalog") == paused ]] && break; sleep .15; done
test "$(state "$catalog")" = paused
test "$(call replacement.test)" = 200
# Removing enrollment labels and recreating leaves both workloads unmanaged.
sed -i '/io.routebell.lifecycle\./d' "$dir/compose.yaml"
"${compose[@]}" up -d
wait_response replacement.test 404
sleep 2
test "$(state "$("${compose[@]}" ps -aq catalog)")" = running
test "$(state "$("${compose[@]}" ps -aq cache)")" = running
test "$(docker inspect -f '{{.State.Status}} {{.State.StartedAt}}' "$other")" = "running $other_start"
test "$(docker inspect -f '{{.State.StartedAt}}' "$proxy")" = "$start"
printf '%s\n' 'Live discovery passed enrollment, hybrid sleep/wake, recreation and opt-out with one proxy process.'
# A fresh process reconciles an already stopped project without needing a create event.
docker stop "$proxy" >/dev/null
cp "$dir/original.yaml" "$dir/compose.yaml"
"${compose[@]}" up -d
"${compose[@]}" stop -t 1
docker start "$proxy" >/dev/null
url="http://$(docker port "$proxy" 8080/tcp)/check"
wait_response catalog.test 200
test "$(cat "$dir/body")" = discovered
