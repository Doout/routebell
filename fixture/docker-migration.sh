#!/bin/sh
# Generate a candidate from a real Compose project using only the release image.
set -eu
export IMAGE=${1:?provide the release image}
dir=$(mktemp -d)
project="migration$$"
export COMPOSE_PROJECT_NAME="$project"
cd "$dir"
cleanup() {
    docker compose down >/dev/null
    rm -rf "$dir"
}
trap cleanup EXIT
chmod 755 "$dir"
cat > compose.yaml <<'YAML'
services:
  web:
    image: ${IMAGE}
    depends_on: [db]
    labels:
      traefik.enable: "true"
      traefik.http.routers.example.rule: "Host(`web.example.test`)"
      traefik.http.routers.example.tls.certresolver: fixture
      traefik.http.services.example.loadbalancer.server.port: "8080"
      io.routebell.lifecycle.group: app
      io.routebell.lifecycle.ready-path: /
  db:
    image: ${IMAGE}
    labels:
      io.routebell.lifecycle.group: app
      io.routebell.lifecycle.port: "5432"
      io.routebell.lifecycle.member-idle-action: pause
YAML
cat > tls.json <<'JSON'
{"acme":{"domain":"example.test","email":"operator@example.test","cloudflare_zone_id":"00000000000000000000000000000000","cloudflare_token_env":"FIXTURE_TOKEN"}}
JSON
docker compose create
docker run --rm --group-add "$(stat -c %g /var/run/docker.sock)" \
    -v /var/run/docker.sock:/var/run/docker.sock:ro -v "$dir:/input:ro" \
    -e IMAGE -e COMPOSE_PROJECT_NAME "$IMAGE" migrate docker \
    --exposed-by-default=false --provider-network "${project}_default" --resolver fixture \
    --tls /input/tls.json --accept-tls-domains --running-only --lifecycle-compose /input/compose.yaml > candidate.json
jq -e '.tracking and .routes[0].group == "app" and (.groups|length == 1)
    and (.groups[0].members | any(.compose_service == "db" and .idle_action == "pause"))
    and (.groups[0].members | any(.compose_service == "web" and (.depends_on|length == 1)))' candidate.json
docker run --rm -v "$dir:/input:ro" "$IMAGE" check /input/candidate.json
