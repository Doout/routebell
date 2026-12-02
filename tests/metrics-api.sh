#!/usr/bin/env bash
# Black-box tests for the release binary and its local journal reader.
set -euo pipefail
binary=${1:?pass the routebell executable}
scratch=$(mktemp -d)
pid=
cleanup() {
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
    rm -rf "$scratch"
}
trap cleanup EXIT

cat > "$scratch/records" <<'JSON'
{"event":"http_request","state":"cold","service":"catalog","headers_us":300,"elapsed_us":530,"complete":true,"status":200,"input_bytes":20,"output_bytes":11}
{"event":"http_request","state":"cold","service":"catalog","headers_us":300,"elapsed_us":530,"complete":false,"status":502,"input_bytes":20,"output_bytes":11}
{"event":"http_traffic","interval_us":500000,"service":"catalog","input_bytes":50,"output_bytes":125}
{"event":"savings_sample","group":"catalog","state":"stopped","interval_ms":3600000,"freed_bytes_estimate":1073741824}
{"event":"lifecycle","group":"catalog","action":"ready","reason":"http","wait_us":2000}
{"event":"lifecycle","group":"catalog","action":"would_sleep"}
{"event":"lifecycle","group":"catalog","action":"would_wake"}
{"method":"legacy"}
JSON
jq -c '{__REALTIME_TIMESTAMP:(now*1000000|floor|tostring), MESSAGE:tojson}' "$scratch/records" > "$scratch/journal.jsonl"
cat > "$scratch/journalctl" <<'MOCK'
#!/bin/sh
cat "$(dirname "$0")/journal.jsonl"
MOCK
chmod +x "$scratch/journalctl"
# Ask the kernel for a free port, then start the same executable the image ships.
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
base="http://127.0.0.1:$port/v1/metrics"
PATH="$scratch:$PATH" "$binary" metrics-api --port "$port" &
pid=$!
curl -fsS --retry 5 --retry-connrefused "$base/summary" -o "$scratch/summary"
jq -e '.seconds == 900 and (.summary[0] | [.calls,.errors_5xx,.incomplete,.elapsed_p95_us] == [2,1,1,530])' "$scratch/summary"
test "$(tail -c 1 "$scratch/summary" | od -An -tu1 | tr -d ' ')" = 10
curl -fsS "$base/calls" | jq -e '.calls|length == 2'
curl -fsS "$base/calls?limit=1" | jq -e '.truncated and (.calls|length == 1)'
curl -fsS "$base/traffic" | jq -e '.traffic[0].output_Bps == 250'
curl -fsS "$base/savings?service=catalog" | jq -e '.savings[0] | .estimated_gib_hours_freed == 1 and .first_caller_p95_us == 2000'
curl -fsS "$base/observe" | jq -e '.observe[0] | .would_sleep == 1 and .would_wake == 1'
curl -fsS "$base/explain" | jq -e '.explain|length == 3'
curl -fsS "$base/savings?service=other" | jq -e '.savings == []'

status() { curl -sS -o /dev/null -w '%{http_code}' "$@"; }
test "$(status "$base/summary?seconds")" = 400
test "$(status "$base/calls?seconds=86401")" = 400
test "$(status "$base/calls?service=a&service=b")" = 400
test "$(status -H 'Host: external.example' "$base/calls")" = 403
test "$(status -X POST "$base/calls")" = 405
