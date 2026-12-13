#!/usr/bin/env bash
# Configuration reload under load: SIGHUP every 250 ms for 40 s at 10,000 req/s, alternating
# between two valid configurations (different weights, policy and routes), against the same
# load with no reloads.
source "$(dirname "$0")/lib.sh"

ROUNDS=${ROUNDS:-3}
RATE=${RATE:-10000}
DURATION=${DURATION:-40}
INTERVAL=${INTERVAL:-0.25}
OUT=${OUT:-$BENCH_DIR/results/reload}
mkdir -p "$OUT/raw"
machine_info > "$OUT/machine.txt"

config() {
  cat <<CFG
listen = "$ADDR:$PROXY_PORT"
admin_listen = "$ADDR:$ADMIN_PORT"
access_log = false
load_balancing = "$1"
[[pools]]
name = "app"
backends = [
  { url = "http://$ADDR:$UPSTREAM_BASE_PORT", weight = $2 },
  { url = "http://$ADDR:$((UPSTREAM_BASE_PORT + 1))", weight = 1 },
  { url = "http://$ADDR:$((UPSTREAM_BASE_PORT + 2))", weight = 1 },
]
[[routes]]
name = "$3"
path_prefix = "/$3"
pool = "app"
[[routes]]
name = "default"
pool = "app"
CFG
}

config round_robin 1 alpha > "$WORK/a.toml"
config least_connections 3 beta > "$WORK/b.toml"

for round in $(seq 1 "$ROUNDS"); do
  for mode in steady reloading; do
    for index in 0 1 2; do start_upstream "$index" --threads 1 --delay-ms 1 --payload-bytes 1024; done
    cp "$WORK/a.toml" "$WORK/live.toml"
    start_ferrum "$WORK/live.toml"
    wait_quiet
      taskset -c "$CLIENT_CPUS" "$TOOLS/ferrum-load" --url "http://$ADDR:$PROXY_PORT/payload" \
      --rate "$RATE" --duration "$DURATION" --connections 1024 --timeout-ms 3000 --threads 4 \
      --label "$mode/r$round" --out "$OUT/raw/$mode-r$round.json" 2>>"$OUT/load.log" &
    load=$!
    sent=0
    if [ "$mode" = reloading ]; then
      while kill -0 "$load" 2>/dev/null; do
        if (( sent % 2 )); then cp "$WORK/a.toml" "$WORK/live.toml"; else cp "$WORK/b.toml" "$WORK/live.toml"; fi
        kill -HUP "$FERRUM_PID"; sent=$((sent + 1))
        sleep "$INTERVAL"
      done
    fi
    wait "$load"
    metrics=$(curl -s "http://$ADDR:$ADMIN_PORT/_proxy/metrics")
    ok=$(echo "$metrics" | sed -n 's/^ferrum_config_reloads_total{result="success"} //p')
    failed=$(echo "$metrics" | sed -n 's/^ferrum_config_reloads_total{result="failure"} //p')
    echo "{\"mode\":\"$mode\",\"round\":$round,\"signals\":$sent,\"reloads_ok\":$ok,\"reloads_failed\":$failed}" >> "$OUT/reloads.jsonl"
    log "$mode round $round: signals=$sent ok=$ok failed=$failed $(tail -1 "$OUT/load.log")"
    stop_all
  done
done
log "done: $OUT"
