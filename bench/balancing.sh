#!/usr/bin/env bash
# Load-balancing policies with heterogeneous backends.
#
# Two fast backends (16 worker slots, service time uniform in 2-4 ms: ~5,300 req/s each) and one
# slow backend (16 slots, 7.5-17.5 ms: ~1,280 req/s). Round robin sends the slow backend a third of
# the traffic regardless of its capacity; load-aware policies send it less. Measured at two
# offered loads where round robin puts the slow backend at ~70% and ~94% utilization.
#
#   bench/balancing.sh
#   RATES="3600" ROUNDS=1 bench/balancing.sh
source "$(dirname "$0")/lib.sh"

ROUNDS=${ROUNDS:-3}
RATES=${RATES:-"2700 3600"}
DURATION=${DURATION:-30}
CONTENDERS=${CONTENDERS:-"round_robin weighted_round_robin least_connections power_of_two_choices nginx nginx-least-conn"}
OUT=${OUT:-$BENCH_DIR/results/balancing}
mkdir -p "$OUT/raw"
machine_info > "$OUT/machine.txt"

FAST=(--threads 1 --workers 16 --delay-ms 2 --jitter-ms 2 --payload-bytes 1024)
SLOW=(--threads 1 --workers 16 --delay-ms 7.5 --jitter-ms 10 --payload-bytes 1024)

ferrum_config() {
  cat <<CFG
listen = "$ADDR:$PROXY_PORT"
admin_listen = "$ADDR:$ADMIN_PORT"
access_log = false
load_balancing = "$1"
request_timeout_ms = 5000
[[backends]]
url = "http://$ADDR:$UPSTREAM_BASE_PORT"
weight = 5
[[backends]]
url = "http://$ADDR:$((UPSTREAM_BASE_PORT + 1))"
weight = 5
[[backends]]
url = "http://$ADDR:$((UPSTREAM_BASE_PORT + 2))"
weight = 1
CFG
}

SERVERS="server $ADDR:$UPSTREAM_BASE_PORT; server $ADDR:$((UPSTREAM_BASE_PORT + 1)); server $ADDR:$((UPSTREAM_BASE_PORT + 2)); keepalive 512;"

for round in $(seq 1 "$ROUNDS"); do
  for rate in $RATES; do
    for contender in $CONTENDERS; do
      start_upstream 0 "${FAST[@]}"; start_upstream 1 "${FAST[@]}"; start_upstream 2 "${SLOW[@]}"
      case $contender in
        nginx) start_nginx "$SERVERS"; port=$NGINX_PORT ;;
        nginx-least-conn) start_nginx "least_conn; $SERVERS"; port=$NGINX_PORT ;;
        *) ferrum_config "$contender" > "$WORK/f.toml"; start_ferrum "$WORK/f.toml"; port=$PROXY_PORT ;;
      esac
      wait_quiet
      taskset -c "$CLIENT_CPUS" "$TOOLS/ferrum-load" --url "http://$ADDR:$port/payload" \
        --rate "$rate" --duration "$DURATION" --warmup 3 --connections 1024 --timeout-ms 5000 \
        --threads 4 --label "$contender/$rate/r$round" --out "$OUT/raw/$contender-$rate-r$round.json" \
        2>>"$OUT/load.log"
      served=$(for i in 0 1 2; do curl -s "http://$ADDR:$((UPSTREAM_BASE_PORT + i))/admin/stats" | sed 's/.*requests=\([0-9]*\).*/\1/'; done | paste -sd, -)
      echo "{\"contender\":\"$contender\",\"rate\":$rate,\"round\":$round,\"served\":[$served]}" >> "$OUT/split.jsonl"
      log "$contender rate=$rate round=$round split=$served: $(tail -1 "$OUT/load.log")"
      case $contender in nginx*) stop_nginx ;; esac
      stop_all
    done
  done
done
log "done: $OUT"
