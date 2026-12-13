#!/usr/bin/env bash
# Upstream connection pooling ablation at a fixed 1,000 req/s: ferrum with its keep-alive pool
# and with pooling disabled, nginx with and without upstream keep-alive. Reports latency and how
# many TCP connections the upstream accepted.
#
# The rate is deliberately modest: without pooling every request opens a connection, and each
# closed connection sits in TIME_WAIT (and the conntrack table) for minutes.
source "$(dirname "$0")/lib.sh"

ROUNDS=${ROUNDS:-3}
RATE=${RATE:-1000}
DURATION=${DURATION:-15}
OUT=${OUT:-$BENCH_DIR/results/pooling}
mkdir -p "$OUT/raw"
machine_info > "$OUT/machine.txt"

config() {
  cat <<CFG
listen = "$ADDR:$PROXY_PORT"
admin_listen = "$ADDR:$ADMIN_PORT"
access_log = false
max_idle_connections_per_backend = $1
[[backends]]
url = "http://$ADDR:$UPSTREAM_BASE_PORT"
CFG
}

for round in $(seq 1 "$ROUNDS"); do
  for contender in ferrum-pooled ferrum-no-pool nginx-keepalive nginx-no-keepalive; do
    start_upstream 0 --threads 2 --payload-bytes 1024
    case $contender in
      ferrum-pooled)  config 512 > "$WORK/f.toml"; start_ferrum "$WORK/f.toml"; port=$PROXY_PORT ;;
      ferrum-no-pool) config 0 > "$WORK/f.toml"; start_ferrum "$WORK/f.toml"; port=$PROXY_PORT ;;
      nginx-keepalive) start_nginx "server $ADDR:$UPSTREAM_BASE_PORT; keepalive 512;"; port=$NGINX_PORT ;;
      nginx-no-keepalive)
        # nginx 1.30 reuses upstream connections even without a keepalive directive, so force a
        # new connection per request by asking the upstream to close.
        start_nginx "server $ADDR:$UPSTREAM_BASE_PORT;"
        sed -i 's/proxy_set_header Connection "";/proxy_set_header Connection "close";/' "$WORK/nginx/nginx.conf"
        "$NGINX" -p "$WORK/nginx" -c "$WORK/nginx/nginx.conf" -s reload; sleep 1
        port=$NGINX_PORT ;;
    esac
    before=$(curl -s "http://$ADDR:$UPSTREAM_BASE_PORT/admin/stats" | sed 's/.*connections=\([0-9]*\).*/\1/')
    wait_quiet
      taskset -c "$CLIENT_CPUS" "$TOOLS/ferrum-load" --url "http://$ADDR:$port/payload" \
      --rate "$RATE" --duration "$DURATION" --connections 256 --timeout-ms 3000 --threads 2 \
      --label "$contender/r$round" --out "$OUT/raw/$contender-r$round.json" 2>>"$OUT/load.log"
    after=$(curl -s "http://$ADDR:$UPSTREAM_BASE_PORT/admin/stats" | sed 's/.*connections=\([0-9]*\).*/\1/')
    echo "{\"contender\":\"$contender\",\"round\":$round,\"upstream_connections\":$((after - before))}" >> "$OUT/connections.jsonl"
    log "$contender round $round: upstream connections $((after - before)); $(tail -1 "$OUT/load.log")"
    case $contender in nginx*) stop_nginx ;; esac
    stop_all
    sleep 5
  done
done
log "done: $OUT"
