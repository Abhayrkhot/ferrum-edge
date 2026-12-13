#!/usr/bin/env bash
# Overload: offered load at 1.5x what the upstream can serve.
#
# The upstream has 64 worker slots at 10 ms each (6,400 req/s). Without admission control every
# extra request queues somewhere, latency climbs to the timeout and goodput collapses. With a pool
# limit matching the upstream's slots and a short bounded queue, the excess is shed immediately
# with 503 + Retry-After and admitted requests keep their latency.
source "$(dirname "$0")/lib.sh"

ROUNDS=${ROUNDS:-3}
RATE=${RATE:-9600}
DURATION=${DURATION:-30}
CONTENDERS=${CONTENDERS:-"ferrum-unbounded ferrum-shed nginx"}
OUT=${OUT:-$BENCH_DIR/results/overload}
mkdir -p "$OUT/raw"
machine_info > "$OUT/machine.txt"

base() {
  cat <<CFG
listen = "$ADDR:$PROXY_PORT"
admin_listen = "$ADDR:$ADMIN_PORT"
access_log = false
request_timeout_ms = 2000
CFG
}

for round in $(seq 1 "$ROUNDS"); do
  for contender in $CONTENDERS; do
    start_upstream 0 --threads 2 --workers 64 --delay-ms 10 --payload-bytes 1024
    case $contender in
      ferrum-unbounded)
        { base; echo "[[backends]]"; echo "url = \"http://$ADDR:$UPSTREAM_BASE_PORT\""; } > "$WORK/f.toml"
        start_ferrum "$WORK/f.toml"; port=$PROXY_PORT ;;
      ferrum-shed)
        { base; cat <<CFG
[[pools]]
name = "app"
max_concurrent_requests = 64
queue_size = 64
queue_timeout_ms = 20
backends = [{ url = "http://$ADDR:$UPSTREAM_BASE_PORT" }]
CFG
        } > "$WORK/f.toml"
        start_ferrum "$WORK/f.toml"; port=$PROXY_PORT ;;
      nginx)
        start_nginx "server $ADDR:$UPSTREAM_BASE_PORT; keepalive 512;" "proxy_read_timeout 2s;"; port=$NGINX_PORT ;;
    esac
    wait_quiet
      taskset -c "$CLIENT_CPUS" "$TOOLS/ferrum-load" --url "http://$ADDR:$port/payload" \
      --rate "$RATE" --duration "$DURATION" --connections 4096 --timeout-ms 3000 --threads 4 \
      --label "$contender/r$round" --out "$OUT/raw/$contender-r$round.json" 2>>"$OUT/load.log"
    log "$contender round $round: $(tail -1 "$OUT/load.log")"
    case $contender in nginx) stop_nginx ;; esac
    stop_all
    sleep 2
  done
done
log "done: $OUT"
