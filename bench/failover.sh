#!/usr/bin/env bash
# Failure injection: what clients see when one of three backends fails under constant load.
#
# ferrum-load sends RATE requests/s (open loop) for 45 s. At t=15 s backend u1 fails; at t=30 s
# it recovers. Faults:
#   crash   SIGKILL (refused connections, reset in-flight requests); restarted at t=30
#   hang    SIGSTOP (accepts nothing, answers nothing: timeouts); SIGCONT at t=30
#   errors  every request answered 500 while /health still says 200; fixed at t=30
#
# Contenders: ferrum with features enabled step by step, nginx with defaults, and nginx tuned to
# also retry 5xx. Timeouts match: 1 s for upstream headers everywhere.
#
#   bench/failover.sh
#   ROUNDS=1 FAULTS="crash" CONTENDERS="naive full nginx" bench/failover.sh
source "$(dirname "$0")/lib.sh"

ROUNDS=${ROUNDS:-3}
RATE=${RATE:-5000}
FAULTS=${FAULTS:-"crash hang errors"}
CONTENDERS=${CONTENDERS:-"naive health health-breaker full nginx nginx-tuned"}
OUT=${OUT:-$BENCH_DIR/results/failover}
mkdir -p "$OUT/raw"
machine_info > "$OUT/machine.txt"

UPSTREAM_ARGS=(--threads 1 --delay-ms 1 --payload-bytes 1024)

ferrum_config() {
  local health=$1 breaker=$2 retries=$3
  cat <<CFG
listen = "$ADDR:$PROXY_PORT"
admin_listen = "$ADDR:$ADMIN_PORT"
access_log = false
request_timeout_ms = 1000
connect_timeout_ms = 250
health_checks = $health
health_check_interval_ms = 1000
health_check_timeout_ms = 500
unhealthy_threshold = 2
healthy_threshold = 1
passive_failure_threshold = $breaker
circuit_breaker_cooldown_ms = 2000
circuit_breaker_max_cooldown_ms = 10000
[retry]
attempts = $retries
on = ["connect_failure", "reset", "timeout"]
budget_ratio = 0.2
[[backends]]
url = "http://$ADDR:$UPSTREAM_BASE_PORT"
[[backends]]
url = "http://$ADDR:$((UPSTREAM_BASE_PORT + 1))"
[[backends]]
url = "http://$ADDR:$((UPSTREAM_BASE_PORT + 2))"
CFG
}

NGINX_SERVERS="server $ADDR:$UPSTREAM_BASE_PORT; server $ADDR:$((UPSTREAM_BASE_PORT + 1)); server $ADDR:$((UPSTREAM_BASE_PORT + 2)); keepalive 512;"
NGINX_TIMEOUTS="proxy_connect_timeout 250ms; proxy_read_timeout 1s; proxy_send_timeout 1s;"

start_contender() {
  case $1 in
    naive)          ferrum_config false 0 1 > "$WORK/f.toml" ;;
    health)         ferrum_config true 0 1 > "$WORK/f.toml" ;;
    health-breaker) ferrum_config true 3 1 > "$WORK/f.toml" ;;
    full)           ferrum_config true 3 2 > "$WORK/f.toml" ;;
    nginx)          start_nginx "$NGINX_SERVERS" "$NGINX_TIMEOUTS"; PORT=$NGINX_PORT; return ;;
    nginx-tuned)    start_nginx "$NGINX_SERVERS" "$NGINX_TIMEOUTS proxy_next_upstream error timeout http_500 http_502 http_503 http_504;"; PORT=$NGINX_PORT; return ;;
  esac
  start_ferrum "$WORK/f.toml"
  PORT=$PROXY_PORT
}

stop_contender() {
  case $1 in
    nginx*) stop_nginx ;;
    *) kill "$FERRUM_PID"; wait "$FERRUM_PID" 2>/dev/null || true; wait_closed "$PROXY_PORT" ;;
  esac
}

inject() {
  case $1 in
    crash)  kill -9 "${UPSTREAM_PIDS[1]}" ;;
    hang)   kill -STOP "${UPSTREAM_PIDS[1]}" ;;
    errors) curl -s -X POST "http://$ADDR:$((UPSTREAM_BASE_PORT + 1))/admin/error-rate/1.0" >/dev/null ;;
  esac
}

recover() {
  case $1 in
    crash)  wait "${UPSTREAM_PIDS[1]}" 2>/dev/null || true; start_upstream 1 "${UPSTREAM_ARGS[@]}" ;;
    hang)   kill -CONT "${UPSTREAM_PIDS[1]}" ;;
    errors) curl -s -X POST "http://$ADDR:$((UPSTREAM_BASE_PORT + 1))/admin/error-rate/0" >/dev/null ;;
  esac
}

for round in $(seq 1 "$ROUNDS"); do
  for fault in $FAULTS; do
    for contender in $CONTENDERS; do
      for index in 0 1 2; do start_upstream "$index" "${UPSTREAM_ARGS[@]}"; done
      start_contender "$contender"
      sleep 2
      result="$OUT/raw/$contender-$fault-r$round.json"
      wait_quiet
      taskset -c "$CLIENT_CPUS" "$TOOLS/ferrum-load" --url "http://$ADDR:$PORT/payload" \
        --rate "$RATE" --duration 45 --connections 512 --timeout-ms 3000 --threads 4 \
        --label "$contender/$fault/r$round" --out "$result" 2>>"$OUT/load.log" &
      load=$!
      sleep 15; inject "$fault"
      sleep 15; recover "$fault"
      wait "$load"
      log "$contender $fault round $round: $(tail -1 "$OUT/load.log")"
      stop_contender "$contender"
      stop_all
    done
  done
done
log "done: $OUT"
