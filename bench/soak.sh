#!/usr/bin/env bash
# Soak: constant load for SOAK_SECONDS (default 20 minutes) with proxy memory, file descriptors and connections
# sampled every 10 s, to show resource use is flat over time.
source "$(dirname "$0")/lib.sh"

SOAK_SECONDS=${SOAK_SECONDS:-1200}
RATE=${RATE:-10000}
OUT=${OUT:-$BENCH_DIR/results/soak}
mkdir -p "$OUT"
machine_info > "$OUT/machine.txt"

cat > "$WORK/f.toml" <<CFG
listen = "$ADDR:$PROXY_PORT"
admin_listen = "$ADDR:$ADMIN_PORT"
access_log = true
load_balancing = "least_connections"
[retry]
on = ["connect_failure", "reset", "gateway_error"]
[[backends]]
url = "http://$ADDR:$UPSTREAM_BASE_PORT"
[[backends]]
url = "http://$ADDR:$((UPSTREAM_BASE_PORT + 1))"
[[backends]]
url = "http://$ADDR:$((UPSTREAM_BASE_PORT + 2))"
[[routes]]
rate_limit = { requests_per_second = 1000000.0, key = "client_ip" }
CFG

for index in 0 1 2; do start_upstream "$index" --threads 1 --delay-ms 1 --jitter-ms 1 --payload-bytes 4096; done
# Access logs stay on (that path is part of what is soaked) but go to /dev/null: at 10,000 req/s
# they would otherwise fill gigabytes of disk. Dropped lines are counted in the final metrics.
taskset -c "$PROXY_CPUS" "$FERRUM" --config "$WORK/f.toml" > /dev/null 2>&1 &
FERRUM_PID=$!
PIDS+=("$!")
wait_port "$PROXY_PORT"
duration=$SOAK_SECONDS
taskset -c "$CLIENT_CPUS" "$TOOLS/ferrum-load" --url "http://$ADDR:$PROXY_PORT/payload" \
  --rate "$RATE" --duration "$duration" --connections 1024 --timeout-ms 3000 --threads 4 \
  --label "soak" --out "$OUT/load.json" 2>>"$OUT/load.log" &
load=$!
echo "t_s,rss_kib,fds,connections_active,inflight" > "$OUT/samples.csv"
start=$(date +%s)
while kill -0 "$load" 2>/dev/null; do
  metrics=$(curl -s "http://$ADDR:$ADMIN_PORT/_proxy/metrics")
  rss=$(rss_kib "$FERRUM_PID")
  fds=$(echo "$metrics" | sed -n 's/^process_open_fds //p')
  conns=$(echo "$metrics" | sed -n 's/^ferrum_connections_active //p')
  inflight=$(echo "$metrics" | sed -n 's/^ferrum_inflight_requests //p')
  echo "$(( $(date +%s) - start )),$rss,$fds,$conns,$inflight" >> "$OUT/samples.csv"
  sleep 10
done
wait "$load"
curl -s "http://$ADDR:$ADMIN_PORT/_proxy/metrics" > "$OUT/final-metrics.txt"
log "soak done: $(tail -1 "$OUT/load.log")"
