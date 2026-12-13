#!/usr/bin/env bash
# Throughput and latency: direct-to-upstream, a bare hyper forwarder, ferrum and nginx.
#
#   wrk  (closed loop, 256 connections)       -> maximum requests/s, proxy CPU per request
#   wrk2 (open loop at LAT_RATE requests/s)   -> latency percentiles corrected for
#                                                 coordinated omission
#
# Contenders run back to back inside every round, so background load on the shared machine
# hits all of them; tables report medians across ROUNDS.
#
#   bench/throughput.sh                       # all payloads, 5 rounds
#   ROUNDS=3 PAYLOADS="1024" bench/throughput.sh
source "$(dirname "$0")/lib.sh"

ROUNDS=${ROUNDS:-5}
DURATION=${DURATION:-15}
LAT_DURATION=${LAT_DURATION:-20}
LAT_RATE=${LAT_RATE:-40000}
LAT_PAYLOADS=${LAT_PAYLOADS:-"1024 16384"}
PAYLOADS=${PAYLOADS:-"64 1024 16384 262144"}
CONNECTIONS=${CONNECTIONS:-256}
OUT=${OUT:-$BENCH_DIR/results/throughput}
mkdir -p "$OUT/raw"
machine_info > "$OUT/machine.txt"

cat > "$WORK/ferrum.toml" <<CFG
listen = "$ADDR:$PROXY_PORT"
admin_listen = "$ADDR:$ADMIN_PORT"
access_log = false
[[backends]]
url = "http://$ADDR:$UPSTREAM_BASE_PORT"
CFG
sed 's/^access_log = false/access_log = true/' "$WORK/ferrum.toml" > "$WORK/ferrum-logged.toml"

start_upstream 0 --threads "$(ncpus "$UPSTREAM_CPUS")" --payload-bytes 262144
UPSTREAM="server $ADDR:$UPSTREAM_BASE_PORT; keepalive 512; keepalive_requests 10000000;"
# A JSON access log comparable to ferrum's, buffered the way production nginx usually is.
NGINX_LOG='log_format json escape=json '"'"'{"ts":"$time_iso8601","request_id":"$request_id","client":"$remote_addr","method":"$request_method","path":"$uri","upstream":"$upstream_addr","status":$status,"duration_ms":$request_time,"upstream_ms":$upstream_response_time,"bytes":$body_bytes_sent}'"'"'; access_log '"$WORK"'/nginx/access.log json buffer=256k flush=1s;' 

# run_contender <name> <port> <pids...>: one wrk measurement, appends a JSON line.
measure() {
  local name=$1 port=$2 payload=$3 round=$4; shift 4
  local url="http://$ADDR:$port/payload?size=$payload"
  wait_quiet
  taskset -c "$CLIENT_CPUS" "$WRK" -t4 -c"$CONNECTIONS" -d2s "$url" >/dev/null
  local before after
  before=$(cpu_seconds "$@")
  taskset -c "$CLIENT_CPUS" "$WRK" -t4 -c"$CONNECTIONS" -d"${DURATION}s" --latency "$url" \
    > "$OUT/raw/wrk-$name-$payload-r$round.txt"
  after=$(cpu_seconds "$@")
  python3 - "$OUT/raw/wrk-$name-$payload-r$round.txt" "$name" "$payload" "$round" "$before" "$after" "$(rss_kib "$@")" "$LAST_BUSY" \
    >> "$OUT/throughput.jsonl" <<'PY'
import json, re, sys
path, name, payload, rnd, before, after, rss, busy = sys.argv[1:]
text = open(path).read()
rps = float(re.search(r"Requests/sec:\s+([\d.]+)", text).group(1))
total = int(re.search(r"(\d+) requests in", text).group(1))
errors = sum(int(x) for x in re.findall(r"(?:connect|read|write|timeout) (\d+)", text))
non2xx = int((re.search(r"Non-2xx or 3xx responses: (\d+)", text) or [0, 0])[1])
cpu = float(after) - float(before)
print(json.dumps({"contender": name, "payload": int(payload), "round": int(rnd), "rps": rps,
                  "requests": total, "errors": errors, "non_2xx": non2xx,
                  "cpu_seconds": cpu, "cpu_us_per_request": (cpu * 1e6 / total) if name != "direct" else None,
                  "rss_kib": int(rss) if name != "direct" else None, "pcore_busy_before": int(busy)}))
PY
  log "$name payload=$payload round=$round $(tail -1 "$OUT/throughput.jsonl" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(int(d["rps"]), "req/s")')"
}

latency() {
  local name=$1 port=$2 payload=$3 round=$4
  local url="http://$ADDR:$port/payload?size=$payload"
  wait_quiet
  # Warm-up at the same rate so connection pools and caches are in steady state.
  taskset -c "$CLIENT_CPUS" "$WRK2" -t4 -c128 -d5s -R"$LAT_RATE" "$url" >/dev/null
  taskset -c "$CLIENT_CPUS" "$WRK2" -t4 -c128 -d"${LAT_DURATION}s" -R"$LAT_RATE" --latency "$url" \
    > "$OUT/raw/wrk2-$name-$payload-r$round.txt"
  python3 - "$OUT/raw/wrk2-$name-$payload-r$round.txt" "$name" "$payload" "$round" "$LAT_RATE" "$LAST_BUSY" \
    >> "$OUT/latency.jsonl" <<'PY'
import json, re, sys
path, name, payload, rnd, rate, busy = sys.argv[1:]
text = open(path).read()
def pct(p):
    m = re.search(r"^\s*%s%%\s+([\d.]+)(us|ms|s)\s*$" % re.escape(p), text, re.M)
    value, unit = float(m.group(1)), m.group(2)
    return value / 1000 if unit == "us" else value * 1000 if unit == "s" else value
rps = float(re.search(r"Requests/sec:\s+([\d.]+)", text).group(1))
print(json.dumps({"contender": name, "payload": int(payload), "round": int(rnd), "rate": int(rate),
                  "achieved_rps": rps, "p50_ms": pct("50.000"), "p90_ms": pct("90.000"),
                  "p99_ms": pct("99.000"), "p999_ms": pct("99.900"), "p9999_ms": pct("99.990"),
                  "pcore_busy_before": int(busy)}))
PY
  log "$name latency payload=$payload round=$round $(tail -1 "$OUT/latency.jsonl" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("p50", d["p50_ms"], "p99", d["p99_ms"])')"
}

for round in $(seq 1 "$ROUNDS"); do
  for payload in $PAYLOADS; do
    measure direct "$UPSTREAM_BASE_PORT" "$payload" "$round" "${UPSTREAM_PIDS[0]}"
    start_forward; measure hyper-forward "$FORWARD_PORT" "$payload" "$round" "$FORWARD_PID"; kill "$FORWARD_PID"; wait_closed "$FORWARD_PORT"
    start_ferrum "$WORK/ferrum.toml"; measure ferrum "$PROXY_PORT" "$payload" "$round" "$FERRUM_PID"; kill "$FERRUM_PID"; wait_closed "$PROXY_PORT"
    if [ -x "$FERRUM_MIMALLOC" ]; then
      start_ferrum "$WORK/ferrum.toml" "$FERRUM_MIMALLOC"; measure ferrum-mimalloc "$PROXY_PORT" "$payload" "$round" "$FERRUM_PID"; kill "$FERRUM_PID"; wait_closed "$PROXY_PORT"
    fi
    start_nginx "$UPSTREAM"; measure nginx "$NGINX_PORT" "$payload" "$round" "$NGINX_MASTER"; stop_nginx
    if [ "$payload" = 1024 ]; then
      start_ferrum "$WORK/ferrum-logged.toml"; measure ferrum-access-log "$PROXY_PORT" "$payload" "$round" "$FERRUM_PID"; kill "$FERRUM_PID"; wait_closed "$PROXY_PORT"
      : > "$WORK/ferrum.log"
      start_nginx "$UPSTREAM" "" "$NGINX_LOG"; measure nginx-access-log "$NGINX_PORT" "$payload" "$round" "$NGINX_MASTER"; stop_nginx
      rm -f "$WORK/nginx/access.log"
    fi
  done
  for payload in $LAT_PAYLOADS; do
    latency direct "$UPSTREAM_BASE_PORT" "$payload" "$round"
    start_forward; latency hyper-forward "$FORWARD_PORT" "$payload" "$round"; kill "$FORWARD_PID"; wait_closed "$FORWARD_PORT"
    start_ferrum "$WORK/ferrum.toml"; latency ferrum "$PROXY_PORT" "$payload" "$round"; kill "$FERRUM_PID"; wait_closed "$PROXY_PORT"
    if [ -x "$FERRUM_MIMALLOC" ]; then
      start_ferrum "$WORK/ferrum.toml" "$FERRUM_MIMALLOC"; latency ferrum-mimalloc "$PROXY_PORT" "$payload" "$round"; kill "$FERRUM_PID"; wait_closed "$PROXY_PORT"
    fi
    start_nginx "$UPSTREAM"; latency nginx "$NGINX_PORT" "$payload" "$round"; stop_nginx
  done
done
log "done: $OUT"
