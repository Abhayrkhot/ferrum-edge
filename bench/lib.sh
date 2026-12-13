# Shared helpers for the benchmark scripts. Source it; do not run it.
#
# CPU layout on the reference machine (i7-12700H: CPUs 0-11 are six P-cores with hyperthreads,
# 12-19 are E-cores): the proxy under test gets CPUs 0-3 (two P-cores), upstreams 4-7, the load
# generator 8-11. The E-cores are left to whatever else runs on the machine. Override with
# PROXY_CPUS, UPSTREAM_CPUS and CLIENT_CPUS.

set -euo pipefail

BENCH_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$BENCH_DIR/.." && pwd)
PROXY_BIN=${PROXY_BIN:-$REPO/target/release/http-reverse-proxy}
TOOLS=${TOOLS:-$BENCH_DIR/tools/target/release}
NGINX=${NGINX:-$HOME/tools/nginx/sbin/nginx}
WRK=${WRK:-$HOME/tools/bin/wrk}
WRK2=${WRK2:-$HOME/tools/bin/wrk2}
PROXY_CPUS=${PROXY_CPUS:-0-3}
UPSTREAM_CPUS=${UPSTREAM_CPUS:-4-7}
CLIENT_CPUS=${CLIENT_CPUS:-8-11}
ADDR=127.0.0.1
PROXY_PORT=18080
ADMIN_PORT=19090
NGINX_PORT=18081
FORWARD_PORT=18082
UPSTREAM_BASE_PORT=19001

ulimit -n "$(ulimit -Hn)"
WORK=$(mktemp -d)
PIDS=()
trap 'stop_all; rm -rf "$WORK"' EXIT

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

ncpus() {
  python3 -c 'import sys
n=0
for p in sys.argv[1].split(","):
    a,_,b=p.partition("-"); n+=(int(b)-int(a)+1) if b else 1
print(n)' "$1"
}

cpumask() {
  python3 -c 'import sys
m=0
for p in sys.argv[1].split(","):
    a,_,b=p.partition("-")
    for c in range(int(a), int(b or a)+1): m|=1<<c
print(format(m,"b"))' "$1"
}

wait_port() {
  for _ in $(seq 1 200); do
    (exec 3<>"/dev/tcp/$ADDR/$1") 2>/dev/null && return 0
    sleep 0.05
  done
  log "port $1 never opened"; return 1
}

wait_closed() {
  for _ in $(seq 1 200); do
    (exec 3<>"/dev/tcp/$ADDR/$1") 2>/dev/null || return 0
    sleep 0.05
  done
}

stop_all() {
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill -CONT "$pid" 2>/dev/null || true
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  if [ -f "$WORK/nginx/nginx.pid" ]; then kill "$(cat "$WORK/nginx/nginx.pid")" 2>/dev/null || true; fi
  for pid in "${PIDS[@]:-}"; do [ -n "$pid" ] && wait "$pid" 2>/dev/null || true; done
  PIDS=()
  sleep 0.3
}

# start_upstream <index> [bench-upstream args...]  -> listens on UPSTREAM_BASE_PORT+index
start_upstream() {
  local index=$1; shift
  local port=$((UPSTREAM_BASE_PORT + index))
  taskset -c "$UPSTREAM_CPUS" "$TOOLS/bench-upstream" --listen "$ADDR:$port" --name "u$index" "$@" \
    2>>"$WORK/upstream-$index.log" &
  UPSTREAM_PIDS[$index]=$!
  PIDS+=("$!")
  wait_port "$port"
}

# start_proxy <config-file>; writes logs to $WORK/proxy.log
start_proxy() {
  taskset -c "$PROXY_CPUS" "$PROXY_BIN" --config "$1" >"$WORK/proxy.log" 2>&1 &
  PROXY_PID=$!
  PIDS+=("$!")
  wait_port "$PROXY_PORT"
}

start_forward() {
  taskset -c "$PROXY_CPUS" "$TOOLS/hyper-forward" --listen "$ADDR:$FORWARD_PORT" \
    --upstream "$ADDR:$UPSTREAM_BASE_PORT" 2>/dev/null &
  FORWARD_PID=$!
  PIDS+=("$!")
  wait_port "$FORWARD_PORT"
}

# start_nginx <upstream-block-body> [extra location directives] [extra http directives]
start_nginx() {
  mkdir -p "$WORK/nginx/logs"
  sed -e "s#@WORKERS@#$(ncpus "$PROXY_CPUS")#" -e "s#@CPUMASK@#$(cpumask "$PROXY_CPUS")#" \
      -e "s#@PREFIX@#$WORK/nginx#g" -e "s#@ADDR@#$ADDR#" -e "s#@PORT@#$NGINX_PORT#" \
      "$BENCH_DIR/nginx.conf.template" > "$WORK/nginx/nginx.conf"
  python3 - "$WORK/nginx/nginx.conf" "$1" "${2:-}" "${3:-}" <<'PY'
import sys
path, upstream, extra, http_extra = sys.argv[1:5]
text = (open(path).read().replace("@UPSTREAM@", upstream).replace("@EXTRA@", extra)
        .replace("@HTTP_EXTRA@", http_extra))
open(path, "w").write(text)
PY
  taskset -c "$PROXY_CPUS" "$NGINX" -p "$WORK/nginx" -c "$WORK/nginx/nginx.conf"
  wait_port "$NGINX_PORT"
  NGINX_MASTER=$(cat "$WORK/nginx/nginx.pid")
}

stop_nginx() {
  if [ -f "$WORK/nginx/nginx.pid" ]; then
    kill "$(cat "$WORK/nginx/nginx.pid")" 2>/dev/null || true
    wait_closed "$NGINX_PORT"
    rm -f "$WORK/nginx/nginx.pid"
  fi
}

# Total user+system CPU seconds of a process and its children threads (and nginx workers).
cpu_seconds() {
  python3 - "$@" <<'PY'
import os, sys
tick = os.sysconf("SC_CLK_TCK")
total = 0
pids = set(sys.argv[1:])
for pid in os.listdir("/proc"):
    if not pid.isdigit():
        continue
    try:
        stat = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    except OSError:
        continue
    ppid = stat[1]
    if pid in pids or ppid in pids:
        total += int(stat[11]) + int(stat[12])
print(total / tick)
PY
}

# Resident memory in KiB of a process plus its direct children.
rss_kib() {
  python3 - "$@" <<'PY'
import os, sys
pids = set(sys.argv[1:]); total = 0
for pid in os.listdir("/proc"):
    if not pid.isdigit():
        continue
    try:
        stat = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
        rss = int(open(f"/proc/{pid}/statm").read().split()[1]) * 4
    except OSError:
        continue
    if pid in pids or stat[1] in pids:
        total += rss
print(total)
PY
}

machine_info() {
  {
    echo "date: $(date -Is)"
    echo "kernel: $(uname -r)"
    echo "cpu: $(lscpu | sed -n 's/^Model name:\s*//p')"
    echo "rustc: $(rustc --version 2>/dev/null || echo n/a)"
    echo "nginx: $("$NGINX" -v 2>&1)"
    echo "wrk: $("$WRK" --version 2>&1 | head -1)"
    echo "proxy commit: $(git -C "$REPO" rev-parse --short HEAD) $(git -C "$REPO" diff --quiet || echo '(dirty)')"
    echo "cpus: proxy=$PROXY_CPUS upstream=$UPSTREAM_CPUS client=$CLIENT_CPUS"
    echo "loadavg: $(cut -d' ' -f1-3 /proc/loadavg)"
  }
}
