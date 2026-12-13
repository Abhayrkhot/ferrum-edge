#!/usr/bin/env bash
# Runs the ignored stress suite in release mode.
#   scripts/run_stress.sh quick   # 5,000 requests per scenario, one iteration
#   scripts/run_stress.sh soak    # 100,000 requests per scenario, ten iterations
# Override with PROXY_STRESS_REQUESTS, PROXY_STRESS_CONCURRENCY, PROXY_STRESS_ITERATIONS.
set -euo pipefail

profile="${1:-quick}"

case "$profile" in
  quick)
    export PROXY_STRESS_REQUESTS="${PROXY_STRESS_REQUESTS:-5000}"
    iterations="${PROXY_STRESS_ITERATIONS:-1}"
    ;;
  soak)
    export PROXY_STRESS_REQUESTS="${PROXY_STRESS_REQUESTS:-100000}"
    iterations="${PROXY_STRESS_ITERATIONS:-10}"
    ;;
  *)
    echo "usage: $0 [quick|soak]" >&2
    exit 2
    ;;
esac

# Each in-flight request holds four sockets (client, proxy inbound, proxy outbound, upstream),
# so the common 1024 soft limit is too low for 256 concurrent clients. Raise it to the hard limit.
ulimit -n "$(ulimit -Hn)" 2>/dev/null || true

echo "Stress profile=$profile requests=$PROXY_STRESS_REQUESTS iterations=$iterations"
echo "client concurrency=${PROXY_STRESS_CONCURRENCY:-256} open-file limit=$(ulimit -n)"
cargo build --release --tests --quiet
for ((iteration = 1; iteration <= iterations; iteration++)); do
  echo "stress iteration $iteration/$iterations"
  cargo test --release --quiet --test stress -- --ignored --test-threads=1
done
