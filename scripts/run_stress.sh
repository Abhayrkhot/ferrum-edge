#!/usr/bin/env bash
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

echo "Stress profile=$profile requests=$PROXY_STRESS_REQUESTS iterations=$iterations"
echo "client concurrency=${PROXY_STRESS_CONCURRENCY:-256}"
for ((iteration = 1; iteration <= iterations; iteration++)); do
  echo "stress iteration $iteration/$iterations"
  cargo test --release --test stress -- --ignored --test-threads=1
done
