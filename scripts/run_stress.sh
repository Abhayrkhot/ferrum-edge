#!/usr/bin/env bash
set -euo pipefail

profile="${1:-quick}"

case "$profile" in
  quick)
    export FERRUM_STRESS_REQUESTS="${FERRUM_STRESS_REQUESTS:-5000}"
    iterations="${FERRUM_STRESS_ITERATIONS:-1}"
    ;;
  soak)
    export FERRUM_STRESS_REQUESTS="${FERRUM_STRESS_REQUESTS:-100000}"
    iterations="${FERRUM_STRESS_ITERATIONS:-10}"
    ;;
  *)
    echo "usage: $0 [quick|soak]" >&2
    exit 2
    ;;
esac

echo "Ferrum Edge stress profile=$profile requests=$FERRUM_STRESS_REQUESTS iterations=$iterations"
echo "client concurrency=${FERRUM_STRESS_CONCURRENCY:-256}"
for ((iteration = 1; iteration <= iterations; iteration++)); do
  echo "stress iteration $iteration/$iterations"
  cargo test --release --test stress -- --ignored --test-threads=1
done
