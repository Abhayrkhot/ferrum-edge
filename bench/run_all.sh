#!/usr/bin/env bash
# Builds everything in release mode and runs the whole benchmark suite, then summarizes.
# Takes about three hours on the reference machine, plus any time spent waiting for the shared
# machine to go quiet. Results land in bench/results/.
set -euo pipefail
cd "$(dirname "$0")/.."
# Non-interactive shells (nohup, ssh) may not have rustup's environment.
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
cargo build --release --locked --features mimalloc
cp target/release/http-reverse-proxy target/release/proxy-mimalloc
cargo build --release --locked
(cd bench/tools && cargo build --release)
for experiment in ${EXPERIMENTS:-throughput failover balancing overload reload pooling soak}; do
  echo "=== $experiment $(date -Is)"
  rm -rf "bench/results/$experiment"
  "bench/$experiment.sh"
done
python3 bench/summarize.py > /dev/null
echo "=== done $(date -Is)"
