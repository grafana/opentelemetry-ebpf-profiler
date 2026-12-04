#!/usr/bin/env bash
# Minimal reproducer: a uprobe unwind preempted on one CPU gets
# its per-CPU record reset by a kprobe, and the collector stops profiling.
#
# Usage: COLLECTOR=/path/to/otelcol-ebpf-profiler ./repro.sh [cpu]
# Needs root (sudo), gcc and go. Pick a CPU that is otherwise idle.
set -euo pipefail
cd "$(dirname "$0")"
CPU=${1:-3}
W=$(mktemp -d)

gcc -O1 -fno-omit-frame-pointer -o "$W/target" target.c
(cd clobber && go build -o "$W/clobber" .)

cat >"$W/config.yaml" <<YAML
receivers:
  profiling:
    probes: [uprobe/hit, kprobe/epoll]
extensions:
  uprobe/hit: {target: $W/target, symbol: hit}
  kprobe/epoll: {mode: kprobe, symbol: do_epoll_wait}
exporters:
  debug: {}
service:
  extensions: [uprobe/hit, kprobe/epoll]
  pipelines:
    profiles: {receivers: [profiling], exporters: [debug]}
YAML

sudo sh -c "echo >/sys/kernel/tracing/trace" # drop backlog left by earlier runs
sudo sh -c "echo \$\$ >'$W/trace.pid'; exec cat /sys/kernel/tracing/trace_pipe" >"$W/trace.log" 2>&1 &

cleanup() {
  [[ -s $W/trace.pid ]] && sudo kill "$(cat "$W/trace.pid")" 2>/dev/null || true
  kill "${TPID:-}" "${CLPID:-}" 2>/dev/null || true
  [[ -s $W/collector.pid ]] && sudo kill -INT "$(cat "$W/collector.pid")" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

sudo sh -c "echo \$\$ >'$W/collector.pid'; exec '$COLLECTOR' --config '$W/config.yaml' --feature-gates=+service.profilesSupport" \
  >"$W/collector.log" 2>&1 &
until grep -q 'Everything is ready' "$W/collector.log"; do
  jobs -r | grep -q . || { echo "collector exited, see $W/collector.log"; exit 1; }
  sleep 0.5
done

taskset -c "$CPU" "$W/target" & TPID=$!
taskset -c "$CPU" "$W/clobber" & CLPID=$!

for _ in $(seq 1 120); do
  if line=$(grep -m1 -o -E 'Stop receiving traces: [^{]*|^panic: .*' "$W/collector.log" | sed 's/[[:space:]]*$//'); then
    echo "REPRODUCED: $line"
    echo "log: $W/collector.log"
    sleep 1
    echo "--- bpf trace_pipe (DBG lines) ---"
    sudo grep -h DBG "$W/trace.log" | grep -F "$(printf "[%03d]" "$CPU")" | cut -c1-200 >"$W/trace.cpu.log" || true
    n=$(grep -n -m1 DBGCORRUPT "$W/trace.cpu.log" | cut -d: -f1 || true)
    if [[ -n $n ]]; then
      sed -n "$((n > 4 ? n - 4 : 1)),$((n + 34))p" "$W/trace.cpu.log" >"$W/window.log"
      awk -f annotate.awk "$W/window.log" "$W/window.log"
    else
      head -${DBG_LINES:-40} "$W/trace.cpu.log"
    fi
    exit 0
  fi
  sleep 0.5
done
echo "not reproduced in 60 s, see $W/collector.log"
exit 1
