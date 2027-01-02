#!/usr/bin/env bash
# Runs a command in its own control group and keeps memory and CPU time free for the runner itself. Without it a check that
# uses up the machine takes the runner agent down with it, and the job ends after almost an hour without any result.
# With it the kernel stops the largest process of the check, and the check fails with a normal exit code.
#
#   run-limited.sh <command> [args...]
#
# Prints the peak memory afterwards; it never prints anything about the command. If the control group cannot be set up, the
# command runs without a limit: The limit protects the machine, it is not a security boundary.

set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "usage: run-limited.sh <command> [args...]" >&2
  exit 64
fi

reserve_mib=2048
group="/sys/fs/cgroup/checks-$$"

# Called as a condition, where "set -e" does not apply: every step that matters is chained.
set_up() {
  local limit
  limit=${RUN_LIMITED_MEMORY_MIB:-$(awk -v reserve="$reserve_mib" '/^MemTotal:/ { print int($2 / 1024) - reserve }' /proc/meminfo)}
  [ "$limit" -gt 0 ] && sudo -n mkdir "$group" || return 1
  # Swapping would starve the runner just the same. Half the default weight: when the CPU is contended, the runner comes first.
  echo "$((limit * 1024 * 1024))" | sudo -n tee "$group/memory.max" >/dev/null \
    && echo 0 | sudo -n tee "$group/memory.swap.max" >/dev/null \
    && echo 50 | sudo -n tee "$group/cpu.weight" >/dev/null \
    && return 0
  sudo -n rmdir "$group"
  return 1
}

if ! (set_up) 2>/dev/null; then
  echo "run-limited: no control group available, running without a limit"
  exec "$@"
fi

code=0
# The inner shell joins the group first, so that everything it starts belongs to it.
# shellcheck disable=SC2016
bash -c 'echo "$$" | sudo -n tee "$0/cgroup.procs" >/dev/null && exec "$@"' "$group" "$@" || code=$?

peak=$(($(cat "$group/memory.peak") / 1024 / 1024))
killed=$(awk '$1 == "oom_kill" { print $2 }' "$group/memory.events")
echo "run-limited: peak memory ${peak} MiB of $(($(cat "$group/memory.max") / 1024 / 1024)) MiB, processes stopped for memory: ${killed}"
exit "$code"
