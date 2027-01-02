import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "run-limited.sh");
const run = (args, env = {}) => spawnSync("bash", [SCRIPT, ...args], { encoding: "utf8", env: { ...process.env, ...env } });
// Only a hosted runner has both control groups and sudo without a password. There these cases must run, never be skipped.
const hosted = process.env.RUNNER_ENVIRONMENT === "github-hosted" && process.platform === "linux";

test("needs a command", () => {
  const result = run([]);
  assert.equal(result.status, 64);
  assert.match(result.stderr, /usage/);
});

test("passes output, arguments and exit code through", () => {
  const result = run(["bash", "-c", 'printf "%s|" "$@"; exit 7', "x", "a b", "", "*"]);
  assert.equal(result.status, 7);
  assert.match(result.stdout, /a b\|\|\*\|/);
});

test("runs without a limit when there is no control group", { skip: hosted && "hosted runners have one" }, () => {
  const result = run(["true"]);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /without a limit/);
});

test("keeps the command and its children inside the group", { skip: !hosted && "needs a hosted Linux runner" }, () => {
  const result = run(["bash", "-c", "cat /proc/self/cgroup; cat /sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/{memory.max,memory.swap.max,cpu.weight}"]);
  assert.equal(result.status, 0, result.stderr);
  const [group, memory, swap, weight] = result.stdout.trim().split("\n");
  assert.match(group, /^0::\/checks-\d+$/);
  assert.ok(Number(memory) > 8 * 2 ** 30 && Number(memory) < 15 * 2 ** 30, memory);
  assert.deepEqual([swap, weight], ["0", "50"]);
  assert.match(result.stdout, /peak memory \d+ MiB of \d+ MiB, processes stopped for memory: 0/);
});

test("a command that uses up its memory fails on its own", { skip: !hosted && "needs a hosted Linux runner" }, () => {
  const result = run(["node", "-e", "const a = []; for (;;) a.push(Buffer.alloc(2 ** 24, 1));"], { RUN_LIMITED_MEMORY_MIB: "256" });
  assert.notEqual(result.status, 0);
  assert.match(result.stdout, /of 256 MiB, processes stopped for memory: [1-9]/);
});
