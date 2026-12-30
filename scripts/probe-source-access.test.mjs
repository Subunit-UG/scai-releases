import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const PROBE = fileURLToPath(new URL("./probe-source-access.sh", import.meta.url));
const TOKEN = `ghs_${"A1b2".repeat(9)}`;

function run(args, { scope = '{"total_count":1,"repositories":[{"name":"mac-notch"}]}', status = "200", token = TOKEN } = {}) {
  const root = mkdtempSync(join(tmpdir(), "probe-source-access-"));
  writeFileSync(join(root, "curl"), `#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$MOCK_LOG"; cat > /dev/null
case "$*" in
  *"-X DELETE"*) ;;
  */installation/repositories*) printf '%s' "$MOCK_SCOPE" ;;
  */repos/*) printf '%s' "$MOCK_STATUS" ;;
esac
`);
  chmodSync(join(root, "curl"), 0o755);
  const log = join(root, "log");
  const result = spawnSync("bash", [PROBE, ...args], { encoding: "utf8", env: { ...process.env, PATH: `${root}:${process.env.PATH}`, MOCK_LOG: log, MOCK_SCOPE: scope, MOCK_STATUS: status, SOURCE_READ_TOKEN: token } });
  const calls = existsSync(log) ? readFileSync(log, "utf8") : "";
  rmSync(root, { recursive: true, force: true });
  assert.ok(!(result.stdout + result.stderr + calls).includes(TOKEN));
  return { status: result.status, output: result.stdout + result.stderr, calls };
}

test("a readable source with an exactly limited token passes and the token is revoked", () => {
  const seen = run(["mac-notch"]);
  assert.equal(seen.status, 0, seen.output);
  assert.equal(seen.output, "PASS source-access mac-notch\n");
  assert.match(seen.calls.trimEnd().split("\n").at(-1), /-X DELETE https:\/\/api\.github\.com\/installation\/token$/);
});

for (const [name, options] of [
  ["not readable", { status: "404" }],
  ["no answer", { status: "", scope: "" }],
  ["token for two repositories", { scope: '{"total_count":2,"repositories":[{"name":"mac-notch"},{"name":"infra-auth"}]}' }],
  ["token for another repository", { scope: '{"total_count":1,"repositories":[{"name":"infra-auth"}]}' }],
  ["more repositories than listed", { scope: '{"total_count":150,"repositories":[{"name":"mac-notch"}]}' }],
]) test(`the probe fails: ${name}`, () => {
  const seen = run(["mac-notch"], options);
  assert.equal(seen.status, 1, seen.output);
  assert.doesNotMatch(seen.output, /PASS/);
  assert.match(seen.calls, /-X DELETE/);
});

test("unknown repositories and a missing token are refused without a call", () => {
  for (const [args, options, status] of [[["other"], {}, 64], [["mac-notch/../x"], {}, 64], [[".*"], {}, 64], [[], {}, 64], [["mac-notch", "x"], {}, 64], [["mac-notch"], { token: "" }, 65]]) {
    const seen = run(args, options);
    assert.equal(seen.status, status, args.join(" "));
    assert.equal(seen.calls, "");
  }
});
