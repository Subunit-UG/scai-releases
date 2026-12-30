import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { handoverKey, open, seal } from "./source-token.mjs";

const pair = (modulusLength) => generateKeyPairSync("rsa", { modulusLength, publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
const KEY = pair(3072), OTHER = pair(3072), WEAK = pair(2048);
const TOKEN = `ghs_${"A1b2".repeat(9)}`, RUN = { GITHUB_RUN_ID: "11", GITHUB_RUN_ATTEMPT: "1" };
const TOOL = fileURLToPath(new URL("./source-token.mjs", import.meta.url));

test("a sealed token opens only for its repository, run, attempt and key", () => {
  const sealed = seal(TOKEN, "mac-notch", RUN, KEY.publicKey);
  assert.ok(!sealed.includes(TOKEN) && /^v1(?:\.[A-Za-z0-9_-]+){4}$/.test(sealed));
  assert.equal(open(sealed, "mac-notch", RUN, KEY.privateKey), TOKEN);
  assert.throws(() => open(sealed, "infra-auth", RUN, KEY.privateKey));
  assert.throws(() => open(sealed, "mac-notch", { ...RUN, GITHUB_RUN_ID: "12" }, KEY.privateKey));
  assert.throws(() => open(sealed, "mac-notch", { ...RUN, GITHUB_RUN_ATTEMPT: "2" }, KEY.privateKey));
  assert.throws(() => open(sealed, "mac-notch", RUN, OTHER.privateKey));
  assert.notEqual(seal(TOKEN, "mac-notch", RUN, KEY.publicKey), sealed);
});

test("every changed part is noticed", () => {
  const parts = seal(TOKEN, "mac-notch", RUN, KEY.publicKey).split(".");
  for (let index = 1; index < parts.length; index += 1) {
    const changed = Buffer.from(parts[index], "base64url");
    changed[0] ^= 1;
    assert.throws(() => open(parts.with(index, changed.toString("base64url")).join("."), "mac-notch", RUN, KEY.privateKey), `part ${index}`);
  }
  assert.throws(() => open(parts.with(3, parts[3].slice(0, 8)).join("."), "mac-notch", RUN, KEY.privateKey), /unexpected form/);
  for (const value of [undefined, "", "v1", "v2.a.b.c.d"]) assert.throws(() => open(value, "mac-notch", RUN, KEY.privateKey), /unexpected form/);
});

test("weak keys, foreign tokens and a missing binding are refused", () => {
  assert.throws(() => seal(TOKEN, "mac-notch", RUN, WEAK.publicKey), /3072/);
  for (const value of [undefined, "", "gho_" + "A".repeat(36), `${TOKEN}\nx`, `${TOKEN}"`, "ghs_short"]) assert.throws(() => seal(value, "mac-notch", RUN, KEY.publicKey), /unexpected form/);
  for (const [repository, env] of [["", RUN], ["a/b", RUN], ["mac-notch", {}], ["mac-notch", { GITHUB_RUN_ID: "11" }]]) assert.throws(() => seal(TOKEN, repository, env, KEY.publicKey), /required/);
});

test("the command line seals only for known components and never shows a token or a key", () => {
  for (const name of ["", "unknown", "../source-handover/server", "server.pem"]) assert.throws(() => handoverKey(name), /handover key for this component is missing/);
  const run = (args, env) => spawnSync(process.execPath, [TOOL, ...args], { encoding: "utf8", env: { ...process.env, ...RUN, ...env } });
  const sealed = run(["seal", "mac-notch", "subunit-notch"], { SOURCE_READ_TOKEN: TOKEN });
  assert.equal(sealed.status, 0, sealed.stderr);
  assert.match(sealed.stdout, /^v1(?:\.[A-Za-z0-9_-]+){4}$/);
  const own = seal(TOKEN, "mac-notch", RUN, KEY.publicKey);
  assert.equal(run(["open", "mac-notch"], { SOURCE_SEALED_TOKEN: own, SOURCE_HANDOVER_KEY: KEY.privateKey }).stdout, TOKEN);
  for (const [args, env] of [[["open", "infra-auth"], { SOURCE_SEALED_TOKEN: own, SOURCE_HANDOVER_KEY: KEY.privateKey }], [["open", "mac-notch"], { SOURCE_SEALED_TOKEN: own, SOURCE_HANDOVER_KEY: "broken" }], [["seal", "mac-notch", "subunit-notch"], { SOURCE_READ_TOKEN: "x" }], [["seal", "mac-notch", "unknown"], { SOURCE_READ_TOKEN: TOKEN }], [["seal", "mac-notch"], { SOURCE_READ_TOKEN: TOKEN }], [["open", "mac-notch", "subunit-notch"], { SOURCE_SEALED_TOKEN: own, SOURCE_HANDOVER_KEY: KEY.privateKey }], [["show", "mac-notch"], {}], [["seal"], { SOURCE_READ_TOKEN: TOKEN }]]) {
    const result = run(args, env);
    assert.equal(result.status, 65, args.join(" "));
    assert.equal(result.stdout, "");
    assert.ok(result.stderr.startsWith("::error title=Read token handover failed::") && !result.stderr.includes(TOKEN) && !result.stderr.includes("PRIVATE KEY"));
  }
});
