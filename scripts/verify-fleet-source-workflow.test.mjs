import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { validateFleetSourceWorkflow } from "./verify-fleet-source-workflow.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const workflow = readFileSync(join(ROOT, ".github/workflows/fleet-source-check.yml"), "utf8");
const helper = readFileSync(join(ROOT, "scripts/checkout-private-source.sh"), "utf8");

test("current public Fleet source workflow fails closed", () => {
  assert.deepEqual(validateFleetSourceWorkflow(workflow, helper), []);
});

test("automatic or fork-controlled triggers are rejected", () => {
  const unsafe = workflow.replace("  workflow_dispatch:", "  pull_request:\n  workflow_dispatch:");
  assert.match(validateFleetSourceWorkflow(unsafe, helper).join("\n"), /automatic or fork trigger/);
});

test("mutable actions are rejected", () => {
  const unsafe = workflow.replace(/oven-sh\/setup-bun@[0-9a-f]{40}/, "oven-sh/setup-bun@v2");
  assert.match(validateFleetSourceWorkflow(unsafe, helper).join("\n"), /action reference must be immutable/);
});

test("public caches and artifacts are rejected", () => {
  const cached = `${workflow}\n      - uses: actions/cache@${"a".repeat(40)}\n`;
  assert.match(validateFleetSourceWorkflow(cached, helper).join("\n"), /must never enter a public Actions cache/);
  const uploaded = `${workflow}\n      - uses: actions/upload-artifact@${"b".repeat(40)}\n`;
  assert.match(validateFleetSourceWorkflow(uploaded, helper).join("\n"), /must not upload public artifacts/);
});

const atlasJob = "\n  access-atlas:\n", extraStep = "      - name: Temporären privaten Checkout entfernen\n";
const extra = (value) => `      - name: Zusatz\n        env:\n          X: ${value}\n        run: true\n${extraStep}`;
for (const [name, before, after, message] of [
  ["access to another repository", "repository: git@github.com:Subunit-UG/infra-atlas.git\n", "repository: git@github.com:Subunit-UG/infra-auth.git\n", /atlas: access-atlas: access must be limited/],
  ["another way to issue access", "uses: ./.github/workflows/source-access.yml\n", "uses: ./.github/workflows/other.yml\n", /atlas: access-atlas: access must be limited/],
  ["a job outside the protected environment", "    environment: source-use-atlas\n", "", /atlas: the checkout job must run in the protected environment/],
  ["a job in the issuing environment", "    environment: source-use-atlas\n", "    environment: source-read\n", /atlas: the checkout job must run in the protected environment/],
  ["a job in the environment of another component", "    environment: source-use-atlas\n", "    environment: source-use-subunit-auth\n", /atlas: the checkout job must run in the protected environment/],
  ["a token sealed for another component", "      consumer: atlas\n", "      consumer: echo\n", /atlas: access-atlas: access must be limited/],
  ["a job that does not wait", "    needs: access-atlas\n", "    needs: preflight\n", /atlas: access-atlas: the checkout job must wait/],
  ["the token of another source", "needs.access-atlas.outputs.sealed", "needs.access-auth.outputs.sealed", /atlas: access-atlas: the sealed token may only reach/],
  ["the sealed token in a second step", extraStep, extra("${{ needs.access-atlas.outputs.sealed }}"), /may only reach its checkout step/],
  ["the handover key in a second step", extraStep, extra("${{ secrets.SOURCE_HANDOVER_PRIVATE_KEY }}"), /handover key may only be bound/],
  ["the app key next to private code", extraStep, extra("${{ secrets.CI_READ_APP_PRIVATE_KEY }}"), /app key must never reach a job with private code/],
  ["a deploy key next to the app", "          SOURCE_SEALED_TOKEN: ", "          SOURCE_DEPLOY_KEY: x\n          SOURCE_SEALED_TOKEN: ", /no deploy key next to the read app/],
]) test(`Fleet source access rejects ${name}`, () => {
  const at = workflow.indexOf(atlasJob);
  const unsafe = workflow.slice(0, at) + workflow.slice(at).replace(before, () => after);
  assert.notEqual(unsafe, workflow);
  assert.match(validateFleetSourceWorkflow(unsafe, helper).join("\n"), message);
});

for (const [name, before, after, message] of [
  ["a token left in the environment", "unset SOURCE_SEALED_TOKEN SOURCE_HANDOVER_KEY SOURCE_BASE_SHA\n", "true\n", /must not pass the read token on/],
  ["an unchecked revocation", 'if [ "$revoked" != 204 ]; then', "if false; then", /must revoke the read token/],
  ["foreign Git credentials", "GIT_CONFIG_NOSYSTEM=1 ", "", /isolate Git from other credentials/],
]) test(`Fleet checkout rejects ${name}`, () => {
  const unsafe = helper.replace(before, after);
  assert.notEqual(unsafe, helper);
  assert.match(validateFleetSourceWorkflow(workflow, unsafe).join("\n"), message);
});

test("private test output cannot bypass the confidential runner", () => {
  const unsafe = workflow.replace('run-confidential.sh" echo-tests ', 'run-confidential-NOT-used.sh" echo-tests ');
  assert.match(validateFleetSourceWorkflow(unsafe, helper).join("\n"), /echo-tests: private output is not confidential/);
});

test("new raw steps or actions cannot run while private source is present", () => {
  const rawStep = workflow.replace(
    '      - name: Temporären privaten Checkout entfernen\n        if: always()\n        shell: bash\n        run: rm -rf -- "$GITHUB_WORKSPACE/private/atlas"',
    '      - name: Unsicherer Raw-Step\n        run: sed -n \'1,20p\' private/atlas/secret.ts\n\n      - name: Temporären privaten Checkout entfernen\n        if: always()\n        shell: bash\n        run: rm -rf -- "$GITHUB_WORKSPACE/private/atlas"',
  );
  assert.match(validateFleetSourceWorkflow(rawStep, helper).join("\n"), /every command while private source exists/);

  const postCheckoutAction = workflow.replace(
    '      - name: Temporären privaten Checkout entfernen\n        if: always()\n        shell: bash\n        run: rm -rf -- "$GITHUB_WORKSPACE/private/echo"',
    `      - uses: attacker/action@${"c".repeat(40)}\n\n      - name: Temporären privaten Checkout entfernen\n        if: always()\n        shell: bash\n        run: rm -rf -- "$GITHUB_WORKSPACE/private/echo"`,
  );
  assert.match(validateFleetSourceWorkflow(postCheckoutAction, helper).join("\n"), /no action may run while private source is present/);
});

test("mutable checkout or missing credential cleanup is rejected", () => {
  const fixtureHead = helper.replace('checkout --detach "$source_sha"', 'checkout --detach FETCH_HEAD');
  assert.notEqual(fixtureHead, helper);
  assert.match(validateFleetSourceWorkflow(workflow, fixtureHead).join("\n"), /detach at the exact requested SHA/);
  const mutable = helper.replace('fetch --depth 1 origin "$source_sha"', 'fetch --depth 1 origin main');
  assert.match(validateFleetSourceWorkflow(workflow, mutable).join("\n"), /exact requested SHA/);
  const dirty = helper.replace("trap 'exit 143' TERM", "# TERM ignored");
  assert.match(validateFleetSourceWorkflow(workflow, dirty).join("\n"), /clean credentials on every exit/);
});

for (const [name, before, after, message] of [
  ['standard host trust', 'GlobalKnownHostsFile=/dev/null', 'GlobalKnownHostsFile=~/.ssh/known_hosts', /isolate the host pin/],
  ['public key permissions', 'umask 077', 'umask 022', /allocate private credentials/],
  ['predictable key path', 'mktemp -d "$credential_root/scai-checkout-credentials.XXXXXX"', 'echo "$credential_root/fixed-key"', /allocate private credentials/],
]) test(`Fleet checkout rejects ${name}`, () => {
  const unsafe = helper.replace(before, after);
  assert.notEqual(unsafe, helper);
  assert.match(validateFleetSourceWorkflow(workflow, unsafe).join('\n'), message);
});

test("host-key drift and retained private checkouts are rejected", () => {
  const unpinnedHost = helper.replace("SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU", "SHA256:unpinned");
  assert.match(validateFleetSourceWorkflow(workflow, unpinnedHost).join("\n"), /pin GitHub's ED25519/);
  const retainedSource = workflow.replace('rm -rf -- "$GITHUB_WORKSPACE/private/atlas"', 'echo retained-atlas-source');
  assert.match(validateFleetSourceWorkflow(retainedSource, helper).join("\n"), /ephemeral private checkout cleanup/);
});

test("mutable Atlas service images are rejected", () => {
  const mutable = workflow.replace(/pgvector\/pgvector@sha256:[0-9a-f]{64}/, "pgvector/pgvector:pg15");
  assert.match(validateFleetSourceWorkflow(mutable, helper).join("\n"), /service image must be digest-pinned/);
});
