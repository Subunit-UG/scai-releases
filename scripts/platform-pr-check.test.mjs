import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";

import { jobsOf } from "./signing-separation-policy.mjs";
import { inReadEnvironment, sourceReadErrors, tokenStep } from "./source-read-token.mjs";

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const call = read(".github/workflows/platform-pr-check.yml"), steps = read(".github/workflows/platform-source-check.yml");
const checkout = read("scripts/checkout-private-source.sh"), probe = read(".github/workflows/deploy-key-probe.yml");
const code = (text) => text.split("\n").filter((line) => !line.trimStart().startsWith("#")).join("\n");
const triggers = (text) => [...code(text).split("\non:\n")[1].split("\npermissions:")[0].matchAll(/^ {2}(\w+):/gm)].map((m) => m[1]);
const options = call.match(/ {8}options:\n((?: {10}- .+\n)+)/)[1].trim().split("\n").map((line) => line.replace(/^\s*- /, ""));
const jobs = code(call).split("\njobs:\n")[1].split(/\n(?= {2}[a-z-]+:\n)/).map((text) => ({ id: text.match(/^\s*([a-z-]+):\n/)[1], text }));

test("one job per component, each bound to its own repository, and only the app key is named", () => {
  assert.equal(options.length, 9);
  assert.deepEqual(jobs.map((job) => job.id), options);
  const repositories = new Set();
  for (const { id, text } of jobs) {
    assert.ok(text.includes(`    if: inputs.component == '${id}'\n`), `${id}: condition`);
    assert.ok(text.includes(`      component: ${id}\n`), `${id}: component`);
    const repository = text.match(/repository: (git@github\.com:Subunit-UG\/([a-z-]+)\.git)\n/);
    repositories.add(repository[2]);
    assert.ok(checkout.includes(`  ${id}:${repository[1]}) ;;\n`), `${id}: checkout allowlist`);
    assert.ok(probe.includes(`          - ${repository[2]}\n`), `${id}: daily access check`);
  }
  assert.equal(repositories.size, options.length);
  const named = "    secrets:\n      CI_READ_APP_PRIVATE_KEY: ${{ secrets.CI_READ_APP_PRIVATE_KEY }}\n";
  assert.equal(call.split(named).length - 1, options.length);
  assert.doesNotMatch(code(call).replaceAll(named, ""), /secrets/);
});

test("only a manual dispatch starts the check, with read permission and the SHA at the end of the title", () => {
  assert.deepEqual(triggers(call), ["workflow_dispatch"]);
  assert.deepEqual(triggers(steps), ["workflow_call"]);
  for (const text of [call, steps]) assert.deepEqual(code(text).match(/^ *permissions:\n(?: +.+\n)+/gm), ["permissions:\n  contents: read\n"]);
  assert.match(call, /^run-name: "\$\{\{ inputs\.component \}\} PR Check \$\{\{ inputs\.source_sha \}\}"/m);
});

test("private output stays suppressed, only the sealed envelope is uploaded, and nothing is cached", () => {
  const blocks = steps.split("\n      - name: ").slice(1);
  const at = (part) => blocks.findIndex((block) => block.includes(part));
  const source = at("checkout-private-source.sh"), checks = at("bash scripts/ci/pruefung.sh");
  assert.ok(source > 0 && source < checks);
  for (const block of blocks.slice(source + 1)) {
    const uses = block.match(/uses: (\S+)/);
    if (uses) assert.match(uses[1], /^actions\/upload-artifact@/, "no other action next to private code");
  }
  for (const uses of steps.matchAll(/uses: (\S+)/g)) assert.match(uses[1], /@[0-9a-f]{40}$/);
  const executed = steps.split("\n").map((line) => line.trim()).filter((line) => line.includes("bash scripts/ci/pruefung.sh"));
  assert.deepEqual(executed, ['bash "$GITHUB_WORKSPACE/gate/scripts/run-confidential.sh" "$COMPONENT-checks" bash scripts/ci/pruefung.sh']);
  assert.doesNotMatch(code(steps), /continue-on-error|actions\/cache| cache: /);
  assert.deepEqual([...steps.matchAll(/secrets\.([A-Z_]+)/g)].map((m) => m[1]), ["CI_READ_APP_PRIVATE_KEY"]);
  assert.deepEqual(sourceReadErrors(steps, [{ id: "source", repository: "${{ steps.pin.outputs.repository }}" }]), []);
  assert.ok(inReadEnvironment(steps));
  assert.equal(at("create-github-app-token@"), source - 1, "the token is issued directly before its checkout");
  const uploads = blocks.filter((block) => block.includes("upload-artifact"));
  assert.equal(uploads.length, 1);
  assert.ok(uploads[0].includes("if: failure() && steps.checks.outcome == 'failure' && inputs.diagnostic_public_key_base64 != ''\n"));
  assert.ok(uploads[0].includes("path: ${{ runner.temp }}/platform-diagnostic.json\n"));
  assert.match(uploads[0], /retention-days: 1$/m);
  assert.match(blocks.at(-1), /if: always\(\)[^]*rm -rf -- "\$GITHUB_WORKSPACE\/private"/);
});

test("the runner is a fixed hosted image, chosen by the calling job and never by the person who starts it", () => {
  const chosen = jobs.map((job) => [job.id, job.text.match(/^ {6}runner: (.+)$/m)?.[1]]).filter(([, runner]) => runner);
  assert.deepEqual(chosen, [["units-app", "macos-26"]]);
  assert.match(steps, /^ {6}runner:\n {8}required: false\n {8}default: ubuntu-24\.04\n/m);
  assert.deepEqual([...code(steps).matchAll(/runs-on: (.+)/g)].map((m) => m[1]), ["${{ inputs.runner }}"]);
  assert.doesNotMatch(code(call).split("\njobs:\n")[0], /runner/);
});

test("inputs reach the shell only as environment variables", () => {
  const scripts = steps.split("\n        run: ").slice(1).map((rest) => rest.split(/\n {6}- name: /)[0]);
  assert.ok(scripts.length >= 4);
  for (const script of scripts) assert.doesNotMatch(script, /\$\{\{/);
});

test("full ancestry is fetched only for the three components whose tests need it", () => {
  const [, full, shallow] = checkout.split('  bash "$script_dir/run-confidential.sh" "checkout-$component-fetch" \\\n');
  assert.match(checkout, /^if \[ "\$component" = echo \] \|\| \[ "\$component" = vault-store \] \|\| \[ "\$component" = server \]; then$/m);
  assert.ok(full.startsWith('    git -C "$destination" fetch origin "$source_sha"\nelse\n'));
  assert.ok(shallow.startsWith('    git -C "$destination" fetch --depth 1 origin "$source_sha"\nfi\n'));
});

test("only the server component also gets its main branch, as a local ref for the comparison", () => {
  assert.match(checkout, /^if \[ "\$component" = server \]; then\n  bash "\$script_dir\/run-confidential\.sh" "checkout-\$component-main" \\\n    git -C "\$destination" fetch origin \+refs\/heads\/main:refs\/pruefung\/main\nfi$/m);
  assert.equal(checkout.split("refs/pruefung/main").length, 2);
});

test("the daily check covers exactly the repositories that workflows read through the app", () => {
  const directory = new URL("../.github/workflows/", import.meta.url), used = new Set();
  for (const file of readdirSync(directory).filter((name) => name.endsWith(".yml") && name !== "deploy-key-probe.yml")) {
    const text = read(`.github/workflows/${file}`);
    if (text.includes("CI_READ_APP_ID")) for (const [, name] of text.matchAll(/^ {10}repositories: ([a-z0-9-]+)$/gm)) used.add(name);
  }
  for (const [, name] of call.matchAll(/repository: git@github\.com:Subunit-UG\/([a-z0-9-]+)\.git/g)) used.add(name);
  const listed = [...probe.matchAll(/^ {10}- ([a-z0-9-]+)$/gm)].map((match) => match[1]);
  assert.deepEqual(listed, [...used].sort());
  for (const name of listed) assert.ok(checkout.includes(`:git@github.com:Subunit-UG/${name}.git) ;;\n`), name);
  assert.deepEqual(triggers(probe), ["schedule", "workflow_dispatch"]);
  assert.ok(inReadEnvironment(probe));
  assert.ok(probe.includes(tokenStep("source", "${{ matrix.repository }}")));
});

test("every job that holds the app key runs in the protected environment and starts only by hand, by call or on schedule", () => {
  const directory = new URL("../.github/workflows/", import.meta.url);
  let seen = 0;
  for (const file of readdirSync(directory).filter((name) => name.endsWith(".yml"))) {
    const text = read(`.github/workflows/${file}`);
    if (!text.includes("secrets.CI_READ_APP_PRIVATE_KEY")) continue;
    for (const name of triggers(text)) assert.ok(["workflow_dispatch", "workflow_call", "schedule"].includes(name), `${file}: ${name}`);
    for (const [job, body] of Object.entries(jobsOf(text))) {
      if (!body.includes("secrets.CI_READ_APP_PRIVATE_KEY")) continue;
      if (file === "platform-pr-check.yml") {
        assert.match(body, /^ {4}uses: \.\/\.github\/workflows\/platform-source-check\.yml$/m, `${file}: ${job}`);
        assert.doesNotMatch(body, /^ {4}(?:steps|runs-on|environment):/m, `${file}: ${job}`);
        continue;
      }
      seen += 1;
      assert.ok(inReadEnvironment(body), `${file}: ${job}`);
      assert.equal(body.split("create-github-app-token@").length, body.split("          permission-contents: read\n").length, `${file}: ${job}: read-only`);
    }
  }
  assert.equal(seen, 12);
});
