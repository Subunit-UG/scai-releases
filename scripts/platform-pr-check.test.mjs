import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";

import { jobsOf } from "./signing-separation-policy.mjs";
import { handoverKey } from "./source-token.mjs";
import { issuingJobErrors, sourceReadErrors, tokenStep } from "./source-read-token.mjs";

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const call = read(".github/workflows/platform-pr-check.yml"), steps = read(".github/workflows/platform-source-check.yml");
const checkout = read("scripts/checkout-private-source.sh"), probe = read(".github/workflows/deploy-key-probe.yml");
const code = (text) => text.split("\n").filter((line) => !line.trimStart().startsWith("#")).join("\n");
const triggers = (text) => [...code(text).split("\non:\n")[1].split("\npermissions:")[0].matchAll(/^ {2}(\w+):/gm)].map((m) => m[1]);
const options = call.match(/ {8}options:\n((?: {10}- .+\n)+)/)[1].trim().split("\n").map((line) => line.replace(/^\s*- /, ""));
const jobs = code(call).split("\njobs:\n")[1].split(/\n(?= {2}[a-z-]+:\n)/).map((text) => ({ id: text.match(/^\s*([a-z-]+):\n/)[1], text }));

test("one job per component, each bound to its own repository, and the caller holds no value", () => {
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
  const named = ["CI_READ_APP_PRIVATE_KEY", "SOURCE_HANDOVER_PRIVATE_KEY"].reduce((text, name) => `${text}      ${name}: \${{ secrets.${name} }}\n`, "    secrets:\n");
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
  for (const uses of steps.matchAll(/uses: (\S+)/g)) if (uses[1] !== "./.github/workflows/source-access.yml") assert.match(uses[1], /@[0-9a-f]{40}$/);
  const executed = steps.split("\n").map((line) => line.trim()).filter((line) => line.includes("bash scripts/ci/pruefung.sh"));
  assert.deepEqual(executed, ['bash "$GITHUB_WORKSPACE/gate/scripts/run-confidential.sh" "$COMPONENT-checks" bash scripts/ci/pruefung.sh']);
  assert.doesNotMatch(code(steps), /continue-on-error|actions\/cache| cache: /);
  assert.deepEqual([...steps.matchAll(/secrets\.([A-Z_]+)/g)].map((m) => m[1]), ["CI_READ_APP_PRIVATE_KEY", "SOURCE_HANDOVER_PRIVATE_KEY"]);
  assert.deepEqual(sourceReadErrors(steps, jobsOf(steps).check, "${{ inputs.component }}", [{ access: "access", repository: "${{ inputs.repository }}" }]), []);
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

test("only the server check is shared: every part runs, reports and uploads on its own", () => {
  const shared = jobs.filter((job) => /^ {4}strategy:$|^ {6}parts?: /m.test(job.text));
  assert.deepEqual(shared.map((job) => job.id), ["server"]);
  const parts = JSON.parse(shared[0].text.match(/^ {4}strategy:\n {6}fail-fast: false\n {6}matrix:\n {8}part: (\[.+\])$/m)[1]);
  assert.ok(parts.length > 1);
  assert.deepEqual(parts, parts.map((_, index) => String(index + 1)));
  assert.ok(shared[0].text.includes(`      part: \${{ matrix.part }}\n      parts: "${parts.length}"\n`));
  assert.ok(shared[0].text.includes("    name: server ${{ matrix.part }}\n"));
  assert.match(steps, /^ {6}part:\n {8}required: false\n {8}default: ""\n/m);
  assert.match(steps, /^ {6}parts:\n {8}required: false\n {8}default: ""\n/m);
  assert.ok(steps.includes("          PRUEFUNG_TEIL: ${{ inputs.part != '' && format('{0}/{1}', inputs.part, inputs.parts) || '' }}\n"));
  assert.ok(steps.includes("encrypted-diagnostic-${{ inputs.source_sha }}${{ inputs.part != '' && format('-{0}', inputs.part) || '' }}\n"));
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

const directory = new URL("../.github/workflows/", import.meta.url);
const workflows = Object.fromEntries(readdirSync(directory).filter((name) => name.endsWith(".yml")).map((name) => [name, read(`.github/workflows/${name}`)]));
const issuing = workflows["source-access.yml"];

test("the daily check covers exactly the repositories that workflows read through the app", () => {
  const used = new Set();
  for (const text of [...Object.values(workflows)].filter((text) => text.includes("source-access.yml") || text === call)) {
    for (const [, name] of text.matchAll(/^ {6}repository: git@github\.com:Subunit-UG\/([a-z0-9-]+)\.git$/gm)) used.add(name);
  }
  const listed = [...probe.matchAll(/^ {10}- ([a-z0-9-]+)$/gm)].map((match) => match[1]);
  assert.deepEqual(listed, [...used].sort());
  assert.equal(listed.length, 15);
  for (const name of listed) assert.ok(checkout.includes(`:git@github.com:Subunit-UG/${name}.git) ;;\n`), name);
  assert.deepEqual(triggers(probe), ["schedule", "workflow_dispatch"]);
  assert.ok(probe.includes(tokenStep("source", "${{ matrix.repository }}")));
});

test("only the issuing jobs ever hold the app key, and they run no private code", () => {
  const holders = [];
  for (const [file, text] of Object.entries(workflows)) {
    for (const [job, body] of Object.entries(jobsOf(text))) {
      const named = /^ {4}uses: \.\/\.github\/workflows\/(?:source-access|platform-source-check)\.yml$/m.test(body);
      if (named) assert.doesNotMatch(body, /^ {4}(?:steps|runs-on|environment|env):/m, `${file}: ${job}`);
      else if (/CI_READ_APP_(?:PRIVATE_KEY|ID)|environment: source-read/.test(body)) {
        holders.push(`${file}:${job}`);
        assert.deepEqual(issuingJobErrors(body), [], `${file}: ${job}`);
      }
    }
  }
  assert.deepEqual(holders.sort(), ["deploy-key-probe.yml:probe", "source-access.yml:issue"]);
});

test("a workflow that reads through the app starts only by hand, by call or on schedule", () => {
  for (const [file, text] of Object.entries(workflows)) {
    if (!/CI_READ_APP_PRIVATE_KEY|SOURCE_HANDOVER_PRIVATE_KEY/.test(text)) continue;
    for (const name of triggers(text)) assert.ok(["workflow_dispatch", "workflow_call", "schedule"].includes(name), `${file}: ${name}`);
  }
  assert.deepEqual(triggers(issuing), ["workflow_call"]);
});

test("the issuing job checks the fixed list first and hands the token out only sealed", () => {
  const job = jobsOf(issuing).issue;
  assert.ok(job.includes(tokenStep("source", "${{ steps.pin.outputs.repository }}", ["        if: inputs.wanted", "          skip-token-revoke: true"])));
  assert.ok(job.indexOf('grep -Fq ":$REPOSITORY) ;;" gate/scripts/checkout-private-source.sh\n') > 0);
  assert.ok(job.indexOf("grep -Fq") < job.indexOf("create-github-app-token@"));
  assert.equal(job.split("steps.source.outputs").length, 2);
  assert.match(job, /SOURCE_READ_TOKEN: \$\{\{ steps\.source\.outputs\.token \}\}\n {10}REPOSITORY: [^\n]+\n {10}CONSUMER: \$\{\{ inputs\.consumer \}\}\n {8}run: \|\n {10}set -euo pipefail\n {10}sealed=\$\(node gate\/scripts\/source-token\.mjs seal "\$REPOSITORY" "\$CONSUMER"\)\n/);
  assert.match(job, /^ {4}outputs:\n {6}sealed: \$\{\{ steps\.seal\.outputs\.sealed \}\}\n/m);
  assert.equal([...issuing.matchAll(/outputs\./g)].length, 5);
});

for (const [name, before, after, message] of [
  ["write access", "permission-contents: read\n", "permission-contents: write\n", /only read contents/],
  ["a further permission", "          permission-contents: read\n", "          permission-contents: read\n          permission-issues: write\n", /only read contents/],
  ["no permission limit", "          permission-contents: read\n", "", /only read contents/],
  ["every repository", "          repositories: ${{ steps.pin.outputs.repository }}\n", "", /limited to one repository/],
  ["another environment", "environment: source-read", "environment: source-use-server", /environment source-read/],
  ["private code", "          sealed=$(node", "          bash gate/scripts/run-confidential.sh x true\n          sealed=$(node", /private code or packages/],
  ["package installation", "          sealed=$(node", "          npm ci\n          sealed=$(node", /private code or packages/],
  ["a foreign action", "      - name: Quelle gegen", "      - uses: someone/action@v1\n      - name: Quelle gegen", /unexpected action/],
  ["another checkout", "          path: gate\n", "          path: gate\n          repository: o/r\n", /only check out this repository/],
]) test(`the issuing job is refused with ${name}`, () => {
  const job = jobsOf(issuing).issue;
  assert.ok(job.includes(before));
  assert.match(issuingJobErrors(job.replace(before, () => after)).join("\n"), message);
});

test("every consuming component has its own strong handover key, and no key is shared", () => {
  const folder = new URL("../config/source-handover/", import.meta.url), used = new Set(options);
  const keys = Object.fromEntries(readdirSync(folder).sort().map((name) => [name.replace(/\.pem$/, ""), read(`config/source-handover/${name}`)]));
  for (const text of Object.values(workflows)) for (const [, name] of text.matchAll(/^ {6}consumer: ([a-z0-9-]+)$/gm)) used.add(name);
  assert.deepEqual(Object.keys(keys), [...used].sort());
  assert.equal(new Set(Object.values(keys)).size, used.size);
  for (const name of used) {
    assert.match(keys[name], /^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+-----END PUBLIC KEY-----\n$/, name);
    const key = handoverKey(name);
    assert.equal(key.asymmetricKeyType, "rsa");
    assert.ok(key.asymmetricKeyDetails.modulusLength >= 3072, name);
  }
});
