// Vertrag des Ablaufs os-app-pr-check.yml: nur von Hand auslösbar, ein exakter Commit, der Schlüssel nur im Schritt
// des Auscheckens, danach keine Ausgabe des privaten Repos im öffentlichen Protokoll und kein Schritt, der rot sein darf.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const text = readFileSync(new URL("../.github/workflows/os-app-pr-check.yml", import.meta.url), "utf8");
const STEPS = ["waechter", "tests", "bau", "kern", "clippy", "rechte", "auslieferung", "datenbank"];

/** Nennt jeden Verstoß. Leer heißt: Der Ablauf hält den Vertrag. */
function violations(workflow) {
  const errors = [], require = (ok, what) => { if (!ok) errors.push(what); };
  const on = workflow.slice(workflow.indexOf("\non:\n"), workflow.indexOf("\npermissions:\n"));
  require(/^ {2}workflow_dispatch:$/m.test(on) && (on.match(/^ {2}\w+:/gm) ?? []).length === 1, "nur workflow_dispatch");
  require(workflow.includes("\npermissions:\n  contents: read\n\n") && (workflow.match(/permissions:/g) ?? []).length === 1, "nur Leserecht");
  require(workflow.includes('run-name: "os-app PR Check ${{ inputs.source_sha }}"'), "Titel trägt den Commit");
  require(!/continue-on-error/.test(workflow), "kein Schritt darf rot sein");
  const steps = workflow.slice(workflow.indexOf("\n    steps:\n") + 12).split(/^ {6}- /m).filter((s) => s.trim());
  const checkout = steps.findIndex((s) => s.includes("checkout-private-source.sh"));
  require(checkout > 0 && steps[checkout].includes('os-app git@github.com:Subunit-UG/os-app.git "$SOURCE_SHA"'), "exakter Commit");
  require((workflow.match(/secrets\./g) ?? []).length === 1 && (steps[checkout] ?? "").includes("${{ secrets.OS_APP_SOURCE_DEPLOY_KEY }}"), "Schlüssel nur beim Auschecken");
  for (const step of steps) {
    if (/^\s*uses:/m.test(step) || step.startsWith("uses:")) require(/uses: [\w./-]+@[0-9a-f]{40} #/.test(step), `gepinnt: ${step.split("\n")[0]}`);
    require(!/run:.*\$\{\{/.test(step), `keine Eingabe in der Kommandozeile: ${step.split("\n")[0]}`);
  }
  const after = steps.slice(checkout + 1), runs = after.filter((s) => /^\s*run:/m.test(s));
  for (const step of runs.slice(0, -1)) {
    require(/run: bash "\$GITHUB_WORKSPACE\/gate\/scripts\/run-confidential\.sh" os-app-[a-z]+ /.test(step), `vertraulich: ${step.split("\n")[0]}`);
    require(!/^\s*if:/m.test(step), `ohne Bedingung: ${step.split("\n")[0]}`);
  }
  require((runs.at(-1) ?? "").includes('rm -rf -- "$GITHUB_WORKSPACE/private/os-app"') && /if: always\(\)/.test(runs.at(-1) ?? ""), "räumt immer auf");
  const called = runs.flatMap((s) => [...s.matchAll(/zentrale-pruefung\.sh (\w+)$/gm)].map((m) => m[1]));
  require(called.join() === STEPS.join(), `Schritte: ${called.join()}`);
  const upload = after.filter((s) => s.includes("upload-artifact"));
  require(upload.length === 1 && upload[0].includes("path: ${{ runner.temp }}/os-app-diagnostic.json") && upload[0].includes("retention-days: 1"), "nur der verschlüsselte Umschlag");
  return errors;
}

test("der Ablauf hält seinen Vertrag", () => assert.deepEqual(violations(text), []));

test("jede Abweichung fällt auf", () => {
  const changes = [
    ["  workflow_dispatch:\n", "  pull_request:\n  workflow_dispatch:\n"], ["  contents: read\n", "  contents: write\n"], ['run-name: "os-app PR Check ${{ inputs.source_sha }}"', 'run-name: "os-app PR Check"'],
    ["      - name: Clippy\n", "      - name: Clippy\n        continue-on-error: true\n"], ["      - name: Clippy\n", "      - name: Clippy\n        if: github.actor == 'x'\n"], ['"$SOURCE_SHA"\n      - name: Abh', "main\n      - name: Abh"],
    ["      - name: Bau\n        working-directory: private/os-app\n        env:\n", "      - name: Bau\n        working-directory: private/os-app\n        env:\n          K: ${{ secrets.OS_APP_SOURCE_DEPLOY_KEY }}\n"],
    ['bash "$GITHUB_WORKSPACE/gate/scripts/run-confidential.sh" os-app-kern bash', "bash"], ["zentrale-pruefung.sh kern\n", "zentrale-pruefung.sh liste\n"], ["path: ${{ runner.temp }}/os-app-diagnostic.json", "path: private/os-app"],
    ["actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "actions/setup-node@v4"], ["        if: always()\n", ""],
  ];
  for (const [from, to] of changes) {
    assert.ok(text.includes(from), `Vorlage fehlt: ${from}`);
    assert.notDeepEqual(violations(text.replace(from, to)), [], `unbemerkt: ${to}`);
  }
});
