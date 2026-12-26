// Automatische Freigabe (auto-freigabe.yml) und NO-GO-Rücknahme (auto-freigabe-nachlauf.yml).
// Prüft die Workflow-Dateien als Text und führt die Schritt-Skripte mit einem Stellvertreter für
// "gh api" aus (temporäres HOME, keine Netzaufrufe). Gleiche Prüfung in echo-releases.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import test from "node:test";

const WORKFLOWS = join(import.meta.dirname, "..", ".github", "workflows");
const FREIGABE = "auto-freigabe.yml";
const NACHLAUF = "auto-freigabe-nachlauf.yml";
const REPO = "owner/repo";
const SHA = "1f".repeat(20);
const ALT = "2e".repeat(20);

// Stellvertreter für "gh api": Antworten aus $FAKE_GH_DIR/antworten.json
// ({"METHODE pfad": [{"body": ...} oder {"fehler": true}, ...]}; die letzte Antwort gilt weiter),
// jeder Aufruf landet in $FAKE_GH_DIR/aufrufe.jsonl. Unbekannte Aufrufe scheitern.
const FAKE_GH = String.raw`#!/usr/bin/env bash
set -euo pipefail
[ "${"${1:-}"}" = api ] || { echo "fake gh: nur api" >&2; exit 2; }
shift
methode=GET; pfad=""; filter=""; felder=()
while [ $# -gt 0 ]; do
  case "$1" in
    -X) methode=$2; shift 2 ;;
    -q) filter=$2; shift 2 ;;
    -f|-F) felder+=("$2"); shift 2 ;;
    --paginate) shift ;;
    -*) echo "fake gh: unbekannte Option $1" >&2; exit 2 ;;
    *) [ -z "$pfad" ] || { echo "fake gh: zweiter Pfad $1" >&2; exit 2; }; pfad=$1; shift ;;
  esac
done
schluessel="$methode $pfad"
jq -cn --arg aufruf "$schluessel" '{aufruf: $aufruf, felder: $ARGS.positional}' --args ${"${felder[@]+\"${felder[@]}\"}"} >> "$FAKE_GH_DIR/aufrufe.jsonl"
nr=$(( $(jq -r --arg aufruf "$schluessel" 'select(.aufruf == $aufruf) | 1' "$FAKE_GH_DIR/aufrufe.jsonl" | wc -l) ))
antwort=$(jq -c --arg aufruf "$schluessel" --argjson nr "$nr" '.[$aufruf] // empty | if $nr <= length then .[$nr - 1] else .[-1] end' "$FAKE_GH_DIR/antworten.json")
[ -n "$antwort" ] || { echo "fake gh: keine Antwort für $schluessel" >&2; exit 3; }
if [ "$(jq -r '.fehler // false' <<<"$antwort")" = true ]; then echo "fake gh: HTTP 502 für $schluessel" >&2; exit 1; fi
if [ -n "$filter" ]; then jq -c '.body' <<<"$antwort" | jq -r "$filter"; else jq -c '.body' <<<"$antwort"; fi
`;

const text = (name) => readFileSync(join(WORKFLOWS, name), "utf8");
const unquote = (s) => s.trim().replace(/^["']|["']$/g, "");
const codeZeilen = (t) => t.split("\n").filter((z) => !z.trimStart().startsWith("#"));

// Schlüssel unter on: (Block-, Listen- oder Einzelform)
function ausloeser(t) {
  const inline = t.match(/^on:\s*\[([^\]]*)\]/m);
  if (inline) return inline[1].split(",").map(unquote);
  const single = t.match(/^on:\s*([\w-]+)\s*$/m);
  if (single) return [single[1]];
  const block = t.match(/^on:\s*\n((?:(?: {2}.*|\s*)\n)+)/m);
  return block ? [...block[1].matchAll(/^ {2}([\w-]+):/gm)].map((m) => m[1]) : [];
}

function prWorkflows() {
  const out = [];
  for (const file of readdirSync(WORKFLOWS).filter((f) => /\.ya?ml$/.test(f)).sort()) {
    const t = readFileSync(join(WORKFLOWS, file), "utf8");
    const name = t.match(/^name:\s*(.+)$/m);
    assert.ok(name, `${file}: kein name:`);
    if (ausloeser(t).includes("pull_request")) out.push({ file, name: unquote(name[1]) });
  }
  return out;
}

function workflowRunListe(t) {
  const m = t.match(/^ {4}workflows:\s*\[(.*)\]\s*$/m);
  assert.ok(m, `${FREIGABE}: workflow_run.workflows fehlt`);
  return m[1].split(",").map(unquote);
}

function jobs(t) {
  const teil = t.split("\njobs:\n")[1];
  const namen = [...teil.matchAll(/^ {2}([\w-]+):\n/gm)].map((m) => m[1]);
  const bloecke = teil.split(/^ {2}[\w-]+:\n/m).slice(1);
  return Object.fromEntries(namen.map((n, i) => [n, bloecke[i]]));
}

function jobRechte(block) {
  const m = block.match(/^ {4}permissions:\n((?: {6}.+\n)+)/m);
  if (!m) return null;
  return Object.fromEntries([...m[1].matchAll(/^ {6}([\w-]+):\s*(.+)$/gm)].map((x) => [x[1], x[2].split("#")[0].trim()]));
}

const runBloecke = (t) => [...t.matchAll(/^ {8}run: \|\n((?:(?: {10}.*)?\n)+)/gm)].map((m) => m[1]);

// Skript des ersten run:-Blocks nach marker (Schritt-id oder Schrittname)
function schritt(t, marker) {
  const rest = t.slice(t.indexOf(marker)).split("        run: |\n")[1];
  const zeilen = [];
  for (const z of rest.split("\n")) {
    if (z && !z.startsWith("          ")) break;
    zeilen.push(z.slice(10));
  }
  return zeilen.join("\n").replace(/\n*$/, "\n");
}

const ok = (body) => ({ body });
const FEHLER = { fehler: true };
const pr = ({ state = "open", draft = false, head = SHA, headRepo = REPO, base = "main", baseRepo = REPO, changed = 1, ref = "feature" } = {}) => ({
  state, draft, changed_files: changed,
  head: { sha: head, ref, repo: headRepo ? { full_name: headRepo } : null },
  base: { ref: base, repo: { full_name: baseRepo } },
});
const kommentar = (body, rolle = "MEMBER") => ({ author_association: rolle, body });

function ausfuehren(skript, antworten, env = {}) {
  const tmp = mkdtempSync(join(tmpdir(), "auto-freigabe-"));
  try {
    const bin = join(tmp, "bin");
    mkdirSync(bin);
    writeFileSync(join(bin, "gh"), FAKE_GH);
    writeFileSync(join(bin, "sleep"), "#!/bin/sh\nexit 0\n");
    for (const f of ["gh", "sleep"]) chmodSync(join(bin, f), 0o755);
    writeFileSync(join(tmp, "antworten.json"), JSON.stringify(antworten));
    writeFileSync(join(tmp, "aufrufe.jsonl"), "");
    writeFileSync(join(tmp, "output"), "");
    const umgebung = { PATH: `${bin}${delimiter}${process.env.PATH}`, HOME: tmp, FAKE_GH_DIR: tmp,
      GITHUB_OUTPUT: join(tmp, "output"), REPO, ...env };
    const r = spawnSync("bash", ["--noprofile", "--norc", "-eo", "pipefail", "-c", skript],
      // großzügige Frist: auf stark ausgelasteten Rechnern dauert schon ein Prozessstart lange
      { cwd: tmp, env: umgebung, encoding: "utf8", timeout: 300_000 });
    assert.ok(r.status !== null, `Skript nach 300 s abgebrochen (${r.signal}): ${r.stdout}${r.stderr}`);
    const aufrufe = readFileSync(join(tmp, "aufrufe.jsonl"), "utf8").split("\n").filter(Boolean).map((z) => JSON.parse(z));
    const ausgaben = Object.fromEntries(readFileSync(join(tmp, "output"), "utf8").split("\n")
      .filter((z) => z.includes("=")).map((z) => [z.slice(0, z.indexOf("=")), z.slice(z.indexOf("=") + 1)]));
    return { code: r.status, log: `${r.stdout}${r.stderr}`, aufrufe, ausgaben };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

const aufrufeVon = (aufrufe, schluessel) => aufrufe.filter((a) => a.aufruf === schluessel);

// (a) und (b): Auslöser
test("kein Workflow nutzt pull_request_target", () => {
  const treffer = readdirSync(WORKFLOWS).filter((f) => /\.ya?ml$/.test(f))
    .filter((f) => codeZeilen(text(f)).some((z) => z.includes("pull_request_target")));
  assert.deepEqual(treffer, []);
});

test("Freigabe läuft nur auf workflow_run und Gate-Kommentar", () => {
  const t = text(FREIGABE);
  assert.deepEqual(ausloeser(t), ["workflow_run", "issue_comment"]);
  assert.match(t, /\n {2}workflow_run:\n {4}workflows: \[.*\]\n {4}types: \[completed\]\n/);
  assert.ok(t.includes("\n  issue_comment:\n    types: [created, edited]\n"));
  const bedingung = jobs(t)["pr-ermitteln"];
  for (const teil of ["github.event.workflow_run.event == 'pull_request'",
    "github.event.workflow_run.head_repository.full_name == github.repository",
    "github.event.issue.pull_request", "contains(github.event.comment.body, 'Gate-Urteil:')",
    `contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.comment.author_association)`]) {
    assert.ok(bedingung.includes(teil), teil);
  }
});

test("findet die pull_request-Workflows", () => {
  assert.ok(prWorkflows().some((w) => w.name === "Freigabe-Tests"));
});

test("jeder pull_request-Workflow löst die Freigabe aus", () => {
  const liste = workflowRunListe(text(FREIGABE));
  const fehlend = prWorkflows().filter((w) => !liste.includes(w.name));
  assert.deepEqual(fehlend, [], `in ${FREIGABE} unter workflow_run.workflows ergänzen`);
});

// (c): Pflicht-Check, kein PR-Code, nur Job-Rechte
test("Check-Run am exakten Head angelegt", () => {
  const t = text(FREIGABE);
  const skript = schritt(t, "id: check");
  for (const teil of ['-X POST "repos/$REPO/check-runs"', '-f name="Automatische Freigabe"', '-f head_sha="$SHA"', "-f status=in_progress"]) {
    assert.ok(skript.includes(teil), teil);
  }
  assert.ok(jobs(t).freigeben.includes("SHA: ${{ needs.pr-ermitteln.outputs.sha }}"));
  let r = ausfuehren(skript, { [`POST repos/${REPO}/check-runs`]: [ok({ id: 555 })] },
    { PR: "7", SHA, GITHUB_RUN_ID: "99", LAUF_URL: "https://example.invalid/run" });
  assert.equal(r.code, 0, r.log);
  assert.deepEqual(r.ausgaben, { id: "555" });
  const felder = aufrufeVon(r.aufrufe, `POST repos/${REPO}/check-runs`)[0].felder;
  for (const feld of ["name=Automatische Freigabe", `head_sha=${SHA}`, "status=in_progress"]) assert.ok(felder.includes(feld), feld);
  r = ausfuehren(skript, { [`POST repos/${REPO}/check-runs`]: [FEHLER] }, { PR: "7", SHA, GITHUB_RUN_ID: "99", LAUF_URL: "x" });
  assert.notEqual(r.code, 0);
  assert.deepEqual(r.ausgaben, {});
});

test("Verwaiste Einträge werden als nicht freigegeben abgeschlossen", () => {
  const t = text(FREIGABE), skript = schritt(t, "id: verwaist");
  const ort = ["id: check\n", "id: verwaist\n", "id: warten\n"].map((m) => t.indexOf(m));
  assert.ok(ort[0] > 0 && ort[0] < ort[1] && ort[1] < ort[2], `Reihenfolge ${ort}`);
  const liste = `GET repos/${REPO}/commits/${SHA}/check-runs?check_name=Automatische%20Freigabe&status=in_progress&filter=all&per_page=100`;
  const patch = (nr) => `PATCH repos/${REPO}/check-runs/${nr}`;
  const lauf = (eintraege, antworten = {}) => ausfuehren(skript,
    { [liste]: [ok({ check_runs: eintraege.map(([id, slug]) => ({ id, app: { slug } })) })], ...antworten }, { CHECK_ID: "555", SHA });
  // nur ältere Einträge derselben App; der eigene und ein neuerer bleiben offen
  let r = lauf([[555, "github-actions"], [554, "github-actions"], [77, "github-actions"], [78, "andere-app"], [556, "github-actions"]],
    { [patch(554)]: [ok({})], [patch(77)]: [ok({})] });
  assert.equal(r.code, 0, r.log);
  const geaendert = r.aufrufe.filter((a) => a.aufruf.startsWith("PATCH"));
  assert.deepEqual(geaendert.map((a) => a.aufruf), [patch(554), patch(77)]);
  for (const a of geaendert) assert.ok(a.felder.includes("status=completed") && a.felder.includes("conclusion=failure"));
  // nichts verwaist: kein Schreibzugriff
  r = lauf([[555, "github-actions"]]);
  assert.equal(r.code, 0, r.log);
  assert.equal(r.aufrufe.length, 1);
  // API-Fehler beim Lesen oder Abschließen: Schritt rot, keine Freigabe
  assert.notEqual(ausfuehren(skript, { [liste]: [FEHLER] }, { CHECK_ID: "555", SHA }).code, 0);
  assert.notEqual(lauf([[77, "github-actions"]], { [patch(77)]: [FEHLER] }).code, 0);
});

test("Check-Run wird auf jedem Weg abgeschlossen", () => {
  const t = text(FREIGABE);
  const job = jobs(t).freigeben;
  assert.ok((job.match(/^ {6}- name: /gm) ?? []).length >= 5);
  const letzter = job.slice(job.lastIndexOf("      - name: "));
  assert.ok(letzter.includes("        id: abschluss\n        if: always() && steps.check.outputs.id != ''\n"));
  const skript = schritt(t, "id: abschluss");
  assert.ok(skript.includes('-X PATCH "repos/$REPO/check-runs/$CHECK_ID" -f status=completed -f conclusion="$fazit"'));
  const faelle = [
    [{ JOB_STATUS: "success", ERGEBNIS: "success", WARTEN: "success", GATE: "success" }, "success"],
    [{ JOB_STATUS: "success", ERGEBNIS: "ueberholt", WARTEN: "success", GATE: "success" }, "failure"],
    [{ JOB_STATUS: "cancelled", ERGEBNIS: "", WARTEN: "cancelled", GATE: "skipped" }, "failure"],
    [{ JOB_STATUS: "failure", ERGEBNIS: "", WARTEN: "failure", GATE: "skipped" }, "failure"],
    [{ JOB_STATUS: "failure", ERGEBNIS: "", WARTEN: "success", GATE: "failure" }, "failure"],
    [{ JOB_STATUS: "failure", ERGEBNIS: "", WARTEN: "success", GATE: "success" }, "failure"],
    [{ JOB_STATUS: "success", ERGEBNIS: "", WARTEN: "success", GATE: "success" }, "failure"],
    [{ JOB_STATUS: "failure", ERGEBNIS: "success", WARTEN: "success", GATE: "success" }, "failure"],
  ];
  const patch = `PATCH repos/${REPO}/check-runs/555`;
  for (const [env, fazit] of faelle) {
    const r = ausfuehren(skript, { [patch]: [ok({})] }, { CHECK_ID: "555", SHA, ...env });
    assert.equal(r.code, 0, r.log);
    const felder = aufrufeVon(r.aufrufe, patch)[0].felder;
    assert.ok(felder.includes("status=completed"));
    assert.ok(felder.includes(`conclusion=${fazit}`), `${JSON.stringify(env)} -> ${fazit}: ${felder}`);
  }
  const r = ausfuehren(skript, { [patch]: [FEHLER] },
    { CHECK_ID: "555", SHA, JOB_STATUS: "success", ERGEBNIS: "success", WARTEN: "success", GATE: "success" });
  assert.notEqual(r.code, 0);
});

test("Pflicht-Check nie neutral oder skipped, success nur nach der Freigabe", () => {
  // neutral und skipped zählen im Branch-Schutz als bestanden: der Check endet nur success oder failure
  const t = text(FREIGABE);
  const code = codeZeilen(t);
  assert.deepEqual(code.filter((z) => /conclusion\s*[=:]/.test(z)).map((z) => z.trim()),
    ['gh api -X PATCH "repos/$REPO/check-runs/$alt" -f status=completed -f conclusion=failure \\',
      'gh api -X PATCH "repos/$REPO/check-runs/$CHECK_ID" -f status=completed -f conclusion="$fazit" \\']);
  assert.deepEqual([...new Set(code.flatMap((z) => [...z.matchAll(/\bfazit=(\w+)/g)].map((m) => m[1])))].sort(), ["failure", "success"]);
  for (const marker of ["id: check", "id: verwaist", "id: abschluss"]) {
    const schrittCode = codeZeilen(schritt(t, marker)).join("\n");
    for (const wort of ["neutral", "skipped", "timed_out", "action_required", "stale"]) {
      assert.ok(!schrittCode.includes(wort), `${marker}: ${wort}`);
    }
  }
  // success: einmal, im Abschluss-Schritt, nur für das Ergebnis des Freigabe-Schritts nach der Freigabe
  const abschluss = schritt(t, "id: abschluss");
  const zaehle = (muster) => code.reduce((n, z) => n + z.split(muster).length - 1, 0);
  assert.equal(zaehle("fazit=success"), 1);
  assert.ok(abschluss.includes('if [ "$JOB_STATUS" = "success" ] && [ "$ERGEBNIS" = "success" ]; then\n  fazit=success;'));
  const job = jobs(t).freigeben;
  assert.ok(job.includes("          ERGEBNIS: ${{ steps.freigeben.outputs.ergebnis }}\n"));
  const freigeben = schritt(t, "id: freigeben");
  assert.equal(zaehle("ergebnis=success"), 1);
  assert.ok(freigeben.indexOf('-X POST "repos/$REPO/pulls/$PR/reviews"') < freigeben.indexOf('echo "ergebnis=success"'));
  assert.ok(job.indexOf("id: freigeben") < job.indexOf("id: abschluss"));
  // jede Kombination aus Job-Status und Ergebnis: success genau bei erteilter Freigabe
  const patch = `PATCH repos/${REPO}/check-runs/555`;
  for (const status of ["success", "failure", "cancelled"]) {
    for (const ergebnis of ["success", "ueberholt", "neutral", "skipped", ""]) {
      const r = ausfuehren(abschluss, { [patch]: [ok({})] },
        { CHECK_ID: "555", SHA, JOB_STATUS: status, ERGEBNIS: ergebnis, WARTEN: "success", GATE: "success" });
      assert.equal(r.code, 0, r.log);
      const erwartet = status === "success" && ergebnis === "success" ? "success" : "failure";
      assert.deepEqual(aufrufeVon(r.aufrufe, patch)[0].felder.filter((f) => f.startsWith("conclusion=")),
        [`conclusion=${erwartet}`], `${status}/${ergebnis}`);
    }
  }
});

test("checkt keinen Code aus und führt keinen aus", () => {
  for (const name of [FREIGABE, NACHLAUF]) {
    const code = codeZeilen(text(name)).join("\n");
    assert.doesNotMatch(code, /\buses:/, name);
    assert.ok(!code.includes("checkout"), name);
    assert.doesNotMatch(code, /\bgit\s+(clone|fetch|checkout|pull|switch|worktree)\b/, name);
    // Ereigniswerte nur über env:, nie als Ausdruck im Skript
    for (const block of runBloecke(text(name))) assert.ok(!block.includes("${{"), name);
  }
});

test("nur Job-Rechte mit minimalem Umfang", () => {
  for (const [name, erwartet] of [
    [FREIGABE, { "pr-ermitteln": { contents: "read", "pull-requests": "read" },
      freigeben: { checks: "write", "pull-requests": "write", statuses: "read" } }],
    [NACHLAUF, { "nogo-zuruecknehmen": { actions: "write", "pull-requests": "write" } }],
  ]) {
    const t = text(name);
    assert.match(t, /^permissions: \{\}$/m, name);
    assert.doesNotMatch(t, /(read|write)-all/, name);
    assert.deepEqual(Object.fromEntries(Object.entries(jobs(t)).map(([j, b]) => [j, jobRechte(b)])), erwartet);
  }
});

test("eine Concurrency-Gruppe je PR ab aufgelöster Nummer", () => {
  const t = text(FREIGABE);
  const job = jobs(t).freigeben;
  assert.doesNotMatch(t, /^concurrency:/m);
  assert.ok(job.includes("    needs: pr-ermitteln\n"));
  assert.ok(job.includes("    if: needs.pr-ermitteln.outputs.pr != ''\n"));
  assert.ok(job.includes("    concurrency:\n      group: auto-freigabe-${{ needs.pr-ermitteln.outputs.pr }}\n      cancel-in-progress: true\n"));
});

test("Warten ignoriert den eigenen Check und verlangt die volle Testsuite", () => {
  const skript = schritt(text(FREIGABE), "id: warten");
  for (const teil of ['select(.name != "Automatische Freigabe")', '$2=="Volle Testsuite"{f=1}',
    'c[i]=="cancelled" && id[i]<max[key[i]]', "repos/$REPO/commits/$SHA/check-runs", "repos/$REPO/commits/$SHA/status"]) {
    assert.ok(skript.includes(teil), teil);
  }
});

// PR und Head ermitteln
const prSkript = () => schritt(text(FREIGABE), "id: pr");
const prLauf = (antworten, env = {}) =>
  ausfuehren(prSkript(), antworten, { EREIGNIS: "workflow_run", RUN_SHA: SHA, RUN_PRS: "7", KOMMENTAR_PR: "", ...env });

test("PR ermitteln: workflow_run mit PR-Liste", () => {
  const r = prLauf({ [`GET repos/${REPO}/pulls/7`]: [ok(pr())] });
  assert.equal(r.code, 0, r.log);
  assert.deepEqual(r.ausgaben, { pr: "7", sha: SHA });
});

test("PR ermitteln: workflow_run ohne PR-Liste fragt den Commit ab", () => {
  const commit = `GET repos/${REPO}/commits/${SHA}/pulls?per_page=100`;
  const r = prLauf({ [commit]: [ok([{ number: 7 }])], [`GET repos/${REPO}/pulls/7`]: [ok(pr())] }, { RUN_PRS: "" });
  assert.equal(r.code, 0, r.log);
  assert.deepEqual(r.ausgaben, { pr: "7", sha: SHA });
  assert.ok(aufrufeVon(r.aufrufe, commit).length > 0);
});

test("PR ermitteln: verworfene PRs ergeben keine Bewertung", () => {
  for (const [label, daten] of Object.entries({
    "älterer Head": pr({ head: ALT }), Entwurf: pr({ draft: true }), geschlossen: pr({ state: "closed" }),
    Fork: pr({ headRepo: "fork/repo" }), "gelöschter Fork": pr({ headRepo: null }),
    "andere Basis": pr({ base: "release" }), "fremde Basis": pr({ baseRepo: "fork/repo" }),
  })) {
    const r = prLauf({ [`GET repos/${REPO}/pulls/7`]: [ok(daten)] });
    assert.equal(r.code, 0, `${label}: ${r.log}`);
    assert.deepEqual(r.ausgaben, {}, label);
  }
});

test("PR ermitteln: mehrere PRs am Head sperren", () => {
  const r = prLauf({ [`GET repos/${REPO}/pulls/7`]: [ok(pr())], [`GET repos/${REPO}/pulls/8`]: [ok(pr())] }, { RUN_PRS: "7 8" });
  assert.notEqual(r.code, 0);
  assert.deepEqual(r.ausgaben, {});
});

test("PR ermitteln: API-Fehler bricht ab", () => {
  for (const [antworten, prs] of [
    [{ [`GET repos/${REPO}/pulls/7`]: [FEHLER] }, "7"],
    [{ [`GET repos/${REPO}/commits/${SHA}/pulls?per_page=100`]: [FEHLER] }, ""],
  ]) {
    const r = prLauf(antworten, { RUN_PRS: prs });
    assert.notEqual(r.code, 0);
    assert.deepEqual(r.ausgaben, {});
  }
});

test("PR ermitteln: ungültige Ereigniswerte brechen ab", () => {
  for (const env of [{ RUN_SHA: "main" }, { RUN_PRS: "7;id" }]) {
    const r = prLauf({ [`GET repos/${REPO}/pulls/7`]: [ok(pr())] }, env);
    assert.notEqual(r.code, 0);
    assert.deepEqual([r.aufrufe, r.ausgaben], [[], {}]);
  }
});

test("PR ermitteln: Kommentar bewertet den aktuellen Head", () => {
  const env = { EREIGNIS: "issue_comment", RUN_SHA: "", RUN_PRS: "", KOMMENTAR_PR: "7" };
  let r = prLauf({ [`GET repos/${REPO}/pulls/7`]: [ok(pr({ head: ALT }))] }, env);
  assert.equal(r.code, 0, r.log);
  assert.deepEqual(r.ausgaben, { pr: "7", sha: ALT });
  r = prLauf({ [`GET repos/${REPO}/pulls/7`]: [ok(pr({ state: "closed" }))] }, env);
  assert.deepEqual([r.code, r.ausgaben], [0, {}]);
});

// (d): Gate-Urteil, NO-GO und Head-Nachprüfung
const gateLauf = (dateien, kommentare, changed = 1) => ausfuehren(schritt(text(FREIGABE), "id: gate"), {
  [`GET repos/${REPO}/pulls/7`]: [ok(pr({ changed }))],
  [`GET repos/${REPO}/pulls/7/files?per_page=100`]: [dateien === FEHLER ? FEHLER : ok(dateien)],
  [`GET repos/${REPO}/issues/7/comments?per_page=100`]: [ok(kommentare)],
}, { PR: "7", SHA });

test("Gate: ohne geschützte Pfade kein Urteil nötig", () => {
  const r = gateLauf([{ filename: "docs/a.md" }], []);
  assert.equal(r.code, 0, r.log);
});

test("Gate: geschützte Pfade brauchen GO am exakten Head", () => {
  const go = `Gate-Urteil: GO ${SHA}`;
  const faelle = {
    "kein Urteil": [[], 1],
    "GO von MEMBER": [[kommentar(go)], 0],
    "GO von OWNER": [[kommentar(go, "OWNER")], 0],
    "GO von COLLABORATOR": [[kommentar(`Befund\r\n${go}\r\n`, "COLLABORATOR")], 0],
    "GO von Fremden": [[kommentar(go, "NONE")], 1],
    "GO an anderem Head": [[kommentar(`Gate-Urteil: GO ${ALT}`)], 1],
    "GO an längerem SHA": [[kommentar(`Gate-Urteil: GO ${SHA}0`)], 1],
    "NO-GO nach GO": [[kommentar(go), kommentar(`Gate-Urteil: NO-GO ${SHA}`)], 1],
    "GO nach NO-GO": [[kommentar(`Gate-Urteil: NO-GO ${SHA}`), kommentar(go)], 0],
  };
  for (const [label, [kommentare, erwartet]] of Object.entries(faelle)) {
    for (const datei of [{ filename: ".github/workflows/x.yml" }, { filename: "scripts/x.sh" },
      { filename: "docs/x.sh", previous_filename: "scripts/x.sh" }]) {
      const r = gateLauf([datei], kommentare);
      assert.equal(r.code, erwartet, `${label} ${JSON.stringify(datei)}: ${r.log}`);
    }
  }
});

test("Gate: mehr als 3000 Dateien gelten als geschützt", () => {
  const r = gateLauf([{ filename: "docs/a.md" }], [], 3001);
  assert.equal(r.code, 1);
  assert.deepEqual(aufrufeVon(r.aufrufe, `GET repos/${REPO}/pulls/7/files?per_page=100`), []);
});

test("Gate: API-Fehler bei der Dateiliste bricht ab", () => {
  assert.notEqual(gateLauf(FEHLER, []).code, 0);
});

const REVIEWS = `POST repos/${REPO}/pulls/7/reviews`;
const RUECKNAHME = `PUT repos/${REPO}/pulls/7/reviews/321/dismissals`;
const freigabeLauf = ({ daten = pr(), kommentare = [[]] } = {}) => ausfuehren(schritt(text(FREIGABE), "id: freigeben"), {
  [`GET repos/${REPO}/pulls/7`]: [daten === FEHLER ? FEHLER : ok(daten)],
  [`GET repos/${REPO}/issues/7/comments?per_page=100`]: kommentare.map((k) => (k === FEHLER ? FEHLER : ok(k))),
  [REVIEWS]: [ok({ id: 321 })], [RUECKNAHME]: [ok({})],
}, { PR: "7", SHA });

test("Freigeben: Reihenfolge Nachprüfen, Freigeben, Nachkontrolle", () => {
  const s = schritt(text(FREIGABE), "id: freigeben");
  const head = s.indexOf('if [ "$head" != "$SHA" ]');
  const nogo = s.indexOf('"Gate-Urteil: NO-GO "*) echo');
  const post = s.indexOf('-X POST "repos/$REPO/pulls/$PR/reviews"');
  const ruecknahme = s.indexOf("/dismissals");
  assert.ok(head >= 0 && head < nogo && nogo < post && post < ruecknahme && ruecknahme < s.indexOf('echo "ergebnis=success"'));
});

test("Freigeben: grün ohne Urteil wird freigegeben", () => {
  const r = freigabeLauf();
  assert.equal(r.code, 0, r.log);
  assert.deepEqual(r.ausgaben, { ergebnis: "success" });
  const felder = aufrufeVon(r.aufrufe, REVIEWS)[0].felder;
  assert.ok(felder.includes(`commit_id=${SHA}`));
  assert.ok(felder.includes("event=APPROVE"));
});

test("Freigeben: neuerer Head wird nicht freigegeben", () => {
  const r = freigabeLauf({ daten: pr({ head: ALT }) });
  assert.equal(r.code, 0, r.log);
  assert.deepEqual(r.ausgaben, { ergebnis: "ueberholt" });
  assert.deepEqual(aufrufeVon(r.aufrufe, REVIEWS), []);
});

test("Freigeben: geschlossen oder Entwurf sperrt", () => {
  for (const daten of [pr({ state: "closed" }), pr({ draft: true })]) {
    const r = freigabeLauf({ daten });
    assert.notEqual(r.code, 0);
    assert.deepEqual(r.ausgaben, {});
    assert.deepEqual(aufrufeVon(r.aufrufe, REVIEWS), []);
  }
});

test("Freigeben: letztes Urteil NO-GO sperrt", () => {
  const faelle = {
    "NO-GO am Head": [[kommentar(`Gate-Urteil: NO-GO ${SHA}`)], false],
    "GO dann NO-GO": [[kommentar(`Gate-Urteil: GO ${SHA}`), kommentar(`Gate-Urteil: NO-GO ${SHA}`)], false],
    "NO-GO dann GO": [[kommentar(`Gate-Urteil: NO-GO ${SHA}`), kommentar(`Gate-Urteil: GO ${SHA}`)], true],
    "NO-GO an anderem Head": [[kommentar(`Gate-Urteil: NO-GO ${ALT}`)], true],
    "NO-GO von Fremden": [[kommentar(`Gate-Urteil: NO-GO ${SHA}`, "CONTRIBUTOR")], true],
  };
  for (const [label, [kommentare, frei]] of Object.entries(faelle)) {
    const r = freigabeLauf({ kommentare: [kommentare] });
    assert.equal(r.code === 0, frei, `${label}: ${r.log}`);
    assert.equal(aufrufeVon(r.aufrufe, REVIEWS).length > 0, frei, label);
    assert.deepEqual(r.ausgaben, frei ? { ergebnis: "success" } : {}, label);
  }
});

test("Freigeben: NO-GO während der Freigabe zieht sie zurück", () => {
  const r = freigabeLauf({ kommentare: [[], [kommentar(`Gate-Urteil: NO-GO ${SHA}`)]] });
  assert.notEqual(r.code, 0);
  assert.deepEqual(r.ausgaben, {});
  assert.equal(aufrufeVon(r.aufrufe, RUECKNAHME).length, 1);
});

test("Freigeben: API-Fehler gibt nie frei", () => {
  for (const args of [{ daten: FEHLER }, { kommentare: [FEHLER] }]) {
    const r = freigabeLauf(args);
    assert.notEqual(r.code, 0);
    assert.deepEqual(r.ausgaben, {});
    assert.deepEqual(aufrufeVon(r.aufrufe, REVIEWS), []);
  }
});

// NO-GO-Rücknahme im Nachlauf
const RUNS = (status) => `GET repos/${REPO}/actions/workflows/auto-freigabe.yml/runs?status=${status}&per_page=100`;
const DISMISS_BOT = `PUT repos/${REPO}/pulls/7/reviews/11/dismissals`;
function nogoLauf(kommentare, laufend) {
  const t = text(NACHLAUF);
  assert.deepEqual(ausloeser(t), ["issue_comment"]);
  assert.ok(!t.includes("/rerun"));
  const antworten = {
    [`GET repos/${REPO}/pulls/7`]: [ok(pr())],
    [`GET repos/${REPO}/issues/7/comments?per_page=100`]: [ok(kommentare)],
    [`GET repos/${REPO}/pulls/7/reviews?per_page=100`]: [ok([
      { id: 11, user: { login: "github-actions[bot]" }, state: "APPROVED" },
      { id: 12, user: { login: "person" }, state: "APPROVED" }])],
    [DISMISS_BOT]: [ok({})],
  };
  for (const status of ["requested", "queued", "pending", "waiting", "in_progress"]) antworten[RUNS(status)] = [ok({ workflow_runs: [] })];
  antworten[RUNS("in_progress")] = laufend;
  for (const id of [900, 901, 902]) antworten[`POST repos/${REPO}/actions/runs/${id}/cancel`] = [ok({})];
  return ausfuehren(schritt(t, "- name: Bot-Freigabe zurückziehen"), antworten, { PR: "7" });
}

test("NO-GO zieht die Bot-Freigabe zurück und bricht nur Läufe dieses PRs ab", () => {
  const laufend = [ok({ workflow_runs: [{ id: 900, display_title: "Automatische Freigabe: PR #7" },
    { id: 901, display_title: "Automatische Freigabe: PR #70" },
    { id: 902, display_title: "Automatische Freigabe: feature" }] }), ok({ workflow_runs: [] })];
  const r = nogoLauf([kommentar(`Gate-Urteil: GO ${SHA}`), kommentar(`Gate-Urteil: NO-GO ${SHA}`)], laufend);
  assert.equal(r.code, 0, r.log);
  assert.equal(aufrufeVon(r.aufrufe, DISMISS_BOT).length, 2);
  assert.deepEqual(aufrufeVon(r.aufrufe, `PUT repos/${REPO}/pulls/7/reviews/12/dismissals`), []);
  assert.deepEqual(r.aufrufe.map((a) => a.aufruf).filter((a) => a.endsWith("/cancel")).sort(),
    [`POST repos/${REPO}/actions/runs/900/cancel`, `POST repos/${REPO}/actions/runs/902/cancel`]);
});

test("NO-GO: letztes Urteil GO lässt die Freigabe stehen", () => {
  const r = nogoLauf([kommentar(`Gate-Urteil: NO-GO ${SHA}`), kommentar(`Gate-Urteil: GO ${SHA}`)], [ok({ workflow_runs: [] })]);
  assert.equal(r.code, 0, r.log);
  assert.deepEqual(r.aufrufe.filter((a) => a.aufruf.startsWith("PUT ")), []);
});

test("NO-GO: nicht endende oder unlesbare Läufe machen den Job rot", () => {
  const haengt = [ok({ workflow_runs: [{ id: 900, display_title: "Automatische Freigabe: PR #7" }] })];
  for (const laufend of [haengt, [FEHLER]]) {
    const r = nogoLauf([kommentar(`Gate-Urteil: NO-GO ${SHA}`)], laufend);
    assert.notEqual(r.code, 0);
    assert.ok(aufrufeVon(r.aufrufe, DISMISS_BOT).length > 0);
  }
});
