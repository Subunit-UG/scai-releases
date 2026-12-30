// The one accepted way for a workflow to read a private source. source-access.yml issues a short-lived app token for exactly one
// repository, contents read-only, in the protected environment source-read and seals it for this run. The job that checks out
// and runs the source opens it in the environment source-use-<component>, which holds a key of its own. No job ever holds the
// app key next to private code, and no component can open the token of another.
export const APP_KEY = "CI_READ_APP_PRIVATE_KEY";
export const HANDOVER_KEY = "SOURCE_HANDOVER_PRIVATE_KEY";

export const sourceUrl = (name) => `git@github.com:Subunit-UG/${name}.git`;

export function tokenStep(id, repository, extra = []) {
  return [
    "      - name: Lesetoken nur für diese Quelle holen",
    `        id: ${id}`,
    ...extra.filter((line) => line.startsWith("        if: ")),
    "        uses: actions/create-github-app-token@fee1f7d63c2ff003460e3d139729b119787bc349 # v2.2.2, immutable",
    "        with:",
    "          app-id: ${{ vars.CI_READ_APP_ID }}",
    `          private-key: \${{ secrets.${APP_KEY} }}`,
    "          owner: Subunit-UG",
    `          repositories: ${repository}`,
    "          permission-contents: read",
    ...extra.filter((line) => line.startsWith("          ")),
    "",
  ].join("\n");
}

export function accessJob(job, repository, consumer, { needs, wanted } = {}) {
  return [
    `  ${job}:`,
    "    name: Lesezugang",
    ...(needs ? [`    needs: ${needs}`] : []),
    "    uses: ./.github/workflows/source-access.yml",
    "    with:",
    `      repository: ${repository}`,
    `      consumer: ${consumer}`,
    ...(wanted ? [`      wanted: ${wanted}`] : []),
    "    secrets:",
    `      ${APP_KEY}: \${{ secrets.${APP_KEY} }}`,
    "",
  ].join("\n");
}

const count = (text, part) => text.split(part).length - 1;
export const environmentOf = (job) => [...job.matchAll(/^\s+environment:[ \t]*(.*)$/gm)].map((match) => match[1]).join(",");

// job: the text of the job that checks the sources out. consumer: the component whose code runs there.
// sources: [{ access, repository, needs?, wanted? }].
export function sourceReadErrors(workflow, job, consumer, sources) {
  const errors = [];
  const need = (condition, message) => { if (!condition) errors.push(message); };
  for (const { access, repository, ...options } of sources) {
    need(count(`${workflow}\n`, accessJob(access, repository, consumer, options)) === 1, `${access}: access must be limited to ${repository} and sealed for ${consumer}`);
    need(count(workflow, `needs.${access}.outputs`) === 1
      && count(job, `          SOURCE_SEALED_TOKEN: \${{ needs.${access}.outputs.sealed }}\n          SOURCE_HANDOVER_KEY: \${{ secrets.${HANDOVER_KEY} }}\n`) === 1,
    `${access}: the sealed token may only reach its checkout step`);
    need(new RegExp(`^ {4}needs: (?:${access}|\\[(?:[a-z0-9-]+, )*${access}(?:, [a-z0-9-]+)*\\])$`, "m").test(job), `${access}: the checkout job must wait for its access`);
  }
  need(count(job, `secrets.${HANDOVER_KEY}`) === sources.length, "the handover key may only be bound to the checkout steps");
  need(environmentOf(job) === `source-use-${consumer}`, `the checkout job must run in the protected environment source-use-${consumer}`);
  need(!job.includes(APP_KEY) && !job.includes("create-github-app-token@"), "the app key must never reach a job with private code");
  need(!/DEPLOY_KEY/.test(job), "no deploy key next to the read app");
  return errors;
}

// The only jobs that may hold the app key: they run nothing but the tools of this repository.
export function issuingJobErrors(job) {
  const errors = [];
  const need = (condition, message) => { if (!condition) errors.push(message); };
  need(environmentOf(job) === "source-read", "the issuing job must run in the protected environment source-read");
  need(count(job, "create-github-app-token@") === 1 && count(job, `secrets.${APP_KEY}`) === 1, "exactly one token step holds the app key");
  need(count(job, "          permission-contents: read\n") === 1 && count(job, "permission-") === 1, "the token may only read contents");
  need(/^ {10}repositories: \$\{\{ (?:steps\.pin\.outputs|matrix)\.repository \}\}$/m.test(job), "the token must be limited to one repository");
  need(!/checkout-private-source\.sh(?!$)|run-confidential|working-directory|\bprivate\/|npm |npx |bun |cargo |pip |setup-/m.test(job.replaceAll('grep -Fq ":$REPOSITORY) ;;" gate/scripts/checkout-private-source.sh', "")),
    "the issuing job must not touch private code or packages");
  for (const [, action] of job.matchAll(/uses: ([^@\s]+)/g)) need(["actions/checkout", "actions/create-github-app-token"].includes(action), `unexpected action: ${action}`);
  need(!/^ {10}(?:repository|ref):/m.test(job), "the issuing job may only check out this repository");
  return errors;
}
