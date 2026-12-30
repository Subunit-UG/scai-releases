// The one accepted way for a workflow to read a private source: a short-lived app token for exactly one repository, contents
// read-only, issued in the protected environment source-read and handed only to the checkout script, which revokes it.
export const SOURCE_READ_SECRET = "CI_READ_APP_PRIVATE_KEY";

export function tokenStep(id, repository, condition = "") {
  return [
    "      - name: Lesetoken nur für diese Quelle holen",
    `        id: ${id}`,
    ...(condition ? [`        if: ${condition}`] : []),
    "        uses: actions/create-github-app-token@fee1f7d63c2ff003460e3d139729b119787bc349 # v2.2.2, immutable",
    "        with:",
    "          app-id: ${{ vars.CI_READ_APP_ID }}",
    `          private-key: \${{ secrets.${SOURCE_READ_SECRET} }}`,
    "          owner: Subunit-UG",
    `          repositories: ${repository}`,
    "          permission-contents: read",
    "",
  ].join("\n");
}

const count = (text, part) => text.split(part).length - 1;

// sources: [{ id, repository, condition? }]. Returns what is wrong with a job (or a whole workflow with several jobs).
export function sourceReadErrors(text, sources) {
  const errors = [];
  const need = (condition, message) => { if (!condition) errors.push(message); };
  for (const { id, repository, condition } of sources) {
    const token = `\${{ steps.${id}.outputs.token }}`;
    need(count(text, tokenStep(id, repository, condition)) === 1, `${id}: read token must be limited to ${repository}, contents read`);
    need(count(text, token) === 1 && text.includes(`          SOURCE_READ_TOKEN: ${token}\n`), `${id}: read token may only reach its checkout step`);
  }
  need(count(text, "create-github-app-token@") === sources.length, "no further app token");
  need(count(text, `secrets.${SOURCE_READ_SECRET}`) === sources.length, "app key may only be bound to the token steps");
  need(!/SOURCE_DEPLOY_KEY/.test(text), "no deploy key next to the read app");
  return errors;
}

export const inReadEnvironment = (job) => /^ {4}environment: source-read$/m.test(job) && (job.match(/^\s+environment:/gm) ?? []).length === 1;
