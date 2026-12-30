#!/usr/bin/env bash
# Can this app token read exactly one private source repository, and nothing else? Prints PASS or FAIL only.
#   probe-source-access.sh <repository>     token in SOURCE_READ_TOKEN
# Exit: 0 readable, scope exact · 1 not readable or scope too wide · 64 call or allowlist · 65 token missing.
set -euo pipefail
set +x

repository=${1:-}
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
if [ "$#" -ne 1 ] || ! [[ $repository =~ ^[a-z0-9-]+$ ]] \
    || ! grep -Fq ":git@github.com:Subunit-UG/$repository.git) ;;" "$script_dir/checkout-private-source.sh"; then
  echo "repository is not allowlisted" >&2
  exit 64
fi
token=${SOURCE_READ_TOKEN:-}
unset SOURCE_READ_TOKEN
if [ -z "$token" ]; then
  echo "::error title=Lesezugriff fehlt::Für $repository gab es kein Token."
  exit 65
fi

# The header goes to curl on stdin, so the token never appears in a process list.
ask() {
  printf 'header = "Authorization: Bearer %s"\n' "$token" \
    | curl -sS --max-time 20 -K - -H 'Accept: application/vnd.github+json' "$@" 2>/dev/null || true
}
# shellcheck disable=SC2016 # JavaScript, not shell
scope=$(ask 'https://api.github.com/installation/repositories?per_page=100' | node -e '
let s = "";
process.stdin.on("data", (d) => { s += d; }).on("end", () => {
  try {
    const d = JSON.parse(s);
    console.log(`${d.total_count}:${d.repositories.map((r) => r.name).join(",")}`);
  } catch { console.log("?"); }
});')
status=$(ask -o /dev/null -w '%{http_code}' "https://api.github.com/repos/Subunit-UG/$repository/commits?per_page=1")
ask -o /dev/null -X DELETE https://api.github.com/installation/token
if [ "$scope" = "1:$repository" ] && [ "$status" = 200 ]; then
  echo "PASS source-access $repository"
  exit 0
fi
echo "::error title=Lesezugriff gestört::$repository ist nicht lesbar oder das Token reicht zu weit."
exit 1
