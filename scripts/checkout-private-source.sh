#!/usr/bin/env bash
# Checkout one explicitly allowlisted private Fleet repository at an immutable
# commit without exposing the credential, Git transport output, or a mutable ref.
#
# SOURCE_SEALED_TOKEN, SOURCE_HANDOVER_KEY: short-lived app token for exactly this repository (contents: read), issued and
# sealed by source-access.yml for this run. It is used over HTTPS, never written to disk or a command line, and revoked
# before any private code runs.
# SOURCE_DEPLOY_KEY: SSH deploy key, only for workflows that have not moved to the app.
# SOURCE_BASE_SHA: optional second commit, only for subunit-notch.

set -euo pipefail
set +x
umask 077

# A second, fail-closed barrier for a killed checkout. Only this helper's
# generated credentials are removed; never touch the user's SSH files.
if [ "$#" -eq 1 ] && [ "$1" = --cleanup-credentials ]; then
  unset SOURCE_DEPLOY_KEY SOURCE_SEALED_TOKEN SOURCE_HANDOVER_KEY GIT_SSH_COMMAND
  temp_root=${RUNNER_TEMP:?RUNNER_TEMP is required}
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) temp_root=$(cygpath -u "$temp_root") ;;
  esac
  for root in "$temp_root" "$HOME/.ssh"; do
    for lease in "$root"/scai-checkout-credentials.*; do
      [ -e "$lease" ] || [ -L "$lease" ] || continue
      if [ -L "$lease" ] || [ ! -d "$lease" ]; then
        echo "::error::Unexpected checkout credential lease type." >&2
        exit 70
      fi
      rm -f "$lease/key" "$lease/known_hosts"
      rmdir "$lease"
    done
  done
  echo 'PASS checkout-credentials-removed'
  exit 0
fi

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
  echo "usage: checkout-private-source.sh <component> <repository> <source-sha> [component-tag]" >&2
  exit 64
fi

component=$1
source_repo=$2
source_sha=$3
component_tag=${4:-}
if [ -n "$component_tag" ] && ! printf '%s' "$component_tag" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
  echo "Ungültiges Komponenten-Tag" >&2
  exit 64
fi

# Kanonische Pfade nach dem Org-Umzug (30.10.2026). Der Komponentenname links bleibt
# der Zielordner private/<component>; Deploy-Keys hängen am Repo, nicht am Pfad.
case "$component:$source_repo" in
  u1-chat:git@github.com:Subunit-UG/infra-u1-chat.git) ;;
  atlas:git@github.com:Subunit-UG/infra-atlas.git) ;;
  subunit-auth:git@github.com:Subunit-UG/infra-auth.git) ;;
  subunit-scai:git@github.com:Subunit-UG/scai-app.git) ;;
  echo:git@github.com:Subunit-UG/echo-server.git) ;;
  subunit-notch:git@github.com:Subunit-UG/mac-notch.git) ;;
  notch-zentrale:git@github.com:Subunit-UG/notch-zentrale.git) ;;
  sonar-tauri:git@github.com:Subunit-UG/sonar-tauri.git) ;;
  bridge-tauri:git@github.com:Subunit-UG/bridge-tauri.git) ;;
  trace-tauri:git@github.com:Subunit-UG/trace-tauri.git) ;;
  workspace-console:git@github.com:Subunit-UG/infra-workspace-console.git) ;;
  admin-console:git@github.com:Subunit-UG/infra-admin-console.git) ;;
  mail:git@github.com:Subunit-UG/infra-mail.git) ;;
  vault-store:git@github.com:Subunit-UG/infra-vault-store.git) ;;
  store:git@github.com:Subunit-UG/subunit-store.git) ;;
  os-app:git@github.com:Subunit-UG/os-app.git) ;;
  edge:git@github.com:Subunit-UG/infra-edge.git) ;;
  server:git@github.com:Subunit-UG/infra-server.git) ;;
  units-app:git@github.com:Subunit-UG/scai-mobile.git) ;;
  *)
    echo "component/repository is not allowlisted" >&2
    exit 64
    ;;
esac

if ! printf '%s' "$source_sha" | grep -Eq '^[0-9a-f]{40}$'; then
  echo "source SHA must be 40 lowercase hexadecimal characters" >&2
  exit 64
fi

token=''
credential_dir=''
# The header goes to curl on stdin, so the token never appears in a process list.
revoke_token() {
  printf 'header = "Authorization: Bearer %s"\n' "$token" \
    | curl -sS --max-time 20 -o /dev/null -w '%{http_code}' -K - -X DELETE \
        -H 'Accept: application/vnd.github+json' https://api.github.com/installation/token 2>/dev/null || true
}

# shellcheck disable=SC2329 # invoked by trap
cleanup() {
  if [ -n "$token" ]; then
    revoke_token >/dev/null
    token=''
  fi
  if [ -n "$credential_dir" ]; then
    rm -f "$credential_dir/key" "$credential_dir/known_hosts"
    rmdir "$credential_dir"
  fi
}
# Install the trap BEFORE opening, allocating or writing any credential: every later exit revokes the token.
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

base_sha=${SOURCE_BASE_SHA:-}
if [ -n "${SOURCE_SEALED_TOKEN:-}" ]; then
  repository=${source_repo#git@github.com:Subunit-UG/}
  token=$(node "$(dirname -- "$0")/source-token.mjs" open "${repository%.git}") || exit 65
fi
unset SOURCE_SEALED_TOKEN SOURCE_HANDOVER_KEY SOURCE_BASE_SHA
if [ -z "$token" ] && [ -z "${SOURCE_DEPLOY_KEY:-}" ]; then
  echo "::error title=Private checkout unavailable::$component read access is missing."
  exit 65
fi
if [ -n "$token" ] && { ! [[ $token =~ ^ghs_[A-Za-z0-9._-]+$ ]] || [ "${#token}" -lt 20 ] || [ "${#token}" -gt 1024 ]; }; then
  echo "::error title=Private checkout unavailable::$component read token has an unexpected form."
  exit 65
fi
if [ -n "$base_sha" ] && { [ "$component" != subunit-notch ] || ! printf '%s' "$base_sha" | grep -Eq '^[0-9a-f]{40}$'; }; then
  echo "base SHA is not allowed here or malformed" >&2
  exit 64
fi

workspace=${GITHUB_WORKSPACE:?GITHUB_WORKSPACE is required}
temp_root=${RUNNER_TEMP:?RUNNER_TEMP is required}
windows=false
ssh_bin=ssh
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    workspace=$(cygpath -u "$workspace")
    temp_root=$(cygpath -u "$temp_root")
    windows=true
    ;;
esac
script_dir=$(dirname -- "$0")
script_dir=$(cd -- "$script_dir" && pwd)
private_root="$workspace/private"
destination="$private_root/$component"
github_ed25519_fingerprint="SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"

if [ -e "$destination" ]; then
  echo "private checkout destination already exists" >&2
  exit 66
fi

mkdir -p "$private_root"
chmod 700 "$private_root"
if [ -n "$token" ]; then
  unset SOURCE_DEPLOY_KEY
  source_repo="https://github.com/${source_repo#git@github.com:}"
  # Only this process tree sees the header; no global or system Git configuration, no credential helper, no prompt.
  export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=3
  export GIT_CONFIG_KEY_0=http.https://github.com/.extraheader
  GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$token" | base64 | tr -d '\r\n')"
  export GIT_CONFIG_VALUE_0
  export GIT_CONFIG_KEY_1=credential.helper GIT_CONFIG_VALUE_1=''
  export GIT_CONFIG_KEY_2=http.followRedirects GIT_CONFIG_VALUE_2=false
else
  credential_root=$temp_root
  if [ "$windows" = true ]; then
    mkdir -p "$HOME/.ssh"
    credential_root="$HOME/.ssh"
  fi
  credential_dir=$(mktemp -d "$credential_root/scai-checkout-credentials.XXXXXX")
  key_file="$credential_dir/key"
  known_hosts="$credential_dir/known_hosts"

  printf '%s\n' "$SOURCE_DEPLOY_KEY" > "$key_file"
  chmod 600 "$key_file"
  # Git/SSH/diagnostic children must not inherit the private key in their env.
  unset SOURCE_DEPLOY_KEY
  # OpenSSH >= 10 (macOS-Runner) schreibt die Banner-Kommentarzeile auf stdout;
  # nur Schluesselzeilen zaehlen, die Pruefung auf genau EINEN gepinnten Schluessel bleibt.
  { ssh-keyscan -t ed25519 github.com 2>/dev/null || true; } | { grep -v '^#' || true; } > "$known_hosts"
  chmod 600 "$known_hosts"

  host_key_count=$(wc -l < "$known_hosts" | tr -d '[:space:]')
  actual_fingerprint=$(ssh-keygen -lf "$known_hosts" -E sha256 | awk 'NR == 1 { print $2 }')
  if [ "$host_key_count" != "1" ] || [ "$actual_fingerprint" != "$github_ed25519_fingerprint" ]; then
    echo "::error title=GitHub host verification failed::The pinned GitHub ED25519 host fingerprint did not match."
    exit 68
  fi

  # Git reparses this command through a shell: quote every path, including spaces
  # and apostrophes, rather than relying on the outer assignment's quotes.
  printf -v ssh_command '%q' "$ssh_bin"
  printf -v key_arg '%q' "$key_file"
  printf -v hosts_arg '%q' "UserKnownHostsFile=$known_hosts"
  # Git Bash's PATH ssh and slash paths on Windows, with an isolated pin on ALL
  # platforms. Disable global/user config and additional system host trust.
  export GIT_SSH_COMMAND="$ssh_command -i $key_arg -F /dev/null -o IdentitiesOnly=yes -o $hosts_arg -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o StrictHostKeyChecking=yes"
fi
git init -q "$destination"
if [ "$windows" = true ]; then
  git -C "$destination" config core.autocrlf false
  git -C "$destination" config core.eol lf
fi
git -C "$destination" remote add origin "$source_repo"
# Echo's deployment contracts compare an exact historical live Dockerfile.
# Keep its ancestry, matching server-contracts.yml's fetch-depth: 0. The checked
# out candidate is still the immutable SHA validated below; other lanes stay shallow.
# vault-store and server compare earlier commits of their own ancestry in their tests.
if [ "$component" = echo ] || [ "$component" = vault-store ] || [ "$component" = server ]; then
  bash "$script_dir/run-confidential.sh" "checkout-$component-fetch" \
    git -C "$destination" fetch origin "$source_sha"
else
  bash "$script_dir/run-confidential.sh" "checkout-$component-fetch" \
    git -C "$destination" fetch --depth 1 origin "$source_sha"
fi
# server checks only what differs from its main branch; the ref stays local to this checkout.
if [ "$component" = server ]; then
  bash "$script_dir/run-confidential.sh" "checkout-$component-main" \
    git -C "$destination" fetch origin +refs/heads/main:refs/pruefung/main
fi
if [ "$component" = echo ]; then
  # This deployed baseline is not an ancestor of the current release branch.
  # Fetch only the exact fixture pin, never a mutable branch or extra checkout.
  bash "$script_dir/run-confidential.sh" "checkout-echo-deploy-fixture" \
    git -C "$destination" fetch --depth 1 origin 5c37154c83464b1f5a203bd4e0f1d66af9bf75d1
fi
bash "$script_dir/run-confidential.sh" "checkout-$component-detach" \
  git -C "$destination" checkout --detach "$source_sha"

actual_sha=$(git -C "$destination" rev-parse HEAD)
if [ "$actual_sha" != "$source_sha" ]; then
  echo "::error title=Private checkout drift::$component expected $source_sha but received $actual_sha."
  exit 67
fi

# Tag-Objekte (auch annotierte Tags) zum Commit auflösen, solange der read-only Key lebt.
if [ -n "$component_tag" ]; then
  bash "$script_dir/run-confidential.sh" "checkout-$component-tag" \
    git -C "$destination" fetch --depth 1 -- origin "refs/tags/$component_tag"
  tag_sha=$(git -C "$destination" rev-parse 'FETCH_HEAD^{commit}')
  if [ "$tag_sha" != "$source_sha" ]; then
    echo "::error::Komponenten-Tag stimmt nicht mit dem Pin überein."
    exit 67
  fi
fi

if [ -n "$base_sha" ]; then
  bash "$script_dir/run-confidential.sh" "checkout-$component-base" \
    git -C "$destination" fetch --depth 200 origin "$base_sha" "$source_sha"
fi

git -C "$destination" remote remove origin
unset GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 GIT_CONFIG_KEY_1 GIT_CONFIG_VALUE_1 GIT_CONFIG_KEY_2 GIT_CONFIG_VALUE_2
if [ -n "$token" ]; then
  revoked=$(revoke_token)
  if [ "$revoked" != 204 ]; then
    echo "::error title=Read token still valid::$component read token could not be revoked before private code runs."
    exit 69
  fi
  token=''
fi
cleanup
trap - EXIT HUP INT TERM
unset GIT_SSH_COMMAND SOURCE_DEPLOY_KEY
echo "PASS private-checkout-$component (source-sha=$actual_sha)"
