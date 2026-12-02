#!/usr/bin/env bash

# end-to-end testing tool

# exit on error, error on unset variables, and fail on pipeline errors
set -euo pipefail

OWNER="$(id -un)"
SSH_CONFIG="${SSH_CONFIG:-$HOME/.ssh/config}"

CLOSED=0
FAILED=0

declare -A CONTROL_DIRS=()

# Close SSH master connections found directly inside a directory.
close_ssh_masters() {
  local dir="$1"
  local socket

  [[ -d "$dir" ]] || return 0

  while IFS= read -r -d '' socket; do
    if ssh -F /dev/null -S "$socket" -O exit localhost \
      >/dev/null 2>&1; then
      printf 'Closed: %s\n' "$socket"
      ((CLOSED += 1))
    else
      printf 'Failed: %s\n' "$socket"
      ((FAILED += 1))
    fi
  done < <(
    find "$dir" \
      -mindepth 1 \
      -maxdepth 1 \
      -type s \
      -user "$OWNER" \
      -print0 2>/dev/null
  )
}

# Discover configured SSH hosts.
SSH_HOSTS=(localhost)

if [[ -r "$SSH_CONFIG" ]]; then
  while IFS= read -r host; do
    [[ -n "$host" ]] && SSH_HOSTS+=("$host")
  done < <(
    awk '
            tolower($1) == "host" {
                for (i = 2; i <= NF; i++)
                    if ($i !~ /[*?!]/)
                        print $i
            }
        ' "$SSH_CONFIG"
  )
fi

# Resolve ControlPath and collect unique control directories.
SSH_CONFIG_ARGS=()

if [[ -r "$SSH_CONFIG" ]]; then
  SSH_CONFIG_ARGS=(-F "$SSH_CONFIG")
fi

for host in "${SSH_HOSTS[@]}"; do
  control_path="$(
    ssh "${SSH_CONFIG_ARGS[@]}" -G "$host" 2>/dev/null |
      awk '
                $1 == "controlpath" {
                    sub(/^[^[:space:]]+[[:space:]]+/, "")
                    print
                    exit
                }
            '
  )"

  [[ -z "$control_path" || "$control_path" == "none" ]] && continue

  # Expand the home directory.
  case "$control_path" in
  "~")
    control_path="$HOME"
    ;;
  "~/"*)
    control_path="$HOME/${control_path#\~/}"
    ;;
  esac

  # Resolve relative paths.
  [[ "$control_path" == /* ]] || control_path="$PWD/$control_path"

  control_dir="$(dirname -- "$control_path")"

  # Directory components must be literal, not tokenized.
  if [[ "$control_dir" == *%* ]]; then
    printf 'Skipped tokenized ControlPath directory: %s (%s)\n' \
      "$control_dir" "$host" >&2
    continue
  fi

  CONTROL_DIRS["$control_dir"]=1
done

# Close connections in discovered directories.
for dir in "${!CONTROL_DIRS[@]}"; do
  printf '\nScanning: %s\n' "$dir"
  close_ssh_masters "$dir" -mindepth 1 -maxdepth 1
done

printf '\n'
printf 'SSH master connections closed: %d\n' "$CLOSED"
printf 'Failed connections: %d\n' "$FAILED"
printf 'Control directories discovered: %d\n' "${#CONTROL_DIRS[@]}"

# terminate and restart ssh agent
kill "${SSH_AGENT_PID:-}" 2>/dev/null || true
eval "$(ssh-agent -s)"

# reload the GPG agent to apply the new settings
gpg-connect-agent reloadagent /bye

# test gpg passphrase pinentry
echo "test" | gpg --clearsign
