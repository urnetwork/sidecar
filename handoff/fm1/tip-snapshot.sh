# Source this file in tip-check and tip-shard under their existing worktree lock.
# The main loop owns ROOT, SNAPSHOT, state, logs, dir and worktree.

# Save the previous run intact before reusing its public log paths.
tip_preserve_attempt() {
  local path previous=
  for path in "$logs/$tip.green" "$logs/$tip.log" "$logs/$tip.siblings"; do
    if [ -e "$path" ]; then
      if [ -z "$previous" ]; then
        previous=$(mktemp -d "$logs/$tip.previous.XXXXXXXX") || return 3
      fi
      mv "$path" "$previous/" || return 3
    fi
  done
}

# The native root tests compare one published file from the 12 GiB site.
# Replace only the track's sibling link, and never write through that link.
tip_stage_hosts() {
  local target hosts=ur.io/astro/public/app/hosts/v1.json
  if [ -e "$dir/mmm" ] && [ ! -L "$dir/mmm" ]; then
    echo "Refusing to replace the site's worktree" >&2
    return 3
  fi
  target=$(mktemp -d "$dir/.tip-hosts.XXXXXXXX") || return 3
  mkdir -p "$target/${hosts%/*}" || return 3
  git -C "$ROOT/mmm" show "$1:$hosts" >"$target/$hosts" || return 3
  ln -sfn "$target" "$dir/mmm" || return 3
}

# Return 0 to test the captured revisions, 1 to wait, or 3 on a failed snapshot.
tip_prepare_snapshot() {
  local repo sibling last current= receipt
  tip=$(git -C "$ROOT/sidecar" rev-parse --verify refs/heads/sidecar) || return 3
  for repo in $SNAPSHOT; do
    [ -d "$ROOT/$repo/.git" ] || continue
    if [ ! -d "$dir/$repo" ] || [ -L "$dir/$repo" ]; then
      echo "Missing detached snapshot for $repo" >&2
      return 3
    fi
    sibling=$(git -C "$ROOT/$repo" rev-parse --verify refs/heads/sidecar) || return 3
    current="$current$repo $sibling"$'\n'
  done
  if [ "${include_hosts:-no}" = yes ] && [ -d "$ROOT/mmm/.git" ]; then
    sibling=$(git -C "$ROOT/mmm" rev-parse --verify refs/heads/sidecar) || return 3
    current="${current}mmm $sibling"$'\n'
  fi
  last=$(tail -1 "$state") || return 3
  if [[ "$last" == "$tip green "* ]] && [ -s "$logs/$tip.log" ] &&
     [ -f "$logs/$tip.green" ] && [ -f "$logs/$tip.siblings" ]; then
    receipt=$(printf '%s\n%s' "$last" "$current") || return 3
    if printf '%s\n' "$receipt" | cmp -s - "$logs/$tip.green" &&
       printf '%s' "$current" | cmp -s - "$logs/$tip.siblings"; then
      return 1
    fi
  fi
  tip_preserve_attempt || return 3
  printf '%s' "$current" >"$logs/$tip.siblings" || return 3
  while read -r repo sibling; do
    if [ "$repo" = mmm ]; then
      tip_stage_hosts "$sibling" || return 3
    else
      git -C "$dir/$repo" checkout -q --detach "$sibling" || return 3
    fi
  done <"$logs/$tip.siblings"
  git -C "$worktree" merge -q --ff-only "$tip" || return 3
  [ "$(git -C "$worktree" rev-parse HEAD)" = "$tip" ] || return 3
  return 0
}

# Keep the four-column status protocol. Only a completed pass can seal its manifest.
tip_record_result() {
  local line
  line="$tip $1 $(date -u +%FT%TZ) $(($(date +%s) - started))s"
  printf '%s\n' "$line" >>"$state" || return 3
  if [ "$1" = green ]; then
    { printf '%s\n' "$line" && cat "$logs/$tip.siblings"; } >"$logs/$tip.green" || return 3
  fi
}
