# A compiler can wait for a slot while it has no open file in its work directory.
# Check the complete process listing. An early grep exit under pipefail can make
# a successful match look like a failure when the writer receives SIGPIPE.
in_use() {
  local d=$1 p count
  p=$(ps -Awwo command= 2>/dev/null) || return 0
  count=$(printf '%s\n' "$p" | wc -l) || return 0
  [ "$count" -ge 50 ] || return 0
  case "$p" in
    *"$d"*) return 0 ;;
  esac
  # This macOS lsof sometimes exits 1 even with a match. Any output, including
  # an inspection error, is reason to keep the directory on this pass.
  [ -n "$(lsof -n -P +D "$d" 2>&1)" ] && return 0
  return 1
}
