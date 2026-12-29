#!/bin/sh
# standin.sh <folder> <model> <text> <results> <count> [<scenario ids>]: runs the session scenarios on a model of
# standin.json that ur-engine can't run yet, from llama.cpp's server in the engine's place (cli/session_standin_test.go).
#
#	folder    where the server, the models and the test program are, or are put: each file from its publisher's address,
#	          with the digest that standin.json names
#	text      the file with the starting text; "" for the release's own
#	results   the folder of results.jsonl and the transcripts. A run that is there already isn't made again
#	count     how many runs of each scenario there should be in all
#	ids       scenarios of bench/session/improve, with commas between them, in place of all. "check" makes no run: it asks
#	          the model for two tool calls and prints what it reads and answers
#
# It starts and ends its own server, on 127.0.0.1. One model is loaded at a time, and none where less than a quarter of
# the memory is free. UR_SESSION_TOOLS, UR_SESSION_HIDE_REPOS and UR_SESSION_THINKING are the test's own (its file comment).
#
# SPDX-License-Identifier: MPL-2.0
set -eu
[ $# -ge 5 ] || { sed -n 's/^# \{0,1\}//p' "$0" | head -5 >&2; exit 64; }
source=$(cd "$(dirname "$0")/../.." && pwd -P)
mkdir -p "$1" "$4"
folder=$(cd "$1" && pwd -P)
results=$(cd "$4" && pwd -P)
name=$2 text=$3 count=$5 only=${6:-}
case "$text" in ""|/*) ;; *) text=$(pwd -P)/$text ;; esac

# one at a time: the lock is a folder that holds the holder's process id
lock="$folder/standin.lock"
until mkdir "$lock" 2>/dev/null; do
	holder=$(cat "$lock/pid" 2>/dev/null || echo)
	if [ -n "$holder" ] && kill -0 "$holder" 2>/dev/null; then
		echo "process $holder runs a model already" >&2
		exit 75
	fi
	rm -rf "$lock"
done
echo $$ > "$lock/pid"
program=
trap 'if [ -n "$program" ]; then kill -INT "$program" 2>/dev/null || true; wait "$program" 2>/dev/null || true; fi; rm -rf "$lock"' EXIT
trap 'exit 130' INT TERM HUP

python3 -I - "$source/bench/session/standin.json" "$name" > "$lock/files" <<'PY'
import json, sys
listed = json.load(open(sys.argv[1]))
model = [model for model in listed["models"] if model["name"] == sys.argv[2]]
if not model:
    sys.exit("standin.json has no model " + sys.argv[2])
for file in (listed["server"], model[0]["weights"], model[0].get("template")):
    if file:
        print(file["sha256"], file["path"], file["url"])
PY
while read -r sha256 path url; do
	file="$folder/$path"
	mkdir -p "$(dirname "$file")"
	if [ ! -f "$file" ]; then
		curl -sS -L --fail --retry 5 -C - -o "$file.part" "$url"
		[ "$(shasum -a 256 "$file.part" | cut -d' ' -f1)" = "$sha256" ] || { echo "$url isn't $sha256" >&2; exit 1; }
		mv "$file.part" "$file"
	fi
	case "$path" in
	*.tar.gz)
		# the archive holds one folder of its own
		if [ ! -d "$folder/llama/$(basename "$(dirname "$path")")" ]; then
			mkdir -p "$folder/llama"
			tar -xzf "$file" -C "$folder/llama"
		fi ;;
	esac
done < "$lock/files"

if [ ! -x "$folder/cli-standin.test" ]; then
	(cd "$source/cli" && go test -c -tags sidecar_testhooks -o "$folder/cli-standin.test" .)
fi
if [ "$(uname -s)" = Darwin ]; then
	free=$(memory_pressure -Q | sed -n 's/.*free percentage: \([0-9]*\)%.*/\1/p')
	if [ "${free:-0}" -lt 25 ]; then
		echo "$free% of the memory is free, and a model needs 25%" >&2
		exit 75
	fi
	# the tests' networks stand in the system's own temporary folder, as each package's do
	TMPDIR=$(getconf DARWIN_USER_TEMP_DIR)
	export TMPDIR
fi

run='^TestSessionRuns$'
if [ "$only" = check ]; then
	run='^TestSessionStandInUsesTools$' only=
fi
cd "$source/cli"
export UR_SESSION_STANDIN="$folder" UR_SESSION_NAME="$name" UR_SESSION_COUNT="$count" UR_SESSION_OUT="$results"
export UR_SESSION_SCENARIOS="${UR_SESSION_SCENARIOS:-$source/bench/session/improve}" UR_SESSION_ONLY="$only"
[ -z "$text" ] || export UR_SESSION_TEXT="$text"
nice "$folder/cli-standin.test" -test.run "$run" -test.v -test.timeout 0 &
program=$!
status=0
wait "$program" || status=$?
program=
exit "$status"
