#!/bin/sh
# Assemble DESIGN.md and DESIGN-DEFER.md and refresh the compute register totals.
#
#   design/source/build.sh          write the documents at the repository root
#   design/source/build.sh OUT.md   place all three outputs in OUT.md's directory
#   design/source/build.sh --check  compare a temporary build with the committed files
#
# Needs python3 (built and checked with Python 3.13). Intermediate files go to asm/v7/ and are git-ignored.
set -eu
src=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$src/../.." && pwd)
if [ "${1:-}" = --check ]; then
	made=$(mktemp -d)
	trap 'rm -rf "$made"' EXIT
	"$src/build.sh" "$made/DESIGN.md" > /dev/null
	for name in DESIGN.md DESIGN-DEFER.md DESIGN-COMPUTE.md; do
		diff "$root/$name" "$made/$name" || { echo "$name is out of date. Run design/source/build.sh" >&2; exit 1; }
	done
	# With the server checkout present, compare the plan to that exact schedule.
	schedule="$root/../server/sidecare2e/schedule_tables.py"
	if [ -f "$schedule" ]; then
		python3 -B "$schedule" --check "$root/INTEGRATION.md"
	fi
	echo "Design sources and compute registers agree"
	exit 0
fi
out=${1:-"$root/DESIGN.md"}
case $out in /*) ;; *) out="$(pwd)/$out" ;; esac
mkdir -p "$(dirname "$out")"
cd "$src/asm"
python3 -I extract.py "$src" v7/extract.json > /dev/null
python3 -I fields.py v7/extract.json v7/qfields.json > /dev/null
python3 -I cites10.py "$src" v7/cites.json > /dev/null
python3 -I assemble10.py "$src" "$src/asm" "$out" design/design-research > v7/assemble_stdout.txt
python3 -I defer10.py "$src" "$src/asm" "$(dirname "$out")/DESIGN-DEFER.md" > v7/defer_stdout.txt || {
	echo "DESIGN-DEFER.md was not written: see $src/asm/v7/defer_stdout.txt" >&2
	exit 1
}
python3 -I validate10.py "$src" "$src/asm" "$out" "$root/design/design-research" "$src/asm/v7/validate.json" > v7/validate_stdout.txt
python3 -I compute_registers.py "$root/DESIGN-COMPUTE.md" "$(dirname "$out")/DESIGN-COMPUTE.md"
python3 -I design_links.py "$root" "$out"
echo "Updated $out, DESIGN-DEFER.md and the compute register totals"
echo "validation: $src/asm/v7/validate.json (summary in asm/v7/validate_stdout.txt)"
