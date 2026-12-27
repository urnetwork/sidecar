//go:build !ios_extension && !sidecar_http

// The CI gate's job on a pull request, the person's included (DESIGN-COMPUTE §41.15). Beside each suite's own run it
// holds the change to the branch it goes to:
//
//	lost      a test id the base has and the change does not, and a test the base runs and the change skips, fail the
//	          gate, "1 test lost, 1 more skipped", each by its name. A package or a file that doesn't build on the base
//	          has no ids there: it is no lost test, and a warning says that its tests weren't compared. So does one
//	          where the base's whole suite can't start
//	approved  a row of .ur/ci-gate/approved.json for exactly that test and change, with a reason, lets it through. It
//	          is read from the base commit, so no pull request approves itself
//	quiet     a failing test that quarantine.json there names, with an owner, a reason and a day that hasn't passed,
//	          still runs and holds nothing. Any other failure does
//	changes   either file grows only in a pull request titled "Changes checks:"
//	new       new tests, and those in changed test files, pass five more runs, in shuffled order where the runner has one
//	empty     a suite that collects no test fails
//	workflows an action a change adds by a tag or a branch fails, and so does what actionlint and zizmor find where
//	          mise.lock pins them
//
// All of it is text in the repository's own workflow: no server of ours, no token and no network. It needs the shell,
// git and awk of the runner, and Node.js only where the repository has it.
package sidecar

import (
	"fmt"
	"strings"
)

// The repository's two lists a person changes, in the template's own folder. One JSON object a line.
const (
	templateQuarantinePath = ".ur/ci-gate/quarantine.json"
	templateApprovedPath   = ".ur/ci-gate/approved.json"
)

// How the title of a pull request that changes a check begins (§41.11).
const templateChangesTitle = "Changes checks:"

// The job's shared part: what each suite's report says, one "state<tab>id" a line, and the verdict on it. The state of a
// package, a module or a file that failed before any test of its own ran is "broken", and its id is no test's.
const templateGateScript = `failed=0
base="$HOME/ur.base"
: > "$HOME/ur.quarantine"; : > "$HOME/ur.approved"
if [ -n "${GITHUB_BASE_REF:-}" ]; then
  rm -rf "$base"; git worktree prune
  git worktree add --detach "$base" "origin/$GITHUB_BASE_REF" > /dev/null 2>&1
  if [ -d node_modules ] && [ ! -e "$base/node_modules" ] &&
    git diff --quiet "origin/$GITHUB_BASE_REF" HEAD -- package.json package-lock.json npm-shrinkwrap.json pnpm-lock.yaml yarn.lock bun.lock; then
    ln -s "$PWD/node_modules" "$base/node_modules"
  fi
  git show "origin/$GITHUB_BASE_REF:` + templateQuarantinePath + `" > "$HOME/ur.quarantine" 2> /dev/null || : > "$HOME/ur.quarantine"
  git show "origin/$GITHUB_BASE_REF:` + templateApprovedPath + `" > "$HOME/ur.approved" 2> /dev/null || : > "$HOME/ur.approved"
  case "${UR_TITLE:-}" in
  "` + templateChangesTitle + `"*) ;;
  *)
    grown="$(git -c core.quotePath=false diff -U0 --no-color --no-ext-diff "origin/$GITHUB_BASE_REF..." -- ` + templateQuarantinePath + ` ` + templateApprovedPath + ` | grep -c '^[+].*"test"' || true)"
    if [ "$grown" != 0 ]; then
      echo "::error title=ur-gate::Only a pull request titled \"` + templateChangesTitle + `\" adds to the quarantine or the approved tests"
      failed=1
    fi ;;
  esac
elif [ -f ` + templateQuarantinePath + ` ]; then
  cp ` + templateQuarantinePath + ` "$HOME/ur.quarantine"
fi
ur_tests() {
  case "$1" in
  go)
    awk '
      function field(name,  at, text) {
        at = index($0, "\"" name "\":\"")
        if (!at) return ""
        text = substr($0, at + length(name) + 4)
        match(text, /^([^"\\]|\\.)*/)
        return substr(text, 1, RLENGTH)
      }
      { state = field("Action"); test = field("Test"); package = field("Package") }
      test != "" && (state == "pass" || state == "fail" || state == "skip") { print state "\t" package "." test; if (state == "fail") told[package] = 1 }
      test == "" && state == "fail" { failed[package] = 1 }
      END { for (package in failed) if (!(package in told)) print "broken\t" package }' "$HOME/ur.out" ;;
  vitest)
    node -e 'const states = { passed: "pass", failed: "fail" };
      for (const file of JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).testResults) {
        const name = require("path").relative(process.cwd(), file.name);
        if (!file.assertionResults.length && (file.status === "failed" || file.message)) console.log("broken\t" + name);
        for (const test of file.assertionResults) console.log((states[test.status] || "skip") + "\t" + name + " " + test.fullName.replace(/\s+/g, " "));
      }' "$HOME/ur.out" ;;
  junit)
    find . -name node_modules -prune -o -path "$2" -type f -print | LC_ALL=C sort | while IFS= read -r report; do
      tr '\n\t' '  ' < "$report" | sed 's/<testcase /\
<testcase /g' | awk '
        function field(name,  at, text) {
          at = index(head, " " name "=\"")
          if (!at) return ""
          text = substr(head, at + length(name) + 3)
          return substr(text, 1, index(text, "\"") - 1)
        }
        /^<testcase / {
          head = $0
          sub(/^<testcase/, "", head)
          match(head, /^( +[A-Za-z_:.-]+="[^"]*")*/)
          head = substr(head, 1, RLENGTH)
          state = "pass"
          if ($0 ~ /<(failure|error|flakyFailure|flakyError|rerunFailure|rerunError)[ >\/]/) state = "fail"
          else if ($0 ~ /<skipped[ >\/]/) state = "skip"
          # pytest names a module it could not import so, and JUnit a class it could not make
          if (state == "fail" && $0 ~ /<error [^>]*message="collection failure"/) { print "broken\t" field("name"); next }
          if (state == "fail" && field("name") == "initializationError") { print "broken\t" field("classname"); next }
          print state "\t" field("classname") "." field("name")
        }'
    done ;;
  esac
}
ur_fresh() {
  : > "$HOME/ur.out"
  if [ "$form" = junit ]; then find . -name node_modules -prune -o -path "$report" -type f -exec rm -f {} +; fi
}
ur_suite() {
  form="$1" report="$2" found="$3"
  shift 3
  ur_fresh
  code=0 told=0
  "$@" > "$HOME/ur.out" || code=$?
  ur_tests "$form" "$report" | LC_ALL=C sort -u > "$HOME/ur.head" || true
  if [ "$code" != 0 ]; then cat "$HOME/ur.out"; fi
  : > "$HOME/ur.before"
  if [ -n "${GITHUB_BASE_REF:-}" ]; then
    # what the base's own run came to is its own affair: its tests are what counts here, and whether it told any
    (cd "$base" && ur_fresh && ur_tools > /dev/null 2>&1 && "$@" > "$HOME/ur.out" 2> /dev/null) || told=$?
    (cd "$base" && ur_tests "$form" "$report" 2> /dev/null) | LC_ALL=C sort -u > "$HOME/ur.before" || true
  fi
  awk -v code="$code" -v told="$told" -v suite="$*" -v found="$found" -v today="$(date -u +%Y-%m-%d)" -v home="$HOME" '
    function field(line, name,  text) {
      if (!match(line, "\"" name "\" *: *\"")) return ""
      text = substr(line, RSTART + RLENGTH)
      match(text, /^([^"\\]|\\.)*/)
      return substr(text, 1, RLENGTH)
    }
    function say(text) { print "::error title=ur-gate::" text; bad = 1 }
    # whether the base has no word on a test, since what holds the test never ran there
    function unread(id,  name) {
      if (blind) return 1
      for (name in broken) if (index(id, name ".") == 1 || index(id, name " ") == 1) return 1
      return 0
    }
    BEGIN {
      while ((getline line < (home "/ur.quarantine")) > 0)
        if (field(line, "owner") != "" && field(line, "reason") != "" && field(line, "expires") >= today) quiet[field(line, "test")] = 1
      while ((getline line < (home "/ur.approved")) > 0)
        if (field(line, "reason") != "") approved[field(line, "change") "\t" field(line, "test")] = 1
      while ((getline line < (home "/ur.before")) > 0) {
        split(line, part, "\t")
        if (part[1] == "broken") broken[part[2]] = 1
        else { known++; if (before[part[2]] != "pass") before[part[2]] = part[1] }
      }
      # it failed there and told no test, so there is nothing to hold this change to
      blind = told != 0 && !known
      while ((getline line < (home "/ur.head")) > 0) {
        split(line, part, "\t")
        id = part[2]
        if (part[1] == "broken") part[1] = "fail"
        count++
        if (part[1] == "fail") {
          if (id in quiet) { print "::notice title=ur-gate::quarantined: " id; held++ }
          else { say("failed: " id); red++ }
        }
        # a retry leaves two states, of which the failure is the one that counts
        if (after[id] != "fail" && (after[id] == "" || part[1] != "pass")) after[id] = part[1]
      }
      if (!count) say("no test was collected")
      # the code a suite ends with when a test failed, and nothing else went wrong
      if (code != 0 && !red && (!held || code != found)) say("the suite ended with " code)
      lost = skipped = 0
      for (id in before) {
        if (!(id in after)) { if (!(("lost\t" id) in approved)) { gone[++lost] = id } }
        else if (after[id] == "skip" && before[id] != "skip" && !(("skipped\t" id) in approved)) quieted[++skipped] = id
      }
      for (id in after) {
        if (id in before) continue
        if (after[id] != "skip") print id > (home "/ur.new")
        else if (!(("skipped\t" id) in approved) && !unread(id)) quieted[++skipped] = id
      }
      if (blind) print "::warning title=ur-gate::" suite " ended with " told " on the branch this goes to and told no test, so lost and skipped tests were not compared"
      for (id in broken) print "::warning title=ur-gate::" id " does not run on the branch this goes to, so its lost and skipped tests were not compared"
      if (lost || skipped) say(lost (lost == 1 ? " test" : " tests") " lost, " skipped " more skipped")
      for (i = 1; i <= lost; i++) print "::error title=ur-gate::lost: " gone[i]
      for (i = 1; i <= skipped; i++) print "::error title=ur-gate::skipped: " quieted[i]
      exit bad
    }' < /dev/null || failed=1
}
ur_changed() {
  git -c core.quotePath=false diff --name-only --diff-filter=d --no-ext-diff "origin/$GITHUB_BASE_REF..." -- "$@"
}
ur_again() {
  if [ ! -s "$HOME/ur.again" ]; then return 0; fi
  while IFS= read -r at || [ -n "$at" ]; do set -- "$@" "$at"; done < "$HOME/ur.again"
  for run in 1 2 3 4 5; do
    if ! "$@" > "$HOME/ur.out" 2>&1; then
      cat "$HOME/ur.out"
      echo "::error title=ur-gate::new or changed tests failed run $run of 5"
      failed=1
      return 0
    fi
  done
}
`

// What a change does to the workflows themselves. A local action and an image by its digest are pinned already. The key may
// stand in quotes, before a space or more than once on a line, and one whose value is on the next line is refused. The
// gate's own install is such a change, so the pattern is written as no line of this script reads.
const templateActionsScript = `if [ -n "${GITHUB_BASE_REF:-}" ]; then
  git -c core.quotePath=false diff -U0 --no-color --no-ext-diff "origin/$GITHUB_BASE_REF..." -- .github | awk '
    /^[+][^+]/ {
      rest = $0
      while (match(rest, /use[s]["\047]?[ \t]*:[ \t]*/)) {
        rest = substr(rest, RSTART + RLENGTH)
        action = rest
        gsub(/["\047]/, "", action)
        sub(/[ \t#,}].*$/, "", action)
        if (action ~ /^\.\// || action ~ /@sha256:/) continue
        ref = action
        if (!sub(/^[^@]*@/, "", ref) || length(ref) != 40 || ref ~ /[^0-9a-f]/) { print "::error title=ur-gate::pin " (action == "" ? "each action" : action) " by its commit"; bad = 1 }
      }
    }
    END { exit bad }' || failed=1
fi
for tool in actionlint zizmor; do
  if ! grep -qs "$tool" mise.lock; then
    echo "::notice title=ur-gate::mise.lock pins no $tool, so it did not read the workflows"
  elif [ "$tool" = actionlint ]; then
    actionlint || failed=1
  else
    zizmor --offline --no-progress .github/workflows || failed=1
  fi
done
`

// One suite's lines: its own run beside the base's, then its new and changed tests again.
func templateGateSuite(check ProgramTemplateCheck) (string, bool) {
	form, report, again, found := "", "", "", 1
	switch check.Tool {
	case "Go":
		form = "go"
		again = `ur_changed '*_test.go' | sed -e 's|/[^/]*$||' -e t -e 's|.*|.|' | sed 's|^\([^.]\)|./\1|' | LC_ALL=C sort -u > "$HOME/ur.again"
  ur_again go test -count=1 -shuffle=on`
	case "Vitest":
		form = "vitest"
		again = `ur_changed '*.test.*' '*.spec.*' > "$HOME/ur.again"
  ur_again vitest run --retry=0 --sequence.shuffle`
	case "pytest":
		form, report = "junit", "./tests.xml"
		again = `ur_changed 'test_*.py' '**/test_*.py' '*_test.py' > "$HOME/ur.again"
  ur_again uv run --locked pytest -p randomly`
	case "cargo-nextest":
		// each test is a process of its own, so there is no order to shuffle
		form, report, found = "junit", "*/nextest/ci/junit.xml", 100
		again = `awk '{ at = match($0, /\.[^.]*$/); print (NR > 1 ? "| " : "") "(binary_id(=" substr($0, 1, at - 1) ") & test(=" substr($0, at + 1) "))" }' "$HOME/ur.new" | tr '\n' ' ' > "$HOME/ur.again"
  ur_again cargo nextest run --profile ci --locked -E`
	case "Swift":
		form, report = "junit", "./tests.xml"
		again = `awk '{ at = match($0, /\.[^.]*$/); text = substr($0, 1, at - 1) "/" substr($0, at + 1); gsub(/[.()]/, "\\\\&", text); print (NR > 1 ? "|" : "") "^" text "$" }' "$HOME/ur.new" | tr -d '\n' > "$HOME/ur.again"
  ur_again swift test --filter`
	case "Gradle":
		form, report = "junit", "*/build/test-results/*.xml"
		again = `awk '{ sub(/\(.*$/, ""); print "--tests"; print }' "$HOME/ur.new" > "$HOME/ur.again"
  ur_again ./gradlew test --rerun`
	default:
		return "", false
	}
	return fmt.Sprintf(`: > "$HOME/ur.new"
ur_suite %s '%s' %d %s
if [ -n "${GITHUB_BASE_REF:-}" ]; then
  %s
fi
`, form, report, found, strings.Join(check.Command, " "), again), true
}

// The gate's own step: every suite it knows held to the base, and any other check as its command stands.
func templateGateStep(preview *ProgramTemplatePreview) string {
	var result strings.Builder
	result.WriteString(templateGateScript)
	for _, check := range preview.Checks {
		if lines, ok := templateGateSuite(check); ok {
			result.WriteString(lines)
			continue
		}
		result.WriteString(strings.Join(check.Command, " ") + " || failed=1\n")
	}
	result.WriteString(templateActionsScript)
	result.WriteString("exit \"$failed\"\n")
	return result.String()
}
