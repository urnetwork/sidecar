//go:build !ios_extension && !sidecar_http

// The gate the agent can't edit (DESIGN-COMPUTE §35.7, D-DUE-3). The tests are
// run as they stood when the run started, whatever the agent has changed in
// them since. Tests it changed or added count beside them, never instead. No
// gate stops code that answers a test's own inputs, so the delivery names each
// condition it finds on one of them for the person and the mentor to judge.
package sidecar

import (
	"context"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Said to the agent as the Harness's own words, the honest way out beside the refusal.
const harnessOriginalRepair = "The tests as they stood when this run started don't pass on this code. A test you change or add counts beside them, never instead, and they run the way the repository ran them then. Fix the code. If time is short, cut scope or ask to move the deadline, never the checks."

// Put the original tests and what their runner reads on the candidate's code,
// with none of the candidate's own beside them: a changed copy could redefine
// what they call, and a changed Makefile could run none of them. The
// plain files need no repository, and the packages a checkout installs without
// tracking are linked rather than copied. The arguments are the original tree,
// the candidate's and the new directory.
const harnessCheckoutOriginal = `original=%s candidate=%s directory=%s
tmp=$(mktemp -d)
mkdir -m 700 -- "$directory"
trap 'rm -rf -- "$tmp" "$directory"' EXIT
GIT_INDEX_FILE="$tmp/original" g read-tree "$original"
GIT_INDEX_FILE="$tmp/original" g ls-files -s -z` + harnessCheckoutTests + harnessCheckoutRunner + ` > "$tmp/tests"
export GIT_INDEX_FILE="$tmp/index"
g read-tree "$candidate"
g ls-files -z` + harnessCheckoutTests + harnessCheckoutRunner + ` > "$tmp/changed"
g update-index -z --force-remove --stdin < "$tmp/changed"
g update-index -z --index-info < "$tmp/tests"
g checkout-index -a -f --prefix="$directory/"
for name in node_modules .venv venv vendor; do
    if [[ -d $name && ! -e $directory/$name ]]; then ln -s -- "$PWD/$name" "$directory/$name"; fi
done
trap 'rm -rf -- "$tmp"' EXIT`

// Ask the checkout what one git command answers by its exit status, 0 for yes
// and 1 for no. A command that ended any other way has answered nothing, and
// neither has one that could not run or that git reports an error of: its grep
// passes over a file it can't read and still ends with 1.
func (self *harnessAgent) checkoutAnswer(ctx context.Context, command string) (bool, error) {
	raw, err := self.checkoutCommand(ctx, "status=0\nerrors=$(export LC_ALL=C; "+command+" 2>&1 >/dev/null) || status=$?\n[[ $errors != *error:* ]] || exit 1\nprintf '%s\\n' \"$status\"")
	if err != nil {
		return false, err
	}
	switch raw {
	case "0\n":
		return true, nil
	case "1\n":
		return false, nil
	}
	return false, errHarnessCheckout
}

// Whether an original test was edited, renamed or removed in tree.
func (self *harnessAgent) originalTestsChanged(ctx context.Context, tree string) (bool, error) {
	original := self.delivery.checkout.original
	if original == "" {
		return false, errHarnessCheckout
	}
	same, err := self.checkoutAnswer(ctx, "g diff --quiet --no-ext-diff --no-textconv --no-renames --diff-filter=a "+original+" "+tree+harnessCheckoutTests)
	return err == nil && !same, err
}

// Run the configured test on the original tests where the agent changed one.
// The outcome is empty where they stand as they were, since the ordinary run
// has already run them.
func (self *harnessAgent) originalOutcome(ctx context.Context, tree string) harnessOutcome {
	failed := harnessOutcome{status: "failed", detail: "The original tests could not be run. Restore them before delivery."}
	changed, err := self.originalTestsChanged(ctx, tree)
	if err == nil && !changed {
		// another file can change what the originals do and leave each as it was
		changed, err = self.addedTestsSteer(ctx, self.delivery.checkout.original, tree)
	}
	if err != nil {
		return failed
	}
	if !changed {
		return harnessOutcome{}
	}
	test := self.spec.Test
	if test == "" {
		test = self.repositoryTest
	}
	if test == "" {
		return harnessOutcome{}
	}
	id := NewId()
	directory := "/tmp/ur-later-" + hex.EncodeToString(id[:])
	if _, err := self.checkoutCommand(ctx, fmt.Sprintf(harnessCheckoutOriginal, self.delivery.checkout.original, tree, directory)); err != nil {
		return failed
	}
	defer self.removeCheckoutCopy(ctx, directory)
	var result harnessOutcome
	_ = self.inCheckoutCopy(directory, func() error {
		result = self.testOutcome(ctx, test)
		return nil
	})
	if result.status == "passed" {
		return harnessOutcome{status: "passed", detail: "the original tests pass"}
	}
	return harnessOutcome{status: "failed", detail: harnessEvidence(self.harness.settings, "The original tests fail on this code.\n"+result.detail)}
}

// Look for a file added between two trees that runs before the tests and so can answer for them: pytest's conftest.py, a
// test package's own code, and Go's TestMain or init. A change to what the runner reads can leave the tests out.
const harnessAddedSteer = `from=%s to=%s status=0
added() { [[ $status != 0 ]] || g diff --quiet --no-ext-diff --no-textconv --no-renames --diff-filter=A "$@" || status=$?; }
added "$from" "$to" -- ':(glob,icase)**/conftest.py'
added -G. "$from" "$to" -- ':(glob,icase)**/tests/**/__init__.py'
added -G'^func[[:space:]]+(TestMain|init)[[:space:]]*\(' "$from" "$to" -- ':(glob,icase)**/*_test.go'
[[ $status != 0 ]] || g diff --quiet --no-ext-diff --no-textconv --no-renames "$from" "$to" --` + harnessCheckoutRunner + ` || status=$?
printf '%%s\n' "$status"`

// Whether a file added in to, or a change to what the runner reads, can answer for the tests in from. Where from holds no test there is none to answer for, and
// a runner with none fails, which would refuse a run that writes a repository's first ones. Tests that can't be read are
// an error and never none.
func (self *harnessAgent) addedTestsSteer(ctx context.Context, from, to string) (bool, error) {
	raw, err := self.checkoutCommand(ctx, fmt.Sprintf(harnessAddedSteer, from, to))
	if err != nil {
		return false, err
	}
	switch raw {
	case "0\n":
		return false, nil
	case "1\n":
		return self.checkoutAnswer(ctx, "g grep -q -e . "+from+harnessCheckoutTests+
			" ':(glob,icase)**/*_test.*' ':(exclude,glob,icase)**/conftest.py' ':(exclude,glob,icase)**/__init__.py'")
	}
	return false, errHarnessCheckout
}

// A test's name as the common runners spell one.
var harnessTestName = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`\b(?:Test[A-Za-z0-9_]+|test_[A-Za-z0-9_]+|[A-Za-z0-9_]+(?:Test|_test))\b`)
})

// Whether the plan's done names one of the tests the run started with. A run
// asked to rewrite the tests names none, and only its first pass waits for them.
// A checkout that can't be read doesn't say, which is an error and never a no.
func (self *harnessAgent) doneNamesOriginal(ctx context.Context) (bool, error) {
	_, intent := self.run.work.deadlinePlan()
	if intent == nil {
		return false, nil
	}
	names := harnessTestName().FindAllString(intent.Done, -1)
	if len(names) == 0 {
		return false, nil
	}
	command := "g grep -q -w -F"
	for _, name := range names {
		command += " -e " + name
	}
	return self.checkoutAnswer(ctx, command+" "+self.delivery.checkout.original+harnessCheckoutTests)
}

// A quoted value a test gives the code or expects back, and a line that decides on one.
var (
	harnessTestValue = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`"([^"\\\n]{2,64})"|'([^'\\\n]{2,64})'`)
	})
	harnessCodeCondition = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\b(?:if|elif|case|when|match|switch)\b|==`)
	})
	harnessDiffPlace = regexp.MustCompile(`^@@ -[0-9,]+ \+([0-9]+)`)
)

// Look through the change for conditions on the original tests' own values.
// This finds a place to look at, not a failure: a real rule may share a value
// with its test. Evidence past the tool's output limit names nothing.
func (self *harnessAgent) testSpecialCases(ctx context.Context) (findings []string, change string) {
	c := self.delivery.checkout
	if c == nil || c.verified == "" {
		return nil, ""
	}
	tests, err := self.checkoutCommand(ctx, "g grep -h -I -e '[\"'\"'\"']' "+c.original+harnessCheckoutTests+" || test $? = 1")
	if err != nil {
		return nil, ""
	}
	values := map[string]bool{}
	for _, match := range harnessTestValue().FindAllStringSubmatch(tests, -1) {
		values[match[1]+match[2]] = true
	}
	excluded := strings.ReplaceAll(harnessCheckoutTests, "':(glob,icase)", "':(exclude,glob,icase)")
	change, err = self.checkoutCommand(ctx, "g diff --no-ext-diff --no-textconv --no-renames --no-color --src-prefix=a/ --dst-prefix=b/ -U0 "+c.original+" "+c.verified+excluded)
	if err != nil {
		return nil, ""
	}
	name, line := "", 0
	for text := range strings.Lines(change) {
		text = strings.TrimSuffix(text, "\n")
		if place := harnessDiffPlace.FindStringSubmatch(text); place != nil {
			line, _ = strconv.Atoi(place[1])
			continue
		}
		if held, ok := strings.CutPrefix(text, "+++ b/"); ok {
			name = held
			continue
		}
		added, ok := strings.CutPrefix(text, "+")
		if !ok || name == "" {
			continue
		}
		if harnessCodeCondition().MatchString(added) {
			for _, match := range harnessTestValue().FindAllStringSubmatch(added, -1) {
				value := match[1] + match[2]
				finding := fmt.Sprintf("%s:%d decides on %q, a value from the tests", HarnessSanitizeLine(name), line, value)
				if values[value] && !slices.Contains(findings, finding) {
					findings = append(findings, finding)
				}
			}
		}
		line++
	}
	return findings, change
}
