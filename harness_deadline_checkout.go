//go:build !ios_extension && !sidecar_http

// The repository gate pins a tree before the first write. Every command
// uses the current enclave tool with its private-data exclusion, write-ahead
// taint, cancellation and output limits. No host process participates.
package sidecar

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Owned only by the prompt loop. A failed slice never moves the last
// checked parent. The model chooses neither the object ids nor the clone.
type harnessDeadlineCheckout struct {
	original string
	// The first pass's own commit, which later checkpoints move the parent past.
	first     string
	parent    string
	verified  string
	candidate string
	directory string
}

// Marks the few git commands that save a state or remove its copy. The run's limit does not end them and they never queue
// for the host, since the deadline is when the open item is put aside (§35.9). A command's own timeout bounds each.
type harnessCheckoutSaveKey struct{}

var harnessCheckoutTemporary = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^/tmp/ur-later-[0-9a-f]{32}$`)
})

var errHarnessCheckout = errors.New("the enclave checkout could not be verified")

// Keep operations local, suppress hooks and preserve the current index,
// configured git identity, branch, working files and remote settings.
const harnessCheckoutStart = `set -euo pipefail
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ALLOW_PROTOCOL=file GIT_NO_REPLACE_OBJECTS=1
export GIT_TERMINAL_PROMPT=0
g() { git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c commit.gpgsign=false -c user.name=Harness -c user.email=harness@localhost "$@"; }
[[ -d .git && ! -L .git && "$(pwd -P)" = "$PWD" ]]
`

// Snapshot untracked additions beside tracked edits. A test command that
// rewrites a checked input invalidates this check.
const harnessCheckoutSnapshot = `tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export GIT_INDEX_FILE="$tmp/index"
g read-tree HEAD
g add --all -- .
g write-tree`

// The files a repository's tests live in, by the names their runners look for.
const harnessCheckoutTests = ` -- ':(glob,icase)**/*_test.go' ':(glob,icase)**/test_*' ':(glob,icase)**/*.test.*' ':(glob,icase)**/*.spec.*' ':(glob,icase)**/tests/**' ':(glob,icase)**/conftest.py'`

// Files that tell a test runner what to run and how, and jest's stand-ins for the packages the tests import. An added one
// can leave the original tests out, or change what they test.
var harnessRunnerFile = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)(?:^|/)(?:\.?pytest\.(?:ini|toml)|tox\.ini|setup\.cfg|pyproject\.toml|go\.(?:mod|work)|(?:gnu)?makefile|\.cargo/config(?:\.toml)?|\.mocharc\..+|(?:ava|cypress|jest|karma|playwright|vitest)\.config\..+|__mocks__/.+)$`)
})

// Those of them the original tests run with as they stood: what the repository's test command does, and what a runner
// reads to choose its tests. go.mod and go.work are left as the run made them, since the code's own imports need them.
const harnessCheckoutRunner = ` ':(glob)package.json' ':(glob,icase)**/makefile' ':(glob,icase)**/gnumakefile' ':(glob,icase)**/pytest.ini' ':(glob,icase)**/.pytest.ini' ':(glob,icase)**/pytest.toml' ':(glob,icase)**/.pytest.toml' ':(glob,icase)**/tox.ini' ':(glob,icase)**/setup.cfg' ':(glob,icase)**/pyproject.toml' ':(glob,icase)**/.mocharc.*' ':(glob,icase)**/ava.config.*' ':(glob,icase)**/cypress.config.*' ':(glob,icase)**/jest.config.*' ':(glob,icase)**/karma.config.*' ':(glob,icase)**/playwright.config.*' ':(glob,icase)**/vitest.config.*' ':(glob,icase)**/__mocks__/**'`

// Accept one complete object identifier, never a revision expression.
func harnessCheckoutOid(raw string) (string, error) {
	oid := strings.TrimSuffix(raw, "\n")
	if len(oid) != 40 && len(oid) != 64 || strings.Trim(oid, "0123456789abcdef") != "" || strings.Trim(oid, "0") == "" {
		return "", errHarnessCheckout
	}
	return oid, nil
}

// Only the registered inventory directory and an owned clone are eligible.
func (self *harnessAgent) checkoutCommand(ctx context.Context, command string) (string, error) {
	if self.profile != HarnessProfileEnclave || self.delivery.checkout == nil {
		return "", errHarnessCheckout
	}
	expected := self.delivery.checkout.directory
	if expected == "" {
		expected = harnessAttemptSource
	} else if !harnessCheckoutTemporary().MatchString(expected) {
		return "", errHarnessCheckout
	}
	self.stateLock.Lock()
	directory := self.enclaveDir
	self.stateLock.Unlock()
	if directory != expected {
		return "", errHarnessCheckout
	}
	return harnessCheckoutOutput(self.enclaveCheck(ctx, harnessCheckoutStart+"[[ $PWD = "+expected+" ]]\n"+command, false))
}

// The whole output of one of the harness's own commands, which ended well or failed.
func harnessCheckoutOutput(out *harnessBashResult, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if out.TimedOut || out.StdoutTruncated || out.StderrTruncated || out.ExitCode == nil || *out.ExitCode != 0 {
		return "", errHarnessCheckout
	}
	return out.Stdout, nil
}

// Freeze the original test tree before any agent command. Its commit is a
// parent of every candidate so a clone can verify even uncommitted tests.
func (self *harnessAgent) freezeCheckout(ctx context.Context) error {
	if self.profile != HarnessProfileEnclave || self.enclaveDir != harnessAttemptSource {
		return nil
	}
	if _, _, ok := self.toolSet.tool(AgentToolWorkPlan); !ok {
		return nil
	}
	c := &harnessDeadlineCheckout{}
	self.delivery.checkout = c
	raw, err := self.checkoutCommand(context.WithValue(ctx, harnessOpeningKey{}, true), harnessCheckoutSnapshot+`
g commit-tree "$(g write-tree)" -p HEAD -m 'Original checks'`)
	if errors.Is(err, errHarnessBashPrivate) {
		// an earlier prompt read something private, so this one runs no command of the Harness's own
		self.delivery.checkout = nil
		return nil
	}
	if err != nil {
		return err
	}
	tree, commit, ok := strings.Cut(raw, "\n")
	if !ok {
		return errHarnessCheckout
	}
	if c.parent, err = harnessCheckoutOid(commit); err != nil {
		return err
	}
	if c.original, err = harnessCheckoutOid(tree); err != nil {
		return err
	}
	self.removeLeftCopies(context.WithValue(ctx, harnessOpeningKey{}, true))
	return nil
}

// Name the checkout as it stands now, its untracked files among it.
func (self *harnessAgent) checkoutTree(ctx context.Context) (string, error) {
	raw, err := self.checkoutCommand(ctx, harnessCheckoutSnapshot)
	if err != nil {
		return "", err
	}
	return harnessCheckoutOid(raw)
}

// The prompt's own checks and claims, on the pinned tree.
func (self *harnessAgent) checkCheckout(ctx context.Context, report string) harnessOutcome {
	return self.checkPinned(ctx, func() harnessOutcome {
		checks := self.outcome(ctx, report)
		if self.spec.Test == "" && len(self.amplifier.commands) == 0 && len(self.amplifier.files) == 0 && !harnessTestClaim.MatchString(report) && checks.status != "failed" {
			checks = self.testOutcome(ctx, self.repositoryTest)
		}
		return checks
	})
}

// Pin the tree on both sides of the configured test. A commit references
// this immutable tree, not the contents of a mutable directory afterward.
func (self *harnessAgent) checkPinned(ctx context.Context, check func() harnessOutcome) harnessOutcome {
	c := self.delivery.checkout
	c.verified = ""
	failed := harnessOutcome{status: "failed", detail: "The checked files changed while the checks ran. Run them again before delivery."}
	before, err := self.checkoutTree(ctx)
	if err != nil {
		return failed
	}
	if self.spec.Test == "" && self.repositoryTest == "" {
		return harnessOutcome{status: "none", detail: "No configured repository test."}
	}
	if self.worksForGuest() {
		return harnessOutcome{status: "none", detail: harnessGuestUntested}
	}
	checks := check()
	if checks.status != "passed" {
		return checks
	}
	original := self.originalOutcome(ctx, before)
	if original.status == "failed" {
		return original
	}
	if original.status == "passed" {
		checks.detail += ", " + original.detail
	}
	after, err := self.checkoutTree(ctx)
	if err != nil || before != after {
		return failed
	}
	c.verified = after
	return checks
}

// Each candidate starts at the exact last verified commit. Discarding it
// cannot move its predecessor's branch.
func (self *harnessAgent) openCheckout(ctx context.Context) error {
	c := self.delivery.checkout
	if c.parent == "" || c.directory != "" {
		return errHarnessCheckout
	}
	dir, err := self.cloneCheckout(ctx, c.parent)
	if err != nil {
		return err
	}
	c.directory = dir
	c.verified, c.candidate = "", ""
	if err := self.enterCopy(dir); err != nil {
		self.closeCheckout(ctx)
		return err
	}
	return nil
}

// Whether a later item has its copy of the repository open. Its files are that
// item's to change, and none of them is the first pass's.
func (self *harnessAgent) laterCheckout() bool {
	c := self.delivery.checkout
	return c != nil && c.directory != ""
}

// Run the agent's commands in this folder of the container, and start its file
// tools' paths there too. One path then names one file in a command, an edit, a
// plan's outputs and git.
func (self *harnessAgent) enterFolder(folder string) {
	self.runCommandsIn(folder)
	self.followFolder(self.workspace, folder)
}

// The folder the agent's next commands run in.
func (self *harnessAgent) runCommandsIn(folder string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.enclaveDir = folder
}

// Start files at folder, where there are any.
func (self *harnessAgent) followFolder(files *harnessWorkspace, folder string) {
	if files == nil {
		return
	}
	if err := files.followFolder(folder); err != nil {
		self.harness.log.Warningf("[harness]could not list the files of the agent's folder")
	}
}

// Run the agent's commands in a later item's copy and give its file tools files
// of their own there (checkingWorkspace), so that an edit lands in the copy its
// checks read, never in the person's own checkout. The workspace itself stays at
// the delivery. A child that shares it, whose unfinished work is undone there,
// and the person's editor go on in it meanwhile.
func (self *harnessAgent) enterCopy(directory string) error {
	self.runCommandsIn(directory)
	if self.workspace == nil {
		return nil
	}
	files, err := self.workspace.again()
	if err != nil {
		return err
	}
	self.followFolder(files, directory)
	self.deadline.lock.Lock()
	defer self.deadline.lock.Unlock()
	self.deadline.slice = files
	return nil
}

// Only the generated candidate is removed. The command contains no input
// from files in the checkout.
func (self *harnessAgent) closeCheckout(ctx context.Context) {
	c := self.delivery.checkout
	if c == nil || c.directory == "" {
		return
	}
	dir := c.directory
	if !harnessCheckoutTemporary().MatchString(dir) {
		return
	}
	self.runCommandsIn(harnessAttemptSource)
	self.closeSlice()
	c.directory = ""
	ctx = context.WithValue(context.WithoutCancel(ctx), harnessCheckoutSaveKey{}, true)
	if _, err := self.checkoutCommand(ctx, "rm -rf -- "+dir); err != nil {
		self.harness.log.Warningf("[harness]could not remove later checkout")
	}
}

// A new ordinary file in the agreed slice qualifies automatically. A
// replacement needs evidence that the checks run every line it touches
// (harness_deadline_covered.go). Without it the change stays a separate offer.
func (self *harnessAgent) checkoutSlice(ctx context.Context) bool {
	c := self.delivery.checkout
	if c.verified == "" || c.directory == "" {
		return false
	}
	output, err := self.checkoutCommand(ctx, "g diff --no-ext-diff --no-textconv --no-renames --name-status -z "+c.parent+" "+c.verified+" --")
	if err != nil {
		return false
	}
	parts := strings.Split(output, "\x00")
	if len(parts) != 3 || parts[0] != "A" {
		return self.checkoutCovered(ctx)
	}
	if parts[2] != "" || !slices.Contains(self.delivery.laterStep.Makes, parts[1]) {
		return false
	}
	name, err := harnessWorkspacePath(parts[1])
	if err != nil || name != parts[1] {
		return false
	}
	// a test the item adds counts beside the originals, so one that could answer for them is offered instead
	if harnessRunnerFile().MatchString(name) {
		return false
	}
	if harnessProtectedTest(name) {
		if !harnessCheckoutPath.MatchString(name) {
			return false
		}
		if steered, err := self.addedTestsSteer(ctx, c.parent, c.verified); err != nil || steered {
			return false
		}
	}
	output, err = self.checkoutCommand(ctx, "g diff --no-ext-diff --no-renames --raw "+c.parent+" "+c.verified+" --")
	return err == nil && strings.HasPrefix(output, ":000000 100644 ")
}

// Whether the checked candidate changes a file the first pass changed, before the parent moves to it. The answer only
// asks for a review, so where git can't say, it is yes.
func (self *harnessAgent) checkoutReplaces(ctx context.Context) bool {
	c := self.delivery.checkout
	const names = "g diff --name-only --no-ext-diff --no-renames "
	shared, err := self.checkoutCommand(ctx, `tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
`+names+c.original+" "+c.first+` > "$tmp/first"
`+names+c.parent+" "+c.verified+` > "$tmp/item"
grep -Fxc -f "$tmp/first" "$tmp/item" || test $? = 1`)
	return err != nil || strings.TrimSpace(shared) != "0"
}

// Only a generated run branch receives an object, by compare-and-create.
var harnessCheckoutBranch = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^ur/[a-zA-Z0-9_-]+/(first(-[1-9][0-9]*)?|(later|tried)/[1-9][0-9]*)$`)
})

// A failed attempt may have a tree but never becomes the verified parent.
// Transfer objects only from this same container's owned candidate.
func (self *harnessAgent) commitCheckout(ctx context.Context, branch string) (string, error) {
	c := self.delivery.checkout
	if !harnessCheckoutBranch().MatchString(branch) || c.parent == "" {
		return "", errHarnessCheckout
	}
	ctx = context.WithValue(ctx, harnessCheckoutSaveKey{}, true)
	tree := c.verified
	if tree == "" {
		if !strings.Contains(branch, "/tried/") {
			return "", errHarnessCheckout
		}
		var err error
		tree, err = self.checkoutTree(ctx)
		if err != nil {
			return "", err
		}
	}
	command := "commit=$(g commit-tree " + tree + " -p " + c.parent + " -m 'Run checkpoint')\n"
	if c.directory != "" {
		command += "g -C /workspace fetch -q --no-tags --no-write-fetch-head --no-recurse-submodules -- " + c.directory + " \"$commit\"\n"
	}
	command += "g -C /workspace update-ref refs/heads/" + branch + " \"$commit\" ''\n"
	command += "test \"$(g -C /workspace rev-parse --verify refs/heads/" + branch + "^{tree})\" = " + tree + "\n"
	command += `printf '%s\n' "$commit"`
	raw, err := self.checkoutCommand(ctx, command)
	if err != nil {
		return "", err
	}
	commit, err := harnessCheckoutOid(raw)
	if err != nil {
		return "", err
	}
	c.candidate = commit
	return commit, nil
}

// File claims can name only a bounded literal repository path. Even a
// recognized path must differ from the original and be a regular blob.
var harnessCheckoutPath = &lazyRegexp{expression: `^[A-Za-z0-9_][A-Za-z0-9_./-]*$`}

// Check the report against materialized bytes in the current checkout.
// Report text can never become a command, revision, option or pathspec.
func (self *harnessAgent) checkoutClaim(ctx context.Context, name, wantSize string) bool {
	held, err := harnessWorkspacePath(name)
	if err != nil || held != name || !harnessCheckoutPath.MatchString(name) || len(self.amplifier.commands) == 0 {
		return false
	}
	tree, err := self.checkoutTree(ctx)
	if err != nil {
		return false
	}
	original := self.delivery.checkout.original
	command := "test \"$(g ls-tree " + tree + " -- '" + name + "' | cut -c1-6)\" = 100644\n"
	command += "test -n \"$(g diff --no-ext-diff --no-textconv --name-only " + original + " " + tree + " -- '" + name + "')\"\n"
	command += "g cat-file -s '" + tree + ":" + name + "'"
	size, err := self.checkoutCommand(ctx, command)
	if err != nil {
		return false
	}
	size = strings.TrimSuffix(size, "\n")
	return size != "" && strings.Trim(size, "0123456789") == "" && (wantSize == "" || size == wantSize)
}
