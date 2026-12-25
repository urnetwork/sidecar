//go:build !ios_extension && !sidecar_http

// Helping work on idle cores (DESIGN-COMPUTE §35.18, D-DUE-19). While the first pass is open and a host has room no
// other work waits for, the harness runs the run's whole test on a copy of the files as they stand. Where the bench
// found that the model gains from attempts, it also starts competing attempts at a step whose call waits for a key.
//
// A helper never writes in the run's files. It works in a clone of its own, holds no key, takes only room that is free
// now, and gives it back to first-pass work that needs it. The turn alone reads what the helpers came to, at its next
// boundary: a failed test is evidence for the agent, a passed one replaces no check, and an attempt is kept only where
// it passed the whole test, never by a vote or a model's judgment.
package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// A clone of the run's files as they stood, with the names git gives them.
type harnessIdleCopy struct {
	directory string
	// The commit it stands on, which the run's repository has too. That one has neither the tree nor the commit below.
	base   string
	tree   string
	commit string
}

// The competing attempts at one step, which all started from the same files.
type harnessIdleAttempts struct {
	step   AgentWorkStep
	copied harnessIdleCopy
	items  []*harnessAttempt
}

// The helpers of one prompt's open first pass. The turn makes it, reads it at its boundaries and ends it. A call that
// waits, of the agent's or of one of its children's, only asks it to look for room.
type harnessIdleHelp struct {
	agent  *harnessAgent
	ctx    context.Context
	cancel context.CancelFunc
	active sync.WaitGroup
	// The files the prompt started with.
	original string
	base     string

	stateLock sync.Mutex
	ended     bool
	running   bool
	// What the helpers run and may spend, as the turn's last boundary found it.
	test         string
	launch       HarnessLaunchSpec
	attemptCount int
	intent       string
	// Whether the launch's share of the budget went to a step's attempts, which the next boundary shares out again, and
	// whether such a set is being made now.
	shared   bool
	making   bool
	counts   harnessIdleCounts
	failures []string
	attempts []*harnessIdleAttempts
}

// What the helpers did for one first pass. A run that waits for a child or a job ends its turns and its helpers, and is
// woken with the same first pass open, so the prompt's delivery holds these between its turns.
type harnessIdleCounts struct {
	// The first pass's finished steps when the whole test last ran, and the files it ran on.
	testedSteps int
	testedTree  string
	testCount   int
	// The steps that had their attempts.
	attempted map[string]bool
}

// Copies the files with nothing written in their repository: the new objects and the index are the copy's. Files that
// still change while they are read are no state worth testing, so they are read twice.
const harnessIdleCopyCommand = `mkdir -m 700 -- %[1]s
trap 'rm -rf -- %[1]s' EXIT
g clone -q --no-hardlinks --no-checkout --no-recurse-submodules -- /workspace %[1]s
tree=$(set -e
export GIT_INDEX_FILE=%[1]s/.git/ur-index GIT_OBJECT_DIRECTORY=%[1]s/.git/objects GIT_ALTERNATE_OBJECT_DIRECTORIES=/workspace/.git/objects
g read-tree %[2]s
g add --all -- .
tree=$(g write-tree)
g add --all -- .
[[ "$(g write-tree)" = "$tree" ]]
printf '%%s' "$tree")
commit=$(g -C %[1]s commit-tree "$tree" -p %[2]s -m 'Files as they stood')
g -C %[1]s checkout -q --detach "$commit"
trap - EXIT
printf '%%s\n%%s\n' "$tree" "$commit"`

// Gives an attempt a clone of that copy.
const harnessIdleAttemptCommand = `mkdir -m 700 -- %[1]s
trap 'rm -rf -- %[1]s' EXIT
g clone -q --no-hardlinks --no-checkout --no-recurse-submodules -- %[2]s %[1]s
g -C %[1]s checkout -q --detach %[3]s
trap - EXIT`

// Names an attempt's files, and each it changed.
const harnessIdleChangeCommand = `tree=$(set -e
` + harnessCheckoutSnapshot + `)
printf '%%s\n' "$tree"
g diff --no-ext-diff --no-textconv --no-renames --name-status -z %[1]s "$tree" --`

// Takes an attempt's change into the run's files where they still are what the attempt started from. They are read as the
// copy was, from the commit both repositories have. The change is taken whole or not at all: one that git finds it can't
// apply writes nothing, and what one wrote before it failed is put back.
const harnessIdleApplyCommand = `change() { g -C %[3]s diff --no-ext-diff --no-textconv --no-renames "$@" %[2]s %[4]s --; }
patch() { change --binary --src-prefix=a/ --dst-prefix=b/ | g apply --binary --whitespace=nowarn "$@" -; }
files() { g --git-dir=%[3]s/.git --work-tree=/workspace "$@"; }
now=$(set -e
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/objects"
export GIT_INDEX_FILE="$tmp/index" GIT_OBJECT_DIRECTORY="$tmp/objects" GIT_ALTERNATE_OBJECT_DIRECTORIES="$PWD/.git/objects"
g read-tree %[1]s
g add --all -- .
g write-tree)
if [[ "$now" != %[2]s ]]; then
    echo changed
elif ! patch --check; then
    echo failed
elif patch; then
    echo applied
else
    change --name-only --diff-filter=A -z | xargs -0 rm -f --
    export GIT_INDEX_FILE=%[3]s/.git/ur-index
    files read-tree %[2]s
    change --name-only --diff-filter=a -z | files checkout-index -f -z --stdin
    echo failed
fi`

// What a competing attempt is told before its step.
const harnessIdleAttemptIntro = "Work only in the current folder, a copy of the run's repository that no other agent writes. Do not publish or commit. " +
	"The harness runs the run's whole test there once you finish, and your change counts only if it passes.\nDo this step of the plan: "

// The run's whole test: the configured one, or the repository's own.
func (self *harnessAgent) wholeTest() string {
	if self.spec.Test != "" {
		return self.spec.Test
	}
	return self.repositoryTest
}

// Whether helpers have anything to do for the run now: its agreed first pass is open and on time, over a repository the
// run pinned, with a test to decide by and hosts whose capacity is known. A helper's commands mark the run as one that
// used the container, which closes private reads to it (§7.8), so there is none before the agent used it.
func (self *harnessAgent) wantsIdleHelp() bool {
	c := self.delivery.checkout
	if self.parent != nil || self.harness.hostPool() == nil || c == nil || c.parent == "" || c.directory != "" ||
		self.planning.required || self.spec.continuousProgram || self.wholeTest() == "" ||
		!slices.Contains(self.run.TaintReasons(), harnessContainerTaint) {
		return false
	}
	reading := self.deadlineSnapshot(self.harness.clock.Now())
	return reading.Revision != 0 && reading.FirstReady.IsZero() && reading.Phase == "first pass" && len(self.remainingPass().Steps) != 0
}

// The turn's boundary: takes in what the helpers came to, and has the whole test run beside the next model call once
// another first-pass step is done. The first pass's own check is the gate's, so nothing runs for the last step.
func (self *harnessAgent) helpWhileIdle(ctx context.Context, messages *[]*HarnessPiMessage) error {
	if !self.wantsIdleHelp() {
		self.endIdleHelp(ctx)
		return nil
	}
	help := self.idleHelp.Load()
	if help == nil {
		help = &harnessIdleHelp{agent: self, original: self.delivery.checkout.original, base: self.delivery.checkout.parent, counts: self.delivery.idle}
		if help.counts.attempted == nil {
			help.counts.attempted = map[string]bool{}
		}
		help.ctx, help.cancel = context.WithCancel(ctx)
		self.idleHelp.Store(help)
	}
	if err := self.joinIdleHelp(ctx, help, messages); err != nil {
		return err
	}
	launch := HarnessLaunchSpec{Model: self.currentModel(), Tools: []string{harnessToolBash}, attemptTest: self.wholeTest(), helps: true}
	if self.needsFirstPlan() {
		launch.Tools = append(launch.Tools, AgentToolWorkPlan)
	}
	count, intent := 0, ""
	if self.refinement == nil {
		// a refined run has none, as at its start
		if count, launch.Budget = self.attemptBudget(ctx); count > 0 {
			intent = self.intentSections()
		}
	}
	plan, _ := self.run.work.deadlinePlan()
	done := 0
	for _, step := range plan.Steps {
		if step.Pass != AgentWorkLater && step.State == AgentWorkDone {
			done++
		}
	}
	if help.offer(launch, count, intent, done) {
		help.start(func() {
			if help.look(nil) {
				help.stateLock.Lock()
				defer help.stateLock.Unlock()
				help.counts.testedSteps = done
			}
		})
	}
	return nil
}

// Sets what the helpers may run and spend until the next boundary, and answers whether the whole test is due, done being
// the first pass's finished steps.
func (self *harnessIdleHelp) offer(launch HarnessLaunchSpec, count int, intent string, done int) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// the agent's own work on a step is the first of the attempts the bench set
	self.test, self.launch, self.attemptCount, self.intent = launch.attemptTest, launch, max(0, count-1), intent
	if launch.Budget != nil && (self.making || len(self.attempts) != 0) {
		// the room this share came from still holds what the attempts under way may spend
		self.attemptCount = 0
	}
	self.shared = false
	return self.counts.testedSteps < done
}

// Ends every helper and forgets what it came to: the first pass is delivered or out of time, or the turns are over.
func (self *harnessAgent) endIdleHelp(ctx context.Context) {
	help := self.idleHelp.Swap(nil)
	if help == nil {
		return
	}
	help.close()
	self.delivery.idle = help.counts
	for _, attempts := range help.attempts {
		self.closeIdleAttempts(ctx, attempts)
	}
}

// Stops the helper under way and joins it, so nothing of it starts after this.
func (self *harnessIdleHelp) close() {
	self.stateLock.Lock()
	self.ended = true
	self.stateLock.Unlock()
	self.cancel()
	self.active.Wait()
}

// Runs one helper at a time. It answers false where another is under way.
func (self *harnessIdleHelp) start(help func()) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ended || self.running {
		return false
	}
	self.running = true
	self.active.Go(func() {
		help()
		self.stateLock.Lock()
		self.running = false
		self.stateLock.Unlock()
		testHookBarrier("harness.idle.helped", self.agent.id.String())
	})
	return true
}

// Looks for idle cores while a first-pass call of this agent waits for a key, until the returned function ends it. A
// wait shorter than IdleWait starts nothing.
func (self *harnessAgent) helpWhileKeyWaits() func() {
	owner := self
	if self.parent != nil {
		owner = self.parent
	}
	help := owner.idleHelp.Load()
	if help == nil {
		return func() {}
	}
	patience := self.harness.settings.Deadline.IdleWait
	if patience <= 0 || self.laterWork(self.deadlineSnapshot(self.harness.clock.Now())) {
		return func() {}
	}
	waiting, stop := context.WithCancel(help.ctx)
	help.watch(waiting, self.waitingStep(owner), patience)
	return stop
}

// The first-pass step whose call waits: a child's own, or the one the agent has in hand.
func (self *harnessAgent) waitingStep(owner *harnessAgent) *AgentWorkStep {
	plan, _ := owner.run.work.deadlinePlan()
	if plan == nil {
		return nil
	}
	for _, step := range plan.Steps {
		if step.Pass == AgentWorkLater || step.State != AgentWorkDoing {
			continue
		}
		if self == owner && step.Agent == nil || self != owner && self.step != nil && self.step.Step == step.Id {
			return &step
		}
	}
	return nil
}

// Looks once the wait has lasted patience, and again after as long for as long as it finds no room.
func (self *harnessIdleHelp) watch(waiting context.Context, step *AgentWorkStep, patience time.Duration) {
	clock := self.agent.harness.clock
	stop := ClockAfterFuncAtAsync(clock, clock.Now().Add(patience), func() {
		if waiting.Err() != nil {
			return
		}
		started := self.start(func() {
			if !self.look(step) && waiting.Err() == nil {
				self.watch(waiting, step, patience)
			}
		})
		if !started {
			self.watch(waiting, step, patience)
		}
	})
	context.AfterFunc(waiting, func() { stop() })
}

// Helps with the files as they stand now: attempts at the step that waits, and the whole test. It answers false where
// no host had room, or where first-pass work took the room back before the test ended.
func (self *harnessIdleHelp) look(step *AgentWorkStep) bool {
	self.stateLock.Lock()
	test := self.test
	tests := self.counts.testCount < self.agent.harness.settings.Deadline.IdleTestCount
	competes := step != nil && self.competesWithLock(step.Id)
	self.stateLock.Unlock()
	args, err := json.Marshal(map[string]string{"command": test})
	if err != nil || !tests && !competes {
		return true
	}
	lease, err := self.agent.localLease(self.ctx, harnessHostWork{kind: harnessCommandKind(args), rank: harnessHostWider, shell: true, threads: 1,
		optional: true, restartable: true})
	if err != nil || lease == nil {
		return self.ctx.Err() != nil
	}
	defer lease.completed(false)
	// the one reservation covers all of its commands
	ctx := context.WithValue(lease.ctx, harnessCheckoutSaveKey{}, true)
	copied, err := self.agent.copyIdle(ctx, self.base)
	if err != nil {
		return false
	}
	defer self.agent.removeIdle(ctx, copied.directory)
	if competes {
		self.compete(ctx, *step, copied)
	}
	return self.testCopy(ctx, test, copied)
}

// Whether a step may have attempts now. Where the run's budget binds, every set takes its share of all the budget has
// left, so a second set waits until the first has ended and a boundary has shared out what it left.
func (self *harnessIdleHelp) competesWithLock(step string) bool {
	return self.attemptCount > 0 && !self.counts.attempted[step] && (self.launch.Budget == nil || !self.shared)
}

// Runs the whole test in a copy, once for each state of the files and at most IdleTestCount times in a first pass.
func (self *harnessIdleHelp) testCopy(ctx context.Context, test string, copied *harnessIdleCopy) bool {
	self.stateLock.Lock()
	due := copied.tree != self.original && copied.tree != self.counts.testedTree && self.counts.testCount < self.agent.harness.settings.Deadline.IdleTestCount
	self.stateLock.Unlock()
	if !due {
		return true
	}
	output, err := self.agent.enclaveCheckIn(ctx, copied.directory, test, true, self.agent.attemptAuthorized)
	if err != nil || ctx.Err() != nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.counts.testedTree = copied.tree
	self.counts.testCount++
	// a test that ran out of time, or whose program is not installed, says nothing of the files
	if outcome := harnessTestOutcome(test, output); !output.TimedOut && outcome.status == "failed" && outcome.missing == "" {
		self.failures = append(self.failures, outcome.detail)
	}
	return true
}

// Starts the attempts at a step that waits, once for each step. Each is a child in a clone of its own, within the run's
// budget, and gives way to the first pass as later work does.
func (self *harnessIdleHelp) compete(ctx context.Context, step AgentWorkStep, copied *harnessIdleCopy) {
	agent := self.agent
	self.stateLock.Lock()
	// a boundary may have passed since the look began
	if !self.competesWithLock(step.Id) {
		self.stateLock.Unlock()
		return
	}
	count, launch, intent := self.attemptCount, self.launch, self.intent
	self.making, self.shared = true, true
	self.stateLock.Unlock()
	attempts := &harnessIdleAttempts{step: step, copied: *copied}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.making = false
		if len(attempts.items) == 0 {
			self.shared = false
			return
		}
		self.counts.attempted[step.Id] = true
		self.attempts = append(self.attempts, attempts)
	}()
	task := step.Title
	if step.Note != "" {
		task += "\n" + step.Note
	}
	if step.Agent != nil {
		task += "\n" + step.Agent.Instructions
	}
	if len(step.Makes) != 0 {
		task += "\nIt makes: " + strings.Join(step.Makes, ", ")
	}
	origin := HarnessRunOrigin(agent.run.Id(), agent.id, agent.run.Tainted())
	for range count {
		id := NewId()
		suffix := hex.EncodeToString(id.Bytes())
		item := &harnessAttempt{dir: agent.harness.copies.add(harnessCopyAttempt, id), receipt: HarnessAttempt{Status: "unavailable"}}
		if _, err := agent.idleCommand(ctx, harnessAttemptSource, fmt.Sprintf(harnessIdleAttemptCommand, item.dir, copied.directory, copied.commit)); err != nil {
			agent.removeIdle(ctx, item.dir)
			return
		}
		attempts.items = append(attempts.items, item)
		spec := launch
		spec.Name, spec.attemptDir = "attempt-"+suffix, item.dir
		// the attempt goes on after this helper gives its room back
		child, err := agent.harness.launch(self.ctx, agent.id, &spec)
		if err != nil {
			return
		}
		item.agent, item.receipt.Run = child, child.run.Id()
		idle, err := child.promptWithIdle(self.ctx, origin, harnessIdleAttemptIntro+task+intent, nil)
		if err != nil {
			return
		}
		item.idle, item.receipt.Status = idle, "running"
	}
}

// Takes in what the helpers came to since the last boundary.
func (self *harnessAgent) joinIdleHelp(ctx context.Context, help *harnessIdleHelp, messages *[]*HarnessPiMessage) error {
	help.stateLock.Lock()
	failures, started := help.failures, help.attempts
	help.failures, help.attempts = nil, nil
	help.stateLock.Unlock()
	var notes []string
	if len(failures) != 0 {
		notes = append(notes, "While cores were idle, the harness ran the run's whole test on a copy of the files, without what git ignores. It failed there. "+
			"Steps that are still open may explain that.\n"+HarnessUntrustedText("test", harnessEvidence(self.harness.settings, failures[len(failures)-1])))
	}
	remaining := self.remainingPass()
	var open []*harnessIdleAttempts
	for _, attempts := range started {
		wanted := slices.ContainsFunc(remaining.Steps, func(step AgentWorkStep) bool {
			return step.Id == attempts.step.Id && step.Title == attempts.step.Title && !step.State.finished()
		})
		if wanted {
			if !attempts.settled() {
				open = append(open, attempts)
				continue
			}
			note, kept := self.keepIdleAttempt(ctx, attempts)
			if !kept {
				open = append(open, attempts)
				continue
			}
			if note != "" {
				notes = append(notes, note)
			}
		}
		self.closeIdleAttempts(ctx, attempts)
	}
	help.stateLock.Lock()
	help.attempts = append(open, help.attempts...)
	help.stateLock.Unlock()
	for _, note := range notes {
		if err := self.steerAmplifier(ctx, nil, note, messages); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Whether every attempt has ended.
func (self *harnessIdleAttempts) settled() bool {
	for _, item := range self.items {
		if item.receipt.Status != "running" {
			continue
		}
		select {
		case <-item.idle:
		default:
			return false
		}
	}
	return true
}

// Keeps the first attempt, in the order they were started, that passed the whole test. Its change goes into the run's
// files only where they are still what it started from. Otherwise the agent's own work stands, and it is shown the
// change that passed. It answers false while another call holds a key of the files.
func (self *harnessAgent) keepIdleAttempt(ctx context.Context, attempts *harnessIdleAttempts) (string, bool) {
	queue := &self.workspaceRef.keyQueue
	claim := queue.reserveCall(self.id, []HarnessToolKey{{Kind: string(harnessKeyEvery), Writes: true}}, "attempt at step "+attempts.step.Id)
	defer queue.release(claim)
	if len(claim.earlier) != 0 {
		return "", false
	}
	ctx = context.WithValue(ctx, harnessCheckoutSaveKey{}, true)
	var winner *harnessAttempt
	var change string
	for _, item := range attempts.items {
		item.sealed = item.close()
		if item.receipt.Status != "running" {
			continue
		}
		item.receipt.Status = "failed"
		if !item.sealed || !item.passed() {
			continue
		}
		tree, err := self.idleChange(ctx, attempts, item)
		if err != nil {
			continue
		}
		item.receipt.Status = "passed"
		if winner == nil {
			winner, change = item, tree
		}
	}
	if winner == nil || !self.attemptAuthorized(ctx) {
		return "", true
	}
	note := fmt.Sprintf("While step %q waited, an attempt at it in a copy of the files passed the run's whole test. ", attempts.step.Id)
	why := ""
	switch outcome, err := self.applyIdle(ctx, attempts, winner, change); {
	case err != nil:
		why = "The harness could not finish taking its change, so look at what the workspace holds of it. "
	case outcome == "applied":
		winner.receipt.Status = "selected"
		self.followFolder(self.workspace, harnessAttemptSource)
		return note + "Its change is in the workspace now. Verify the result before you report the step.", true
	case outcome == "changed":
		why = "The files have changed since it started, so its change is not in the workspace. "
	default:
		why = "Its change could not be applied, so it is not in the workspace. "
	}
	diff, err := self.enclaveCheckIn(ctx, winner.dir, harnessCheckoutStart+"g diff --no-ext-diff --no-textconv --no-renames "+attempts.copied.tree+" "+change+" --",
		false, self.attemptAuthorized)
	if err != nil || diff.TimedOut || diff.ExitCode == nil || *diff.ExitCode != 0 {
		return "", true
	}
	return note + why + "Take what helps the step.\n" +
		HarnessUntrustedText("attempt", harnessEvidence(self.harness.settings, diff.Stdout)), true
}

// Takes the change of an attempt that passed into the run's files, and says whether they took it. A person who stops the
// run doesn't cut the command half way, and its own timeout bounds it.
func (self *harnessAgent) applyIdle(ctx context.Context, attempts *harnessIdleAttempts, winner *harnessAttempt, change string) (string, error) {
	output, err := self.idleCommand(context.WithoutCancel(ctx), harnessAttemptSource,
		fmt.Sprintf(harnessIdleApplyCommand, attempts.copied.base, attempts.copied.tree, winner.dir, change))
	return strings.TrimSpace(output), err
}

// Why an attempt that passed isn't kept.
var errHarnessIdleChange = fmt.Errorf("%w: the attempt changed the tests it is decided by, or nothing", errHarnessCheckout)

// The tree of an attempt's files. An attempt that changed or removed a test, or a file that tells the tests how to run,
// was not decided by the run's checks, nor was one that added a file which runs before the tests and can answer for them.
func (self *harnessAgent) idleChange(ctx context.Context, attempts *harnessIdleAttempts, item *harnessAttempt) (string, error) {
	output, err := self.idleCommand(ctx, item.dir, fmt.Sprintf(harnessIdleChangeCommand, attempts.copied.tree))
	if err != nil {
		return "", err
	}
	line, changed, _ := strings.Cut(output, "\n")
	tree, err := harnessCheckoutOid(line)
	if err != nil {
		return "", err
	}
	fields := strings.Split(strings.TrimSuffix(changed, "\x00"), "\x00")
	if len(fields)%2 != 0 {
		return "", errHarnessIdleChange
	}
	for pair := range slices.Chunk(fields, 2) {
		if pair[0] != "A" && harnessProtectedTest(pair[1]) || harnessRunnerFile().MatchString(pair[1]) {
			return "", errHarnessIdleChange
		}
	}
	steered, err := self.idleCommand(ctx, item.dir, fmt.Sprintf(harnessAddedSteer, attempts.copied.tree, tree))
	if err != nil {
		return "", err
	}
	if steered != "0\n" {
		return "", errHarnessIdleChange
	}
	return tree, nil
}

// Ends a step's attempts, records what each cost and removes their clones.
func (self *harnessAgent) closeIdleAttempts(ctx context.Context, attempts *harnessIdleAttempts) {
	for _, item := range attempts.items {
		item.close()
		if item.receipt.Status == "running" {
			item.receipt.Status = "unused"
		}
		item.receipt.Index = len(self.amplifier.parallel) + 1
		self.amplifier.parallel = append(self.amplifier.parallel, item.receipt)
		self.removeIdle(ctx, item.dir)
	}
}

// Copies the run's files as they stand, on top of the commit the prompt started with.
func (self *harnessAgent) copyIdle(ctx context.Context, base string) (*harnessIdleCopy, error) {
	copied := &harnessIdleCopy{directory: self.harness.copies.add(harnessCopyIdle, NewId()), base: base}
	output, err := self.idleCommand(ctx, harnessAttemptSource, fmt.Sprintf(harnessIdleCopyCommand, copied.directory, base))
	if err == nil {
		tree, commit, _ := strings.Cut(output, "\n")
		if copied.tree, err = harnessCheckoutOid(tree); err == nil {
			copied.commit, err = harnessCheckoutOid(commit)
		}
	}
	if err != nil {
		// a command stopped for first-pass work leaves what it had made
		self.removeIdle(ctx, copied.directory)
		return nil, err
	}
	return copied, nil
}

// Runs the harness's own git commands in the run's folder or in a helper's clone. Neither depends on where the agent's
// next command runs, which only the turn may change.
func (self *harnessAgent) idleCommand(ctx context.Context, directory, command string) (string, error) {
	return harnessCheckoutOutput(self.enclaveCheckIn(ctx, directory, harnessCheckoutStart+"[[ $PWD = "+directory+" ]]\n"+command, false, self.attemptAuthorized))
}

// Removes a helper's own clone, however the helper ended.
func (self *harnessAgent) removeIdle(ctx context.Context, directory string) {
	if !self.lease.live() {
		return
	}
	ctx = context.WithValue(context.WithoutCancel(ctx), harnessCheckoutSaveKey{}, true)
	if _, err := harnessCheckoutOutput(self.enclaveCheckIn(ctx, harnessAttemptSource, "rm -rf -- "+directory, false, nil)); err != nil {
		self.harness.log.Warningf("[harness]could not remove a helper's copy")
	}
}
