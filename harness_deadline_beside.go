//go:build !ios_extension && !sidecar_http

// Later items at once (DESIGN-COMPUTE §35.7, D-DUE-4). A later step that names an agent runs beside the agent's own
// item, in a copy of the last checkpoint that nobody else writes: a clone in an agents' enclave, a copy of the files on
// a device. Its work is kept as every later item's is: one at a time in the order the items ended, merged onto the
// checkpoint as it is then, and only where the checks pass there. So two items that each pass alone can't break the
// delivery together, and neither writes in the other's files.
//
// The turn owns every item. A child only reports to it, through the receipt its answer carries.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"maps"
	"slices"
	"strings"
)

// The files of one later item: its clone and the commit that started at, or a copy of a device's files and their
// digests as it was made. What the item changed is read against where it started.
type harnessLaterCopy struct {
	directory   string
	commit      string
	files       *harnessWorkspaceRef
	nameDigests map[string][sha256.Size]byte
}

// A later item a child works on beside the agent.
type harnessLaterItem struct {
	// As the agreed list held it when its child started.
	item   agentWorkLaterItem
	step   AgentWorkStep
	launch string
	copied harnessLaterCopy
	child  *harnessAgent
	// Whether its child finished its work, rather than failing or being stopped.
	done bool
}

// What a child that has a copy of its own is told before its task.
const harnessLaterItemIntro = "Work only in the current folder, a copy of the run's last checkpoint that no other agent writes. " +
	"Do not publish or commit. The harness merges your change onto the current checkpoint, runs the checks there and keeps it only if they pass.\n"

// Why an item that may pass alone isn't kept.
const harnessLaterConflict = "It conflicts with a later item that was kept since it started."

// Why nothing of an item's files is kept, not even aside.
const harnessLaterPrivate = "Its agent read something private that this run may not take, so none of its files were read."

// Whether a step is the agreed item, by its title or its id.
func (self agentWorkLaterItem) isStep(step AgentWorkStep) bool {
	return strings.EqualFold(step.Title, self.Text) || step.Id == self.Text
}

// Whether the step's child gets a copy of its own: it changes files, and the run has a checkpoint to copy, or the
// repository the run pinned. A child that only reads shares its parent's files as any child does, and on a device a
// child of an agent with a clone has a branch of its own already (§34.7).
func (self *harnessAgent) separatesStep(step AgentWorkStep) bool {
	d := &self.delivery
	if step.Pass != AgentWorkLater || step.Agent == nil || d.checkout == nil && d.checkpoint == "" || d.checkout != nil && d.checkout.parent == "" {
		return false
	}
	state := &self.deadline
	state.lock.Lock()
	agreed := state.scope != nil
	state.lock.Unlock()
	if !agreed {
		return false
	}
	writes := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return len(step.Agent.Tools) == 0 || slices.ContainsFunc(step.Agent.Tools, func(name string) bool {
			tool, _, held := self.toolSet.tool(name)
			return !held || tool.Tier() != HarnessToolTierRead
		})
	}()
	if !writes || d.checkout != nil {
		return writes
	}
	cloned, err := self.workspace.holdsClone()
	return err == nil && !cloned
}

// Whether the agreed list only offers the step's item. An offer is the person's to take, so no child starts on it.
func (self *harnessAgent) offersLaterStep(step AgentWorkStep) bool {
	if step.Pass != AgentWorkLater {
		return false
	}
	state := &self.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	return state.scope != nil && slices.ContainsFunc(state.scope.Later, func(item agentWorkLaterItem) bool {
		return item.Kind == agentWorkIntentOffer && item.isStep(step)
	})
}

// Whether a step builds on an item that was only tried, and so is in no checkpoint at all.
func (self *harnessDelivery) needsDropped(step AgentWorkStep) bool {
	return slices.ContainsFunc(step.After, func(id string) bool { return self.dropped[id] })
}

// Whether an unfinished step builds on an item that is still open or waits to be kept, and so is in no checkpoint yet.
func (self *harnessDelivery) awaitsLater(step AgentWorkStep) bool {
	needed := func(item *harnessLaterItem) bool { return slices.Contains(step.After, item.step.Id) }
	return slices.ContainsFunc(self.beside, needed) || slices.ContainsFunc(self.ended, needed) ||
		self.laterActive != 0 && slices.Contains(step.After, self.laterStep.Id)
}

// Whether a ready later step waits for the items under way: for a place among them, or for one it builds on. It stays
// ready, and is looked at again at the turn's next boundary.
func (self *harnessAgent) holdsLaterStep(step AgentWorkStep) bool {
	if !self.separatesStep(step) {
		return false
	}
	d := &self.delivery
	open := len(d.beside) + len(d.ended)
	if d.laterActive != 0 {
		open++
	}
	return d.awaitsLater(step) || max(1, self.deadlineSettings().LaterItemCount) <= open
}

// Starts a later step's child in a copy of its own. Its first command and its file tools already reach only that copy.
func (self *harnessAgent) launchLaterItem(ctx context.Context, receipt *harnessStepReceipt, step AgentWorkStep, spec *HarnessLaunchSpec) error {
	d := &self.delivery
	if d.needsDropped(step) {
		return errors.New("it builds on a later item that was not kept")
	}
	item := &harnessLaterItem{item: agentWorkLaterItem{Text: step.Title, Why: step.Note, Kind: agentWorkIntentDo}, step: step, launch: receipt.Launch}
	state := &self.deadline
	state.lock.Lock()
	if i := slices.IndexFunc(state.scope.Later, func(agreed agentWorkLaterItem) bool { return agreed.isStep(step) }); i >= 0 {
		item.item = state.scope.Later[i]
	}
	state.lock.Unlock()
	separate := *spec
	separate.Workspace = "branch"
	separate.Instructions = harnessLaterItemIntro + spec.Instructions
	self.stateLock.Lock()
	_, _, plans := self.toolSet.tool(AgentToolWorkPlan)
	self.stateLock.Unlock()
	if plans && len(spec.Tools) != 0 && !slices.Contains(spec.Tools, AgentToolWorkPlan) {
		// an item writes under the same rule as any run (QD-2024): one held to a plan before its first write needs the
		// tool that makes it
		separate.Tools = append(slices.Clone(spec.Tools), AgentToolWorkPlan)
	}
	var err error
	if d.checkout != nil {
		item.copied.directory, item.copied.commit, err = self.cloneLater(ctx)
		separate.itemDir = item.copied.directory
	} else {
		var files *harnessWorkspace
		if files, item.copied.nameDigests, err = self.copyWorkspace(ctx); err == nil {
			// held here too, since the child's own hold ends as it closes and its files are read after that
			item.copied.files = &harnessWorkspaceRef{workspace: files, owners: 1}
			separate.itemFiles = item.copied.files
		}
	}
	if err != nil {
		return err
	}
	item.child, err = self.harness.launchStep(ctx, self.id, &separate, receipt)
	if err != nil {
		self.removeLaterCopy(ctx, &item.copied)
		return err
	}
	d.beside = append(d.beside, item)
	return nil
}

// Takes a child's receipt. Its item waits to be kept from here on, behind the items that ended before it.
func (self *harnessDelivery) endLaterItem(receipt *harnessStepReceipt) {
	if !receipt.State.finished() {
		return
	}
	i := slices.IndexFunc(self.beside, func(item *harnessLaterItem) bool { return item.launch == receipt.Launch })
	if i < 0 {
		return
	}
	item := self.beside[i]
	item.done = receipt.State == AgentWorkDone
	self.beside = slices.Delete(self.beside, i, i+1)
	self.ended = append(self.ended, item)
}

// Keeps what the children's items came to, one at a time in the order they ended, each on the checkpoint the one before
// it left. Nothing is kept before the first pass is delivered, nor under an item the agent has in hand (settleAhead).
func (self *harnessAgent) settleLaterItems(ctx context.Context) error {
	d := &self.delivery
	for len(d.ended) > 0 && d.checkpoint != "" && d.laterActive == 0 {
		settled, err := self.settleLaterItem(ctx, d.ended[0])
		if settled {
			d.ended = d.ended[1:]
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Takes the marks and the taint of an item's child, before any of its files is read under this run's own. In an agents'
// enclave a child that never used the container has nothing in its copy.
func (self *harnessAgent) takeLaterMarks(ctx context.Context, item *harnessLaterItem) error {
	if self.delivery.checkout != nil && !slices.Contains(item.child.run.TaintReasons(), harnessContainerTaint) {
		return nil
	}
	return self.takeMarks(ctx, item.child)
}

// Merges one item onto the current checkpoint and checks it there. An item that stopped early or conflicts with one
// kept since it started is only tried, and its branch holds its files as its child left them. It answers whether the
// item is settled: an error before that leaves it where it was, for the end of the run to put aside.
func (self *harnessAgent) settleLaterItem(ctx context.Context, item *harnessLaterItem) (bool, error) {
	d, state := &self.delivery, &self.deadline
	// its copy is the turn's alone from here on
	item.child.closeAgent()
	item.child.waitWorkClosed()
	files := self.amplifier.files
	self.amplifier.files = maps.Clone(item.child.amplifier.files)
	defer func() {
		self.closeCheckout(ctx)
		if held := item.copied.files; held != nil {
			state.lock.Lock()
			if state.slice == held.workspace {
				// the item's own files go with the item
				state.slice, state.base = nil, nil
			}
			state.lock.Unlock()
		}
		self.closeSlice()
		self.amplifier.files, d.laterActive = files, 0
	}()
	d.checks, d.report, d.laterStep = self.amplifier.checks, "", item.step
	checks := harnessOutcome{status: "failed", detail: "The item stopped before the checks could finish."}
	private, merged := self.takeLaterMarks(ctx, item), false
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if private != nil && !errors.Is(private, ErrConnectionPrivateContainer) {
		return false, private
	}
	if private == nil && item.done && self.deadlineSnapshot(self.harness.clock.Now()).Phase != "stop" {
		var err error
		if merged, err = self.openMerged(ctx, &item.copied); err != nil {
			return false, err
		}
		if merged {
			checks = self.checkMerged(ctx)
		} else {
			checks.detail = harnessLaterConflict
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
	slice := merged && checks.status == "passed" && (d.checkout == nil || self.checkoutSlice(ctx))
	d.laterActive = self.placeLater(item.item)
	checkpoint := d.checkpoint
	var err error
	switch {
	case private != nil:
		err = self.recordLater(ctx, HarnessPassResult{At: self.harness.clock.Now(), Stage: "tried, not kept", Index: d.laterActive, Checks: "failed", Detail: harnessLaterPrivate})
	case merged:
		err = self.settleLater(ctx, checks, slice)
	default:
		err = self.settleTried(ctx, &item.copied, checks)
	}
	if err != nil && d.checkpoint == checkpoint {
		self.returnLater()
		return false, err
	}
	// what the delivery already holds is never tried again, whatever failed after it was kept
	self.removeLaterCopy(ctx, &item.copied)
	return true, err
}

// Keeps a copy aside as it stands, on a tried branch from where it started.
func (self *harnessAgent) settleTried(ctx context.Context, copied *harnessLaterCopy, checks harnessOutcome) error {
	if c := self.delivery.checkout; c != nil {
		parent := c.parent
		defer func() { c.parent = parent }()
		c.parent = copied.commit
		c.directory, c.verified, c.candidate = copied.directory, "", ""
		if err := self.enterCopy(copied.directory); err != nil {
			return err
		}
	} else {
		state := &self.deadline
		state.lock.Lock()
		state.slice, state.base = copied.files.workspace, copied.nameDigests
		state.lock.Unlock()
	}
	return self.settleLater(ctx, checks, false)
}

// Opens a copy of the current checkpoint with the change of an item merged in, or answers false where both change the
// same work. The item's files are those the agent's prompt in hand names.
func (self *harnessAgent) openMerged(ctx context.Context, copied *harnessLaterCopy) (bool, error) {
	if self.delivery.checkout == nil {
		return self.openMergedFiles(ctx, copied)
	}
	if !harnessCheckoutTemporary().MatchString(copied.directory) {
		return false, errHarnessCheckout
	}
	if err := self.openCheckout(ctx); err != nil {
		return false, err
	}
	output, err := self.checkoutCommand(ctx, `commit=$(set -e
cd `+copied.directory+`
[[ -d .git && ! -L .git ]]
tree=$(set -e
`+harnessCheckoutSnapshot+`)
g commit-tree "$tree" -p `+copied.commit+` -m 'Later item')
g fetch -q --no-tags --no-write-fetch-head --no-recurse-submodules -- `+copied.directory+` "$commit"
status=0
g cherry-pick --no-commit "$commit" > /dev/null 2>&1 || status=$?
[[ $status -le 1 ]]
printf '%s\n' "$status"`)
	if err != nil || strings.TrimSpace(output) != "0" {
		self.closeCheckout(ctx)
		return false, err
	}
	return true, nil
}

// openMerged on a device, file by file: a file that is no longer as the item found it is a conflict.
func (self *harnessAgent) openMergedFiles(ctx context.Context, copied *harnessLaterCopy) (bool, error) {
	files, digests, err := self.copyWorkspace(ctx)
	if err != nil {
		return false, err
	}
	changed := copied.files.workspace
	for _, name := range slices.Sorted(maps.Keys(self.amplifier.files)) {
		data, held, err := changed.ReadFile(name, changed.CapByteCount())
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		found, stood := copied.nameDigests[held]
		if err == nil && stood && found == sha256.Sum256(data) {
			continue
		}
		now, stands := digests[held]
		if err == nil && (stands != stood || now != found) {
			files.Remove()
			return false, nil
		}
		if err == nil {
			_, err = files.WriteFile(held, data)
		}
		if err != nil {
			files.Remove()
			return false, err
		}
	}
	state := &self.deadline
	state.lock.Lock()
	state.slice, state.base = files, digests
	state.lock.Unlock()
	return true, nil
}

// The merged state is checked by the run's own tests, run there now. What the child said of its work is no part of it.
func (self *harnessAgent) checkMerged(ctx context.Context) harnessOutcome {
	if self.delivery.checkout == nil {
		return self.deliveryChecks(ctx, "")
	}
	test := self.spec.Test
	if test == "" {
		test = self.repositoryTest
	}
	return self.checkPinned(ctx, func() harnessOutcome { return self.testOutcome(ctx, test) })
}

// The item the agent has in hand ends after the children's items that ended while it worked, so those are kept first.
// Its own change is then merged onto what they left. It answers false where that conflicts, with the item's own copy
// open again for its tried branch, and the commit that copy started at.
func (self *harnessAgent) settleAhead(ctx context.Context) (bool, string, error) {
	d, c, state := &self.delivery, self.delivery.checkout, &self.deadline
	if len(d.ended) == 0 {
		return true, "", nil
	}
	step, report, checks, files, checkpoint := d.laterStep, d.report, d.checks, self.amplifier.files, d.checkpoint
	item := self.returnLater()
	d.laterActive = 0
	copied := &harnessLaterCopy{}
	state.lock.Lock()
	copied.files, copied.nameDigests = &harnessWorkspaceRef{workspace: state.slice, owners: 1}, state.base
	state.slice, state.base = nil, nil
	state.lock.Unlock()
	if c != nil {
		copied.directory, copied.commit = c.directory, c.parent
		c.directory = ""
		self.runCommandsIn(harnessAttemptSource)
	}
	err := self.settleLaterItems(ctx)
	d.laterActive, d.laterStep, d.report, d.checks, self.amplifier.files = self.placeLater(item), step, report, checks, files
	unmoved, merged := d.checkpoint == checkpoint, false
	if err == nil && !unmoved {
		merged, err = self.openMerged(ctx, copied)
	}
	if merged {
		self.removeLaterCopy(ctx, copied)
		return true, "", nil
	}
	if c != nil {
		self.runCommandsIn(copied.directory)
		c.directory, c.verified, c.candidate = copied.directory, "", ""
	}
	state.lock.Lock()
	state.slice, state.base = copied.files.workspace, copied.nameDigests
	state.lock.Unlock()
	return unmoved, copied.commit, err
}

// Ends every item a child still has, once nothing more of it can be kept: the run is over, or the person asked for
// something else. Each is listed as tried, unless there is no delivery to list it beside. The step of one whose child
// still worked ends here too: what the child says of its end waits for a turn that this run no longer takes, and until
// then the card of an ended run would show the step at work.
func (self *harnessAgent) leaveLaterItems(ctx context.Context) error {
	d := &self.delivery
	if d.checkpoint == "" {
		self.dropLaterItems(ctx)
		return nil
	}
	items := append(slices.Clone(d.ended), d.beside...)
	d.ended, d.beside = nil, nil
	ctx = context.WithoutCancel(ctx)
	failures := []error{}
	for _, item := range items {
		item.done = false
		settled, err := self.settleLaterItem(ctx, item)
		if !settled {
			// no turn comes back to it
			self.removeLaterCopy(ctx, &item.copied)
		}
		failures = append(failures, err, self.recordStep(ctx, item.child.step.finish(AgentWorkFailed)))
	}
	return errors.Join(failures...)
}

// Ends every item a child still has and removes its copy, recording nothing.
func (self *harnessAgent) dropLaterItems(ctx context.Context) {
	d := &self.delivery
	for _, item := range append(slices.Clone(d.ended), d.beside...) {
		item.child.closeAgent()
		item.child.waitWorkClosed()
		self.removeLaterCopy(ctx, &item.copied)
	}
	d.ended, d.beside = nil, nil
}

// Takes an item's place in the agreed order as it is settled: the next one, so results stay in the order the items
// ended. An item the list lacks, from a step the plan gave a child, is added there.
func (self *harnessAgent) placeLater(item agentWorkLaterItem) int {
	work, state := &self.run.work, &self.deadline
	work.writeLock.Lock()
	defer work.writeLock.Unlock()
	state.lock.Lock()
	defer state.lock.Unlock()
	left := state.scope.Later[state.laterTaken:]
	return self.placeLaterWithLock(slices.IndexFunc(left, func(other agentWorkLaterItem) bool { return strings.EqualFold(other.Text, item.Text) }), item)
}

// Takes the item at position among those left as the next one, or adds item there where position is negative. A new
// order is recorded with the clock's next entry, so a reopened run reads each result beside its own item.
func (self *harnessAgent) placeLaterWithLock(position int, item agentWorkLaterItem) int {
	state := &self.deadline
	if position != 0 {
		scope := state.scope.clone()
		if position > 0 {
			position += state.laterTaken
			item = scope.Later[position]
			scope.Later = slices.Delete(scope.Later, position, position+1)
		}
		scope.Later = slices.Insert(scope.Later, state.laterTaken, item)
		state.scope = scope
		reading := state.current
		reading.LaterCount = len(scope.Later)
		self.setDeadlineWithLock(reading, self.harness.clock.Now())
	}
	state.laterTaken++
	return state.laterTaken
}

// Gives the place taken last back, for the items settled ahead of it.
func (self *harnessAgent) returnLater() agentWorkLaterItem {
	work, state := &self.run.work, &self.deadline
	work.writeLock.Lock()
	defer work.writeLock.Unlock()
	state.lock.Lock()
	defer state.lock.Unlock()
	state.laterTaken--
	return state.scope.Later[state.laterTaken]
}

// Clones the run's repository for an item, at the last checkpoint. Beside an open first pass there is none yet: the
// clone holds the files as they stand, and only what the child changes in them is merged later.
func (self *harnessAgent) cloneLater(ctx context.Context) (string, string, error) {
	commit := self.delivery.checkout.parent
	if self.delivery.checkpoint == "" {
		raw, err := self.checkoutCommand(ctx, harnessCheckoutSnapshot+`
g commit-tree "$(g write-tree)" -p `+commit+` -m 'Later item'`)
		if err != nil {
			return "", "", err
		}
		_, line, _ := strings.Cut(raw, "\n")
		if commit, err = harnessCheckoutOid(line); err != nil {
			return "", "", err
		}
	}
	directory, err := self.cloneCheckout(ctx, commit)
	return directory, commit, err
}

// Clones the run's repository at one of its commits into a folder of its own.
func (self *harnessAgent) cloneCheckout(ctx context.Context, commit string) (string, error) {
	directory := self.harness.copies.add(harnessCopyLater, NewId())
	_, err := self.checkoutCommand(ctx, `mkdir -m 700 -- `+directory+`
trap 'rm -rf -- `+directory+`' EXIT
g clone -q --no-hardlinks --no-checkout --no-recurse-submodules -- /workspace `+directory+`
g -C `+directory+` checkout -q --detach `+commit+`
trap - EXIT`)
	return directory, err
}

// Removes an item's copy, however its item ended.
func (self *harnessAgent) removeLaterCopy(ctx context.Context, copied *harnessLaterCopy) {
	if copied.directory != "" {
		self.removeCheckoutCopy(context.WithValue(ctx, harnessCheckoutSaveKey{}, true), copied.directory)
	}
	if copied.files != nil && copied.files.workspace != nil {
		if err := copied.files.release(); err != nil {
			self.harness.log.Warningf("[harness]a later item's files did not remove: %v", err)
		}
	}
}
