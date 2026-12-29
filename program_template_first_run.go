//go:build !ios_extension && !sidecar_http

// A template's first run, which its approval starts by itself (DESIGN-COMPUTE §41.7, §41.29). The approved enclave sees
// the new schedule entry, claims it once in the schedule's own signed history and does the install, with no model. Its
// end stands there as any other run's does, and is the install's receipt on every device of the member:
//
//	claim     one for each approved entry, its run id made from that entry, so a restart takes up its own
//	again     only while the repository, a tool or the container could not be reached, within the settings' tries
//	stopped   for any other reason, and never tried again under that approval: the person installs again
//
// A member's device starts nothing. It files the approved schedule, and then only waits for this record.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The enclave has not ended the install yet.
	errTemplateInstallRunning = errors.New("the first run is going on in the agents' enclave")
	// The enclave ended the install without its branch.
	ErrProgramTemplateInstallStopped = errors.New("the template's first run stopped before it finished; nothing was installed")
)

// The context's key for a claimed install, which only the scheduler sets.
type programTemplateInstallKey struct{}

// One install as its runner's scheduler claimed it.
type programTemplateInstallClaim struct {
	// The schedule entry, the approval it names, the program and the claim's own run.
	entry    Id
	approval Id
	program  Id
	run      Id
	// The claim's own time, its commit's on a git host: the same install made again after a restart is the same commit.
	due time.Time
	// How long the person has to answer for what the approval doesn't cover (K-86).
	pauseLimit time.Duration
	// Whether the claim still stands and its approval still asks for it.
	current func(ctx context.Context) error
	// What is left to do for a repository on a git host once the checkout is closed, nil for one on evs.
	delivered *programTemplateHostedInstall
}

// What one approved entry's install came to.
type programTemplateInstallEnd struct {
	entry   Id
	program Id
	// What the person chose, which no later change of the program's words or reviewer moves: the preview, and the ended
	// install this one comes after.
	preview string
	after   Id
	// The later approvals that only changed the installed program.
	changes []Id
	// The program's name, as its record's words begin.
	name       string
	schedule   Id
	repository string
	release    string
	branch     string
	// "" before the claim, else the schedule's own word for the run.
	outcome string
	// What the run says it came to, "" for nothing, and what it installed on a git host, nil for one on evs.
	words  string
	record *ProgramTemplateInstallRecord
}

// What the provider reads of the member's signed history.
type programTemplateInstalls interface {
	// The newest install of a release under a schedule that ended with its branch, nil for none.
	templateInstallEnd(ctx context.Context, program, schedule Id, release string) (*programTemplateInstallEnd, error)
	// How the install of one approved entry stands.
	templateInstallState(ctx context.Context, schedule, entry Id) (*programTemplateInstallEnd, error)
	// Hears each change of the member's schedules, made here or synced, until the answer is called.
	templateInstallChanges(changes chan struct{}) (func(), error)
}

// The one run id an approved entry's install has, on whatever device and after any restart.
func templateInstallRunId(entry Id) Id {
	digest := sha256.Sum256(append([]byte("ur template install\x00"), entry[:]...))
	return Id(digest[:len(Id{})])
}

// Reads the installs of one schedule, oldest first. Each is the runner's own signed claim and end under an approval
// whose program version is known. A record another writer made counts for nothing.
func (self *programScheduleHistory) templateInstalls(head *programScheduleVersion, versions map[Id]*ProgramVersion) []*programTemplateInstallEnd {
	chain := []*programScheduleVersion{}
	for v := head; v != nil && v.body != nil; v = self.entries[recordIdOf(v.body.GetReplaces())] {
		chain = append(chain, v)
	}
	installs := []*programTemplateInstallEnd{}
	var current *programTemplateInstallEnd
	var previous *protocol.ProgramScheduleBody
	for i := len(chain) - 1; i >= 0; i-- {
		v := chain[i]
		if previous == nil || !bytes.Equal(previous.GetApprovalId(), v.body.GetApprovalId()) {
			current = templateInstallOf(v, versions)
			if index := slices.IndexFunc(installs, func(installed *programTemplateInstallEnd) bool {
				return installed.delivered() && current.asks(installed)
			}); 0 <= index {
				installs[index].changes = append(installs[index].changes, v.entryId)
				current = nil
			}
			if current != nil {
				installs = append(installs, current)
			}
		}
		previous = v.body
		if current == nil || v.entryId == current.entry || v.writer != recordIdOf(v.body.GetRunnerSidecarId()) {
			continue
		}
		run := templateInstallRunId(current.entry)
		if !bytes.Equal(v.body.GetLastRunId(), run[:]) {
			continue
		}
		switch outcome := v.body.GetLastOutcome(); outcome {
		case ProgramScheduleRunning, ProgramScheduleCompleted, ProgramScheduleStopped, ProgramScheduleInterrupted, ProgramScheduleStoppedPlanLimit, ProgramScheduleStoppedPlanEnded, ProgramSchedulePausedTimeout:
			current.outcome = outcome
			if raw := v.body.GetLastResultJson(); len(raw) != 0 {
				if result := programTemplateRunResult(raw, nil); result != nil {
					current.words = result.Words
					if result.Install != nil && result.Install.Entry == current.entry && result.Install.Branch == current.branch {
						current.record = result.Install
					}
				}
			}
		}
	}
	return installs
}

// Whether both ask for the same install.
func (self *programTemplateInstallEnd) asks(other *programTemplateInstallEnd) bool {
	return self != nil && self.program == other.program && self.release == other.release && self.preview == other.preview && self.after == other.after
}

// Whether the install ended with its branch. One that the person didn't approve on a git host has none.
func (self *programTemplateInstallEnd) delivered() bool {
	return self.outcome == ProgramScheduleCompleted && (self.record == nil || self.record.Pull != "")
}

// The install an activation asks for, nil where it is no template's or only changes an installed one's drafts.
func templateInstallOf(activation *programScheduleVersion, versions map[Id]*ProgramVersion) *programTemplateInstallEnd {
	for _, version := range versions {
		program := version.Program
		if program == nil || program.Kind != ProgramKindTemplate || program.Template == nil || program.Template.Selection == nil ||
			!bytes.Equal(program.Id[:], activation.body.GetProgramId()) {
			continue
		}
		digest, err := ProgramManifestSha256(program)
		if err != nil || !bytes.Equal(digest[:], activation.body.GetManifestSha256()) {
			continue
		}
		selected := program.Template.Selection
		if selected.DraftChange || selected.ScheduleId != recordIdOf(activation.body.GetScheduleId()) {
			return nil
		}
		install := &programTemplateInstallEnd{entry: activation.entryId, program: program.Id, name: program.Name, schedule: selected.ScheduleId, repository: selected.Repository,
			release: program.Template.Sha256, branch: program.Template.Prefix + "install", preview: selected.PreviewSha256, after: selected.after()}
		if selected.Update {
			install.branch = program.Template.Prefix + "update"
		}
		return install
	}
	return nil
}

// The member's schedules as this device's verified view has them.
func (self *ProgramStanding) scheduleView(ctx context.Context) (*programScheduleView, error) {
	record, store, err := self.open()
	if err != nil {
		return nil, err
	}
	store.scheduleReader = record.writer.sidecarId
	return readProgramScheduleView(ctx, record, store)
}

// The installs of one schedule of the member's, from this device's verified view.
func (self *ProgramStanding) templateScheduleInstalls(ctx context.Context, schedule Id) ([]*programTemplateInstallEnd, error) {
	view, err := self.scheduleView(ctx)
	if err != nil {
		return nil, err
	}
	head := view.history.heads[schedule]
	if head == nil {
		return nil, nil
	}
	programs, err := view.store.standingView(ctx, recordIdOf(head.body.GetProgramId()))
	if err != nil {
		return nil, err
	}
	return view.history.templateInstalls(head, programs.versions), nil
}

// See programTemplateInstalls.
func (self *ProgramStanding) templateInstallEnd(ctx context.Context, program, schedule Id, release string) (*programTemplateInstallEnd, error) {
	installs, err := self.templateScheduleInstalls(ctx, schedule)
	if err != nil {
		return nil, err
	}
	for i := len(installs) - 1; i >= 0; i-- {
		if end := installs[i]; end.program == program && end.release == release && end.delivered() {
			return end, nil
		}
	}
	return nil, nil
}

// See programTemplateInstalls.
func (self *ProgramStanding) templateInstallState(ctx context.Context, schedule, entry Id) (*programTemplateInstallEnd, error) {
	installs, err := self.templateScheduleInstalls(ctx, schedule)
	if err != nil {
		return nil, err
	}
	for _, install := range installs {
		if install.entry == entry || slices.Contains(install.changes, entry) {
			return install, nil
		}
	}
	return nil, ErrProgramStandingNotCovered
}

// See programTemplateInstalls.
func (self *ProgramStanding) templateInstallChanges(changes chan struct{}) (func(), error) {
	record, store, err := self.open()
	if err != nil {
		return nil, err
	}
	store.scheduleReader = record.writer.sidecarId
	unlisten := self.changes.listen(changes)
	stop, err := store.AddListener(func() {
		select {
		case changes <- struct{}{}:
		default:
		}
	})
	if err != nil {
		unlisten()
		return nil, err
	}
	return func() {
		unlisten()
		stop()
	}, nil
}

// Claims the install that the schedule's current approval still asks for: its run id, or zero where there is none to
// do. A claim this runner already holds is taken up again. One of another run's still going is waited for.
func (self *ProgramScheduler) claimInstall(ctx context.Context, scheduleId, expected Id) (*ProgramScheduleResult, *programScheduleVersion, error) {
	record, store, err := self.openRunner()
	if err != nil {
		return nil, nil, err
	}
	record.programWriteLock.Lock()
	defer record.programWriteLock.Unlock()
	view, err := self.read(ctx, record, store)
	if err != nil {
		return nil, nil, err
	}
	head := view.history.heads[scheduleId]
	if head == nil || head.body.GetState() != programScheduleStateActive || !bytes.Equal(head.body.GetRunnerSidecarId(), self.RunnerId[:]) {
		return nil, nil, ErrProgramScheduleRefused
	}
	activation, err := view.history.activation(head)
	if err != nil {
		return nil, nil, err
	}
	if self.activation != (Id{}) && self.activation != activation.entryId {
		// a newer approval has its own worker, which claims its own install
		return nil, nil, ErrProgramScheduleRefused
	}
	programs, err := store.standingView(ctx, recordIdOf(head.body.GetProgramId()))
	if err != nil {
		return nil, nil, err
	}
	installs := view.history.templateInstalls(head, programs.versions)
	if len(installs) == 0 || installs[len(installs)-1].entry != activation.entryId {
		return nil, nil, nil
	}
	install := installs[len(installs)-1]
	result := &ProgramScheduleResult{RunId: templateInstallRunId(activation.entryId), Due: time.UnixMilli(head.body.GetLastTimeMillis()), Outcome: ProgramScheduleRunning}
	switch {
	case install.outcome == ProgramScheduleRunning && view.history.running(head, self.RunnerId, result.RunId):
		self.Standing.runs.add(result.RunId, recordIdOf(head.body.GetProgramId()))
		return result, activation, nil
	case install.outcome != "":
		return nil, nil, nil
	case expected != head.entryId:
		return nil, nil, ErrProgramStandingHistoryUnproved
	}
	settings := &self.Standing.program
	outcome, err := view.history.permitted(recordIdOf(head.body.GetProgramId()), clockOrReal(self.Clock).Now(), settings.ScheduleRunDayMaxCount, self.ended(view.history))
	if err != nil {
		return nil, nil, err
	}
	if outcome == ProgramScheduleRunning && self.Standing.runs.of(recordIdOf(head.body.GetProgramId())) {
		outcome = ProgramScheduleSkippedBusy
	}
	if outcome != ProgramScheduleRunning {
		return &ProgramScheduleResult{Outcome: outcome}, nil, nil
	}
	// The claim takes the instant after the approval, so every occurrence of the trigger stays due in its own time.
	result.Due = time.UnixMilli(max(activation.writtenMillis, head.body.GetLastTimeMillis()) + 1)
	if err := view.write(ctx, head, result); err != nil {
		return nil, nil, err
	}
	self.Standing.runs.add(result.RunId, recordIdOf(head.body.GetProgramId()))
	return result, activation, nil
}

// Whether this scheduler is the daemon's own on an agents' enclave, the only runner a template has.
func (self *ProgramScheduler) installsTemplates() bool {
	if self.runner == nil || self.review == nil || self.Standing.program.TemplateHost == nil || self.Standing.program.TemplateInstallTimeout <= 0 {
		return false
	}
	record, _, err := self.openRunner()
	if err != nil {
		return false
	}
	_, ordinary := record.writer.auth().Member(self.RunnerId)
	return !ordinary
}

// Does the install that a schedule's approval still asks for before its timer starts, and sends its end. A read that
// failed before the claim is repeated, as the timer's own is. What is refused here the timer then reports.
func (self *ProgramScheduler) installFirst(ctx context.Context, scheduleId Id, send func(ProgramScheduleNotice)) {
	if !self.installsTemplates() {
		return
	}
	for waited := false; ; waited = true {
		result, err := self.installTemplate(ctx, scheduleId)
		if ctx.Err() != nil {
			return
		}
		if result != nil {
			send(ProgramScheduleNotice{ScheduleId: scheduleId, Result: *result, Err: err})
			return
		}
		if err == nil || !self.readsAgain(ctx, err) {
			return
		}
		if !waited {
			send(ProgramScheduleNotice{ScheduleId: scheduleId, Err: err})
		}
		if self.waitAgain(ctx) != nil {
			return
		}
	}
}

// Claims and does one install. A nil result had nothing to do.
func (self *ProgramScheduler) installTemplate(ctx context.Context, scheduleId Id) (*ProgramScheduleResult, error) {
	installs, err := self.Standing.templateScheduleInstalls(ctx, scheduleId)
	if err != nil || len(installs) == 0 {
		return nil, err
	}
	var result *ProgramScheduleResult
	var activation *programScheduleVersion
	for {
		// the approval is proved again before each claim, as for any occurrence
		expected, err := self.prepare(ctx, scheduleId)
		if err != nil {
			return nil, err
		}
		if result, activation, err = self.claimInstall(ctx, scheduleId, expected); err == nil && (result == nil || activation != nil) {
			break
		}
		if err != nil && !errors.Is(err, errProgramScheduleMoved) && !errors.Is(err, ErrProgramStandingHistoryUnproved) {
			return nil, err
		}
		if err == nil || errors.Is(err, ErrProgramStandingHistoryUnproved) {
			// another run of the program's, a full day or a view that moved
			if err := self.waitAgain(ctx); err != nil {
				return nil, err
			}
		}
	}
	if result == nil {
		return nil, nil
	}
	defer self.Standing.runs.remove(result.RunId)
	claim, err := self.installClaim(scheduleId, activation, result)
	if err != nil {
		return nil, err
	}
	record, err := self.runInstall(ctx, scheduleId, claim)
	if ctx.Err() != nil {
		// the daemon stops: its claim stands, and its next start takes the install up again
		return nil, ctx.Err()
	}
	switch {
	case err == nil:
		result.Outcome = ProgramScheduleCompleted
	case errors.Is(err, context.DeadlineExceeded):
		result.Outcome = ProgramSchedulePausedTimeout
	default:
		result.Outcome = ProgramScheduleStopped
	}
	result.Template = templateInstallOutcome(installs[len(installs)-1].name, record, err)
	return result, errors.Join(err, self.endInstall(ctx, scheduleId, result))
}

// Writes the install's end, again while the vault can't be reached, within the settings' tries. Until it is written the
// claim holds back every run of the program, and nothing but the daemon's next start would take it up again.
func (self *ProgramScheduler) endInstall(ctx context.Context, scheduleId Id, result *ProgramScheduleResult) error {
	for try := 1; ; try++ {
		err := self.finish(ctx, scheduleId, result)
		if err == nil || try >= self.Standing.program.TemplateInstallTryCount || !self.readsAgain(ctx, err) {
			return err
		}
		if err := self.waitAgain(ctx); err != nil {
			return err
		}
	}
}

// The claim as the provider and the host get it.
func (self *ProgramScheduler) installClaim(scheduleId Id, activation *programScheduleVersion, result *ProgramScheduleResult) (*programTemplateInstallClaim, error) {
	approval, err := IdFromBytes(activation.body.GetApprovalId())
	if err != nil {
		return nil, err
	}
	claim := &programTemplateInstallClaim{entry: activation.entryId, approval: approval, program: recordIdOf(activation.body.GetProgramId()), run: result.RunId,
		due: result.Due, pauseLimit: time.Duration(activation.body.GetPauseLimitMinutes()) * time.Minute}
	claim.current = func(ctx context.Context) error {
		record, store, err := self.openRunner()
		if err != nil {
			return err
		}
		view, err := self.read(ctx, record, store)
		if err != nil {
			return err
		}
		head := view.history.heads[scheduleId]
		if head == nil || head.body.GetState() != programScheduleStateActive || head.withdrawn() || !view.history.running(head, self.RunnerId, claim.run) {
			return ErrProgramScheduleRefused
		}
		standing, err := view.history.activation(head)
		if err != nil {
			return err
		}
		if standing.entryId != claim.entry {
			return ErrProgramStandingNotCovered
		}
		return ctx.Err()
	}
	return claim, nil
}

// What the first run's record says of it: the Harness's own counts, or the reason it stopped where the product has
// words for it. Any other error stays out of it.
func templateInstallOutcome(name string, record *ProgramTemplateInstallRecord, err error) *ProgramTemplateRunResult {
	result := templateRunOutcome(name, nil, err)
	var refusal *programTemplateRefusal
	switch {
	case err == nil && record == nil:
		result.State, result.Words = ProgramTemplateRunPassed, name+": installed"
	case err == nil && record.Pull == "":
		result.State, result.Words, result.Install = ProgramTemplateRunHeld, name+": its pull request wasn't approved; nothing was pushed", record
	case err == nil:
		result.State, result.Words, result.Install = ProgramTemplateRunPassed, fmt.Sprintf("%s: installed in pull request #%s, %d findings recorded", name, record.Pull, record.Findings), record
	case errors.As(err, &refusal):
		result.Words = name + ": " + refusal.reason
	case errors.Is(err, context.DeadlineExceeded):
		result.Words = name + ": its first run took too long"
	}
	return result
}

// The install within its time, tried again where only the way to something failed. What a repository on a git host still
// needs then, the person's answer or its CI, has a time of its own and holds no checkout (§41.12).
func (self *ProgramScheduler) runInstall(parent context.Context, scheduleId Id, claim *programTemplateInstallClaim) (*ProgramTemplateInstallRecord, error) {
	install := func() error {
		ctx, cancel := context.WithTimeout(context.WithValue(parent, programTemplateInstallKey{}, claim), self.Standing.program.TemplateInstallTimeout)
		defer cancel()
		return self.tryInstall(ctx, func() error {
			_, err := self.Standing.ResumeTemplate(ctx, scheduleId, claim.entry)
			return err
		})
	}
	if err := install(); err != nil {
		return nil, err
	}
	var record *ProgramTemplateInstallRecord
	err := self.tryInstall(parent, func() (err error) {
		record, err = claim.delivered.finish(parent, self.Clock)
		return err
	})
	return record, err
}

// Does one step of an install, again while only the way to something failed or the vault moved as it was read, within the
// settings' tries.
func (self *ProgramScheduler) tryInstall(ctx context.Context, step func() error) error {
	for try := 1; ; try++ {
		err := step()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var refusal *programTemplateRefusal
		passing := errors.As(err, &refusal) && refusal.passing || refusal == nil && errors.Is(err, ErrProgramStandingHistoryUnproved)
		if err == nil || !passing || try >= self.Standing.program.TemplateInstallTryCount {
			return err
		}
		if err := self.waitAgain(ctx); err != nil {
			return err
		}
	}
}

// Waits the interval after which a failed read is tried again.
func (self *ProgramScheduler) waitAgain(ctx context.Context) error {
	interval := self.Standing.program.ScheduleReadRetryInterval
	if interval <= 0 {
		return ErrProgramScheduleRefused
	}
	clock := clockOrReal(self.Clock)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ClockAfterAt(clock, clock.Now().Add(interval)):
		return nil
	}
}

// What an install's commit says of itself, in the last lines of its message. It decides nothing: the runner's signed
// record is what proves an install, and this only names what that install found.
type programTemplateReceipt struct {
	entry    Id
	release  string
	parked   bool
	findings int
}

// The commit's message: the pull request's own title and body, then the receipt.
func (self *programTemplateReceipt) message(title, body string) string {
	return fmt.Sprintf("%s\n\n%s\n\nUr-Template-Entry: %s\nUr-Template-Release: %s\nUr-Template-Parked: %t\nUr-Template-Findings: %d\n",
		title, strings.TrimSpace(body), self.entry, self.release, self.parked, self.findings)
}

// Reads the last lines of a commit's message, nil where they are no receipt.
func readTemplateReceipt(message []byte) *programTemplateReceipt {
	text := strings.TrimRight(string(message), "\n")
	last := text[strings.LastIndex(text, "\n\n")+1:]
	values := map[string]string{}
	for line := range strings.SplitSeq(strings.TrimLeft(last, "\n"), "\n") {
		name, value, ok := strings.Cut(line, ": ")
		if !ok || values[name] != "" {
			return nil
		}
		values[name] = value
	}
	entry, err := ParseId(values["Ur-Template-Entry"])
	findings, countErr := strconv.Atoi(values["Ur-Template-Findings"])
	parked, parkedErr := strconv.ParseBool(values["Ur-Template-Parked"])
	if len(values) != 4 || err != nil || countErr != nil || parkedErr != nil || findings < 0 {
		return nil
	}
	return &programTemplateReceipt{entry: entry, release: values["Ur-Template-Release"], parked: parked, findings: findings}
}
