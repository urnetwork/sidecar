//go:build !ios_extension && !sidecar_http

// The open threads a template's runs leave their person (DESIGN-COMPUTE §41.8, §41.11, §41.12, §41.17, §41.18, §36.16):
//
//	broken    a run that finds its tools or repository broken is a problem, which only the person closes
//	asked     a finding the agent left with its reason is a question, "Suppress SA4006 at api/user.go:42?", until the
//	          person answers or a later run no longer finds it
//	flaky     a crash that doesn't reproduce three times of three is a problem with its counts
//	delivered the program's branch is work, and its pull request the same work, until the host shows it merged
//
// The runner is an agents' enclave, which writes nothing here: it records its run's result with the schedule, and the
// person's own device files the threads from that, whichever of their devices reads it first. A thread's id comes from
// what it is about, so two devices file one thread, a week's repeat is the same one, and what the person closed stays
// closed.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// A schedule's runs as its record shows them.
type templateThreadRuns struct {
	schedule   Id
	program    Id
	runner     Id
	repository string
	// Every run of the schedule's.
	runs map[Id]bool
	// The newest run that ended, and its result.
	run    Id
	result *ProgramTemplateRunResult
	// Where the program's own branch stands, nil for none, and that of its changes to checks.
	delivery *ProgramTemplateRunDelivery
	changes  *ProgramTemplateRunDelivery
	// The pull requests its runs found merged or closed.
	ended []ProgramTemplateEndedPull
	// The kept branches the program goes on with no more, by their names in EVS, with what the person does about each.
	left map[string]string
}

// Every template schedule's runs that ended with a result, by the schedules' own signed versions.
func (self *programScheduleHistory) templateRuns(settings *ProgramSettings) []*templateThreadRuns {
	var all []*templateThreadRuns
	for schedule, head := range self.heads {
		result := self.templateResult(head, settings)
		if result == nil {
			continue
		}
		runs := &templateThreadRuns{schedule: schedule, program: recordIdOf(head.body.GetProgramId()), runner: recordIdOf(head.body.GetRunnerSidecarId()),
			runs: map[Id]bool{}, result: result, left: map[string]string{}, delivery: self.templateDelivered(head, settings)}
		runs.changes, _ = self.templateProposed(head, settings)
		for version := head; version != nil; version = self.entries[recordIdOf(version.body.GetReplaces())] {
			run := recordIdOf(version.body.GetLastRunId())
			if run == (Id{}) {
				continue
			}
			runs.runs[run] = true
			raw := version.body.GetLastResultJson()
			if len(raw) == 0 {
				continue
			}
			if runs.run == (Id{}) {
				runs.run = run
			}
			if held := programTemplateRunResult(raw, settings); held != nil {
				for _, ended := range []*ProgramTemplateEndedPull{held.Ended, held.ChangesEnded} {
					if ended != nil && !slices.Contains(runs.ended, *ended) {
						runs.ended = append(runs.ended, *ended)
					}
				}
				for i, delivery := range []*ProgramTemplateRunDelivery{held.Delivery, held.Changes} {
					if delivery == nil {
						continue
					}
					if runs.repository == "" {
						runs.repository = delivery.Repository
					}
					runs.leave(delivery, []*ProgramTemplateRunDelivery{runs.delivery, runs.changes}[i])
				}
			}
		}
		if runs.run != (Id{}) && runs.program != (Id{}) {
			all = append(all, runs)
		}
	}
	slices.SortFunc(all, func(a, b *templateThreadRuns) int { return a.schedule.Cmp(b.schedule) })
	return all
}

// Notes a branch that was never on the host and that the program is through with: declined, or given up for a new one.
// current is where the program's branch of that kind stands now.
func (self *templateThreadRuns) leave(delivery, current *ProgramTemplateRunDelivery) {
	name := cmp.Or(delivery.Kept, delivery.Branch)
	if _, known := self.left[name]; known || delivery.Pull != "" {
		return
	}
	switch {
	case delivery.Reason == ProgramTemplateDeliveryDeclined:
		self.left[name] = "You declined it: merge the kept branch yourself, or drop it"
	case current != nil && current.Branch != delivery.Branch:
		self.left[name] = "The program started over: merge the kept branch yourself, or drop it"
	}
}

// The id of the thread about parts, the same on every device and in every run of the schedule.
func templateThreadId(schedule Id, parts ...string) Id {
	digest := sha256.New()
	digest.Write([]byte("urnetwork/template_thread/v1\x00"))
	digest.Write(schedule[:])
	for _, part := range parts {
		fmt.Fprintf(digest, "%d\x00%s", len(part), part)
	}
	return Id(digest.Sum(nil)[:len(Id{})])
}

// A question about one finding, by its rule, its file and the text of its line. The line's number is where it stood.
type templateAskedFinding struct {
	Rule   string
	File   string
	Line   int
	Digest []byte
}

// What a note asks about, false for one that names no line.
func (self *ProgramTemplateRunNote) asked() (*templateAskedFinding, bool) {
	file, line, ok := templatePlaceOf(self.Place)
	digest, err := hex.DecodeString(self.Line)
	if !ok || err != nil || len(digest) != sha256.Size || self.Rule == "" {
		return nil, false
	}
	return &templateAskedFinding{Rule: self.Rule, File: file, Line: line, Digest: digest}, true
}

// The thread's id. Its line's text is part of it and its number isn't, so a finding that moved is the same question.
func (self *templateAskedFinding) id(schedule Id) Id {
	return templateThreadId(schedule, "suppress", self.Rule, self.File, string(self.Digest))
}

// The id of a sweep's question to the code's owner, which outlives a move of its line in the same way (§41.18).
func (self *templateAskedFinding) ownerId(schedule Id) Id {
	return templateThreadId(schedule, "owner", self.Rule, self.File, string(self.Digest))
}

// The threads the newest result leaves open, the first of each id, their words cut by cut.
func (self *templateThreadRuns) wanted(settings *ThreadSettings, cut func(text string, maxCharCount int) string) []*Thread {
	threads := []*Thread{}
	add := func(id Id, thread *Thread) {
		if slices.ContainsFunc(threads, func(held *Thread) bool { return held.Id == id }) {
			return
		}
		run, runner := self.run, self.runner
		thread.Id = id
		thread.Source = ThreadSource{Kind: ThreadSourceRun, RunId: &run, SidecarId: &runner}
		thread.Title = cut(thread.Title, settings.TitleMaxCharCount)
		thread.Why = cut(thread.Why, settings.WhyMaxCharCount)
		thread.Next = cut(thread.Next, settings.NextMaxCharCount)
		if thread.Kind == ThreadKindQuestion && thread.askedFinding() == nil {
			// a place that names no line, which the store keeps as words
			thread.Where.Message = cut(thread.Where.Message, settings.WhereMaxCharCount)
		}
		if thread.State == 0 {
			thread.State = ThreadStateOpen
		}
		if thread.WaitsOn == 0 {
			thread.WaitsOn = ThreadWaitsOnPerson
		}
		threads = append(threads, thread)
	}
	program := self.program.String()
	if self.result.State == ProgramTemplateRunBroken {
		add(templateThreadId(self.schedule, "broken", threadWordsUnkeyed(self.result.Words)), &Thread{Kind: ThreadKindProblem, Title: self.result.Words, Next: harnessProblemBlocks,
			Where: ThreadWhere{Message: program}})
	}
	for i := range self.result.Notes {
		note := &self.result.Notes[i]
		why := ""
		if note.Reason != "" {
			why = templateAgentSays + note.Reason
		}
		switch note.Kind {
		case ProgramTemplateNoteQuestion:
			if asked, ok := note.asked(); ok {
				// the words are made here from the rule and the place, which are what a yes covers
				add(asked.id(self.schedule), &Thread{Kind: ThreadKindQuestion, What: ThreadWhatFinding, Title: "Suppress " + asked.Rule + " at " + note.Place + "?", Why: why,
					Where: ThreadWhere{Repository: self.repository, Message: asked.Rule + " " + note.Place, Paths: []string{asked.File}, Fingerprint: asked.Digest}})
			}
		case ProgramTemplateNoteOwner:
			id, where := templateThreadId(self.schedule, "owner", note.Rule, note.Place), ThreadWhere{Repository: self.repository, Message: note.Rule + " " + note.Place}
			if asked, ok := note.asked(); ok {
				id, where.Paths, where.Fingerprint = asked.ownerId(self.schedule), []string{asked.File}, asked.Digest
			}
			add(id, &Thread{Kind: ThreadKindQuestion, What: ThreadWhatFinding, Title: note.Text, Why: why, Where: where})
		case ProgramTemplateNoteFlaky:
			add(templateThreadId(self.schedule, "flaky", note.Rule, note.Place), &Thread{Kind: ThreadKindProblem, Title: note.Text, Why: why, Next: harnessProblemContinues,
				Where: ThreadWhere{Message: program}})
		}
	}
	for _, delivery := range []*ProgramTemplateRunDelivery{self.delivery, self.changes} {
		if delivery != nil && delivery.Reason != ProgramTemplateDeliveryDeclined {
			add(templateThreadId(self.schedule, "branch", delivery.Branch), delivery.thread())
		}
	}
	return threads
}

// The branch as open work, or its pull request, which is the same work (§36.5's one).
func (self *ProgramTemplateRunDelivery) thread() *Thread {
	thread := &Thread{Kind: ThreadKindWork, What: ThreadWhatChildBranch, Title: self.Title, Found: true,
		Where: ThreadWhere{Repository: "ur://" + self.Repository, Branch: self.Branch, Count: uint32(len(self.Unpushed))}}
	if tip, err := evsGitOidDecodeHex([]byte(self.Head)); err == nil {
		thread.Where.Oid = &tip
	}
	if self.unpassed() != nil {
		thread.Why = "Didn't pass its independent review"
	}
	if self.Pull == "" {
		if self.Kept != "" {
			thread.Where.Branch = self.Kept
		}
		switch self.Reason {
		case ProgramTemplateDeliveryNoHost:
			thread.Next = "Connect its host, or merge the kept branch yourself"
		case ProgramTemplateDeliveryUnanswered:
			thread.Next = "The next run asks for your tap again"
		case ProgramTemplateDeliverySecret:
			thread.Next = "Its words hold a secret: the next run writes them anew"
		default:
			thread.Next = "The next run takes the kept branch up"
		}
		return thread
	}
	thread.What, thread.Where.PullRequest = ThreadWhatPullRequest, "#"+self.Pull
	switch self.Reason {
	case ProgramTemplateDeliveryTheirs:
		thread.Next = "It has commits that aren't the program's: merge or close it"
	case ProgramTemplateDeliveryConflict:
		thread.Next = "It changes the same lines as the default branch: merge or close it"
	case ProgramTemplateDeliveryEmpty:
		thread.Next = "It has nothing left to change: close it"
	case ProgramTemplateDeliveryUnanswered:
		thread.Next = "The next run asks for your tap on its new commits again"
	default:
		switch {
		case self.State == ProgramTemplateDeliveryReady:
			// finishing while it waits for review (§41.12)
			thread.State, thread.WaitsOn, thread.Next = ThreadStateFinishing, ThreadWaitsOnReviewer, "Review the pull request"
		case self.Ci == ProgramTemplateCiFailing:
			thread.Next = self.CiText()
		case self.Ci == ProgramTemplateCiUnfinished:
			thread.WaitsOn, thread.Next = ThreadWaitsOnCi, self.CiText()
		default:
			thread.Next = "Finish or close the draft pull request"
		}
	}
	return thread
}

// The version thread's newest one becomes, nil for no change. thread is what the newest result says of the same thing.
// Each run's result writes a thread once at most, whichever of the person's devices does it.
func (self *ThreadVersion) template(thread *Thread) *Thread {
	held := self.Thread
	run := *thread.Source.RunId
	switch {
	case thread.Kind != held.Kind:
		return nil
	case thread.Kind == ThreadKindProblem:
		if slices.Contains(self.ProblemRunIds, run) || held.State == ThreadStateDropped {
			return nil
		}
		return thread
	case held.State == ThreadStateDropped:
		if thread.What != ThreadWhatPullRequest || held.What == ThreadWhatPullRequest {
			return nil
		}
		// the person dropped the branch, and has opened its pull request since
		return thread
	case held.State == ThreadStateFinished:
		if held.Close == nil || held.Close.Evidence != ThreadEvidenceCleared {
			return nil
		}
		// a finding that went and came back
		return thread
	case held.Source.RunId != nil && *held.Source.RunId == run && (held.askedFinding() != nil || thread.askedFinding() == nil):
		// a device wrote it from this same run, whose result never changes. One of another build words it or hides a value
		// in it otherwise, and each would answer the other's version with its own at every look. A finding whose place an
		// older build hid is still put right, once
		return nil
	case threadWordsUnkeyed(held.Title) == threadWordsUnkeyed(thread.Title) && held.What == thread.What &&
		threadWordsUnkeyed(held.Next) == threadWordsUnkeyed(thread.Next) && held.WaitsOn == thread.WaitsOn && held.State == thread.State &&
		threadWordsUnkeyed(held.Where.Message) == threadWordsUnkeyed(thread.Where.Message) && held.Where.PullRequest == thread.Where.PullRequest && held.Where.Branch == thread.Where.Branch &&
		held.sameStateAs(thread):
		return nil
	}
	return thread
}

// Whether the run shows that the finding a question asked about is gone. Its notes are what it said of some findings, so
// one they don't name is no evidence: the finding may be left without a word, or its check paused. Without the list of
// what stands, or for a question that names no line, only a run that left nothing at all shows it.
func (self *ProgramTemplateRunResult) cleared(asked *templateAskedFinding) bool {
	if self.Standing != nil && asked != nil {
		return !slices.Contains(self.Standing, templateStandingKey(asked.Rule, asked.File, hex.EncodeToString(asked.Digest)))
	}
	return self.Left == 0 && !slices.ContainsFunc(self.Checks, func(check ProgramTemplateRunCheck) bool { return check.State != "passed" })
}

// How held, a thread of the schedule's which the newest result doesn't list, ends, nil where nothing shows that it did.
func (self *templateThreadRuns) closing(held *Thread, atMillis int64) *Thread {
	if !held.State.Counted() {
		return nil
	}
	closed := held.Clone()
	switch held.What {
	case ThreadWhatFinding:
		if self.result.State != ProgramTemplateRunQuiet && self.result.State != ProgramTemplateRunPassed {
			// only a run that read every check knows that a finding is gone
			return nil
		}
		if !self.result.cleared(held.askedFinding()) {
			// it stands, and the run only had nothing to say of it
			return nil
		}
		closed.State = ThreadStateFinished
		closed.Close = &ThreadClose{By: ThreadCloserEvidence, AtMillis: atMillis, Evidence: ThreadEvidenceCleared, Text: "The last run no longer finds it"}
		return closed
	case ThreadWhatChildBranch, ThreadWhatPullRequest:
		index := slices.IndexFunc(self.ended, func(pull ProgramTemplateEndedPull) bool { return pull.Branch == held.Where.Branch })
		if next, left := self.left[held.Where.Branch]; index < 0 && left && held.What == ThreadWhatChildBranch && held.Next != next {
			// it stays the person's to end, and no longer says that a run takes it up
			closed.Next = next
			return closed
		}
		if index < 0 || held.State == ThreadStateGoneUnmerged {
			return nil
		}
		ended := self.ended[index]
		closed.What, closed.Where.PullRequest = ThreadWhatPullRequest, "#"+ended.Pull
		if ended.Merged {
			closed.State = ThreadStateFinished
			closed.Close = &ThreadClose{By: ThreadCloserEvidence, AtMillis: atMillis, Evidence: ThreadEvidenceMergedPullRequest, Text: "pull request " + ended.Pull + " is merged"}
			return closed
		}
		// closed without a merge: the person says that it may go (§36.9's gone)
		closed.State, closed.WaitsOn, closed.Next = ThreadStateGoneUnmerged, ThreadWaitsOnPerson, "drop it, or bring the work back"
		closed.Close = &ThreadClose{By: ThreadCloserUnknown, AtMillis: atMillis, Text: "pull request closed without merging"}
		return closed
	}
	return nil
}

// Files, updates and closes the threads of these runs, and says whether it wrote any.
func (self *ThreadStore) reconcileTemplates(ctx context.Context, all []*templateThreadRuns, current func() bool) (bool, error) {
	notifications := []func(){}
	defer func() {
		for _, notify := range notifications {
			notify()
		}
	}()
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	newest, syncErr, err := self.newest(ctx)
	if err != nil {
		return false, err
	}
	if syncErr != nil {
		// a thread the person closed elsewhere may not be here yet
		return false, syncErr
	}
	wrote := false
	// Files one version. A thread the store refuses, as one whose file's name holds a value the person hides, is left out
	// by itself: nothing about it changes at the next look, and it would keep every thread after it from being filed.
	put := func(thread *Thread, replaces *ThreadVersion) error {
		if !current() {
			return ErrThreadVaultUnavailable
		}
		now := self.clock.Now().UnixMilli()
		thread = thread.Clone()
		thread.OpenedMillis, thread.ActivityMillis, thread.SeenMillis = now, now, now
		if replaces != nil {
			thread.OpenedMillis = replaces.Thread.OpenedMillis
			if !replaces.Thread.State.Counted() {
				thread.OpenedMillis = now
			}
		}
		var notify func()
		if _, err := self.putWithLock(ctx, &notify, &ThreadPutArgs{Thread: thread, Replaces: replaces, Source: RecordSourceObserved}); errors.Is(err, ErrThreadInvalid) {
			return nil
		} else if err != nil {
			return err
		}
		wrote = true
		notifications = append(notifications, notify)
		return nil
	}
	for _, runs := range all {
		listed := map[Id]bool{}
		for _, thread := range runs.wanted(self.settings, self.cutRead) {
			listed[thread.Id] = true
			held, reserved := newest[thread.Id]
			if reserved && held == nil {
				// a withheld version keeps its place until a readable one comes
				continue
			}
			next := thread
			if held != nil {
				next = held.template(thread)
			}
			if next == nil {
				continue
			}
			if err := put(next, held); err != nil {
				return wrote, err
			}
		}
		for id, held := range newest {
			if held == nil || listed[id] || held.Thread.Source.Kind != ThreadSourceRun || held.Thread.Source.RunId == nil || !runs.runs[*held.Thread.Source.RunId] {
				continue
			}
			if closed := runs.closing(held.Thread, self.clock.Now().UnixMilli()); closed != nil {
				if err := put(closed, held); err != nil {
					return wrote, err
				}
			}
		}
	}
	return wrote, nil
}

// Brings the person's threads up to what their templates' runs recorded since the last look, and says whether any
// changed. Only the person's own untagged device files them.
func (self *harnessSidecarThreads) reconcileTemplates(ctx context.Context) (bool, error) {
	store, err := self.opened()
	if err != nil {
		return false, err
	}
	log, ok := store.log.(*threadRecordLog)
	if !ok {
		return false, nil
	}
	writer := log.record.writer
	member, ordinary := writer.auth().Member(writer.sidecarId)
	vault, own := recordProgramVault(writer.auth(), writer.sidecarId)
	if !ordinary || !own {
		return false, nil
	}
	var revision uint64
	if err := log.record.Reader().viewSynced(ctx, vault, nil, func(log *recordReadLog) {
		if log != nil {
			revision = log.searchRevision
		}
	}); err != nil {
		return false, err
	}
	seen := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.templatesRead && self.templatesVault == vault && self.templatesRevision == revision
	}
	if seen() {
		return false, nil
	}
	standing, err := self.sidecar.ProgramStanding()
	if err != nil {
		return false, err
	}
	record, programs, err := standing.open()
	if err != nil {
		return false, err
	}
	view, err := readProgramScheduleView(ctx, record, programs)
	if errors.Is(err, ErrProgramStandingHistoryUnproved) {
		// what can't be proved files nothing
		return false, ctx.Err()
	}
	if err != nil {
		return false, err
	}
	wrote, err := store.reconcileTemplates(ctx, view.history.templateRuns(&standing.program), func() bool {
		now, ordinary := writer.auth().Member(writer.sidecarId)
		return ordinary && now == member && view.vaultId == vault
	})
	if err == nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.templatesRead, self.templatesVault, self.templatesRevision = true, vault, view.catalog.revision
	}
	return wrote, err
}

// The file and line of "api/user.go:42".
func templatePlaceOf(place string) (string, int, bool) {
	at := strings.LastIndexByte(place, ':')
	if at <= 0 {
		return "", 0, false
	}
	line := 0
	for _, digit := range place[at+1:] {
		if digit < '0' || digit > '9' || 1<<24 < line {
			return "", 0, false
		}
		line = 10*line + int(digit-'0')
	}
	return place[:at], line, line > 0 && templatePath(place[:at])
}
