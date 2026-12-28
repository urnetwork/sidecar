//go:build !ios_extension && !sidecar_http

// One reading of the person's own thread records for the review, its badge and the console (§36.11).
// Opening the review never scans a repository. A partial vault read cannot turn into a reassuring zero.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Counts cover distinct open items. A problem with several reporting runs still counts once.
type ThreadReview struct {
	Weekly    *ThreadWeekly       `json:"weekly,omitempty"`
	Digest    *ThreadDigest       `json:"digest,omitempty"`
	Cursor    string              `json:"cursor"`
	Questions int                 `json:"questions"`
	Work      int                 `json:"work"`
	Problems  int                 `json:"problems"`
	Amber     bool                `json:"amber"`
	Groups    []ThreadReviewGroup `json:"groups"`
}

// Name is the visible group label. Repository values, titles, source text and paths are untrusted text.
type ThreadReviewGroup struct {
	Backlog string `json:"backlog,omitempty"`
	// the folder or repository of a repository group, and the program it was worked on in
	Repository string             `json:"repository,omitempty"`
	ProgramId  string             `json:"programId,omitempty"`
	Kind       string             `json:"kind"`
	Name       string             `json:"name"`
	Rows       []*ThreadReviewRow `json:"rows"`
}

// The revision, not the displayed label, identifies the content a person reviewed. Live requests own their
// answers. A redaction question opens Privacy and can never be resolved by a generic thread operation.
type ThreadReviewRow struct {
	// T29 navigation matches a current observed run, never an id parsed from a display label.
	SourceRunId   string `json:"sourceRunId,omitempty"`
	SourceAgentId string `json:"sourceAgentId,omitempty"`
	HarnessThreadView
	Revision  string           `json:"revision"`
	Source    string           `json:"source"`
	From      ThreadReviewFrom `json:"from"`
	AgeMillis int64            `json:"ageMillis"`
	// How old the remote-tracking refs were that judged the work, 0 where the host's own heads did (§36.7's fresh).
	RefsAgeMillis int64 `json:"refsAgeMillis,omitempty"`
	Amber         bool  `json:"amber"`
	ClosedMillis  int64 `json:"closedMillis,omitempty"`
	// what closed it, one of threadEvidenceNames, beside Closed's words
	Evidence string `json:"evidence,omitempty"`
	// A waiting action was dropped, and the device that asked for it hasn't said yet what became of it.
	Unconfirmed        bool   `json:"unconfirmed,omitempty"`
	RestoreUntilMillis int64  `json:"restoreUntilMillis,omitempty"`
	Device             string `json:"device,omitempty"`
	// "Get the branch": what brings a run's branch in the person's store to a clone of their own (§43.12).
	Fetch    string                  `json:"fetch,omitempty"`
	Question *HarnessQuestionRequest `json:"question,omitempty"`
}

// How long the thread has waited, as a terminal's row says it: "8d", "3h" or "12m", "" where it ages no more.
func (self *ThreadReviewRow) Age() string {
	if self.AgeMillis <= 0 {
		return ""
	}
	return harnessThreadAge(time.Duration(self.AgeMillis) * time.Millisecond)
}

// What a terminal's row says of the work beside where it is: that it can vanish with a temporary folder, how old the
// remote-tracking refs were that judged it, and what brings its branch to the person's own clone.
func (self *ThreadReviewRow) Marks() []string {
	marks := []string{}
	if self.AtRisk {
		marks = append(marks, "at risk in a temporary folder")
	}
	if 0 < self.RefsAgeMillis {
		marks = append(marks, "remote refs read "+harnessThreadAge(time.Duration(self.RefsAgeMillis)*time.Millisecond)+" ago")
	}
	if self.Fetch != "" {
		marks = append(marks, "get the branch: "+self.Fetch)
	}
	return marks
}

// The short identity used by a row, the CLI and its ID parameter.
func threadReviewId(id Id) string { return hex.EncodeToString(id[:]) }

// The only accepted id format at an action boundary.
func threadReviewParseId(text string) (Id, error) {
	if !threadFinishHex(text, recordIdByteCount) {
		return Id{}, ErrThreadInvalid
	}
	data, err := hex.DecodeString(text)
	if err != nil {
		return Id{}, ErrThreadInvalid
	}
	return Id(data), nil
}

// A source may be a signed-in run, a harness session or a registered folder.
func threadReviewSource(source ThreadSource) string {
	switch source.Kind {
	case ThreadSourceRun:
		if source.RunId != nil {
			return "Run " + threadReviewId(*source.RunId)
		}
	case ThreadSourceSession:
		return strings.TrimSpace(source.Harness + " " + source.Session)
	case ThreadSourceFolder:
		return source.Folder
	}
	return ""
}

// Where an item comes from, in parts an app words and names (T35): a run and its agent, a session and its harness, or a
// folder.
type ThreadReviewFrom struct {
	Kind    string `json:"kind,omitempty"`
	RunId   string `json:"runId,omitempty"`
	AgentId string `json:"agentId,omitempty"`
	Harness string `json:"harness,omitempty"`
	Session string `json:"session,omitempty"`
	Folder  string `json:"folder,omitempty"`
}

// What closed an item, by name: an app words it.
var threadEvidenceNames = map[ThreadEvidence]string{
	ThreadEvidenceAnswer: "answered", ThreadEvidenceWithdrawn: "withdrawn", ThreadEvidenceNextMessage: "next_message",
	ThreadEvidenceReachable: "merged", ThreadEvidenceMergedPullRequest: "pull_request_merged", ThreadEvidencePatchIds: "merged",
	ThreadEvidenceDiffPatchId: "merged", ThreadEvidencePushed: "pushed", ThreadEvidenceSettled: "settled", ThreadEvidenceDropped: "dropped",
	ThreadEvidenceFinished: "finished", ThreadEvidenceCleared: "cleared", ThreadEvidenceTakenBack: "taken_back", ThreadEvidenceStarted: "started",
	ThreadEvidenceNotOpen: "dropped",
}

// See ThreadReviewFrom.
func threadReviewFrom(source ThreadSource) ThreadReviewFrom {
	switch source.Kind {
	case ThreadSourceRun:
		from := ThreadReviewFrom{Kind: "run"}
		if source.RunId != nil {
			from.RunId = source.RunId.String()
		}
		if source.AgentId != nil {
			from.AgentId = source.AgentId.String()
		}
		return from
	case ThreadSourceSession:
		return ThreadReviewFrom{Kind: "session", Harness: source.Harness, Session: source.Session}
	case ThreadSourceFolder:
		return ThreadReviewFrom{Kind: "folder", Folder: source.Folder}
	}
	return ThreadReviewFrom{}
}

// The read-only projection of one version. Expired history remains in the record, outside the review.
func threadReviewOf(v *ThreadVersion, now time.Time, settings *ThreadSettings) *ThreadReviewRow {
	t := v.Thread
	row := &ThreadReviewRow{
		HarnessThreadView: *harnessThreadViewRuns(v, threadReviewId), Revision: threadReviewId(v.EntryId),
		Source: threadReviewSource(t.Source), From: threadReviewFrom(t.Source), AgeMillis: t.Age(now).Milliseconds(), Amber: t.Amber(now, settings),
	}
	if t.Kind == ThreadKindWork && t.Found && !t.Unverified && !v.Forked && !v.Flagged && !v.Pending && t.State.Counted() &&
		t.Source.Kind == ThreadSourceRun && t.Source.RunId != nil && *t.Source.RunId != (Id{}) && t.Source.AgentId != nil && *t.Source.AgentId != (Id{}) {
		row.SourceRunId = t.Source.RunId.String()
		row.SourceAgentId = t.Source.AgentId.String()
	}
	if t.Kind == ThreadKindWork && (t.What == ThreadWhatChildBranch || t.What == ThreadWhatPullRequest) && t.State.Counted() && !t.Unverified {
		row.Fetch = gitFetchCommand(t.Where.Repository, t.Where.Branch)
	}
	if holder := threadHolder(v); holder != (Id{}) {
		row.Device = threadReviewId(holder)
	}
	if t.State.Counted() && 0 < t.Where.RefsReadMillis {
		// refs read this very moment, or by a clock that is ahead, still are the refs' word and not the host's
		row.RefsAgeMillis = max(now.UnixMilli()-t.Where.RefsReadMillis, 1)
	}
	if !t.State.Counted() {
		if t.Close == nil {
			return nil
		}
		row.ClosedMillis = t.Close.AtMillis
		row.Evidence = threadEvidenceNames[t.Close.Evidence]
		row.Unconfirmed = v.dropUnconfirmed()
		closed := time.UnixMilli(row.ClosedMillis)
		if now.Before(closed) {
			return nil
		}
		row.AgeMillis = 0
		if t.State == ThreadStateDropped {
			cutoff := closed.Add(settings.DroppedKept)
			if !now.Before(cutoff) {
				return nil
			}
			if threadRestorable(t, now, settings) {
				row.RestoreUntilMillis = cutoff.UnixMilli()
			}
		} else if !now.Before(closed.Add(settings.RecentlyClosed)) {
			return nil
		}
	}
	return row
}

// Group a snapshot once. Live questions precede recorded questions, then work. Closed rows prefer recent evidence.
func threadReviewGroups(records []*ThreadVersion, questions []*HarnessQuestionRequest, now time.Time, settings *ThreadSettings, backlogs threadBacklogs) *ThreadReview {
	return threadReviewForPrograms(records, questions, now, settings, backlogs, nil)
}

// Preserve folder identity while grouping a program's work. The same thread appears once.
func threadReviewForPrograms(records []*ThreadVersion, questions []*HarnessQuestionRequest, now time.Time, settings *ThreadSettings, backlogs threadBacklogs, programs map[Id]Id) *ThreadReview {

	review := &ThreadReview{Groups: []ThreadReviewGroup{}}
	waiting := ThreadReviewGroup{Kind: "waiting", Name: "Waiting on you"}
	others := ThreadReviewGroup{Kind: "others", Name: "Waiting on others"}
	recent := ThreadReviewGroup{Kind: "closed", Name: "Recently closed"}
	dropped := ThreadReviewGroup{Kind: "dropped", Name: "Dropped"}
	folders := map[string]*ThreadReviewGroup{}
	old := map[string]*ThreadReviewGroup{}
	seen := map[Id]bool{}
	live := map[string]bool{}
	// a waiting question the person dropped on another device, by the thread it was filed as
	gone := map[string]bool{}
	for _, v := range records {
		if v != nil && v.Thread != nil && v.Thread.What == ThreadWhatAsked && v.Thread.State == ThreadStateDropped {
			gone[v.Thread.Where.Message] = true
		}
	}
	for _, request := range questions {
		if request == nil || len(request.Questions) == 0 || seen[request.Id] {
			continue
		}
		if !slices.ContainsFunc(harnessQuestionThreadMessages(request), func(message string) bool { return !gone[message] }) {
			continue
		}
		seen[request.Id] = true
		for _, message := range harnessQuestionThreadMessages(request) {
			live[message] = true
		}
		id := threadReviewId(request.Id)
		age := time.Duration(0)
		if !request.AskedAt.IsZero() {
			age = max(now.Sub(request.AskedAt), 0)
		}
		waiting.Rows = append(waiting.Rows, &ThreadReviewRow{
			HarnessThreadView: HarnessThreadView{Id: id, Kind: "question", What: "waiting", Title: request.Questions[0].Question,
				State: "open", WaitsOn: "person", OpenedMs: request.AskedAt.UnixMilli(), ActivityMs: request.AskedAt.UnixMilli(), Untrusted: request.Tainted},
			Revision: id, Source: "Run " + threadReviewId(request.RunId), Question: request,
			From:      ThreadReviewFrom{Kind: "run", RunId: request.RunId.String(), AgentId: request.AgentId.String()},
			AgeMillis: age.Milliseconds(), Amber: age > settings.AmberAfter,
		})
		review.Questions++
		review.Amber = review.Amber || waiting.Rows[len(waiting.Rows)-1].Amber
	}
	for _, v := range records {
		if v == nil || v.Thread == nil || seen[v.Thread.Id] {
			continue
		}
		t := v.Thread
		if t.What == ThreadWhatAsked && live[t.Where.Message] {
			continue
		}
		row := threadReviewOf(v, now, settings)
		if row == nil {
			continue
		}
		seen[t.Id] = true
		if t.State == ThreadStateDropped {
			dropped.Rows = append(dropped.Rows, row)
			continue
		}
		if t.State == ThreadStateFinished {
			recent.Rows = append(recent.Rows, row)
			continue
		}
		switch t.Kind {
		case ThreadKindQuestion:
			review.Questions++
		case ThreadKindWork:
			review.Work++
		case ThreadKindProblem:
			review.Problems++
		}
		review.Amber = review.Amber || row.Amber
		if t.WaitsOn != ThreadWaitsOnPerson {
			others.Rows = append(others.Rows, row)
			continue
		}
		if name := backlogs.group(v); name != "" {
			if old[name] == nil {
				old[name] = &ThreadReviewGroup{Kind: "backlog", Backlog: name}
			}
			old[name].Rows = append(old[name].Rows, row)
			continue
		}
		name := t.Where.Repository
		if name == "" {
			name = t.Source.Folder
		}
		if name == "" || t.Kind == ThreadKindProblem || t.What == ThreadWhatRedacted {
			waiting.Rows = append(waiting.Rows, row)
			continue
		}
		label, folder, programId := name, name, ""
		if t.Source.RunId != nil && t.Kind == ThreadKindWork && t.Source.Kind == ThreadSourceRun {
			if id := programs[*t.Source.RunId]; id != (Id{}) {
				label, programId = "Program "+threadReviewId(id)+" · "+name, id.String()
				name = "\x00" + threadReviewId(id) + "\x00" + name
			}
		}
		if folders[name] == nil {
			folders[name] = &ThreadReviewGroup{Kind: "repository", Name: label, Repository: folder, ProgramId: programId}
		}
		folders[name].Rows = append(folders[name].Rows, row)
	}
	add := func(group ThreadReviewGroup) {
		if len(group.Rows) == 0 {
			return
		}
		rank := func(row *ThreadReviewRow) int {
			if row.Question != nil {
				return 0
			}
			if row.Kind == "question" {
				return 1
			}
			return 2
		}
		slices.SortFunc(group.Rows, func(a, b *ThreadReviewRow) int {
			if group.Kind == "closed" || group.Kind == "dropped" {
				return cmp.Or(cmp.Compare(b.ClosedMillis, a.ClosedMillis), strings.Compare(a.Id, b.Id))
			}
			return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.OpenedMs, b.OpenedMs), strings.Compare(a.Id, b.Id))
		})
		review.Groups = append(review.Groups, group)
	}
	add(waiting)
	names := make([]string, 0, len(folders))
	for name := range folders {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		add(*folders[name])
	}
	names = names[:0]
	for name := range old {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		group := old[name]
		group.Name = fmt.Sprintf("%d found from before today", len(group.Rows))
		add(*group)
	}
	add(others)
	add(recent)
	add(dropped)
	hash := sha256.New()
	encoder := json.NewEncoder(hash)
	for _, group := range review.Groups {
		for _, row := range group.Rows {
			encoder.Encode([]any{group.Kind, group.Name, row.Id, row.Revision, row.Amber, row.Untrusted, row.ProblemRunIds})
		}
	}
	review.Cursor = hex.EncodeToString(hash.Sum(nil))
	return review
}

// Snapshot the active identities under the question lock, then obtain detached copies. A reply or stop racing
// the read simply removes that question. Never hold this lock during a vault read or a listener callback.
func (self *Harness) threadReviewQuestions() []*HarnessQuestionRequest {
	if self.questions == nil {
		return nil
	}
	// active is by question, and one agent's run may wait on several
	type asker struct {
		agentId Id
		runId   Id
	}
	askers := func() map[asker]bool {
		self.questions.stateLock.Lock()
		defer self.questions.stateLock.Unlock()
		found := map[asker]bool{}
		for _, wait := range self.questions.active {
			if wait.ready && !wait.stopping && wait.answer == nil {
				found[asker{agentId: wait.request.AgentId, runId: wait.request.RunId}] = true
			}
		}
		return found
	}()
	var requests []*HarnessQuestionRequest
	for one := range askers {
		requests = append(requests, self.PendingQuestions(one.agentId, one.runId)...)
	}
	return requests
}

// The current member's review. No disk scan, host lookup or state change is part of making a badge.
func (self *Harness) ThreadReview(ctx context.Context) (*ThreadReview, error) {
	if self == nil || self.threads == nil || self.threads.store == nil {
		return nil, ErrThreadVaultUnavailable
	}
	store := self.threads.store
	versions, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	self.threads.work.drops.notice(versions)
	backlogs, err := readThreadBacklogs(self.threads.reminders.local)
	if err != nil {
		return nil, err
	}
	review := threadReviewForPrograms(versions, self.threadReviewQuestions(), store.Now(), store.Settings(), backlogs, self.reviewPrograms(ctx, versions))
	self.nameThreadSources(ctx, review, versions)
	if err := self.threads.reminders.decorate(review); err != nil {
		return nil, err
	}
	return review, nil
}

// Wake every current watcher without delivering content under a lock.
func (self *harnessThreads) notifyReview() {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.closed && self.changed != nil {
		close(self.changed)
		self.changed = make(chan struct{})
	}
}

// What a thread store hears of the person's other devices. A store that hears nothing does not implement it.
type threadArrivals interface {
	// Calls arrived as entries reach this device's copy of the person's vault, until the returned function is called. The
	// call must not block.
	threadArrivals(arrived func()) (func(), error)
}

// Register before reading, so an answer or store append racing the read can't be missed. What another device wrote
// wakes the wait as it arrives. Bounded polling also observes expiry and the amber deadline, without scanning a folder
// or retaining a badge.
func (self *Harness) WatchThreads(ctx context.Context, after string) (*ThreadReview, error) {
	if self == nil || self.threads == nil {
		return nil, ErrThreadVaultUnavailable
	}
	threads := self.threads
	threads.stateLock.Lock()
	changed, closed := threads.changed, threads.closed
	threads.stateLock.Unlock()
	if closed {
		return nil, ErrThreadVaultUnavailable
	}
	arrived := make(chan struct{}, 1)
	if store, ok := threads.store.(threadArrivals); ok && after != "" {
		// with no vault to follow yet, the bounded wait reads again
		if stop, err := store.threadArrivals(func() {
			select {
			case arrived <- struct{}{}:
			default:
			}
		}); err == nil {
			defer stop()
		}
	}
	review, err := self.ThreadReview(ctx)
	if err != nil || after == "" || review.Cursor != after {
		return review, err
	}
	done := make(chan struct{})
	stop := self.clock.AfterFunc(self.settings.DaemonViewWait, func() { close(done) })
	defer stop()
	for {
		more := false
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		case <-done:
		case <-arrived:
			more = true
			gathered := make(chan struct{})
			stopGathering := self.clock.AfterFunc(threads.store.Settings().ArrivalDelay, func() { close(gathered) })
			select {
			case <-ctx.Done():
				stopGathering()
				return nil, ctx.Err()
			case <-changed:
			case <-done:
			case <-gathered:
			}
			stopGathering()
		}
		threads.stateLock.Lock()
		closed = threads.closed
		threads.stateLock.Unlock()
		if closed {
			return nil, ErrThreadVaultUnavailable
		}
		// what arrived is most often no thread, and then the wait goes on
		if review, err = self.ThreadReview(ctx); !more || err != nil || review.Cursor != after {
			return review, err
		}
	}
}
