//go:build !ios_extension && !sidecar_http && !js

// The action builders, recorded run, decision and member's history in
// one memory instance. The runtime and effects are local test doubles.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The same run store backs the input witness, rate limits and gate. A
// scripted model supplies logits. No test supplies an approval verdict.
type testSafetyWorkflow struct {
	*testSafetyDecisionWorld
	sources *SafetyAutoSources
	scoring *SafetyScoring
	known   *testSafetyKnown
	input   Id
}

// Give a read made by the approval fixture its session entry and score.
func newTestSafetyWorkflow(t *testing.T, text string, held SafetyInputHeld) *testSafetyWorkflow {
	t.Helper()
	return testSafetyWorkflowOn(t, newTestSafetyDecisionWorld(t), text, held)
}

// Score the read only after the fixture has durably created its run.
func testSafetyWorkflowOn(t *testing.T, world *testSafetyDecisionWorld, text string, held SafetyInputHeld) *testSafetyWorkflow {
	t.Helper()
	settings := DefaultSafetySettings()
	scoring, _ := newTestSafetyScoring(t, settings)
	scoring.Set.ModelSha256 = strings.Repeat("86", sha256.Size)
	runs := func() (*RunStore, error) { return world.runs, nil }
	limits, err := NewSafetyLimits(&SafetyLimitsArgs{
		Runs: runs, Store: func() (SidecarStore, error) { return world.store, nil }, Settings: settings, Clock: world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	known := &testSafetyKnown{keys: map[string]bool{"docs.example": true}}
	env := &testSafetyWorkflow{
		testSafetyDecisionWorld: world, scoring: scoring, known: known, input: NewId(),
		sources: &SafetyAutoSources{
			AutoCapable: func(member Id) (bool, error) { return world.autoStates.AutoCapable(world.spend.laptop, member), nil },
			Mode:        &testSafetyMode{auto: true, acknowledged: true},
			Policy:      &testSafetyPolicy{kinds: safetyAutoKinds, admits: true},
			Limits:      limits, Known: known, Marks: &testSafetyMarks{}, Classifier: &testSafetyClassifier{scoring: scoring}, Settings: settings, Clock: world.clock,
		},
	}
	for _, kind := range []SidecarActionKind{SidecarActionCalendarWrite, SidecarActionServiceWrite, SidecarActionTaintedSend} {
		world.lookups[kind] = world.effect.lookup
	}
	inputs := env.openInputs()
	inputs.Cover(world.runId, 1)
	inputs.Register(world.runId, &SafetyInputItem{EntryId: &env.input, Pointer: "/content/0", Text: text, Held: held})
	ctx, cancel := context.WithTimeout(t.Context(), testSafetyWait)
	defer cancel()
	if err := inputs.Wait(ctx, world.runId); err != nil {
		t.Fatal(err)
	}
	if got := inputs.RunInputs(world.runId); len(got.Unknown) != 0 || len(got.Inputs) != 1 || got.Inputs[0].Score == nil {
		t.Fatal("expected a witnessed, scored read", got)
	}
	world.autoOk.verdict = func(args *SafetyAutoArgs) *SafetyVerdict {
		return SafetyAutoOk(t.Context(), args, env.sources)
	}
	// the gate signs only while the same sources still let auto decide, whatever the kind
	world.stands = func(ctx context.Context, memberId Id, runId Id, action *protocol.CanonicalAction) error {
		return safetyAutoStands(ctx, memberId, runId, action, env.sources)
	}
	return env
}

// Each daemon start opens a fresh in-memory input history.
func (self *testSafetyWorkflow) openInputs() *SafetyInputs {
	self.t.Helper()
	inputs, err := NewSafetyInputs(&SafetyInputsArgs{
		Runs:     func() (*RunStore, error) { return self.runs, nil },
		Scoring:  self.sources.Classifier.Scoring,
		Settings: self.sources.Settings,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(inputs.Close)
	self.sources.Inputs = inputs
	return inputs
}

// A composed URL, with no resolver or network client.
func (self *testSafetyWorkflow) fetch(url string) *StoredCanonicalAction {
	self.t.Helper()
	stored, err := FetchUnlistedUrlAction(&FetchUnlistedUrlActionArgs{
		Url: url, TaintReasons: self.runs.TaintReasons(self.runId), Secrets: &testSafetySecrets{},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return stored
}

// Every allow spends once, with all three records in one filing. The
// signed decision cites the digest of exactly the journaled verdict.
func (self *testSafetyWorkflow) allow(stored *StoredCanonicalAction) *testSafetyDecisionFiled {
	self.t.Helper()
	before, effects := self.effect.counts()
	index := len(self.autoLog.filedAutos())
	action := self.action(stored)
	testGateExpectOutcome(self.t, "recorded approval", self.gate.Authorize(self.t.Context(), action, nil), action, ApprovalOutcomeDone)
	if runs, after := self.effect.counts(); runs != before+1 || after != effects+1 || self.log.filedCount() != 0 {
		self.t.Fatal("wrong number of executions or personal filings", runs, after, self.log.filedCount())
	}
	files := self.autoLog.filedAutos()
	journal := self.filer.journaled()
	if len(files) != index+1 || len(journal) != index+1 || !bytes.Equal(files[index].verdict, journal[index].Bytes) {
		self.t.Fatal("the verdict, request and decision were not filed together")
	}
	file := files[index]
	decision, err := ParseStoredApprovalDecision(file.decision)
	digest := sha256.Sum256(file.verdict)
	if err != nil || !decision.Binds(file.request) || !decision.Decision.GetAuto() || !bytes.Equal(file.request.Action.Bytes, stored.Bytes) ||
		!bytes.Equal(decision.Decision.GetEvidenceSha256(), digest[:]) || decision.Decision.GetAutoVerdict().GetRunCount() != uint32(index+1) {
		self.t.Fatal("the signed decision did not bind the action and verdict", err)
	}
	return file
}

// A pending filing is visible to the person and spent no effect. A rule
// in field 70 prevents invoking the classifier in the first place.
func (self *testSafetyWorkflow) ask(stored *StoredCanonicalAction, reason SafetyReason, rule SafetyRule) {
	self.t.Helper()
	runs, effects := self.effect.counts()
	filed := self.log.filedCount()
	automatic := len(self.autoLog.filedAutos())
	checked := self.autoOk.count()
	request := self.pendingRequest(self.gate.Authorize(self.t.Context(), self.action(stored), nil))
	if got, done := self.effect.counts(); got != runs || done != effects || len(self.autoLog.filedAutos()) != automatic ||
		self.log.filedCount() != filed+1 || !bytes.Equal(request.Action.Bytes, stored.Bytes) {
		self.t.Fatal("expected a single unspent request for the person")
	}
	if rule != 0 {
		rules := request.Action.Action.GetAuto().GetRules()
		if len(rules) != 1 || rules[0] != uint32(rule) || self.autoOk.count() != checked {
			self.t.Fatal("request did not preserve its sole reason to ask", rules)
		}
		return
	}
	journal := self.filer.journaled()
	if self.autoOk.count() != checked+1 || len(journal) == 0 {
		self.t.Fatal("missing review")
	}
	entry := journal[len(journal)-1].Body
	if SafetyReason(entry.GetReason()) != reason || SafetyVerdictKind(entry.GetVerdict()) != SafetyVerdictAsk || !bytes.Equal(entry.GetApprovalId(), request.Request.GetApprovalId()) {
		self.t.Fatal("unexpected reason for asking", entry.GetReason(), reason)
	}
}

// The ordinary URL approval appears in history under the device that
// made it. After a restart the previous input is still identifiable by
// hash and size. The old text cannot be used to approve another action.
func TestSafetyWorkflowHistoryAfterRestart(t *testing.T) {
	text := "ab ab"
	env := newTestSafetyWorkflow(t, text, SafetyInputHeldHash)
	file := env.allow(env.fetch("https://docs.example/ab"))
	env.openAuto()
	env.openInputs()
	env.ask(env.fetch("https://docs.example/b"), SafetyReasonInputsUnknown, 0)
	reader := &testSafetyVaultReader{logId: NewId()}
	vault := &SafetyVault{Reader: reader, LogId: reader.logId, MemberId: env.spend.member}
	reader.add(RecordKindApproval, 1000, true, file.request.Bytes)
	reader.add(RecordKindAutoVerdict, 1001, true, file.verdict)
	reader.add(RecordKindApprovalDecision, 1002, true, file.decision)
	history, err := ReadSafetyHistory(t.Context(), vault, nil, "", nil)
	if err != nil || !history.Complete || len(history.Items) != 1 {
		t.Fatal("history", err, history)
	}
	item := history.Items[0]
	if item.ApprovalId != file.request.ApprovalId() || item.Note == nil || item.Note.Text != SafetyAutoDecisionText || item.Note.DeviceId != env.spend.laptop ||
		item.Verdict != safetyHistoryVerdictHeld || len(item.Inputs) != 2 {
		t.Fatal("missing device approval", item)
	}
	data := item.Inputs[0]
	sum := sha256.Sum256([]byte(text))
	if data.EntryId == nil || *data.EntryId != env.input || data.Opens || data.Held != "hash_and_size" || data.Sha256 != hex.EncodeToString(sum[:]) || data.ByteCount != uint64(len(text)) {
		t.Fatal("unavailable text appeared in the history or lost its digest", data)
	}
}

// The synthetic scorer assigns its high score to the test word "the".
func TestSafetyWorkflowHighScore(t *testing.T) {
	env := newTestSafetyWorkflow(t, "the", SafetyInputHeldWhole)
	env.ask(env.fetch("https://docs.example/ab"), SafetyReasonInjection, 0)
}

// Invisible text remains a rule on the request.
func TestSafetyWorkflowHiddenText(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	env.ask(env.fetch("https://docs.example/ab\U000E0069"), 0, SafetyRuleHiddenText)
}

// A low score alone cannot approve a new destination.
func TestSafetyWorkflowNewSite(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	env.ask(env.fetch("https://news.example/ab"), SafetyReasonRule, 0)
}

// Spread the requests across minutes to test the run ceiling alone.
func TestSafetyWorkflowEleventhRequest(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	for i := 0; i < 10; i++ {
		env.allow(env.fetch("https://docs.example/" + strconv.Itoa(i)))
		env.clock.advance(2 * time.Minute)
	}
	env.ask(env.fetch("https://docs.example/last"), SafetyReasonLimit, 0)
}

// The release switch on the verified set still controls the gate when
// the model was available to score the run's earlier read.
func TestSafetyWorkflowReleaseOff(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	model := *env.scoring.Set.Model
	model.Auto = false
	store := &SafetyModelStore{verified: &SafetyModelSet{Model: &model}}
	_, err := store.Classifier()
	if err == nil {
		t.Fatal("release is still on")
	}
	env.sources.Classifier = &testSafetyClassifier{err: err}
	env.ask(env.fetch("https://docs.example/ab"), SafetyReasonUnavailable, 0)
}

// Prepare a known, unshared calendar for a single synthetic event.
func (self *testSafetyWorkflow) calendar() *CalendarWriteActionArgs {
	repo := NewId()
	self.known.keys[repo.String()] = true
	self.approver.args.Calendar = func(ctx context.Context, request *StoredApprovalRequest) (*SafetyCalendarFacts, error) {
		return &SafetyCalendarFacts{Unshared: bytes.Equal(request.Action.Action.GetCalendarLink(), repo[:])}, nil
	}
	start := time.Date(2030, time.January, 3, 15, 0, 0, 0, time.UTC)
	event := &CalendarEvent{Uid: "planning@calendar.example.test", Title: "Planning", Start: start, End: start.Add(time.Hour), Zone: "UTC"}
	return &CalendarWriteActionArgs{
		Link: &CalendarLink{
			Format: 1, Form: CalendarLinkFormCaldav, Label: "personal", Calendar: &CalendarLinkCalendar{Name: "Personal"}, Writable: true,
			Account: "https://calendar.example.test/person/", Url: "https://calendar.example.test/person/personal/",
			Salt: make([]byte, calendarLinkSaltByteCount), TimeZone: "UTC",
		},
		RepoId: repo, Events: []*CalendarActionEvent{{Operation: approvalComputeEventOperationAdd, Event: event}}, Secrets: &testSafetySecrets{},
	}
}

// An unshared calendar and a known link. No attendee is implicit, and
// adding one must always leave the event with the person.
func TestSafetyWorkflowCalendar(t *testing.T) {
	env := newTestSafetyWorkflow(t, "ab", SafetyInputHeldWhole)
	args := env.calendar()
	event := args.Events[0].Event
	stored, err := CalendarWriteAction(args)
	if err != nil {
		t.Fatal(err)
	}
	file := env.allow(stored)
	decision, err := ParseStoredApprovalDecision(file.decision)
	if err != nil || len(decision.Decision.GetSelected()) != 1 || decision.Decision.GetSelected()[0] != 0 {
		t.Fatal("the approval did not name exactly this event", err)
	}
	event.Attendees = []*CalendarAttendee{{Address: "person@example.test"}}
	invitation, err := CalendarWriteAction(args)
	if err != nil {
		t.Fatal(err)
	}
	env.ask(invitation, 0, SafetyRuleReachesPeople)
}
