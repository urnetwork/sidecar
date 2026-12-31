//go:build !ios_extension && !sidecar_http

// The standing approval of a program's schedule (PROG-M13-12; DESIGN-COMPUTE §29.10): kind 29 built by the daemon from
// the program's current version and the person's choices, its budgets capped at the person's ceilings; its effect
// writing the schedule's kind-59 version once per use, which its Lookup finds after a crash; a changed manifest pausing
// the next run and a renamed program keeping its approval; widening filing a new kind 29 and narrowing none; the
// approval bound to the program's history, so an erased change holds it; and the normal entry, a standing approval
// filed through Sidecar.Authorize and approved on the member's phone. First, the signed Program history cases a
// standing approval must account for.
package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The last proved version can have the original entry and digest after a selected execution change is erased.
func TestProgramStandingManifestCanReappearAfterErasedExecutionChange(t *testing.T) {
	const originalDigest = "704d5cf601e186a23feff3195f7f0829aece100d786e9f1b65b994b1ea6e1284"
	const changedDigest = "19755facbcb1db2bbf79a88a95d618aeba39638c7a1c4ca2e68090ef39dbc1b7"

	ctx := t.Context()
	world := newTestRecordWorld(t)
	first := world.device(true)
	eraser, _ := world.eraserDevice()
	firstRecord, eraserRecord := first.open(), eraser.open()
	firstStore := testOpenProgramStore(t, firstRecord)
	eraserStore := testOpenProgramStore(t, eraserRecord)
	observerRecord := world.device(true).open()
	program := testVaultProgram()

	requireCurrent := func(record *sidecar.SidecarRecord, ref, predecessor *sidecar.RecordEntryRef, writerId sidecar.Id,
		name, wantDigest string) *sidecar.RecordReadEntry {
		t.Helper()
		version, err := testOpenProgramStore(t, record).Get(ctx, program.Id)
		if err != nil || version == nil || version.Program == nil {
			t.Fatalf("read current program for %s: %+v, %v", ref.EntryId, version, err)
		}
		if version.EntryId != ref.EntryId || version.Program.Id != program.Id || version.Program.Name != name ||
			version.WriterSidecarId != writerId || version.Seq != ref.Seq {
			t.Fatalf("current program for %s: %+v", ref.EntryId, version)
		}
		digest, err := sidecar.ProgramManifestSha256(version.Program)
		if err != nil || hex.EncodeToString(digest[:]) != wantDigest {
			t.Fatalf("current execution digest for %s: %x, %v", ref.EntryId, digest, err)
		}

		entry, ok := record.Reader().Entry(world.vaultId, ref.EntryId)
		if !ok || entry.State != sidecar.RecordEntryLive || entry.BodyInvalid || len(entry.SignedBytes) == 0 {
			t.Fatalf("live signed program entry %s: %t, %+v", ref.EntryId, ok, entry)
		}
		header := entry.Header.Header
		if ref.LogId != world.vaultId || entry.LogId != ref.LogId || entry.EntryId != ref.EntryId || entry.Leaf != ref.Leaf ||
			!bytes.Equal(header.GetLogId(), ref.LogId[:]) || !bytes.Equal(header.GetEntryId(), ref.EntryId[:]) ||
			!bytes.Equal(header.GetWriterSidecarId(), writerId[:]) || header.GetSeq() != ref.Seq ||
			!bytes.Equal(header.GetBodyCommitment(), ref.Commitment[:]) {
			t.Fatalf("signed entry %s differs from the landed ref", ref.EntryId)
		}
		body := &protocol.ProgramBody{}
		if err := proto.Unmarshal(entry.Body, body); err != nil || hex.EncodeToString(body.GetManifestSha256()) != wantDigest {
			t.Fatalf("stored execution digest for %s: %x, %v", ref.EntryId, body.GetManifestSha256(), err)
		}

		content := header.GetContent()
		if predecessor == nil {
			if version.Replaces != nil || len(content) != 0 || version.Source != sidecar.RecordSourceObserved {
				t.Fatalf("the observed root has a predecessor or wrong source: %+v, %v", version, content)
			}
		} else if version.Source != sidecar.RecordSourceApprover ||
			version.Replaces == nil || *version.Replaces != predecessor.EntryId || len(content) != 1 ||
			!bytes.Equal(content[0].GetRepoId(), predecessor.LogId[:]) ||
			!bytes.Equal(content[0].GetObjectId(), predecessor.EntryId[:]) ||
			!bytes.Equal(content[0].GetCommitment(), predecessor.Commitment[:]) {
			t.Fatalf("signed entry %s does not replace the proved predecessor %s", ref.EntryId, predecessor.EntryId)
		}
		return entry
	}
	land := func(record *sidecar.SidecarRecord, ref *sidecar.RecordEntryRef) {
		t.Helper()
		if err := record.Land(ctx, []*sidecar.RecordEntryRef{ref}); err != nil {
			t.Fatalf("land program entry %s: %v", ref.EntryId, err)
		}
	}

	originalRef := testPutVaultProgram(t, firstStore, program, nil, sidecar.RecordSourceObserved)
	land(firstRecord, originalRef)
	requireCurrent(observerRecord, originalRef, nil, first.sidecarId, program.Name, originalDigest)

	world.clock.Advance(time.Second)
	renamed := *program
	renamed.Name = "Renamed example"
	renamedRef := testPutVaultProgram(t, firstStore, &renamed, &originalRef.EntryId, sidecar.RecordSourceApprover)
	land(firstRecord, renamedRef)
	renamedSigned := requireCurrent(observerRecord, renamedRef, originalRef, first.sidecarId, renamed.Name, originalDigest).SignedBytes

	world.clock.Advance(time.Second)
	changed := renamed
	changed.Agents = slices.Clone(renamed.Agents)
	changed.Agents[0].Spec.Instructions = "Review a different example.\n"
	changedRef := testPutVaultProgram(t, eraserStore, &changed, &renamedRef.EntryId, sidecar.RecordSourceApprover)
	land(eraserRecord, changedRef)
	changedSigned := requireCurrent(observerRecord, changedRef, renamedRef, eraser.sidecarId, changed.Name, changedDigest).SignedBytes

	world.clock.Advance(time.Second)
	revertedRef := testPutVaultProgram(t, firstStore, &renamed, &changedRef.EntryId, sidecar.RecordSourceApprover)
	land(firstRecord, revertedRef)
	revertedEntry := requireCurrent(observerRecord, revertedRef, changedRef, first.sidecarId, renamed.Name, originalDigest)

	erasure, err := eraserRecord.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{changedRef.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	})
	if err != nil || erasure == nil || erasure.ErasureId == (sidecar.Id{}) || erasure.LogId != world.vaultId ||
		!slices.Equal(erasure.Erased, []sidecar.Id{changedRef.EntryId}) || len(erasure.Missing) != 0 {
		t.Fatalf("erase the selected execution edit: %+v, %v", erasure, err)
	}
	erasures, err := world.streams.For(eraser.sidecarId).ReadErasures(ctx, world.vaultId, 0)
	if err != nil || !slices.ContainsFunc(erasures, func(entry *sidecar.RecordStreamErasure) bool {
		return entry.ErasureId == erasure.ErasureId && entry.EraserSidecarId == eraser.sidecarId && entry.Complete
	}) {
		t.Fatalf("read the committed erasure %s: %v, %v", erasure.ErasureId, erasures, err)
	}

	coldRecord := world.device(true).open()
	coldReader := coldRecord.Reader()
	if err := coldReader.Sync(ctx, world.vaultId); err != nil {
		t.Fatal(err)
	}
	if entry, ok := coldReader.Entry(world.vaultId, changedRef.EntryId); !ok ||
		entry.State != sidecar.RecordEntryErased || entry.Body != nil || entry.Salt != nil ||
		entry.Leaf != changedRef.Leaf || !bytes.Equal(entry.SignedBytes, changedSigned) {
		t.Fatalf("the erased edit's original signed header: %t, %+v", ok, entry)
	}
	if entry, ok := coldReader.Entry(world.vaultId, revertedRef.EntryId); !ok ||
		entry.State != sidecar.RecordEntryLive || entry.BodyInvalid || entry.Leaf != revertedRef.Leaf ||
		!bytes.Equal(entry.SignedBytes, revertedEntry.SignedBytes) || !bytes.Equal(entry.Body, revertedEntry.Body) {
		t.Fatalf("the revert's retained signed entry and body: %t, %+v", ok, entry)
	}

	// The revert has a readable body, and its ancestry is unavailable.
	coldStore := testOpenProgramStore(t, coldRecord)
	edit := sidecar.ProgramPutArgs{
		Program: &renamed, Replaces: &revertedRef.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}
	if ref, err := testProgramPut(ctx, coldStore, &edit); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("a confirmed edit used the revert's unresolved ancestry: %+v, %v", ref, err)
	}
	surviving := requireCurrent(coldRecord, renamedRef, originalRef, first.sidecarId, renamed.Name, originalDigest)
	if !bytes.Equal(surviving.SignedBytes, renamedSigned) {
		t.Fatal("the surviving signed definition differs from the one read before the execution edit")
	}
	edit.Replaces = &renamedRef.EntryId
	if ref, err := testProgramPut(ctx, coldStore, &edit); err != nil || ref == nil || ref.Spooled ||
		ref.LogId != world.vaultId || ref.EntryId == (sidecar.Id{}) || ref.EntryId == renamedRef.EntryId {
		t.Fatalf("the same writer could not edit the surviving proved version: %+v, %v", ref, err)
	}
}

// The models a standing test's agents run: example-model, labeled A1, and none-model, labeled none, whose provider's
// disclosure a standing approval acknowledges by id and version.
type testStandingModels struct{}

// model's label and disclosure, an error for a model this device cannot label.
func (self testStandingModels) StandingModel(model string) (*sidecar.ProgramStandingModel, error) {
	switch model {
	case "example-model":
		return &sidecar.ProgramStandingModel{Label: sidecar.ComputeLabelA1}, nil
	case "none-model":
		return &sidecar.ProgramStandingModel{Label: sidecar.ComputeLabelNone, DisclosureId: "inference:example", DisclosureVersion: 3}, nil
	}
	return nil, fmt.Errorf("no label for model %s", model)
}

var errTestStandingAnswerLost = errors.New("the gate's answer was lost")

// A gate as a standing test sees it: pending until approved, then the effect run under the use's spend and effect
// key, as §16.6's spend runs it; with lose, the effect runs and its answer is lost on the way back.
type testStandingGate struct {
	approved   bool
	lose       bool
	approvalId sidecar.Id
	// what the person's no, or a time limit that passed, answers; nil for neither
	refusal   error
	presented [][]byte
	// the action each approval was given for, by its id
	decided   map[sidecar.Id][]byte
	effectKey []byte
	// the uses that ended with nothing done, by their effect keys: presented again, each answers that alone
	ended map[string]bool
	// what happens between the approval's use and its effect, nil for nothing
	using func()
}

// The gate's answer to one presentation of action, the person's own act, with no run or agent.
func (self *testStandingGate) authorize(ctx context.Context, action *sidecar.SidecarAction, decision *bridge.Signed) error {
	self.presented = append(self.presented, bytes.Clone(action.Canonical))
	if action.Kind != sidecar.SidecarActionProgramSchedule || action.RunId != nil || action.AgentId != nil || decision != nil {
		return sidecar.ErrSidecarActionInvalid
	}
	if self.refusal != nil {
		return self.refusal
	}
	if !self.approved {
		return &sidecar.ApprovalPendingError{ApprovalId: self.approvalId}
	}
	if self.decided == nil {
		self.decided = map[sidecar.Id][]byte{}
	}
	self.decided[self.approvalId] = bytes.Clone(action.Canonical)
	actionId := sidecar.ApprovalActionId(self.approvalId, action.Canonical)
	effectKey := sidecar.ApprovalEffectKey(self.approvalId, actionId)
	self.effectKey = effectKey[:]
	if self.ended[string(self.effectKey)] {
		action.Outcome = &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeNotDone}
		return nil
	}
	if self.using != nil {
		self.using()
	}
	ref, err := action.Effect.Run(self.spend(ctx, action.Canonical), bytes.Clone(self.effectKey))
	if self.lose {
		return errTestStandingAnswerLost
	}
	switch {
	case err == nil:
		action.Outcome = &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeDone, EffectRef: ref}
	case errors.Is(err, sidecar.ErrSidecarEffectNotDone):
		action.Outcome = &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeNotDone, Err: err}
		if self.ended == nil {
			self.ended = map[string]bool{}
		}
		self.ended[string(self.effectKey)] = true
	default:
		action.Outcome = &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeUncertain, Err: err}
	}
	return nil
}

// ctx under the spend of the approval's use of canonical.
func (self *testStandingGate) spend(ctx context.Context, canonical []byte) context.Context {
	return sidecar.WithApprovalSpendForTest(ctx, &sidecar.ApprovalSpend{ApprovalId: self.approvalId, Action: bytes.Clone(canonical)})
}

type testStandingSupportEvent struct {
	code   sidecar.SupportLogCode
	fields []sidecar.SupportLogField
}

// A support log that keeps each event for a standing test to read back, and passes it on to next.
type testStandingSupportLog struct {
	stateLock sync.Mutex
	written   []testStandingSupportEvent
	// where each event goes on to, nil for nowhere
	next sidecar.SupportLogWriter
}

// Keeps the event and passes it on.
func (self *testStandingSupportLog) Event(code sidecar.SupportLogCode, fields ...sidecar.SupportLogField) {
	next := func() sidecar.SupportLogWriter {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.written = append(self.written, testStandingSupportEvent{code: code, fields: slices.Clone(fields)})
		return self.next
	}()
	if next != nil {
		next.Event(code, fields...)
	}
}

// The events written so far, in order.
func (self *testStandingSupportLog) events() []testStandingSupportEvent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.written)
}

// The codes written so far, in order.
func (self *testStandingSupportLog) codes() []sidecar.SupportLogCode {
	events := self.events()
	codes := make([]sidecar.SupportLogCode, len(events))
	for i, event := range events {
		codes[i] = event.code
	}
	return codes
}

// Points the events on at next.
func (self *testStandingSupportLog) passTo(next sidecar.SupportLogWriter) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.next = next
}

// A member's vault holding the program a standing test schedules, and one life of the scheduling device's daemon.
type testStandingWorld struct {
	t        *testing.T
	records  *testRecordWorld
	device   *testRecordDevice
	gate     *testStandingGate
	settings *sidecar.ProgramStandingSettings
	// what the component writes to the support log, across the daemon's lives
	log      *testStandingSupportLog
	record   *sidecar.SidecarRecord
	store    *sidecar.ProgramStore
	standing *sidecar.ProgramStanding
	program  *sidecar.Program
	// the program's newest version
	ref *sidecar.RecordEntryRef
	// the member's second device, and what both devices' rights are judged by; nil for none
	phone *testRecordDevice
	auth  func() sidecar.RecordAuthView
}

// A world whose program has two agents, one on a none-labeled provider, observed as a Prompt's first version.
func newTestStandingWorld(t *testing.T) *testStandingWorld {
	t.Helper()
	records := newTestRecordWorld(t)
	world := newTestStandingDevice(t, records, records.device(true))
	world.create()
	return world
}

// The standing approvals of device, one of records' member's.
func newTestStandingDevice(t *testing.T, records *testRecordWorld, device *testRecordDevice) *testStandingWorld {
	t.Helper()
	world := &testStandingWorld{
		t:        t,
		records:  records,
		device:   device,
		gate:     &testStandingGate{approvalId: sidecar.NewId()},
		settings: sidecar.DefaultProgramStandingSettings(),
		log:      &testStandingSupportLog{},
	}
	world.open()
	return world
}

// Writes the world's program.
func (self *testStandingWorld) create() {
	self.t.Helper()
	program := testVaultProgram()
	program.Agents = append(program.Agents, sidecar.ProgramAgent{Spec: sidecar.HarnessAgentSpec{
		Name: "helper", Model: "none-model", Profile: sidecar.HarnessProfileLocal, Instructions: "Help with the example.\n",
	}, Role: "Helper"})
	self.program = program
	self.ref = self.put(program, nil, sidecar.RecordSourceObserved)
}

// A new life of the device's daemon over what its store holds: its record, program store and standing approvals.
func (self *testStandingWorld) open() {
	self.t.Helper()
	record := self.device.open()
	standing, err := sidecar.NewProgramStanding(&sidecar.ProgramStandingArgs{
		Record:     func() (*sidecar.SidecarRecord, error) { return record, nil },
		Authorize:  self.gate.authorize,
		Models:     testStandingModels{},
		SupportLog: self.log,
		Settings:   self.settings,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	sidecar.StandingReviewersForTest(standing)
	self.record = record
	self.store = testOpenProgramStore(self.t, record)
	self.standing = standing
}

// program written as the version after replaces, a second later, and landed.
func (self *testStandingWorld) put(program *sidecar.Program, replaces *sidecar.Id, source sidecar.RecordSource) *sidecar.RecordEntryRef {
	self.t.Helper()
	self.records.clock.Advance(time.Second)
	ref := testPutVaultProgram(self.t, self.store, program, replaces, source)
	if err := self.record.Land(self.t.Context(), []*sidecar.RecordEntryRef{ref}); err != nil {
		self.t.Fatal(err)
	}
	return ref
}

// The program's next version, as the person saves it after change.
func (self *testStandingWorld) edit(change func(program *sidecar.Program)) *sidecar.RecordEntryRef {
	self.t.Helper()
	program := *self.program
	program.Agents = slices.Clone(program.Agents)
	change(&program)
	self.program = &program
	self.ref = self.put(&program, &self.ref.EntryId, sidecar.RecordSourceApprover)
	return self.ref
}

// The schedule sheet's choices a standing test starts from, in the forms a person enters them.
func (self *testStandingWorld) request() *sidecar.ProgramStandingRequest {
	catchUp := 30 * time.Minute
	return &sidecar.ProgramStandingRequest{
		ProgramId:       self.program.Id,
		Trigger:         "weekly mon,tue,wed,thu,fri 07:00",
		Zone:            "Europe/Lisbon",
		RunnerSidecarId: self.device.sidecarId,
		RunnerName:      "Laptop",
		CatchUp:         &catchUp,
		Tools:           []string{"mail.send", "fetch", "calendar.write", "fetch"},
		Scope: sidecar.ProgramStandingScope{
			MailRecipients: []string{"team@bücher.example", "ops@example.com"},
			MailDomains:    []string{"Example.ORG"},
			Calendars: []*sidecar.ProgramStandingCalendar{{
				Link: testStandingCalendarLink, Target: sidecar.ProgramSha256(sha256.Sum256([]byte("team calendar"))), Label: "Team",
			}},
			Connections: []*sidecar.ProgramStandingConnection{{Label: "Tracker", Methods: []string{"post", "GET", "get"}}},
			FetchHosts:  []string{"status.example.com"},
		},
		RunBudgetNanoUsd:   2_000_000_000,
		MonthBudgetNanoUsd: 40_000_000_000,
	}
}

// The calendar link every standing test's scope names.
var testStandingCalendarLink = sidecar.NewId()

// The kind-59 versions of scheduleId the vault holds, as its reader reads them once everything journaled is pushed.
func (self *testStandingWorld) schedules(scheduleId sidecar.Id) []*protocol.ProgramScheduleBody {
	self.t.Helper()
	ctx := self.t.Context()
	if err := self.record.Flush(ctx); err != nil {
		self.t.Fatal(err)
	}
	reader := self.record.Reader()
	if err := reader.Sync(ctx, self.records.vaultId); err != nil {
		self.t.Fatal(err)
	}
	entries, _ := reader.EntriesOfKinds(self.records.vaultId, 0, sidecar.RecordKindProgramSchedule)
	bodies := []*protocol.ProgramScheduleBody{}
	for _, entry := range entries {
		body := &protocol.ProgramScheduleBody{}
		if err := proto.Unmarshal(entry.Body, body); err != nil {
			self.t.Fatal(err)
		}
		if bytes.Equal(body.GetScheduleId(), scheduleId[:]) {
			bodies = append(bodies, body)
		}
	}
	return bodies
}

// The one kind-59 version of scheduleId, its read entry and body.
func (self *testStandingWorld) schedule(scheduleId sidecar.Id) (*sidecar.RecordReadEntry, *protocol.ProgramScheduleBody) {
	self.t.Helper()
	bodies := self.schedules(scheduleId)
	if len(bodies) != 1 {
		self.t.Fatalf("%d versions of schedule %s", len(bodies), scheduleId)
	}
	entries, _ := self.record.Reader().EntriesOfKinds(self.records.vaultId, 0, sidecar.RecordKindProgramSchedule)
	for _, entry := range entries {
		body := &protocol.ProgramScheduleBody{}
		if proto.Unmarshal(entry.Body, body) == nil && bytes.Equal(body.GetScheduleId(), scheduleId[:]) {
			return entry, body
		}
	}
	self.t.Fatal("the schedule's version went")
	return nil, nil
}

// The review of request, which must build.
func (self *testStandingWorld) review(request *sidecar.ProgramStandingRequest) *sidecar.ProgramStandingReview {
	self.t.Helper()
	review, err := self.standing.Review(self.t.Context(), request)
	if err != nil {
		self.t.Fatal(err)
	}
	return review
}

// review filed and approved, the schedule's version written.
func (self *testStandingWorld) approve(review *sidecar.ProgramStandingReview) *sidecar.ProgramStandingFiled {
	self.t.Helper()
	self.gate.approved = true
	filed, err := self.standing.File(self.t.Context(), review)
	if err != nil {
		self.t.Fatal(err)
	}
	return filed
}

// The manifest hash of program.
func testStandingManifest(t *testing.T, program *sidecar.Program) sidecar.ProgramSha256 {
	t.Helper()
	digest, err := sidecar.ProgramManifestSha256(program)
	if err != nil {
		t.Fatal(err)
	}
	return sidecar.ProgramSha256(digest)
}

// The review names the fallback the person set on an agent, with the disclosure these runs acknowledge for it, and one
// this device cannot label is no review.
func TestStandingReviewNamesFallback(t *testing.T) {
	world := newTestStandingWorld(t)
	world.edit(func(program *sidecar.Program) { program.Agents[0].Spec.Fallback = "none-model" })
	name := world.program.Agents[0].Spec.Name
	for _, agent := range world.review(world.request()).Approval.Agents {
		want := sidecar.ProgramStandingFallback{}
		if agent.Name == name {
			want = sidecar.ProgramStandingFallback{Model: "none-model", Label: "none", DisclosureId: "inference:example", DisclosureVersion: 3}
		}
		if agent.Fallback != want {
			t.Fatalf("agent %s is reviewed with the fallback %+v", agent.Name, agent.Fallback)
		}
	}
	world.edit(func(program *sidecar.Program) { program.Agents[0].Spec.Fallback = "unknown-model" })
	if _, err := world.standing.Review(t.Context(), world.request()); !errors.Is(err, sidecar.ErrProgramStandingInvalid) {
		t.Fatalf("a fallback with no label was reviewed: %v", err)
	}
}

// Kind 29 holds its kind, its version and its device action alone (QD-1675), and the body holds the whole scope: the
// program, version and manifest hash; the trigger, zone, runner and windows; each agent with its model, label and
// disclosure; the tools; the outward scope in the one form a body writes; and the budgets.
func TestStandingApprovalCardFields(t *testing.T) {
	world := newTestStandingWorld(t)
	review := world.review(world.request())
	action := review.Action.Action
	device := action.GetDeviceAction()
	only := &protocol.CanonicalAction{Kind: action.GetKind(), Version: action.GetVersion(), DeviceAction: device}
	if sidecar.SidecarActionKind(action.GetKind()) != sidecar.SidecarActionProgramSchedule || action.GetVersion() != 5 || !proto.Equal(action, only) {
		t.Fatalf("kind 29 holds more than its device action: %v", action)
	}
	digest := sha256.Sum256(device.GetBody())
	if device.GetTool() != sidecar.ProgramScheduleTool || device.GetTarget() != world.program.Id.String() ||
		device.GetTitle() != "Schedule program Example" || !bytes.Equal(device.GetBodySha256(), digest[:]) ||
		!slices.Equal(device.GetLines(), review.Approval.Lines()) || len(device.GetTaintReasons()) != 0 {
		t.Fatalf("the device action %v", device)
	}
	approval, err := sidecar.ParseProgramStandingBody(device.GetBody(), nil)
	if err != nil {
		t.Fatal(err)
	}
	wantSchedule := sidecar.ProgramStandingSchedule{
		ProgramId:         world.program.Id,
		ProgramEntryId:    world.ref.EntryId,
		Name:              "Example",
		ManifestSha256:    testStandingManifest(t, world.program),
		Trigger:           "weekly mon,tue,wed,thu,fri 07:00",
		Zone:              "Europe/Lisbon",
		RunnerSidecarId:   world.device.sidecarId,
		RunnerName:        "Laptop",
		CatchUpMinutes:    30,
		PauseLimitMinutes: 24 * 60,
		ScheduleId:        approval.Schedule.ScheduleId,
	}
	if approval.Schedule != wantSchedule || approval.Schedule.ScheduleId == (sidecar.Id{}) || approval.Format != 1 {
		t.Errorf("the schedule %+v", approval.Schedule)
	}
	wantAgents := []sidecar.ProgramStandingAgent{
		{Reviewer: sidecar.ProgramStandingReviewer{Choice: "auto", Model: "fixture/reviewer", Label: "A1"}, Name: "entry", Model: "example-model", Label: "A1"},
		{Reviewer: sidecar.ProgramStandingReviewer{Choice: "auto", Model: "fixture/reviewer", Label: "A1"}, Name: "helper", Model: "none-model", Label: "none", DisclosureId: "inference:example", DisclosureVersion: 3},
	}
	if len(approval.Agents) != len(wantAgents) {
		t.Fatalf("%d agents", len(approval.Agents))
	}
	for i, agent := range approval.Agents {
		if *agent != wantAgents[i] {
			t.Errorf("agent %d: %+v", i, agent)
		}
	}
	scope := approval.Scope
	if !slices.Equal(approval.Tools, []string{"calendar.write", "fetch", "mail.send"}) ||
		!slices.Equal(scope.MailRecipients, []string{"ops@example.com", "team@xn--bcher-kva.example"}) ||
		!slices.Equal(scope.MailDomains, []string{"example.org"}) || !slices.Equal(scope.FetchHosts, []string{"status.example.com"}) {
		t.Errorf("the tools and scope %v, %+v", approval.Tools, scope)
	}
	wantCalendar := sidecar.ProgramStandingCalendar{
		Link: testStandingCalendarLink, Target: sidecar.ProgramSha256(sha256.Sum256([]byte("team calendar"))), Label: "Team",
	}
	if len(scope.Calendars) != 1 || *scope.Calendars[0] != wantCalendar {
		t.Errorf("the calendars %v", scope.Calendars)
	}
	if len(scope.Connections) != 1 || scope.Connections[0].Label != "Tracker" || !slices.Equal(scope.Connections[0].Methods, []string{"GET", "POST"}) {
		t.Errorf("the connections %v", scope.Connections)
	}
	if approval.RunBudget != (sidecar.ProgramStandingBudget{Period: 3, Amount: 2_000_000_000}) ||
		approval.MonthBudget != (sidecar.ProgramStandingBudget{Period: 2, Amount: 40_000_000_000}) || approval.Widens != nil {
		t.Errorf("the budgets %+v, %+v, widening %q", approval.RunBudget, approval.MonthBudget, approval.Widens)
	}
	// the scope as the spend will read it
	if !approval.CoversMailRecipient("team@xn--bcher-kva.example") || !approval.CoversMailRecipient("anyone@example.org") ||
		approval.CoversMailRecipient("anyone@example.com") || !approval.CoversConnection("Tracker", "POST") ||
		approval.CoversConnection("Tracker", "DELETE") || !approval.CoversCalendar(wantCalendar.Link, wantCalendar.Target) ||
		!approval.CoversFetchHost("status.example.com") || approval.CoversFetchHost("example.com") || approval.CoversTool("shell") {
		t.Error("the scope covers other than it names")
	}
	// the stored action is exactly what the daemon builds from its body, so it parses back to the same approval
	if parsed, err := sidecar.ParseProgramScheduleAction(review.Action.Bytes, nil); err != nil || parsed.Schedule != approval.Schedule {
		t.Errorf("the action did not parse back: %v", err)
	}
	// a body in another form of the same JSON is never this one
	if _, err := sidecar.ParseProgramStandingBody(append([]byte(" "), device.GetBody()...), nil); !errors.Is(err, sidecar.ErrProgramActionInvalid) {
		t.Errorf("a body in another form read: %v", err)
	}
	// an untrusted program is never scheduled, and a model with no label refuses the approval
	untrusted := newTestStandingWorld(t)
	untrusted.edit(func(program *sidecar.Program) { program.Trusted = false })
	if _, err := untrusted.standing.Review(t.Context(), untrusted.request()); !errors.Is(err, sidecar.ErrProgramStandingInvalid) {
		t.Errorf("an untrusted program's review: %v", err)
	}
	unlabeled := newTestStandingWorld(t)
	unlabeled.edit(func(program *sidecar.Program) {
		agent := program.Agents[0]
		agent.Spec.Model = "unknown-model"
		program.Agents[0] = agent
	})
	if _, err := unlabeled.standing.Review(t.Context(), unlabeled.request()); !errors.Is(err, sidecar.ErrProgramStandingInvalid) {
		t.Errorf("an unlabeled model's review: %v", err)
	}
}

// Each budget is capped by the person's ceilings (§16.4): a run at each agent's day budget times the agents and the
// device's ceiling across them, a month at each agent's month budget times the agents, and a run never past its month.
func TestStandingApprovalCapsBudgetsAtCeilings(t *testing.T) {
	ceilings := sidecar.ProgramStandingCeilingsFor(nil, 2)
	if ceilings.RunNanoUsd != 10_000_000_000 || ceilings.MonthNanoUsd != 100_000_000_000 {
		t.Fatalf("two agents' ceilings %+v", ceilings)
	}
	if many := sidecar.ProgramStandingCeilingsFor(nil, 20); many.RunNanoUsd != 50_000_000_000 || many.MonthNanoUsd != 1_000_000_000_000 {
		t.Errorf("twenty agents' ceilings %+v", many)
	}
	lowered := sidecar.DefaultBudgetSettings()
	lowered.AgentDayNanoUsd = 1_000_000_000
	if own := sidecar.ProgramStandingCeilingsFor(lowered, 2); own.RunNanoUsd != 2_000_000_000 {
		t.Errorf("a device's own day budget %+v", own)
	}
	world := newTestStandingWorld(t)
	request := world.request()
	request.RunBudgetNanoUsd = 500_000_000_000
	request.MonthBudgetNanoUsd = 5_000_000_000_000
	review := world.review(request)
	if review.Approval.RunBudget.Amount != 10_000_000_000 || review.Approval.MonthBudget.Amount != 100_000_000_000 ||
		!slices.Contains(review.Action.Action.GetDeviceAction().GetLines(), "Budget $10.00 a run and $100.00 a month") {
		t.Errorf("budgets past the ceilings: %+v, %+v", review.Approval.RunBudget, review.Approval.MonthBudget)
	}
	request.RunBudgetNanoUsd = 8_000_000_000
	request.MonthBudgetNanoUsd = 3_000_000_000
	if review := world.review(request); review.Approval.RunBudget.Amount != 3_000_000_000 || review.Approval.MonthBudget.Amount != 3_000_000_000 {
		t.Errorf("a run past its month: %+v, %+v", review.Approval.RunBudget, review.Approval.MonthBudget)
	}
	// an approval built by hand past its month is never an action
	approval := *review.Approval
	approval.RunBudget.Amount = approval.MonthBudget.Amount + 1
	if _, err := sidecar.NewProgramScheduleAction(&approval, nil); !errors.Is(err, sidecar.ErrProgramActionInvalid) {
		t.Errorf("a run's budget past its month built: %v", err)
	}
}

// A malformed choice never reaches a card, a confirmation prompt or the journal.
func TestStandingApprovalRefusesInvalidTriggers(t *testing.T) {
	ctx := t.Context()
	world := newTestStandingWorld(t)
	for _, fields := range [][2]string{
		{"daily 25:00", "UTC"}, {"every weekday at 07:00", "Europe/Lisbon"},
		{"every 25h", "UTC"}, {"once 2026-02-29 06:30", "Europe/Lisbon"},
		{"weekly mon 07:00", "posixrules"}, {"daily 07:00", "america/new_york"},
	} {
		request := world.request()
		request.Trigger, request.Zone = fields[0], fields[1]
		if review, err := world.standing.Review(ctx, request); review != nil ||
			!errors.Is(err, sidecar.ErrProgramStandingInvalid) || !errors.Is(err, sidecar.ErrProgramTriggerInvalid) {
			t.Errorf("review of %q in %q: %v", request.Trigger, request.Zone, err)
		}
	}
	if len(world.gate.presented) != 0 {
		t.Fatal("an invalid review reached the gate")
	}
}

// Equivalent calendars can have different signed bytes. The gate must see exactly the choices
// reviewed, and the schedule must still match both fields when the runner checks it.
func TestStandingApprovalBindsTriggerAndZone(t *testing.T) {
	ctx := t.Context()
	world := newTestStandingWorld(t)
	request := world.request()
	request.Trigger, request.Zone = "weekly wed,mon 07:00", "US/Eastern"
	review := world.review(request)
	original := bytes.Clone(review.Action.Bytes)
	changed := *review.Approval
	changed.Schedule.Trigger = "weekly mon,wed 07:00"
	other, err := sidecar.NewProgramScheduleAction(&changed, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, attempt := range []*sidecar.ProgramStandingReview{
		{Approval: &changed, Action: review.Action},
		{Approval: review.Approval, Action: other},
		{Approval: review.Approval, Action: &sidecar.StoredCanonicalAction{Bytes: original, Action: other.Action}},
		{Approval: review.Approval, Action: &sidecar.StoredCanonicalAction{Bytes: other.Bytes, Action: review.Action.Action}},
	} {
		if filed, err := world.standing.File(ctx, attempt); filed != nil || !errors.Is(err, sidecar.ErrProgramStandingInvalid) {
			t.Errorf("filed a different schedule: %v", err)
		}
	}
	if len(world.gate.presented) != 0 || len(world.schedules(review.Approval.Schedule.ScheduleId)) != 0 {
		t.Fatal("a mismatched review reached the gate or the vault")
	}
	filed := world.approve(review)
	_, schedule := world.schedule(filed.ScheduleId)
	if len(world.gate.presented) != 1 || !bytes.Equal(world.gate.presented[0], original) ||
		schedule.GetTrigger() != request.Trigger || schedule.GetZone() != request.Zone {
		t.Fatal("the gate or the journal changed the trigger or zone")
	}
	if start, err := world.standing.Check(ctx, world.gate.approvalId, original, schedule); err != nil ||
		start == nil || start.Verdict != sidecar.ProgramStandingProceed {
		t.Fatalf("the exact reviewed schedule: %+v, %v", start, err)
	}
	reordered := proto.Clone(schedule).(*protocol.ProgramScheduleBody)
	reordered.Trigger = changed.Schedule.Trigger
	renamed := proto.Clone(schedule).(*protocol.ProgramScheduleBody)
	renamed.Zone = "America/New_York"
	for _, body := range []*protocol.ProgramScheduleBody{reordered, renamed} {
		if start, err := world.standing.Check(ctx, world.gate.approvalId, original, body); err != nil ||
			start == nil || start.Verdict != sidecar.ProgramStandingNotCovered {
			t.Errorf("a different spelling at start: %+v, %v", start, err)
		}
	}
}

// A runner with tighter bounds refuses the same approved interval before filing and at start.
// Recovery still finds the completed use by its original action id.
func TestStandingApprovalRechecksTriggerLimits(t *testing.T) {
	ctx := t.Context()
	world := newTestStandingWorld(t)
	request := world.request()
	request.Trigger = "every 2h"
	review := world.review(request)
	filed := world.approve(review)
	_, schedule := world.schedule(filed.ScheduleId)
	settings := sidecar.DefaultProgramSettings()
	settings.EveryMinHours = 3
	runner, err := sidecar.NewProgramStanding(&sidecar.ProgramStandingArgs{
		Record:    func() (*sidecar.SidecarRecord, error) { return world.record, nil },
		Authorize: world.gate.authorize, Models: testStandingModels{}, Program: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	sidecar.StandingReviewersForTest(runner)
	if fresh, err := runner.Review(ctx, request); fresh != nil || !errors.Is(err, sidecar.ErrProgramTriggerInvalid) {
		t.Fatalf("review outside the runner's bounds: %v", err)
	}
	if again, err := runner.Rereview(ctx, review.Action.Bytes); again != nil || !errors.Is(err, sidecar.ErrProgramTriggerInvalid) {
		t.Fatalf("rereview outside the runner's bounds: %v", err)
	}
	if again, err := runner.File(ctx, review); again != nil || !errors.Is(err, sidecar.ErrProgramTriggerInvalid) ||
		len(world.gate.presented) != 1 {
		t.Fatalf("an earlier review reached the gate after the limits changed: %v", err)
	}
	if start, err := runner.Check(ctx, world.gate.approvalId, review.Action.Bytes, schedule); err != nil ||
		start == nil || start.Verdict != sidecar.ProgramStandingNotCovered || start.Version != nil {
		t.Fatalf("the runner's interval check: %+v, %v", start, err)
	}
	spend := world.gate.spend(ctx, review.Action.Bytes)
	outcome, err := runner.Lookup(spend, review.Action.Bytes, world.gate.effectKey)
	if err != nil || outcome == nil || outcome.State != sidecar.ApprovalOutcomeDone ||
		!bytes.Equal(outcome.EffectRef, filed.ScheduleEntryId[:]) || len(world.schedules(filed.ScheduleId)) != 1 {
		t.Fatalf("the existing schedule's effect: %+v, %v", outcome, err)
	}
}

// Approved, the effect writes the schedule's version once, naming the approval and the manifest hash under the use's
// action id; a retry finds it; and after a crash between the write and the answer, the Lookup finds it from the stored
// action and the key alone, and the retry writes no second one.
func TestStandingApprovalEffectWritesScheduleOnce(t *testing.T) {
	ctx := t.Context()
	world := newTestStandingWorld(t)
	review := world.review(world.request())
	scheduleId := review.Approval.Schedule.ScheduleId
	pending := &sidecar.ApprovalPendingError{}
	if _, err := world.standing.File(ctx, review); !errors.As(err, &pending) || pending.ApprovalId != world.gate.approvalId {
		t.Fatalf("filed before approval: %v", err)
	}
	if bodies := world.schedules(scheduleId); len(bodies) != 0 {
		t.Fatalf("%d versions before approval", len(bodies))
	}
	filed := world.approve(review)
	entry, body := world.schedule(scheduleId)
	actionId := sidecar.ApprovalActionId(world.gate.approvalId, review.Action.Bytes)
	header := entry.Header.Header
	manifest := testStandingManifest(t, world.program)
	if filed.ScheduleId != scheduleId || filed.ScheduleEntryId != entry.EntryId || !bytes.Equal(header.GetActionId(), actionId[:]) ||
		sidecar.RecordSource(header.GetSource()) != sidecar.RecordSourceApprover ||
		!bytes.Equal(header.GetWriterSidecarId(), world.device.sidecarId[:]) {
		t.Fatalf("the version %+v, header %v", filed, header)
	}
	want := &protocol.ProgramScheduleBody{
		ScheduleId:        scheduleId[:],
		ProgramId:         world.program.Id[:],
		Trigger:           "weekly mon,tue,wed,thu,fri 07:00",
		Zone:              "Europe/Lisbon",
		RunnerSidecarId:   world.device.sidecarId[:],
		CatchUpMinutes:    30,
		PauseLimitMinutes: 24 * 60,
		ApprovalId:        world.gate.approvalId[:],
		ManifestSha256:    manifest[:],
		State:             1,
	}
	if !proto.Equal(body, want) {
		t.Fatalf("the schedule's body %v", body)
	}
	if again, err := world.standing.File(ctx, review); err != nil || *again != *filed || len(world.schedules(scheduleId)) != 1 {
		t.Fatalf("a retry of the same use: %+v, %v", again, err)
	}

	// a crash between the write and the answer: another approval's use, its effect not waiting for the push
	world.settings.LandTimeout = 0
	world.open()
	second := world.review(world.request())
	world.gate.approvalId = sidecar.NewId()
	world.gate.lose = true
	if _, err := world.standing.File(ctx, second); !errors.Is(err, errTestStandingAnswerLost) {
		t.Fatalf("the use whose answer was lost: %v", err)
	}
	effectKey := world.gate.effectKey
	world.open()
	spendCtx := world.gate.spend(ctx, second.Action.Bytes)
	outcome, err := world.standing.Lookup(spendCtx, second.Action.Bytes, effectKey)
	if err != nil || outcome.State != sidecar.ApprovalOutcomeDone {
		t.Fatalf("the Lookup after the crash: %+v, %v", outcome, err)
	}
	other := sha256.Sum256([]byte("another use"))
	if outcome, err := world.standing.Lookup(spendCtx, second.Action.Bytes, other[:]); err != nil || outcome.State != sidecar.ApprovalOutcomeNotDone {
		t.Errorf("a key that is not the approval's use: %+v, %v", outcome, err)
	}
	if outcome, err := world.standing.Lookup(ctx, second.Action.Bytes, effectKey); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Errorf("a Lookup with no spend: %+v, %v", outcome, err)
	}
	world.gate.lose = false
	retried, err := world.standing.File(ctx, second)
	if err != nil || !bytes.Equal(retried.ScheduleEntryId[:], outcome.EffectRef) {
		t.Fatalf("the retry after the crash: %+v, %v", retried, err)
	}
	if bodies := world.schedules(second.Approval.Schedule.ScheduleId); len(bodies) != 1 {
		t.Fatalf("%d versions after the retry", len(bodies))
	}
	// a use whose Lookup finds nothing in a whole view reads not_done
	third := world.review(world.request())
	world.gate.approvalId = sidecar.NewId()
	thirdKey := sidecar.ApprovalEffectKey(world.gate.approvalId, sidecar.ApprovalActionId(world.gate.approvalId, third.Action.Bytes))
	if outcome, err := world.standing.Lookup(world.gate.spend(ctx, third.Action.Bytes), third.Action.Bytes, thirdKey[:]); err != nil ||
		outcome.State != sidecar.ApprovalOutcomeNotDone {
		t.Errorf("a use never run: %+v, %v", outcome, err)
	}
}

// A changed manifest voids the approval (§29.10): the next run's start pauses, a request approved after the change
// writes nothing, a new kind 29 naming the new hash is built, and a revert does not restore the approval; and an
// approval naming another manifest hash never starts a run.
func TestChangedManifestPausesNextRun(t *testing.T) {
	ctx := t.Context()
	world := newTestStandingWorld(t)
	review := world.review(world.request())
	approvalId := world.gate.approvalId
	world.approve(review)
	_, schedule := world.schedule(review.Approval.Schedule.ScheduleId)
	start, err := world.standing.Check(ctx, approvalId, review.Action.Bytes, schedule)
	if err != nil || start.Verdict != sidecar.ProgramStandingProceed || start.Version.EntryId != world.ref.EntryId {
		t.Fatalf("the run's start before the change: %+v, %v", start, err)
	}
	// a request filed before the change and approved after it
	world.gate.approved = false
	world.gate.approvalId = sidecar.NewId()
	waiting := world.review(world.request())
	pending := &sidecar.ApprovalPendingError{}
	if _, err := world.standing.File(ctx, waiting); !errors.As(err, &pending) {
		t.Fatalf("the request before the change: %v", err)
	}
	original := world.program
	changed := world.edit(func(program *sidecar.Program) {
		agent := program.Agents[0]
		agent.Spec.Instructions = "Review a different example.\n"
		program.Agents[0] = agent
	})
	start, err = world.standing.Check(ctx, approvalId, review.Action.Bytes, schedule)
	if err != nil || start.Verdict != sidecar.ProgramStandingChanged || start.Version.EntryId != changed.EntryId {
		t.Fatalf("the run's start after the change: %+v, %v", start, err)
	}
	world.gate.approved = true
	if _, err := world.standing.File(ctx, waiting); !errors.Is(err, sidecar.ErrSidecarEffectNotDone) {
		t.Errorf("an approval of the earlier manifest wrote: %v", err)
	}
	if bodies := world.schedules(waiting.Approval.Schedule.ScheduleId); len(bodies) != 0 {
		t.Errorf("%d versions under a void approval", len(bodies))
	}
	// the new kind 29, for the same schedule, naming the new hash, its lines saying what widens
	rereview, err := world.standing.Rereview(ctx, review.Action.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	manifest := testStandingManifest(t, world.program)
	widens := "the program's manifest SHA-256 " + manifest.String() + ", from " + review.Approval.Schedule.ManifestSha256.String()
	if rereview.Approval.Schedule.ManifestSha256 != manifest || rereview.Approval.Schedule.ProgramEntryId != changed.EntryId ||
		rereview.Approval.Schedule.ScheduleId != review.Approval.Schedule.ScheduleId || !slices.Equal(rereview.Approval.Widens, []string{widens}) ||
		!slices.Contains(rereview.Action.Action.GetDeviceAction().GetLines(), "Widens: "+widens) {
		t.Errorf("the new approval %+v, widening %q", rereview.Approval.Schedule, rereview.Approval.Widens)
	}
	// reverting the change leaves the changed version in the history: still paused
	world.edit(func(program *sidecar.Program) { program.Agents = slices.Clone(original.Agents) })
	if testStandingManifest(t, world.program) != review.Approval.Schedule.ManifestSha256 {
		t.Fatal("the revert has another manifest")
	}
	if start, err := world.standing.Check(ctx, approvalId, review.Action.Bytes, schedule); err != nil || start.Verdict != sidecar.ProgramStandingChanged {
		t.Errorf("the run's start after a revert: %+v, %v", start, err)
	}
	// a schedule's version naming another hash than its approval, or another approval, never starts a run
	other := proto.Clone(schedule).(*protocol.ProgramScheduleBody)
	other.ManifestSha256 = manifest[:]
	foreign := proto.Clone(schedule).(*protocol.ProgramScheduleBody)
	foreign.ApprovalId = pending.ApprovalId[:]
	paused := proto.Clone(schedule).(*protocol.ProgramScheduleBody)
	paused.State = 2
	for _, body := range []*protocol.ProgramScheduleBody{other, foreign, paused, nil} {
		if start, err := world.standing.Check(ctx, approvalId, review.Action.Bytes, body); err != nil || start.Verdict != sidecar.ProgramStandingNotCovered {
			t.Errorf("a schedule the approval does not cover: %+v, %v", start, err)
		}
	}
}

// What QD-1514's manifest leaves out, a name, a description or a star, keeps the approval: the next run proceeds on
// the newest version. Trust is left out too, yet an untrusted program never runs.
func TestRenamedProgramKeepsApproval(t *testing.T) {
	ctx := t.Context()
	world := newTestStandingWorld(t)
	review := world.review(world.request())
	approvalId := world.gate.approvalId
	world.approve(review)
	_, schedule := world.schedule(review.Approval.Schedule.ScheduleId)
	renamed := world.edit(func(program *sidecar.Program) {
		program.Name = "Renamed example"
		program.Description = "Now described"
		program.Favorite = true
	})
	start, err := world.standing.Check(ctx, approvalId, review.Action.Bytes, schedule)
	if err != nil || start.Verdict != sidecar.ProgramStandingProceed || start.Version.EntryId != renamed.EntryId ||
		start.Version.Program.Name != "Renamed example" {
		t.Fatalf("the run's start after a rename: %+v, %v", start, err)
	}
	world.edit(func(program *sidecar.Program) { program.Trusted = false })
	if start, err := world.standing.Check(ctx, approvalId, review.Action.Bytes, schedule); err != nil ||
		start.Verdict != sidecar.ProgramStandingNotCovered {
		t.Errorf("the run's start once untrusted: %+v, %v", start, err)
	}
}

// Widening a schedule is a new kind 29 whose card shows what widens, filed for the person's approval.
func TestWideningFilesKind29(t *testing.T) {
	world := newTestStandingWorld(t)
	approved := world.review(world.request())
	world.approve(approved)
	request := world.request()
	request.ScheduleId = approved.Approval.Schedule.ScheduleId
	request.Previous = approved.Approval
	catchUp := 2 * time.Hour
	request.CatchUp = &catchUp
	request.Tools = append(request.Tools, "shell")
	request.Scope.MailRecipients = append(request.Scope.MailRecipients, "boss@example.net", "someone@example.org")
	request.Scope.Connections[0].Methods = append(request.Scope.Connections[0].Methods, "DELETE")
	request.Scope.FetchHosts = append(request.Scope.FetchHosts, "news.example.com")
	request.RunBudgetNanoUsd = 3_000_000_000
	widened := world.review(request)
	want := []string{
		"catch-up window 120 minutes, from 30",
		"tool shell",
		"mail to boss@example.net",
		"connection Tracker with DELETE",
		"fetch from news.example.com",
		"budget $3.00 a run, from $2.00",
	}
	if !slices.Equal(widened.Approval.Widens, want) {
		t.Fatalf("what widens %q", widened.Approval.Widens)
	}
	lines := widened.Action.Action.GetDeviceAction().GetLines()
	for _, line := range want {
		if !slices.Contains(lines, "Widens: "+line) {
			t.Errorf("the card does not show %q", line)
		}
	}
	world.gate.approved = false
	world.gate.approvalId = sidecar.NewId()
	pending := &sidecar.ApprovalPendingError{}
	if _, err := world.standing.File(t.Context(), widened); !errors.As(err, &pending) {
		t.Fatalf("the widening was not filed for approval: %v", err)
	}
	filed, err := sidecar.ParseProgramScheduleAction(world.gate.presented[len(world.gate.presented)-1], nil)
	if err != nil || filed.Schedule.ScheduleId != approved.Approval.Schedule.ScheduleId || len(filed.Widens) != len(want) {
		t.Errorf("the filed widening %+v, %v", filed, err)
	}
}

// Narrowing a schedule, or keeping it as it is, widens nothing, so it needs no new approval: a recipient at a domain
// already covered included, and a version with narrower windows, which the person writes with no approval, still
// runs under the approval. Another schedule or program is never a narrowing, and a wider window never runs.
func TestNarrowingNeedsNoApproval(t *testing.T) {
	ctx := t.Context()
	world := newTestStandingWorld(t)
	review := world.review(world.request())
	approved := review.Approval
	world.approve(review)
	_, schedule := world.schedule(approved.Schedule.ScheduleId)
	narrower := proto.Clone(schedule).(*protocol.ProgramScheduleBody)
	narrower.CatchUpMinutes = 10
	narrower.PauseLimitMinutes = 120
	if start, err := world.standing.Check(ctx, world.gate.approvalId, review.Action.Bytes, narrower); err != nil ||
		start.Verdict != sidecar.ProgramStandingProceed {
		t.Errorf("a version with narrower windows: %+v, %v", start, err)
	}
	wider := proto.Clone(schedule).(*protocol.ProgramScheduleBody)
	wider.CatchUpMinutes = 31
	if start, err := world.standing.Check(ctx, world.gate.approvalId, review.Action.Bytes, wider); err != nil ||
		start.Verdict != sidecar.ProgramStandingNotCovered {
		t.Errorf("a version with a wider window: %+v, %v", start, err)
	}
	if widens := sidecar.ProgramStandingWidens(approved, approved); len(widens) != 0 {
		t.Errorf("the same scope widens %q", widens)
	}
	request := world.request()
	request.ScheduleId = approved.Schedule.ScheduleId
	catchUp := 10 * time.Minute
	pauseLimit := 2 * time.Hour
	request.CatchUp = &catchUp
	request.PauseLimit = &pauseLimit
	request.Tools = []string{"mail.send"}
	request.Scope = sidecar.ProgramStandingScope{
		MailRecipients: []string{"ops@example.com", "someone@example.org"},
		Connections:    []*sidecar.ProgramStandingConnection{{Label: "Tracker", Methods: []string{"GET"}}},
	}
	request.RunBudgetNanoUsd = 1_000_000_000
	request.MonthBudgetNanoUsd = 10_000_000_000
	narrowed := world.review(request).Approval
	if widens := sidecar.ProgramStandingWidens(approved, narrowed); len(widens) != 0 {
		t.Errorf("a narrower scope widens %q", widens)
	}
	if widens := sidecar.ProgramStandingWidens(narrowed, approved); len(widens) == 0 {
		t.Error("the wider scope widens nothing over the narrower")
	}
	other := *narrowed
	other.Schedule.ScheduleId = sidecar.NewId()
	if widens := sidecar.ProgramStandingWidens(approved, &other); len(widens) != 1 {
		t.Errorf("another schedule %q", widens)
	}
}

// The approval binds the program's history since the reviewed version, not its bytes alone: a second writer's
// change, reverted and then erased, leaves the ordinary read showing the reviewed version again, yet the effect holds,
// writing nothing, and a run's start pauses, while the history since it cannot be proved; once the person saves a
// version after it, a fresh approval names that version and runs.
func TestStandingApprovalHoldsWhileHistoryUnproved(t *testing.T) {
	ctx := t.Context()
	world := newTestStandingWorld(t)
	reviewed := world.ref
	original := world.program
	review := world.review(world.request())
	eraser, _ := world.records.eraserDevice()
	eraserRecord := eraser.open()
	eraserStore := testOpenProgramStore(t, eraserRecord)
	changed := *original
	changed.Agents = slices.Clone(original.Agents)
	agent := changed.Agents[0]
	agent.Spec.Instructions = "Review a different example.\n"
	changed.Agents[0] = agent
	world.records.clock.Advance(time.Second)
	changedRef := testPutVaultProgram(t, eraserStore, &changed, &reviewed.EntryId, sidecar.RecordSourceApprover)
	if err := eraserRecord.Land(ctx, []*sidecar.RecordEntryRef{changedRef}); err != nil {
		t.Fatal(err)
	}
	world.put(original, &changedRef.EntryId, sidecar.RecordSourceApprover)
	erasure, err := eraserRecord.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.records.vaultId, EntryIds: []sidecar.Id{changedRef.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	})
	if err != nil || !slices.Equal(erasure.Erased, []sidecar.Id{changedRef.EntryId}) {
		t.Fatalf("erase the change: %+v, %v", erasure, err)
	}
	world.open()
	if current, err := world.store.Get(ctx, original.Id); err != nil || current.EntryId != reviewed.EntryId {
		t.Fatalf("the ordinary read after the erasure: %+v, %v", current, err)
	}
	world.gate.approved = true
	if _, err := world.standing.File(ctx, review); !errors.Is(err, sidecar.ErrSidecarEffectNotDone) || !strings.Contains(err.Error(), "cannot be proved") {
		t.Errorf("the effect over an unproved history: %v", err)
	}
	if bodies := world.schedules(review.Approval.Schedule.ScheduleId); len(bodies) != 0 {
		t.Fatalf("%d versions over an unproved history", len(bodies))
	}
	manifest := testStandingManifest(t, original)
	schedule := &protocol.ProgramScheduleBody{
		ScheduleId: review.Approval.Schedule.ScheduleId[:], ProgramId: original.Id[:], Trigger: "weekly mon,tue,wed,thu,fri 07:00", Zone: "Europe/Lisbon",
		RunnerSidecarId: world.device.sidecarId[:], CatchUpMinutes: 30, PauseLimitMinutes: 24 * 60, ApprovalId: world.gate.approvalId[:],
		ManifestSha256: manifest[:], State: 1,
	}
	if start, err := world.standing.Check(ctx, world.gate.approvalId, review.Action.Bytes, schedule); err != nil ||
		start.Verdict != sidecar.ProgramStandingUnproved {
		t.Errorf("a run's start over an unproved history: %+v, %v", start, err)
	}
	if codes := world.log.codes(); !slices.Contains(codes, sidecar.SupportLogCodeProgramsStandingEffectHeld) ||
		!slices.Contains(codes, sidecar.SupportLogCodeProgramsStandingStartUnproved) {
		t.Errorf("the support log over an unproved history %v", codes)
	}
	if _, err := world.standing.Review(ctx, world.request()); !errors.Is(err, sidecar.ErrProgramStandingHistoryUnproved) {
		t.Errorf("a review of a version with successors: %v", err)
	}
	// the person saves the program again after the version that survives
	world.ref = reviewed
	world.program = original
	saved := world.edit(func(program *sidecar.Program) { program.Description = "Saved again" })
	world.gate.approvalId = sidecar.NewId()
	fresh := world.review(world.request())
	if fresh.Approval.Schedule.ProgramEntryId != saved.EntryId {
		t.Fatalf("the fresh approval names %s", fresh.Approval.Schedule.ProgramEntryId)
	}
	world.approve(fresh)
	_, freshSchedule := world.schedule(fresh.Approval.Schedule.ScheduleId)
	if start, err := world.standing.Check(ctx, world.gate.approvalId, fresh.Action.Bytes, freshSchedule); err != nil ||
		start.Verdict != sidecar.ProgramStandingProceed || start.Version.EntryId != saved.EntryId {
		t.Errorf("a run's start under the fresh approval: %+v, %v", start, err)
	}
}

// The normal entry: a standing approval reviewed on the person's device, filed through Sidecar.Authorize into §16.6's
// gate as the person's own act, its card rendered whole for the approver, approved on the member's phone, and the
// schedule's version written once by the effect the gate spends the decision on; the component each Sidecar
// constructs refuses where its record holds no vault.
func TestStandingApprovalThroughTheGate(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	ctx := net.Context()
	laptop, err := net.AddSidecar("laptop", nil)
	if err != nil {
		t.Fatal(err)
	}
	running := laptop.Sidecar()
	component, err := running.ProgramStanding()
	if err != nil || component == nil {
		t.Fatalf("the Sidecar's standing approvals: %v", err)
	}
	if _, err := component.Review(ctx, &sidecar.ProgramStandingRequest{ProgramId: sidecar.NewId()}); err == nil {
		t.Error("a Sidecar whose record holds no vault reviewed a schedule")
	}
	approvals, err := sidecartest.NewApprovalWorld(net, "standing")
	if err != nil {
		t.Fatal(err)
	}
	world := newTestStandingWorld(t)
	var standing *sidecar.ProgramStanding
	store := sidecartest.NewFakeStore().Root()
	settings := sidecar.DefaultSidecarSettings().Mcp
	ledger, err := sidecar.NewApprovalLedger(store, settings, net.Clock())
	if err != nil {
		t.Fatal(err)
	}
	args := &sidecar.ApprovalArgs{
		SidecarId: approvals.Laptop.SidecarId,
		Ledger:    ledger,
		Approvals: approvals.Log(),
		Runs:      sidecartest.NewFakeRunView(),
		States:    func() (sidecar.ApprovalStates, error) { return approvals.State(), nil },
		Clock:     net.Clock(),
		Settings:  settings,
	}
	inbox, err := sidecar.NewApprovalInbox(args)
	if err != nil {
		t.Fatal(err)
	}
	router, err := sidecar.NewApprovalRouter(args, inbox)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := sidecar.NewApprovalGate(args, inbox, router, &sidecar.ApprovalGateArgs{
		Lookups: func(kind sidecar.SidecarActionKind) sidecar.SidecarEffectLookup {
			if kind != sidecar.SidecarActionProgramSchedule {
				return nil
			}
			return standing.Lookup
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer running.InstallGate(gate)()
	standing, err = sidecar.NewProgramStanding(&sidecar.ProgramStandingArgs{
		Record:    func() (*sidecar.SidecarRecord, error) { return world.record, nil },
		Authorize: running.Authorize,
		Models:    testStandingModels{},
	})
	if err != nil {
		t.Fatal(err)
	}
	sidecar.StandingReviewersForTest(standing)
	review, err := standing.Review(ctx, world.request())
	if err != nil {
		t.Fatal(err)
	}
	pending := &sidecar.ApprovalPendingError{}
	if _, err := standing.File(ctx, review); !errors.As(err, &pending) {
		t.Fatalf("the filing: %v", err)
	}
	request := approvals.Log().Request(pending.ApprovalId)
	if request == nil || !bytes.Equal(request.Action.Bytes, review.Action.Bytes) || len(request.Request.GetRunId()) != 0 ||
		len(request.Request.GetAgentId()) != 0 || request.Request.GetSummary() != "Schedule program Example" {
		t.Fatalf("the filed request %v", request)
	}
	render := sidecar.RenderApprovalRequestCompute(&sidecar.ApprovalComputeRenderArgs{
		Request: request, Disclosures: testStandingDisclosures{"inference:example": "Example runs the model outside any enclave"},
	})
	if render.Unshown || !strings.HasPrefix(render.Meaning, "Give program Example standing approval") {
		t.Fatalf("the approver's card: %q\n%s", render.Meaning, render.Text())
	}
	if bodies := world.schedules(review.Approval.Schedule.ScheduleId); len(bodies) != 0 {
		t.Fatalf("%d versions before the approval", len(bodies))
	}
	decision, err := approvals.SignDecision(pending.ApprovalId, 1, net.Clock().Now().Add(time.Hour), approvals.Phone, approvals.State().Pin())
	if err != nil {
		t.Fatal(err)
	}
	if err := approvals.Deliver(ctx, pending.ApprovalId, decision); err != nil {
		t.Fatal(err)
	}
	if err := gate.Inbox().Poll(ctx); err != nil {
		t.Fatal(err)
	}
	filed, err := standing.File(ctx, review)
	if err != nil {
		t.Fatal(err)
	}
	entry, body := world.schedule(review.Approval.Schedule.ScheduleId)
	actionId := sidecar.ApprovalActionId(pending.ApprovalId, review.Action.Bytes)
	if filed.ScheduleEntryId != entry.EntryId || !bytes.Equal(body.GetApprovalId(), pending.ApprovalId[:]) ||
		!bytes.Equal(entry.Header.Header.GetActionId(), actionId[:]) {
		t.Fatalf("the written version %+v, %v", filed, body)
	}
	// the use spent, a retry answers its outcome and writes nothing more
	again, err := standing.File(ctx, review)
	if err != nil || *again != *filed || len(world.schedules(review.Approval.Schedule.ScheduleId)) != 1 {
		t.Fatalf("a retry after the use: %+v, %v", again, err)
	}
	start, err := standing.Check(ctx, pending.ApprovalId, review.Action.Bytes, body)
	if err != nil || start.Verdict != sidecar.ProgramStandingProceed {
		t.Errorf("the first run's start: %+v, %v", start, err)
	}
}

// Disclosure summary lines by id, as an approver's device renders them.
type testStandingDisclosures map[string]string

// The line for id, or an error for an id the policy does not carry.
func (self testStandingDisclosures) ApprovalDisclosureLine(id string) (string, error) {
	line, ok := self[id]
	if !ok {
		return "", errors.New("no such disclosure")
	}
	return line, nil
}

func init() {
	registerProgramsSupportLogCanaryPart("standing", testStandingSupportLogCanary)
}

// The programs component's inputs driven with the support log's canary corpus (support_log_canary_test.go): the
// program's name and description, the schedule sheet's texts, an agent's instructions and the approvals' ids are
// canaries, through every standing code testStandingSupportLogDrive writes, so none reaches a ring or a bundle.
func testStandingSupportLogCanary(t *testing.T, log *sidecar.SupportLog) {
	ids := []sidecar.Id{}
	for _, raw := range sidecar.SupportLogCanaryIdsForTest() {
		id, err := sidecar.IdFromBytes(raw)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	testStandingSupportLogDrive(t, log, sidecar.SupportLogCanaryStringsForTest(), ids)
}

// A standing approval driven through every code its component writes but standing_start_unproved
// (TestStandingApprovalHoldsWhileHistoryUnproved's): filed and pending, approved and written, retried and found, a
// run's start the approval does not cover, a Lookup with no spend, a read failure at start and during the effect,
// and, once the program changed, a paused start and a later approval's held effect. texts[0], [4] and [7] to [10]
// name the program, the schedule and its scope, and approvalIds[0] and [1] the approvals. Answers the codes the
// component wrote, each event also passed on to next.
func testStandingSupportLogDrive(t *testing.T, next sidecar.SupportLogWriter, texts []string, approvalIds []sidecar.Id) []sidecar.SupportLogCode {
	t.Helper()
	ctx := t.Context()
	world := newTestStandingWorld(t)
	world.log.passTo(next)
	world.edit(func(program *sidecar.Program) {
		program.Name = texts[0]
		program.Description = texts[9]
	})
	request := world.request()
	// The canaries are intentionally outside the trigger grammar. They must stay out of
	// refusals and logs, and still travel in free text on the valid path below.
	request.Trigger = texts[0]
	request.Zone = texts[7]
	if review, err := world.standing.Review(ctx, request); review != nil || !errors.Is(err, sidecar.ErrProgramTriggerInvalid) ||
		strings.Contains(err.Error(), texts[0]) || strings.Contains(err.Error(), texts[7]) {
		t.Fatal("the malformed schedule was accepted or repeated a private value")
	}
	request = world.request()
	request.RunnerName = texts[8] + " " + texts[7]
	request.Scope.MailRecipients = []string{texts[4]}
	request.Scope.Calendars[0].Label = texts[9]
	request.Scope.Connections = []*sidecar.ProgramStandingConnection{{Label: texts[10], Methods: []string{"POST"}}}
	world.gate.approvalId = approvalIds[0]
	review := world.review(request)
	pending := &sidecar.ApprovalPendingError{}
	if _, err := world.standing.File(ctx, review); !errors.As(err, &pending) {
		t.Fatalf("the filing: %v", err)
	}
	world.approve(review)
	if _, err := world.standing.File(ctx, review); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	_, schedule := world.schedule(review.Approval.Schedule.ScheduleId)
	wider := proto.Clone(schedule).(*protocol.ProgramScheduleBody)
	wider.CatchUpMinutes += 1
	if start, err := world.standing.Check(ctx, approvalIds[0], review.Action.Bytes, wider); err != nil ||
		start.Verdict != sidecar.ProgramStandingNotCovered {
		t.Fatalf("a start the approval does not cover: %+v, %v", start, err)
	}
	key := sha256.Sum256([]byte(texts[0]))
	if outcome, err := world.standing.Lookup(ctx, review.Action.Bytes, key[:]); err != nil || outcome.State != sidecar.ApprovalOutcomeUncertain {
		t.Fatalf("a Lookup with no spend: %+v, %v", outcome, err)
	}
	beforeReadFailures := len(world.log.events())
	world.device.tap.setDown(true)
	if start, err := world.standing.Check(ctx, approvalIds[0], review.Action.Bytes, schedule); start != nil || err != errTestRecordEvsDown {
		t.Fatalf("a start whose program history cannot be read: %+v, %v", start, err)
	}
	world.gate.approvalId = approvalIds[1]
	if filed, err := world.standing.File(ctx, review); filed != nil || err != errTestRecordEvsDown {
		t.Fatalf("an effect whose vault cannot be read: %+v, %v", filed, err)
	}
	world.device.tap.setDown(false)
	readFailures := world.log.events()[beforeReadFailures:]
	if len(readFailures) != 2 {
		t.Fatalf("got %d events for two vault read failures", len(readFailures))
	}
	for i, event := range readFailures {
		wantFields := []sidecar.SupportLogField{sidecar.SupportLogFieldRequest(approvalIds[i].Bytes())}
		if event.code != sidecar.SupportLogCodeProgramsStandingReadFailed || !reflect.DeepEqual(event.fields, wantFields) {
			t.Errorf("vault read failure %d logged %v with %d fields, want a read failure with its request token", i, event.code, len(event.fields))
		}
	}
	world.schedule(review.Approval.Schedule.ScheduleId)

	world.edit(func(program *sidecar.Program) {
		agent := program.Agents[0]
		agent.Spec.Instructions = texts[0] + "\n"
		program.Agents[0] = agent
	})
	if start, err := world.standing.Check(ctx, approvalIds[0], review.Action.Bytes, schedule); err != nil ||
		start.Verdict != sidecar.ProgramStandingChanged {
		t.Fatalf("a start after the change: %+v, %v", start, err)
	}
	if _, err := world.standing.File(ctx, review); !errors.Is(err, sidecar.ErrSidecarEffectNotDone) {
		t.Fatalf("a later approval of the earlier manifest: %v", err)
	}
	return world.log.codes()
}

// The component writes its codes (DESIGN-COMPUTE §28.7) where a standing approval waits for a person, is written or
// found again, is held, or does not start, where a vault read fails, and where a Lookup cannot tell, in order.
func TestStandingApprovalWritesSupportLogCodes(t *testing.T) {
	texts := []string{"Example", "", "", "", "ops@example.com", "", "", "Europe/Lisbon", "Laptop", "Described", "Tracker"}
	codes := testStandingSupportLogDrive(t, nil, texts, []sidecar.Id{sidecar.NewId(), sidecar.NewId()})
	want := []sidecar.SupportLogCode{
		sidecar.SupportLogCodeProgramsStandingPending,
		sidecar.SupportLogCodeProgramsStandingScheduleWritten,
		sidecar.SupportLogCodeProgramsStandingScheduleFound,
		sidecar.SupportLogCodeProgramsStandingStartNotCovered,
		sidecar.SupportLogCodeProgramsStandingLookupUncertain,
		sidecar.SupportLogCodeProgramsStandingReadFailed,
		sidecar.SupportLogCodeProgramsStandingReadFailed,
		sidecar.SupportLogCodeProgramsStandingStartChanged,
		sidecar.SupportLogCodeProgramsStandingEffectHeld,
	}
	if !slices.Equal(codes, want) {
		t.Errorf("the codes written %v, want %v", codes, want)
	}
}

// A schedule for an agents' enclave of the person's comes after their agents repo, which the enclave's agents register
// in and can't make (DESIGN-COMPUTE §20.4, §29.10). One for a device of theirs needs none before its first agent.
func TestProgramStandingOpensAgentsRepo(t *testing.T) {
	away := errors.New("the store is away")
	for _, test := range []struct {
		name    string
		enclave bool
		answer  error
		calls   int
		filed   bool
	}{
		{name: "a device", calls: 0, filed: true},
		{name: "an enclave", enclave: true, calls: 1, filed: true},
		{name: "a network without agent repos", enclave: true, answer: sidecar.ErrAgentReposOff, calls: 1, filed: true},
		{name: "a store that is away", enclave: true, answer: away, calls: 1},
	} {
		func() {
			defer sidecar.NameTestCaseForTest(t, test.name)()
			world := newTestStandingWorld(t)
			calls := 0
			sidecar.ProgramAgentsRepoForTest(world.standing, func(context.Context) error {
				calls++
				return test.answer
			})
			request := world.request()
			if test.enclave {
				request.RunnerSidecarId = sidecar.NewId()
				world.record.Bind(world.device.tap, func() sidecar.RecordAuthView {
					return sidecar.TemplateEnclaveAuthForTest(world.records.auth.Tip(), world.records.memberId, world.records.vaultId, request.RunnerSidecarId)
				})
				if err := world.record.PrepareDirectWrites(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			review := world.review(request)
			world.gate.approved = true
			_, err := world.standing.File(t.Context(), review)
			if calls != test.calls || (err == nil) != test.filed || err != nil && (!errors.Is(err, away) || !errors.Is(err, sidecar.ErrSidecarEffectNotDone)) {
				t.Fatalf("the filing asked for the repo %d times and answered %v", calls, err)
			}
			if versions := len(world.schedules(review.Approval.Schedule.ScheduleId)); (versions == 1) != test.filed {
				t.Fatalf("the vault holds %d versions of the schedule", versions)
			}
		}()
	}
}

// Another device's push that this one can't read yet leaves the vault's history unproved for now. Whichever read of a
// use it comes in, the approval stays the person's, and its next use files the schedule once the push reads.
func TestAScheduleApprovalOutlivesAPushNotReadYet(t *testing.T) {
	waited := 0
	for at := 1; ; at++ {
		world := newTestStandingWorld(t)
		held := world.records.auth.Tip()
		world.record.Bind(world.device.tap, func() sidecar.RecordAuthView { return held })
		if err := world.record.PrepareDirectWrites(t.Context()); err != nil {
			t.Fatal(err)
		}
		review := world.review(world.request())
		world.gate.approved = true
		streams := &testScheduleListings{RecordStreams: world.device.tap.RecordStreams}
		streams.between = func(listing int) {
			if listing == at {
				// enrolled past the state this device has read
				other := world.records.device(true)
				other.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{other.handChain().seal("a note")}, nil)
			}
		}
		world.device.tap.RecordStreams = streams
		_, err := world.standing.File(t.Context(), review)
		if streams.count < at {
			if err != nil || waited == 0 {
				t.Fatalf("a use made %d reads, and %d of them waited for a push: %v", streams.count, waited, err)
			}
			return
		}
		if err != nil {
			waited++
			if errors.Is(err, sidecar.ErrSidecarEffectNotDone) || !errors.Is(err, sidecar.ErrProgramStandingHistoryUnproved) {
				t.Errorf("a push not read yet at read %d of a use ended the approval: %v", at, err)
			}
			held = world.records.auth.Tip()
			_, err = world.standing.File(t.Context(), review)
		}
		held = world.records.auth.Tip()
		if versions := len(world.schedules(review.Approval.Schedule.ScheduleId)); err != nil || versions != 1 {
			t.Errorf("after a push not read yet at read %d the approval's use wrote %d versions of the schedule: %v", at, versions, err)
		}
	}
}

// A store that gives no answer as a schedule's approval is used says nothing of the schedule. The approval isn't used up
// with nothing done: it stays the person's, and its next use files the schedule. One that the store refuses ends it.
func TestAScheduleApprovalOutlivesASilentStore(t *testing.T) {
	refused := errors.New("the store refuses this")
	for _, test := range []struct {
		name    string
		enclave bool
		answer  error
		ends    bool
	}{
		{name: "the agents' repo, whose store is away", enclave: true, answer: &sidecar.EvsHolderOfflineError{Holder: "desk"}},
		{name: "the agents' repo, refused", enclave: true, answer: refused, ends: true},
		{name: "the reviewers, whose store is away", answer: &sidecar.EvsHolderOfflineError{Holder: "desk"}},
		{name: "the reviewers, overtaken by the vault's other writers", answer: sidecar.ErrEvsReadStale},
		{name: "the reviewers, refused", answer: refused, ends: true},
	} {
		func() {
			defer sidecar.NameTestCaseForTest(t, test.name)()
			world := newTestStandingWorld(t)
			answer := test.answer
			request := world.request()
			if test.enclave {
				sidecar.ProgramAgentsRepoForTest(world.standing, func(context.Context) error { return answer })
				request.RunnerSidecarId = sidecar.NewId()
				world.record.Bind(world.device.tap, func() sidecar.RecordAuthView {
					return sidecar.TemplateEnclaveAuthForTest(world.records.auth.Tip(), world.records.memberId, world.records.vaultId, request.RunnerSidecarId)
				})
				if err := world.record.PrepareDirectWrites(t.Context()); err != nil {
					t.Fatal(err)
				}
			} else {
				sidecar.StandingReviewersEndForTest(world.standing, func() error { return answer })
			}
			review := world.review(request)
			world.gate.approved = true
			if _, err := world.standing.File(t.Context(), review); !errors.Is(err, test.answer) || errors.Is(err, sidecar.ErrSidecarEffectNotDone) != test.ends {
				t.Fatalf("the use while the store gives %v ended with %v", test.answer, err)
			}
			answer = nil
			_, err := world.standing.File(t.Context(), review)
			if versions := len(world.schedules(review.Approval.Schedule.ScheduleId)); (err == nil) == test.ends || (versions == 1) == test.ends {
				t.Fatalf("the approval's next use wrote %d versions of the schedule: %v", versions, err)
			}
		}()
	}
}
