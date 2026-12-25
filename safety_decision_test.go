//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The automatic decision (safety_decision.go, record_gate_auto.go; SAFE-M13-09, §27.9, CF-21) on the approval world's
// real ledger, inbox, router and spend check (record_approval_state_test.go), its run tainted, a scripted auto_ok and a
// signer holding the laptop's identity key: an allow keeps a version-3 channel-4 decision, files request, verdict entry
// and decision together and spends the use once through the real spend check, the effect run once; an ask files the
// request for the person beside its verdict entry; a verdict out of auto mode journals nothing; a nil Auto files every
// taint-driven request for the person; the decision presented by another sidecar refused by the spend check (AD1); a
// kill between the verdict and the signature decided on the kept verdict, never classified again, and spent once; a
// kill between the decision and its filing filed at the next presentation, and a log that cannot file it refusing the
// spend; a request the person holds never decided again; another approver's shape asking the person; and a person's
// decline flagging the run.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The world's state as a daemon's: the laptop the member's device, auto_capable for it unless told otherwise, and every
// evidence list admitting auto.
type testSafetyDecisionStates struct {
	*testApprovalStates
	member         Id
	device         Id
	notAutoCapable bool
}

func (self *testSafetyDecisionStates) DeviceMember(sidecarId Id) (Id, bool) {
	if sidecarId == self.device {
		return self.member, true
	}
	return Id{}, false
}

func (self *testSafetyDecisionStates) OtherApprovalCapable(memberId Id, except Id) bool {
	return true
}

func (self *testSafetyDecisionStates) HoldsPresenceKey(memberId Id) bool {
	return false
}

func (self *testSafetyDecisionStates) AutoCapable(sidecarId Id, memberId Id) bool {
	return !self.notAutoCapable && sidecarId == self.device && memberId == self.member
}

func (self *testSafetyDecisionStates) EvidenceAdmitsAuto(action *StoredCanonicalAction) bool {
	return true
}

var (
	_ HarnessStates  = (*testSafetyDecisionStates)(nil)
	_ SpendAutoState = (*testSafetyDecisionStates)(nil)
)

// The approval log with automatic filings: each request, verdict and decision filed together, in order.
type testSafetyDecisionLog struct {
	*testApprovalLog
	autoLock sync.Mutex
	autos    []*testSafetyDecisionFiled
	// what FileAutoDecided answers, nil to take them
	refuseAuto error
}

type testSafetyDecisionFiled struct {
	request  *StoredApprovalRequest
	verdict  []byte
	decision []byte
}

func (self *testSafetyDecisionLog) FileAutoDecided(request *StoredApprovalRequest, verdict []byte, storedDecision []byte) (*RecordEntryRef, error) {
	self.autoLock.Lock()
	defer self.autoLock.Unlock()
	if self.refuseAuto != nil {
		return nil, self.refuseAuto
	}
	self.autos = append(self.autos, &testSafetyDecisionFiled{request: request, verdict: bytes.Clone(verdict), decision: bytes.Clone(storedDecision)})
	return &RecordEntryRef{LogId: testApprovalLogId, EntryId: NewId(), Seq: uint64(len(self.autos))}, nil
}

func (self *testSafetyDecisionLog) filedAutos() []*testSafetyDecisionFiled {
	self.autoLock.Lock()
	defer self.autoLock.Unlock()
	return append([]*testSafetyDecisionFiled{}, self.autos...)
}

// The verdict entries journaled, in order.
type testSafetyVerdictFiler struct {
	stateLock sync.Mutex
	entries   []*SafetyVerdictEntry
	runIds    []*Id
}

func (self *testSafetyVerdictFiler) FileVerdict(entry *SafetyVerdictEntry, runId *Id) (*RecordEntryRef, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.entries = append(self.entries, entry)
	self.runIds = append(self.runIds, runId)
	return &RecordEntryRef{LogId: testApprovalLogId, EntryId: NewId()}, nil
}

func (self *testSafetyVerdictFiler) journaled() []*SafetyVerdictEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*SafetyVerdictEntry{}, self.entries...)
}

// The laptop's identity key signing channel-4 decisions, as Sidecar.SignAutoDecision does, or failing with refuse.
type testSafetyDecisionSigner struct {
	sidecarId Id
	key       ed25519.PrivateKey
	refuse    error
}

func (self *testSafetyDecisionSigner) Identity() *SidecarIdentity {
	return &SidecarIdentity{SidecarId: self.sidecarId}
}

func (self *testSafetyDecisionSigner) SignAutoDecision(request *StoredApprovalRequest, memberId Id, pin *bridge.AuthPin, entry *SafetyVerdictEntry) ([]byte, error) {
	if self.refuse != nil {
		return nil, self.refuse
	}
	body, err := SafetyAutoDecisionBody(request, memberId, pin, entry)
	if err != nil {
		return nil, err
	}
	return proto.Marshal(&bridge.Signed{
		Body:      body,
		SignerId:  self.sidecarId.Bytes(),
		Signature: testRecordSigningKey(self.key).Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body),
		Type:      uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION),
	})
}

// auto_ok scripted: the verdict it answers, the arguments it saw and how often it was asked.
type testSafetyScriptedAutoOk struct {
	stateLock sync.Mutex
	verdict   func(args *SafetyAutoArgs) *SafetyVerdict
	seen      []*SafetyAutoArgs
}

func (self *testSafetyScriptedAutoOk) autoOk(ctx context.Context, args *SafetyAutoArgs) *SafetyVerdict {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.seen = append(self.seen, args)
	return self.verdict(args)
}

func (self *testSafetyScriptedAutoOk) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.seen)
}

// A verdict auto_ok could answer in auto mode on args: allow, clean, under the threshold, or ask for reason.
func testSafetyDecisionVerdict(args *SafetyAutoArgs, reason SafetyReason) *SafetyVerdict {
	entryId := NewId()
	verdict := &SafetyVerdict{
		Verdict: SafetyVerdictAllow, Reason: SafetyReasonClean, Rules: []SafetyRule{}, AutoMode: true,
		Score: 700, Threshold: 2000, WhereInput: 0,
		Model: SafetyModelPromptGuard86M, ModelSha256: hex.EncodeToString(bytes.Repeat([]byte{0x86}, sha256.Size)), Release: "2026.11.30-test",
		Inputs: []*SafetyInput{{Index: 0, EntryId: &entryId, Pointer: "/content/0", Sha256: sha256.Sum256([]byte("page")), ByteCount: 4,
			Held: SafetyInputHeldWhole, Score: &SafetyScore{BasisPoints: 700, WindowCount: 1}}},
		Payload: &SafetyInput{Index: -1, Sha256: sha256.Sum256([]byte(args.Payload)), ByteCount: len(args.Payload),
			Held: SafetyInputHeldWhole, Score: &SafetyScore{BasisPoints: 300, WindowCount: 1}},
		WindowCount: 2, RunCount: 1, DayCount: 1, Duration: 40 * time.Millisecond,
	}
	if reason != SafetyReasonClean {
		verdict.Verdict, verdict.Reason = SafetyVerdictAsk, reason
		if reason == SafetyReasonInjection {
			verdict.Score = 9100
		}
	}
	return verdict
}

// The approval world with the gate's automatic decision installed.
type testSafetyDecisionWorld struct {
	*testApprovalWorld
	autoStates  *testSafetyDecisionStates
	autoLog     *testSafetyDecisionLog
	autoOk      *testSafetyScriptedAutoOk
	filer       *testSafetyVerdictFiler
	signer      *testSafetyDecisionSigner
	flaggedLock sync.Mutex
	flagged     []Id
	// why auto no longer stands as a decision is signed, nil while it does, and how often it was asked
	standsLock  sync.Mutex
	fallen      error
	standsCount int
	// reads the sources again as a decision is signed, nil where the fixture's one kind stands until fallen
	stands   func(ctx context.Context, memberId Id, runId Id, action *protocol.CanonicalAction) error
	approver *SafetyAutoApprover
	// nil installs no automatic decision
	installAuto bool
}

func newTestSafetyDecisionWorld(t *testing.T) *testSafetyDecisionWorld {
	t.Helper()
	world := &testSafetyDecisionWorld{testApprovalWorld: newTestApprovalWorld(t), installAuto: true}
	if err := world.runs.Taint(t.Context(), world.runId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	world.autoStates = &testSafetyDecisionStates{testApprovalStates: world.states, member: world.spend.member, device: world.spend.laptop}
	world.autoLog = &testSafetyDecisionLog{testApprovalLog: world.log}
	world.autoOk = &testSafetyScriptedAutoOk{verdict: func(args *SafetyAutoArgs) *SafetyVerdict {
		return testSafetyDecisionVerdict(args, SafetyReasonClean)
	}}
	world.filer = &testSafetyVerdictFiler{}
	world.signer = &testSafetyDecisionSigner{sidecarId: world.spend.laptop, key: world.spend.keys[world.spend.laptop]}
	world.lookups[SidecarActionFetchUnlistedUrl] = world.effect.lookup
	world.openAuto()
	return world
}

// Builds the inbox, router and gate afresh with the automatic decision, as a daemon's restart does.
func (self *testSafetyDecisionWorld) openAuto() {
	self.t.Helper()
	self.open()
	self.args.Approvals = self.autoLog
	self.args.States = func() (ApprovalStates, error) {
		return self.autoStates, nil
	}
	approver, err := NewSafetyAutoApprover(&SafetyAutoApproverArgs{
		AutoOk: self.autoOk.autoOk,
		Stands: func(ctx context.Context, memberId Id, runId Id, action *protocol.CanonicalAction) error {
			self.standsLock.Lock()
			defer self.standsLock.Unlock()
			self.standsCount += 1
			if self.stands != nil {
				return self.stands(ctx, memberId, runId, action)
			}
			if memberId != self.spend.member || runId != self.runId || SidecarActionKind(action.GetKind()) != SidecarActionFetchUnlistedUrl {
				return errors.New("another member's, run's or kind's setting was asked for")
			}
			return self.fallen
		},
		Flag: func(ctx context.Context, runId Id) error {
			self.flaggedLock.Lock()
			defer self.flaggedLock.Unlock()
			self.flagged = append(self.flagged, runId)
			return nil
		},
		Signer:   self.signer,
		Verdicts: func() (SafetyVerdictFiler, error) { return self.filer, nil },
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.approver = approver
	if self.inbox, err = NewApprovalInbox(self.args); err != nil {
		self.t.Fatal(err)
	}
	if self.router, err = NewApprovalRouter(self.args, self.inbox); err != nil {
		self.t.Fatal(err)
	}
	gateArgs := &ApprovalGateArgs{
		Grants: self.grants,
		Lookups: func(kind SidecarActionKind) SidecarEffectLookup {
			return self.lookups[kind]
		},
	}
	if self.installAuto {
		gateArgs.Auto = approver
	}
	if self.gate, err = NewApprovalGate(self.args, self.inbox, self.router, gateArgs); err != nil {
		self.t.Fatal(err)
	}
}

// A composed URL as FETCH's builder files it: kind 23 at version 5, field 70 basis taint naming no rule.
func (self *testSafetyDecisionWorld) fetchAction(url string) *StoredCanonicalAction {
	self.t.Helper()
	action, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionFetchUnlistedUrl), Host: "docs.example", Url: url,
		TaintReasons: []string{string(RunTaintUntrustedData)}, Auto: &protocol.AutoFields{Basis: safetyAutoBasisTaint},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return action
}

// Ends auto for every decision not yet signed, as the person's ask or decline does.
func (self *testSafetyDecisionWorld) fall(why string) {
	self.standsLock.Lock()
	defer self.standsLock.Unlock()
	self.fallen = errors.New(why)
}

func (self *testSafetyDecisionWorld) flaggedRuns() []Id {
	self.flaggedLock.Lock()
	defer self.flaggedLock.Unlock()
	return append([]Id{}, self.flagged...)
}

// The ledger's rows of approvalId, by kind, in order.
func (self *testSafetyDecisionWorld) rowKinds(approvalId Id) []ApprovalLedgerRowKind {
	self.t.Helper()
	state, err := self.ledger.State(approvalId)
	if err != nil {
		self.t.Fatal(err)
	}
	kinds := []ApprovalLedgerRowKind{}
	for _, row := range state.Rows {
		kinds = append(kinds, row.Kind)
	}
	return kinds
}

// The approval the log's single automatic filing names.
func (self *testSafetyDecisionWorld) onlyAuto() *testSafetyDecisionFiled {
	self.t.Helper()
	autos := self.autoLog.filedAutos()
	if len(autos) != 1 {
		self.t.Fatalf("%d automatic filings", len(autos))
	}
	return autos[0]
}

// An allow keeps a version-3 channel-4 decision signed by the laptop for the member, files request, verdict entry and
// decision together, never for the person, and spends the use once through the real spend check, the effect run once;
// a retry answers that outcome with neither the effect nor auto_ok run again.
func TestSafetyDecisionAllowFilesTogetherAndSpendsOnce(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	stored := world.fetchAction("https://docs.example/a?q=1")
	action := world.action(stored)
	testGateExpectOutcome(t, "the allow", world.gate.Authorize(t.Context(), action, nil), action, ApprovalOutcomeDone)
	if runCount, effectCount := world.effect.counts(); runCount != 1 || effectCount != 1 {
		t.Errorf("%d runs, %d effects", runCount, effectCount)
	}
	if world.log.filedCount() != 0 {
		t.Errorf("%d requests filed for the person", world.log.filedCount())
	}
	filed := world.onlyAuto()
	approvalId := filed.request.ApprovalId()
	journaled := world.filer.journaled()
	if len(journaled) != 1 || !bytes.Equal(journaled[0].Bytes, filed.verdict) {
		t.Fatalf("%d verdict entries journaled, the filing's verdict not the journaled one", len(journaled))
	}
	decision, err := ParseStoredApprovalDecision(filed.decision)
	if err != nil {
		t.Fatal(err)
	}
	body := decision.Decision
	verdictSha256 := sha256.Sum256(filed.verdict)
	if body.GetVersion() != approvalDecisionVersionAuto || !body.GetAuto() ||
		protocol.ApprovalChannel(body.GetChannel()) != protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO ||
		!bytes.Equal(body.GetEvidenceSha256(), verdictSha256[:]) || !bytes.Equal(body.GetApproverMemberId(), world.spend.member.Bytes()) ||
		!bytes.Equal(body.GetRequesterSidecarId(), world.spend.laptop.Bytes()) || body.GetUses() != 1 ||
		!bytes.Equal(decision.Signed.GetSignerId(), world.spend.laptop.Bytes()) || !decision.Binds(filed.request) {
		t.Errorf("the decision %v", body)
	}
	if body.GetAutoVerdict().GetScore() != 700 || body.GetAutoVerdict().GetWindows() != 2 || !bytes.Equal(body.GetAutoVerdict().GetInputsSha256(), journaled[0].InputsSha256[:]) {
		t.Errorf("the decision's verdict %v", body.GetAutoVerdict())
	}
	kinds := world.rowKinds(approvalId)
	want := []ApprovalLedgerRowKind{ApprovalLedgerRequest, ApprovalLedgerAutoVerdict, ApprovalLedgerDecision, ApprovalLedgerFiled, ApprovalLedgerReserve, ApprovalLedgerOutcome}
	if !slicesEqualRowKinds(kinds, want) {
		t.Errorf("the ledger's rows %v, want %v", kinds, want)
	}
	// auto_ok saw the request as the ledger stores it
	seen := world.autoOk.seen[0]
	if seen.Kind != SidecarActionFetchUnlistedUrl || !seen.Tainted || seen.RunId != world.runId || seen.MemberId != world.spend.member ||
		!strings.Contains(seen.Payload, "url: https://docs.example/a?q=1") || seen.Destination == nil || seen.Destination.Key != "docs.example" {
		t.Errorf("auto_ok's arguments %+v", seen)
	}
	if len(world.log.useBodies()) != 1 {
		t.Errorf("%d approval_use entries", len(world.log.useBodies()))
	}

	retry := world.action(stored)
	testGateExpectOutcome(t, "the retry", world.gate.Authorize(t.Context(), retry, nil), retry, ApprovalOutcomeDone)
	if runCount, effectCount := world.effect.counts(); runCount != 1 || effectCount != 1 || world.autoOk.count() != 1 || len(world.autoLog.filedAutos()) != 1 {
		t.Errorf("the retry ran %d effects, auto_ok %d times, %d filings", effectCount, world.autoOk.count(), len(world.autoLog.filedAutos()))
	}
}

// Whether two row lists are the same kinds in the same order.
func slicesEqualRowKinds(a []ApprovalLedgerRowKind, b []ApprovalLedgerRowKind) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// An ask files the request for the person beside its verdict entry, keeps no decision and runs no effect; the request
// the person holds is not decided again at the next presentation.
func TestSafetyDecisionAskFilesForThePerson(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	world.autoOk.verdict = func(args *SafetyAutoArgs) *SafetyVerdict {
		return testSafetyDecisionVerdict(args, SafetyReasonInjection)
	}
	stored := world.fetchAction("https://docs.example/b")
	err := world.gate.Authorize(t.Context(), world.action(stored), nil)
	request := world.pendingRequest(err)
	if world.log.filedCount() != 1 || len(world.autoLog.filedAutos()) != 0 {
		t.Errorf("%d filed for the person, %d automatically", world.log.filedCount(), len(world.autoLog.filedAutos()))
	}
	journaled := world.filer.journaled()
	if len(journaled) != 1 || SafetyVerdictKind(journaled[0].Body.GetVerdict()) != SafetyVerdictAsk ||
		SafetyReason(journaled[0].Body.GetReason()) != SafetyReasonInjection || !bytes.Equal(journaled[0].Body.GetApprovalId(), request.Request.GetApprovalId()) {
		t.Fatalf("the ask's verdict entries %v", journaled)
	}
	kinds := world.rowKinds(request.ApprovalId())
	want := []ApprovalLedgerRowKind{ApprovalLedgerRequest, ApprovalLedgerAutoVerdict, ApprovalLedgerFiled}
	if !slicesEqualRowKinds(kinds, want) {
		t.Errorf("the ledger's rows %v, want %v", kinds, want)
	}
	if runCount, _ := world.effect.counts(); runCount != 0 {
		t.Errorf("the effect ran %d times", runCount)
	}
	// the person's now: the next presentation waits on it, auto_ok not asked again
	err = world.gate.Authorize(t.Context(), world.action(stored), nil)
	if again := world.pendingRequest(err); again.ApprovalId() != request.ApprovalId() || world.autoOk.count() != 1 || world.log.filedCount() != 1 {
		t.Errorf("the next presentation: %v, auto_ok %d times, %d filed", err, world.autoOk.count(), world.log.filedCount())
	}
}

// A verdict made before auto applies, the person's own ask or a rule field 70 names, journals nothing, and the person
// decides as before.
func TestSafetyDecisionOutOfAutoModeJournalsNothing(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	world.autoOk.verdict = func(args *SafetyAutoArgs) *SafetyVerdict {
		return &SafetyVerdict{Verdict: SafetyVerdictAsk, Reason: SafetyReasonRule, Rules: []SafetyRule{}, WhereInput: -1}
	}
	err := world.gate.Authorize(t.Context(), world.action(world.fetchAction("https://docs.example/c")), nil)
	request := world.pendingRequest(err)
	if len(world.filer.journaled()) != 0 || world.log.filedCount() != 1 {
		t.Errorf("%d verdict entries, %d filed for the person", len(world.filer.journaled()), world.log.filedCount())
	}
	if kinds := world.rowKinds(request.ApprovalId()); !slicesEqualRowKinds(kinds, []ApprovalLedgerRowKind{ApprovalLedgerRequest, ApprovalLedgerFiled}) {
		t.Errorf("the ledger's rows %v", kinds)
	}
}

// With no automatic decision installed, every taint-driven request is filed for the person, as before CO-40.
func TestSafetyDecisionNilAutoFilesForThePerson(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	world.installAuto = false
	world.openAuto()
	err := world.gate.Authorize(t.Context(), world.action(world.fetchAction("https://docs.example/d")), nil)
	world.pendingRequest(err)
	if world.log.filedCount() != 1 || world.autoOk.count() != 0 || len(world.filer.journaled()) != 0 {
		t.Errorf("%d filed, auto_ok %d times, %d verdicts", world.log.filedCount(), world.autoOk.count(), len(world.filer.journaled()))
	}
}

// An untainted run's action, and one whose field 70 names a rule, never reach the classifier.
func TestSafetyDecisionOnlyTaintDrivenRequestsAsk(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	ruled, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionFetchUnlistedUrl), Host: "docs.example", Url: "https://docs.example/e",
		TaintReasons: []string{string(RunTaintUntrustedData)}, Auto: &protocol.AutoFields{Basis: safetyAutoBasisTaint, Rules: []uint32{uint32(SafetyRuleSecret)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	world.pendingRequest(world.gate.Authorize(t.Context(), world.action(ruled), nil))
	if world.autoOk.count() != 0 {
		t.Errorf("a rule's action reached auto_ok")
	}
	// a fresh untainted run
	clean := testConfigId("safety decision clean run")
	if err := world.runs.Create(t.Context(), &RunFile{RunId: clean, Harness: "claude"}); err != nil {
		t.Fatal(err)
	}
	action := world.action(world.fetchAction("https://docs.example/f"))
	action.RunId = &clean
	world.pendingRequest(world.gate.Authorize(t.Context(), action, nil))
	if world.autoOk.count() != 0 {
		t.Errorf("an untainted run's action reached auto_ok")
	}
}

// The channel-4 decision spends only by its signer (AD1): presented by another sidecar, the spend check refuses it at
// its signer step, and so it does where P no longer holds the laptop auto_capable.
func TestSafetyDecisionPresentedByAnotherSidecarRefused(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	stored := world.fetchAction("https://docs.example/g")
	action := world.action(stored)
	testGateExpectOutcome(t, "the allow", world.gate.Authorize(t.Context(), action, nil), action, ApprovalOutcomeDone)
	filed := world.onlyAuto()
	decision, err := ParseStoredApprovalDecision(filed.decision)
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(world.spend.nowMs)
	input := &SpendInput{Action: filed.request.Action, Spender: world.spend.laptop, Now: now}
	if err := Spendable(decision, input, world.autoStates, nil); err != nil {
		t.Fatalf("its signer's own: %v", err)
	}
	testSpendExpect(t, "presented by the phone", Spendable(decision, &SpendInput{Action: filed.request.Action, Spender: world.spend.phone, Now: now},
		world.autoStates, nil), SpendRefusalSigner)
	world.autoStates.notAutoCapable = true
	testSpendExpect(t, "no longer auto_capable", Spendable(decision, input, world.autoStates, nil), SpendRefusalSigner)
	// a gate's check refuses channel 4 whoever presents it
	if refusal := spendAutoAtGate([]*StoredApprovalDecision{decision}); refusal == nil {
		t.Error("a gate took a channel-4 decision")
	}
}

// A kill between the kept verdict and the signature: the retry decides on the kept verdict, never asking auto_ok again
// or journaling another entry, signs once and spends once.
func TestSafetyDecisionKilledBeforeTheSignatureDecidesOnce(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	stored := world.fetchAction("https://docs.example/h")
	action := world.action(stored)
	// the gate's steps up to the signature, as a process killed there left them
	request, filed, err := world.router.findOrRecord(t.Context(), action, stored, true, nil)
	if err != nil || filed {
		t.Fatalf("the request: %v, filed %t", err, filed)
	}
	args := &ApprovalAutoArgs{Action: action, Request: request, MemberId: world.spend.member, Pin: world.spend.pin}
	verdict, err := world.approver.AutoVerdict(t.Context(), args)
	if err != nil || verdict == nil {
		t.Fatalf("the verdict: %v", err)
	}
	if err := world.ledger.Append(request.ApprovalId(), &ApprovalAutoVerdictRow{Verdict: verdict}); err != nil {
		t.Fatal(err)
	}
	if world.autoOk.count() != 1 || len(world.filer.journaled()) != 1 {
		t.Fatalf("before the kill: auto_ok %d times, %d entries", world.autoOk.count(), len(world.filer.journaled()))
	}

	world.openAuto()
	retry := world.action(stored)
	testGateExpectOutcome(t, "the retry", world.gate.Authorize(t.Context(), retry, nil), retry, ApprovalOutcomeDone)
	if world.autoOk.count() != 1 || len(world.filer.journaled()) != 1 {
		t.Errorf("the retry asked auto_ok %d times and journaled %d entries", world.autoOk.count(), len(world.filer.journaled()))
	}
	autoFiled := world.onlyAuto()
	if autoFiled.request.ApprovalId() != request.ApprovalId() || !bytes.Equal(autoFiled.verdict, verdict) {
		t.Errorf("the filing names another request or verdict")
	}
	again := world.action(stored)
	testGateExpectOutcome(t, "once more", world.gate.Authorize(t.Context(), again, nil), again, ApprovalOutcomeDone)
	if runCount, effectCount := world.effect.counts(); runCount != 1 || effectCount != 1 || len(world.autoLog.filedAutos()) != 1 {
		t.Errorf("%d runs, %d effects, %d filings", runCount, effectCount, len(world.autoLog.filedAutos()))
	}
	state, err := world.ledger.State(request.ApprovalId())
	if err != nil || len(state.Decisions) != 1 || len(state.Reserves) != 1 {
		t.Errorf("%d decisions and %d reserves kept: %v", len(state.Decisions), len(state.Reserves), err)
	}
}

// The person sets ask while the check still reads: its clean verdict signs nothing, the effect doesn't run and the
// request is theirs, now and at the next presentation (§27.10: ask takes effect at once for every approval not decided).
func TestSafetyDecisionAskWhileTheCheckRunsGoesToThePerson(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	world.autoOk.verdict = func(args *SafetyAutoArgs) *SafetyVerdict {
		world.fall("the person's approvals setting asks for this kind")
		return testSafetyDecisionVerdict(args, SafetyReasonClean)
	}
	stored := world.fetchAction("https://docs.example/o")
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
	if again := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil)); again.ApprovalId() != request.ApprovalId() {
		t.Errorf("the next presentation asks for %s, the first for %s", again.ApprovalId(), request.ApprovalId())
	}
	world.expectThePersons(request, 1)
}

// A kill leaves a clean verdict unsigned, and the person sets ask before the device runs again: the restart signs
// nothing on it, neither classifies again nor runs the effect, and the request is the person's.
func TestSafetyDecisionAskAfterAKillGoesToThePerson(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	stored := world.fetchAction("https://docs.example/p")
	action := world.action(stored)
	request, _, err := world.router.findOrRecord(t.Context(), action, stored, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	args := &ApprovalAutoArgs{Action: action, Request: request, MemberId: world.spend.member, Pin: world.spend.pin}
	verdict, err := world.approver.AutoVerdict(t.Context(), args)
	if err != nil || verdict == nil {
		t.Fatalf("the verdict: %v", err)
	}
	if err := world.ledger.Append(request.ApprovalId(), &ApprovalAutoVerdictRow{Verdict: verdict}); err != nil {
		t.Fatal(err)
	}
	world.fall("the person's approvals setting asks for this kind")
	world.openAuto()
	if again := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil)); again.ApprovalId() != request.ApprovalId() {
		t.Errorf("the restart asks for %s, the kill left %s", again.ApprovalId(), request.ApprovalId())
	}
	world.expectThePersons(request, 1)
}

// request is the person's to decide after verdictCount verdicts: filed once for them, no decision kept or filed, no
// effect run.
func (self *testSafetyDecisionWorld) expectThePersons(request *StoredApprovalRequest, verdictCount int) {
	self.t.Helper()
	state, err := self.ledger.State(request.ApprovalId())
	if err != nil {
		self.t.Fatal(err)
	}
	if len(state.Decisions) != 0 || len(self.autoLog.filedAutos()) != 0 {
		self.t.Errorf("%d decisions kept and %d filed for a request the person decides", len(state.Decisions), len(self.autoLog.filedAutos()))
	}
	if self.log.filedCount() != 1 || self.autoOk.count() != verdictCount {
		self.t.Errorf("%d requests filed for the person after %d verdicts", self.log.filedCount(), self.autoOk.count())
	}
	if runCount, _ := self.effect.counts(); runCount != 0 {
		self.t.Errorf("the effect ran %d times with no one's approval", runCount)
	}
	if self.standsCount == 0 {
		self.t.Error("nothing asked whether auto still stands")
	}
}

// A kill between the kept decision and its filing: the next presentation files request and decision before the
// spend; while the log cannot file them the spend is refused and the effect never runs.
func TestSafetyDecisionFiledBeforeTheEffect(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	world.autoLog.refuseAuto = errors.New("the log is away")
	stored := world.fetchAction("https://docs.example/i")
	err := world.gate.Authorize(t.Context(), world.action(stored), nil)
	if err == nil || !strings.Contains(err.Error(), "the log is away") {
		t.Fatalf("an unfiled decision: %v", err)
	}
	if runCount, _ := world.effect.counts(); runCount != 0 {
		t.Fatalf("the effect ran %d times before its record", runCount)
	}
	// kept, not filed: the next presentation, after a restart, files it and spends
	world.autoLog.refuseAuto = nil
	world.openAuto()
	action := world.action(stored)
	testGateExpectOutcome(t, "once filed", world.gate.Authorize(t.Context(), action, nil), action, ApprovalOutcomeDone)
	filed := world.onlyAuto()
	if kinds := world.rowKinds(filed.request.ApprovalId()); !slicesEqualRowKinds(kinds, []ApprovalLedgerRowKind{
		ApprovalLedgerRequest, ApprovalLedgerAutoVerdict, ApprovalLedgerDecision, ApprovalLedgerFiled, ApprovalLedgerReserve, ApprovalLedgerOutcome,
	}) {
		t.Errorf("the ledger's rows %v", kinds)
	}
	if world.autoOk.count() != 1 || world.log.filedCount() != 0 {
		t.Errorf("auto_ok %d times, %d filed for the person", world.autoOk.count(), world.log.filedCount())
	}
}

// A request whose approvers are not this device's member alone, and a decision P does not hold auto_capable, each go to
// the person: no channel-4 decision is kept.
func TestSafetyDecisionOtherShapesAskThePerson(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	world.states.approvers = []Id{world.spend.member, world.spend.admin}
	world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.fetchAction("https://docs.example/j")), nil))
	if world.autoOk.count() != 0 {
		t.Errorf("a request with two approvers reached auto_ok")
	}

	world.states.approvers = []Id{world.spend.member}
	world.autoStates.notAutoCapable = true
	err := world.gate.Authorize(t.Context(), world.action(world.fetchAction("https://docs.example/k")), nil)
	request := world.pendingRequest(err)
	state, err := world.ledger.State(request.ApprovalId())
	if err != nil || len(state.Decisions) != 0 || world.log.filedCount() != 2 || len(world.autoLog.filedAutos()) != 0 {
		t.Errorf("%d decisions kept, %d filed for the person, %d automatically: %v", len(state.Decisions), world.log.filedCount(),
			len(world.autoLog.filedAutos()), err)
	}
}

// A failed signature asks the person, the verdict entry standing.
func TestSafetyDecisionSignatureFailureAsks(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	world.signer.refuse = ErrSidecarStoreLocked
	err := world.gate.Authorize(t.Context(), world.action(world.fetchAction("https://docs.example/l")), nil)
	world.pendingRequest(err)
	if len(world.filer.journaled()) != 1 || world.log.filedCount() != 1 || len(world.autoLog.filedAutos()) != 0 {
		t.Errorf("%d verdicts, %d filed for the person, %d automatically", len(world.filer.journaled()), world.log.filedCount(), len(world.autoLog.filedAutos()))
	}
}

// The person's decline of a request in the run ends auto there: the approver flags the run.
func TestSafetyDecisionDeclineFlagsTheRun(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	world.autoOk.verdict = func(args *SafetyAutoArgs) *SafetyVerdict {
		return testSafetyDecisionVerdict(args, SafetyReasonNotAcknowledged)
	}
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.fetchAction("https://docs.example/m")), nil))
	if len(world.flaggedRuns()) != 0 {
		t.Fatalf("flagged before any decline")
	}
	deny := world.decision(request, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 1)
	if _, err := world.inbox.Receive(t.Context(), deny); err != nil {
		t.Fatal(err)
	}
	if flagged := world.flaggedRuns(); len(flagged) == 0 || flagged[0] != world.runId {
		t.Errorf("the decline flagged %v", flagged)
	}
	// an approval flags nothing
	other := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.fetchAction("https://docs.example/n")), nil))
	before := len(world.flaggedRuns())
	approve := world.decision(other, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1)
	if _, err := world.inbox.Receive(t.Context(), approve); err != nil {
		t.Fatal(err)
	}
	if len(world.flaggedRuns()) != before {
		t.Errorf("an approval flagged the run")
	}
}

// The decision's body (§27.9): version 3, channel 4, auto, its verdict, its evidence the entry's SHA-256, the member,
// one use until the request's not_after, the pin, and for kind 25 every event selected; it parses as every spender
// parses it, and an ask's entry signs nothing.
func TestSafetyAutoDecisionBody(t *testing.T) {
	world := newTestSafetyDecisionWorld(t)
	events := []*protocol.CalendarEventAction{
		{Operation: approvalComputeEventOperationAdd, Uid: "1@calendar.example", Title: "standup", Start: "2026-12-01T09:00:00", End: "2026-12-01T09:15:00", Zone: "UTC"},
		{Operation: approvalComputeEventOperationAdd, Uid: "2@calendar.example", Title: "review", Start: "2026-12-01T10:00:00", End: "2026-12-01T10:30:00", Zone: "UTC"},
	}
	calendar, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionCalendarWrite), CalendarLabel: "work", CalendarHost: "calendar.example",
		CalendarLink: testConfigId("safety calendar link").Bytes(), CalendarTarget: bytes.Repeat([]byte{0x25}, sha256.Size),
		CalendarName: "Work", CalendarEvents: events, Auto: &protocol.AutoFields{Basis: safetyAutoBasisTaint},
	})
	if err != nil {
		t.Fatal(err)
	}
	request, _, err := world.router.findOrRecord(t.Context(), world.action(calendar), calendar, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	args := &SafetyAutoArgs{Payload: SafetyActionPayload(calendar.Action)}
	entry, err := NewSafetyVerdictEntry(testSafetyDecisionVerdict(args, SafetyReasonClean), request.ApprovalId(), request.Request.GetActionId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := world.signer.SignAutoDecision(request, world.spend.member, world.spend.pin, entry)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := ParseStoredApprovalDecision(stored)
	if err != nil {
		t.Fatal(err)
	}
	body := decision.Decision
	if body.GetVersion() != 3 || body.GetChannel() != 4 || !body.GetAuto() || !bytes.Equal(body.GetEvidenceSha256(), entry.Sha256[:]) ||
		body.GetUses() != 1 || body.GetNotAfterMillis() != request.Request.GetNotAfterMillis() || body.GetAuthPin().GetVersion() != world.spend.pin.GetVersion() ||
		len(body.GetSelected()) != 2 || body.GetSelected()[0] != 0 || body.GetSelected()[1] != 1 {
		t.Errorf("the body %v", body)
	}
	if err := CheckApprovalDecisionSelection(decision, request.Action); err != nil {
		t.Errorf("the selection: %v", err)
	}
	ask := testSafetyDecisionVerdict(args, SafetyReasonInjection)
	askEntry, err := NewSafetyVerdictEntry(ask, request.ApprovalId(), request.Request.GetActionId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SafetyAutoDecisionBody(request, world.spend.member, world.spend.pin, askEntry); !errors.Is(err, ErrSafetyVerdictInvalid) {
		t.Errorf("an ask's decision: %v", err)
	}
	decided, err := world.approver.AutoDecision(t.Context(), &ApprovalAutoArgs{Request: request, MemberId: world.spend.member, Pin: world.spend.pin}, askEntry.Bytes)
	if err != nil || decided != nil {
		t.Errorf("an ask's entry signed: %v", err)
	}
}

// The action's text holds every string the daemon built, whole and unescaped, field by field, and nothing of field 70.
func TestSafetyActionPayload(t *testing.T) {
	action := &protocol.CanonicalAction{
		Kind: uint32(SidecarActionTaintedSend), Version: canonicalActionVersionCompute, Tool: "agent_send",
		Send:         &protocol.SendFields{TargetAgent: "reviewer", Text: "check the build\u202e now", Stdin: "line one\nline two"},
		Auto:         &protocol.AutoFields{Basis: safetyAutoBasisTaint, Rules: []uint32{}},
		TaintReasons: []string{string(RunTaintUntrustedData)},
	}
	payload := SafetyActionPayload(action)
	for _, want := range []string{"tool: agent_send\n", "send.target_agent: reviewer\n", "send.text: check the build\u202e now\n",
		"send.stdin: line one\nline two\n", "taint_reasons[0]: untrusted_data\n"} {
		if !strings.Contains(payload, want) {
			t.Errorf("the payload lacks %q:\n%s", want, payload)
		}
	}
	if strings.Contains(payload, "auto") || strings.Contains(payload, "basis") {
		t.Errorf("the payload holds field 70:\n%s", payload)
	}
	if !SafetyHiddenText(payload) {
		t.Error("the payload's bidirectional control is escaped away")
	}
	if SafetyActionPayload(nil) != "" {
		t.Error("a nil action's payload")
	}
}
