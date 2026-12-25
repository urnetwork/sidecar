//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The one list of what a person approved that lasts (standing_approvals_list.go, §16.6), on two of their devices: a laptop
// that asks and a phone that answers, each a Sidecar over the vault they share, with §16.6's own gate, ledger, log and
// approver. Each kind is given, seen in the list on both devices, taken back, and asked about or refused at its next use;
// and a program that acts as itself, and an act the person didn't confirm, neither read the list nor end anything in it.
//
// Synthetic values only.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One of the person's two devices.
type testStandingDevice struct {
	*testRecordDevice
	host   *sidecar.Sidecar
	record *sidecar.SidecarRecord
	stores *sidecar.StandingApprovalStoresForTest
}

type testStandingApprovals struct {
	t       *testing.T
	records *testRecordWorld
	laptop  *testStandingDevice
	phone   *testStandingDevice
	// a device that writes to the vault, and may approve nothing. Its id is the lowest, so whoever reads the vault for the
	// first time reads what it wrote before the phone's answers
	other *testRecordDevice
	// one that has read nothing yet
	tablet *testRecordDevice
	gate   *sidecar.ApprovalGate
}

func newTestStandingApprovals(t *testing.T) *testStandingApprovals {
	t.Helper()
	records := newTestRecordWorld(t)
	// the enrolled device's test policy is signed then, and not current before
	records.clock.Advance(time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC).Sub(records.clock.Now()))
	other, laptop, phone, tablet := records.device(true), records.device(true), records.device(true), records.device(true)
	auth := records.auth.Tip()
	authority := sidecartest.NewFakeAuthority()
	for _, device := range []*testRecordDevice{laptop, phone} {
		authority.AdmitSidecar(&sidecartest.FakeAuthorityAdmission{
			SidecarId: device.sidecarId, MemberId: records.memberId, IdentityPublicKey: auth.IdentityKey(device.sidecarId),
		})
		authority.SetConsented(device.sidecarId, records.memberId, true)
	}
	authority.SetPin(auth.Pin())
	network := sidecar.NewId()
	names := map[sidecar.Id]string{laptop.sidecarId: "Example laptop", phone.sidecarId: "Example phone"}
	enroll := func(device *testRecordDevice) *testStandingDevice {
		host := sidecar.EnrolledStandingDeviceForTest(t, network, device.sidecarId, device.key.Seed(), records.clock, authority)
		record, err := host.Record()
		if err != nil {
			t.Fatal(err)
		}
		record.Bind(device.tap, func() sidecar.RecordAuthView { return records.auth.Tip() })
		if err := errors.Join(record.PrepareDirectWrites(t.Context()), record.DrainSpool(t.Context())); err != nil {
			t.Fatal(err)
		}
		return &testStandingDevice{testRecordDevice: device, host: host, record: record, stores: &sidecar.StandingApprovalStoresForTest{Names: names}}
	}
	world := &testStandingApprovals{t: t, records: records, laptop: enroll(laptop), phone: enroll(phone), other: other, tablet: tablet}
	sources := sidecar.StandingGateSourcesForTest(t, auth, authority, records.memberId, laptop.sidecarId, phone.sidecarId)
	world.laptop.stores.States, world.phone.stores.States = sources.States, sources.States
	gate, remove, err := world.laptop.host.InstallApprovalGateIfAbsent(sources)
	if err != nil || gate == nil {
		t.Fatalf("install the laptop's gate: %v", err)
	}
	t.Cleanup(remove)
	world.gate = gate
	return world
}

// The list of device, as it is made now.
func (self *testStandingApprovals) list(device *testStandingDevice) *sidecar.StandingApprovals {
	self.t.Helper()
	return sidecar.StandingApprovalsForTest(self.t, device.host, device.stores)
}

// Everything written reaches the vault, a while passes, and the laptop's gate polls the log once.
func (self *testStandingApprovals) settle() {
	self.t.Helper()
	ctx := self.t.Context()
	if err := errors.Join(self.laptop.record.Flush(ctx), self.phone.record.Flush(ctx), self.gate.Inbox().Poll(ctx)); err != nil {
		self.t.Fatal(err)
	}
	self.records.clock.Advance(time.Second)
}

// The request that asked names, approved on the phone, for uses where that isn't 0. Its id.
func (self *testStandingApprovals) approve(asked error, uses uint32) sidecar.Id {
	self.t.Helper()
	ctx := self.t.Context()
	pending := (*sidecar.ApprovalPendingError)(nil)
	if !errors.As(asked, &pending) {
		self.t.Fatalf("the person wasn't asked: %v", asked)
	}
	self.settle()
	approver, err := self.phone.host.ApprovalApprover()
	if err != nil {
		self.t.Fatal(err)
	}
	approver = approver.ForHost(sidecar.ApprovalHostAppLocal)
	items, err := approver.Pending(ctx)
	if err != nil {
		self.t.Fatal(err)
	}
	index := slices.IndexFunc(items, func(item *sidecar.SidecarRequestItem) bool { return item.ApprovalId == pending.ApprovalId })
	if index < 0 {
		self.t.Fatalf("the phone doesn't show request %s among %d", pending.ApprovalId, len(items))
	}
	decision := &sidecar.SidecarRequestDecision{Decision: sidecar.SidecarDecisionApprove, RequestSha256: items[index].RequestSha256, Uses: uses}
	if err := approver.Decide(ctx, pending.ApprovalId, decision, sidecar.SidecarActConfirmed, nil); err != nil {
		self.t.Fatal(err)
	}
	self.settle()
	return pending.ApprovalId
}

// What device lists.
func (self *testStandingApprovals) read(device *testStandingDevice) *sidecar.StandingApprovalsReading {
	self.t.Helper()
	reading, err := self.list(device).Read(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	return reading
}

// The one row of kind on both devices, which must agree on it: its id, where and when it was approved, and that this
// device can take it back. Neither a program that acts as itself nor an act the person didn't confirm reads it or ends it.
func (self *testStandingApprovals) requireListed(kind sidecar.StandingApprovalKind, approvalId sidecar.Id) *sidecar.StandingApproval {
	self.t.Helper()
	ctx := self.t.Context()
	rows := []*sidecar.StandingApproval{}
	for _, device := range []*testStandingDevice{self.laptop, self.phone} {
		reading := self.read(device)
		if len(reading.Approvals) != 1 || slices.Contains(reading.Unread, kind) || !reading.CanTakeBack {
			self.t.Fatalf("the list of %s holds %d approvals, unread %v, can take back %t", device.sidecarId, len(reading.Approvals), reading.Unread, reading.CanTakeBack)
		}
		row := reading.Approvals[0]
		if row.Kind != kind || !slices.Equal(row.ApprovalIds, []sidecar.Id{approvalId}) || row.ApprovedMs == 0 || row.Channel != "device" ||
			row.ApprovedOn == nil || *row.ApprovedOn != self.phone.sidecarId || row.ApprovedOnName != "Example phone" ||
			row.SidecarId != self.laptop.sidecarId || row.SidecarName != "Example laptop" || row.EndsOn != nil || row.ApproverEnds {
			self.t.Fatalf("the row: %+v", row)
		}
		rows = append(rows, row)

		approvals := self.list(device)
		if _, err := approvals.Read(sidecar.SidecarProgramCallForTest(ctx)); !errors.Is(err, sidecar.ErrSidecarActMode) {
			self.t.Errorf("a program read the list: %v", err)
		}
		if _, err := approvals.TakeBack(sidecar.SidecarProgramCallForTest(ctx), row.Id, sidecar.SidecarActConfirmed, nil); !errors.Is(err, sidecar.ErrSidecarActMode) {
			self.t.Errorf("a program took %s back: %v", kind, err)
		}
		for _, origin := range []sidecar.SidecarActOrigin{sidecar.SidecarActMcp, sidecar.SidecarActHook, sidecar.SidecarActUnconfirmed} {
			if _, err := approvals.TakeBack(ctx, row.Id, origin, nil); !errors.Is(err, sidecar.ErrSidecarActMode) {
				self.t.Errorf("an act of origin %d took %s back: %v", origin, kind, err)
			}
		}
	}
	if rows[0].Id != rows[1].Id || rows[0].ApprovedMs != rows[1].ApprovedMs || rows[0].Name != rows[1].Name {
		self.t.Fatalf("the devices disagree: %+v and %+v", rows[0], rows[1])
	}
	if after := self.read(self.phone); len(after.Approvals) != 1 {
		self.t.Fatalf("a refused call ended %s", kind)
	}
	return rows[1]
}

// Takes the row back on device, after which neither lists it, both say which device ended it and when, and a second time
// finds nothing.
func (self *testStandingApprovals) takeBack(device *testStandingDevice, row *sidecar.StandingApproval) {
	self.t.Helper()
	ctx := self.t.Context()
	nowMs := self.records.clock.Now().UnixMilli()
	taken, err := self.list(device).TakeBack(ctx, row.Id, sidecar.SidecarActConfirmed, nil)
	if err != nil || taken.Untold || taken.Approval.Id != row.Id {
		self.t.Fatalf("take %s back: %+v, %v", row.Kind, taken, err)
	}
	self.settle()
	for _, reader := range []*testStandingDevice{self.laptop, self.phone} {
		reading := self.read(reader)
		if len(reading.Approvals) != 0 {
			self.t.Fatalf("%s is still listed: %+v", row.Kind, reading.Approvals[0])
		}
		if len(reading.Ended) != 1 || reading.Ended[0].Approval.Kind != row.Kind || reading.Ended[0].EndedOn != device.sidecarId ||
			reading.Ended[0].EndedOnName != device.stores.Names[device.sidecarId] || reading.Ended[0].EndedMs < nowMs {
			self.t.Fatalf("the history of %s: %+v", row.Kind, reading.Ended)
		}
	}
	if _, err := self.list(device).TakeBack(ctx, row.Id, sidecar.SidecarActConfirmed, nil); !errors.Is(err, sidecar.ErrStandingApprovalGone) ||
		sidecar.StandingApprovalRefusalOf(err) != sidecar.StandingApprovalRefusedGone {
		self.t.Errorf("%s taken back twice: %v", row.Kind, err)
	}
}

// The approval that the person is asked for now, which must be another one than earlier.
func (self *testStandingApprovals) requireAskedAgain(asked error, earlier sidecar.Id) {
	self.t.Helper()
	pending := (*sidecar.ApprovalPendingError)(nil)
	if !errors.As(asked, &pending) || pending.ApprovalId == earlier {
		self.t.Fatalf("the next use wasn't asked about: %v", asked)
	}
}

// One yes for several mails: its uses are counted down on every device, and once it is taken back on the phone the next
// mail asks, with uses and time left.
func TestStandingApprovalsTemplate(t *testing.T) {
	world := newTestStandingApprovals(t)
	ctx := t.Context()
	runner := sidecar.NewMailForTest(t, world.laptop.host)
	mail := func(recipient string) *sidecar.StoredCanonicalAction {
		action, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
			Kind: uint32(sidecar.SidecarActionMail), Recipients: []string{recipient}, BodySha256: make([]byte, 32), Alias: "me", Preview: "An example",
		})
		if err != nil {
			t.Fatal(err)
		}
		return action
	}
	template, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(sidecar.SidecarActionMail), Scope: true, Alias: "me",
		Recipients: []string{"a@example.com", "b@example.com", "c@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	approvalId := world.approve(runner.Send(ctx, mail("a@example.com"), template, 3), 0)
	if err := runner.Send(ctx, mail("a@example.com"), nil, 0); err != nil || runner.Sent() != 1 {
		t.Fatalf("the approved mail: %d sent, %v", runner.Sent(), err)
	}
	world.settle()
	row := world.requireListed(sidecar.StandingApprovalTemplate, approvalId)
	runId, agentId := runner.Run()
	if row.Uses != 3 || row.UsesLeft != 2 || row.ExpiresMs <= world.records.clock.Now().UnixMilli() || row.Action == "" || row.Name != "me" ||
		row.RunId == nil || *row.RunId != runId || row.AgentId == nil || *row.AgentId != agentId {
		t.Fatalf("the template's row: %+v", row)
	}
	world.takeBack(world.phone, row)
	world.requireAskedAgain(runner.Send(ctx, mail("b@example.com"), nil, 0), approvalId)
	if runner.Sent() != 1 {
		t.Fatalf("%d mails went out", runner.Sent())
	}
}

// The answer of device to request, as stored: a yes or a no in the name of memberId.
func testStandingAnswer(t *testing.T, device *testRecordDevice, request *sidecar.StoredApprovalRequest, verdict protocol.ApprovalVerdict, memberId sidecar.Id) []byte {
	t.Helper()
	signed, decision := &bridge.Signed{}, &protocol.ApprovalDecision{}
	if err := errors.Join(proto.Unmarshal(device.decide(request), signed), proto.Unmarshal(signed.GetBody(), decision)); err != nil {
		t.Fatal(err)
	}
	decision.Decision, decision.ApproverMemberId = uint32(verdict), memberId.Bytes()
	if verdict != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
		decision.Uses = 0
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(decision)
	if err != nil {
		t.Fatal(err)
	}
	signed.Body = body
	signed.Signature = sidecartest.SigningKeyOf(device.key).Sign(sidecar.ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body)
	stored, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// What a device that may approve nothing writes about a template, which a device that reads the vault for the first time
// reads before the laptop's and the phone's own: its no hides no template that the laptop goes on using, its yes in another
// person's name doesn't make that person the one who takes it back, its request under the same id takes no request's place,
// and its uses use nothing up.
func TestStandingApprovalsTemplateOutlastsAnothersEntries(t *testing.T) {
	answer := func(verdicts ...protocol.ApprovalVerdict) func(*testStandingApprovals, *sidecar.SidecarRecord, *sidecar.StoredApprovalRequest) error {
		return func(world *testStandingApprovals, record *sidecar.SidecarRecord, request *sidecar.StoredApprovalRequest) error {
			for _, verdict := range verdicts {
				stored := testStandingAnswer(t, world.other, request, verdict, sidecar.NewId())
				if _, err := record.Approvals().FileDecision(t.Context(), world.records.vaultId, stored, nil); err != nil {
					return err
				}
			}
			return nil
		}
	}
	for _, entries := range []struct {
		name string
		file func(world *testStandingApprovals, record *sidecar.SidecarRecord, request *sidecar.StoredApprovalRequest) error
	}{
		{"a no", answer(protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)},
		{"a yes for somebody else", answer(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)},
		{"both", answer(protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)},
		{"requests under its id", func(world *testStandingApprovals, record *sidecar.SidecarRecord, request *sidecar.StoredApprovalRequest) error {
			for _, requesterId := range []sidecar.Id{world.laptop.sidecarId, world.other.sidecarId} {
				another := proto.Clone(request.Request).(*protocol.ApprovalRequest)
				another.RequesterSidecarId = requesterId.Bytes()
				another.NotAfterMillis--
				stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(another)
				if err != nil {
					return err
				}
				if _, err := record.Approvals().FileRequest(testRecordParsedRequest(t, stored)); err != nil {
					return err
				}
			}
			return nil
		}},
		{"its uses", func(world *testStandingApprovals, record *sidecar.SidecarRecord, request *sidecar.StoredApprovalRequest) error {
			for useIndex := range uint32(3) {
				use := &protocol.ApprovalUseBody{
					ApprovalId: request.ApprovalId().Bytes(), UseIndex: useIndex, State: 1, PayloadSha256: make([]byte, 32), EffectKey: make([]byte, 32),
				}
				if _, err := record.Approvals().FileUse(use, nil, request.Request.GetActionId()); err != nil {
					return err
				}
			}
			return nil
		}},
	} {
		t.Run(entries.name, func(t *testing.T) {
			world := newTestStandingApprovals(t)
			ctx := t.Context()
			runner := sidecar.NewMailForTest(t, world.laptop.host)
			mail, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
				Kind: uint32(sidecar.SidecarActionMail), Recipients: []string{"a@example.com"}, BodySha256: make([]byte, 32), Alias: "me", Preview: "An example",
			})
			if err != nil {
				t.Fatal(err)
			}
			template, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
				Kind: uint32(sidecar.SidecarActionMail), Scope: true, Alias: "me", Recipients: []string{"a@example.com", "b@example.com"},
			})
			if err != nil {
				t.Fatal(err)
			}
			approvalId := world.approve(runner.Send(ctx, mail, template, 2), 0)
			_, request, err := world.phone.record.Approvals().VaultRequest(ctx, approvalId)
			if err != nil {
				t.Fatal(err)
			}
			record := world.other.open()
			if err := errors.Join(entries.file(world, record, request), record.Flush(ctx)); err != nil {
				t.Fatal(err)
			}
			world.settle()

			world.phone.stores.Reader = world.tablet.open()
			row := world.requireListed(sidecar.StandingApprovalTemplate, approvalId)
			world.takeBack(world.phone, row)
			if err := runner.Send(ctx, mail, nil, 0); err == nil || runner.Sent() != 0 {
				t.Fatalf("a mail went out after it: %d, %v", runner.Sent(), err)
			}
		})
	}
}

// A cancel by a device that may approve nothing ends no template: the laptop doesn't take it, so every device still lists
// the template, and its uses go on. It hides no cancel either: the person's own, which comes after it, ends the template.
func TestStandingApprovalsTemplateOutlastsAnothersCancel(t *testing.T) {
	world := newTestStandingApprovals(t)
	ctx := t.Context()
	runner := sidecar.NewMailForTest(t, world.laptop.host)
	send := func(recipient string, template *sidecar.StoredCanonicalAction, uses uint32) error {
		action, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
			Kind: uint32(sidecar.SidecarActionMail), Recipients: []string{recipient}, BodySha256: make([]byte, 32), Alias: "me", Preview: "An example",
		})
		if err != nil {
			t.Fatal(err)
		}
		return runner.Send(ctx, action, template, uses)
	}
	template, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(sidecar.SidecarActionMail), Scope: true, Alias: "me", Recipients: []string{"a@example.com", "b@example.com", "c@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	approvalId := world.approve(send("a@example.com", template, 3), 0)

	_, request, err := world.phone.record.Approvals().VaultRequest(ctx, approvalId)
	if err != nil {
		t.Fatal(err)
	}
	record := world.other.open()
	if _, err := record.Approvals().FileCancel(ctx, world.records.vaultId, world.other.cancel(request)); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	world.settle()
	row := world.requireListed(sidecar.StandingApprovalTemplate, approvalId)
	if reading := world.read(world.phone); len(reading.Ended) != 0 {
		t.Fatalf("the history says that it ended: %+v", reading.Ended[0])
	}
	if err := send("a@example.com", nil, 0); err != nil || runner.Sent() != 1 {
		t.Fatalf("the approved mail: %d sent, %v", runner.Sent(), err)
	}
	world.settle()

	world.takeBack(world.phone, row)
	world.requireAskedAgain(send("b@example.com", nil, 0), approvalId)
	if runner.Sent() != 1 {
		t.Fatalf("%d mails went out", runner.Sent())
	}
}

// A template leaves the list by itself once its uses are gone, and once its time is up.
func TestStandingApprovalsTemplateEnds(t *testing.T) {
	world := newTestStandingApprovals(t)
	runner := sidecar.NewMailForTest(t, world.laptop.host)
	send := func(recipient string, uses uint32) error {
		action, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
			Kind: uint32(sidecar.SidecarActionMail), Recipients: []string{recipient}, BodySha256: make([]byte, 32), Alias: "me", Preview: "An example",
		})
		if err != nil {
			t.Fatal(err)
		}
		if uses == 0 {
			return runner.Send(t.Context(), action, nil, 0)
		}
		template, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
			Kind: uint32(sidecar.SidecarActionMail), Scope: true, Alias: "me", Recipients: []string{"a@example.com", "b@example.com"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return runner.Send(t.Context(), action, template, uses)
	}
	spent := world.approve(send("a@example.com", 2), 0)
	world.requireListed(sidecar.StandingApprovalTemplate, spent)
	if err := errors.Join(send("a@example.com", 0), send("b@example.com", 0)); err != nil {
		t.Fatal(err)
	}
	world.settle()
	if reading := world.read(world.phone); len(reading.Approvals) != 0 || len(reading.Ended) != 0 {
		t.Fatalf("a spent template is listed: %+v", reading)
	}
}

// A shared link leaves every device's list and what the person's devices serve.
func TestStandingApprovalsProgramShare(t *testing.T) {
	world := newTestStandingApprovals(t)
	ctx := t.Context()
	shared := &testShareWorld{
		t: t, records: world.records, device: world.laptop.testRecordDevice, record: world.laptop.record,
		removed: map[string]int{}, host: "programs-xzc4wjqf",
		serving: &sidecar.ProgramCommunityServing{Readers: []*sidecar.ProgramCommunityReader{}, Warning: sidecar.ProgramCommunityServingNone},
		created: time.Date(2026, time.December, 2, 0, 0, 0, 0, time.UTC),
		program: testVaultProgram(),
	}
	shared.store = testOpenProgramStore(t, world.laptop.record)
	open := func(device *testStandingDevice) *sidecar.ProgramShares {
		shares, err := sidecar.NewProgramShares(&sidecar.ProgramSharesArgs{
			Record:    func() (*sidecar.SidecarRecord, error) { return device.record, nil },
			Authorize: sidecar.GateAuthorizeForTest(device.host),
			Source:    shared.source,
			Policy: func() (protocol.ProgramsShareMode, error) {
				return protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE, nil
			},
			Clock: world.records.clock,
		})
		if err != nil {
			t.Fatal(err)
		}
		return shares
	}
	world.laptop.stores.Shares, world.phone.stores.Shares = open(world.laptop), open(world.phone)
	shared.shares = world.laptop.stores.Shares
	t.Cleanup(world.laptop.host.RegisterEffectLookup(sidecar.SidecarActionProgramShare, shared.shares.Lookup))
	definition := testPutVaultProgram(t, shared.store, shared.program, nil, sidecar.RecordSourceObserved)
	if err := world.laptop.record.Land(ctx, []*sidecar.RecordEntryRef{definition}); err != nil {
		t.Fatal(err)
	}
	served := func() int {
		community, err := testOpenProgramStore(t, world.phone.record).CommunityShares(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return len(community.Shares)
	}

	sheet := shared.reviewWide()
	result, err := shared.shares.Share(ctx, sheet.ReviewId, true)
	if err != nil || result.State == sidecar.ProgramShareStateShared || result.ApprovalId == nil {
		t.Fatalf("the share before a yes: %+v, %v", result, err)
	}
	approvalId := world.approve(&sidecar.ApprovalPendingError{ApprovalId: *result.ApprovalId}, 0)
	if result, err = shared.shares.Share(ctx, sheet.ReviewId, true); err != nil || result.State != sidecar.ProgramShareStateShared {
		t.Fatalf("the approved share: %+v, %v", result, err)
	}
	world.settle()
	row := world.requireListed(sidecar.StandingApprovalProgramShare, approvalId)
	if row.ProgramId == nil || *row.ProgramId != shared.program.Id || row.Host != shared.host || row.Name != shared.program.Name || row.ExpiresMs != 0 {
		t.Fatalf("the link's row: %+v", row)
	}
	if served() != 1 {
		t.Fatal("the link isn't served")
	}
	world.takeBack(world.phone, row)
	if served() != 0 {
		t.Fatal("the link is served after it was taken back")
	}
	// the same program shared again is another link, which the person is asked about
	again, err := shared.shares.Share(ctx, shared.reviewWide().ReviewId, true)
	if err != nil || again.State == sidecar.ProgramShareStateShared || again.ApprovalId == nil || *again.ApprovalId == approvalId {
		t.Fatalf("the next share: %+v, %v", again, err)
	}
}

// A schedule is off on every device once it is taken back, and the same one filed again is asked about.
func TestStandingApprovalsProgramSchedule(t *testing.T) {
	world := newTestStandingApprovals(t)
	ctx := t.Context()
	host := world.laptop.host
	store, err := host.ProgramStore()
	if err != nil {
		t.Fatal(err)
	}
	program := testVaultProgram()
	program.Agents[0].Spec.Model = "directtest-test-model-35b"
	definition := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := world.laptop.record.Land(ctx, []*sidecar.RecordEntryRef{definition}); err != nil {
		t.Fatal(err)
	}
	standing, err := host.ProgramStanding()
	if err != nil {
		t.Fatal(err)
	}
	sidecar.StandingReviewersForTest(standing)
	file := func() (*sidecar.ProgramStandingReview, error) {
		review, err := standing.Review(ctx, &sidecar.ProgramStandingRequest{
			ProgramId: program.Id, Trigger: "weekly mon,tue,wed,thu,fri 07:00", Zone: "UTC",
			RunnerSidecarId: world.laptop.sidecarId, RunnerName: "Example laptop",
			RunBudgetNanoUsd: 2_000_000_000, MonthBudgetNanoUsd: 40_000_000_000,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = standing.File(ctx, review)
		return review, err
	}
	review, asked := file()
	approvalId := world.approve(asked, 0)
	if filed, err := standing.File(ctx, review); err != nil || filed == nil {
		t.Fatalf("the approved schedule: %+v, %v", filed, err)
	}
	world.settle()
	row := world.requireListed(sidecar.StandingApprovalProgramSchedule, approvalId)
	if row.ProgramId == nil || *row.ProgramId != program.Id || row.Name != program.Name {
		t.Fatalf("the schedule's row: %+v", row)
	}
	world.takeBack(world.phone, row)
	schedules, err := host.ProgramSchedules()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := schedules.List(ctx)
	if err != nil || slices.ContainsFunc(rows, func(row *sidecar.ProgramListSchedule) bool { return row.State != sidecar.ProgramStateOff }) {
		t.Fatalf("the laptop's schedules: %+v, %v", rows, err)
	}
	_, asked = file()
	world.requireAskedAgain(asked, approvalId)
}

// A repository leaves the list of the person's agents, and the next run that wants it asks.
func TestStandingApprovalsRepository(t *testing.T) {
	world := newTestStandingApprovals(t)
	ctx := t.Context()
	laptop, phone := sidecar.GitHostSetupsForTest(t)
	world.laptop.stores.Setup, world.phone.stores.Setup = laptop, phone
	t.Cleanup(world.laptop.host.RegisterEffectLookup(sidecar.SidecarActionGitRepositoryUse, sidecar.GitRepositoryUseLookupForTest(laptop)))
	newRun := func() *sidecar.RepositoryRunForTest {
		return sidecar.NewRepositoryRunForTest(t, world.laptop.host, laptop)
	}

	// a yes for one run lasts no longer than it, so nothing is listed
	run := newRun()
	world.approve(run.Use(ctx, sidecar.GitHostAskAgain), 0)
	if err := run.Use(ctx, sidecar.GitHostAskAgain); err != nil {
		t.Fatal(err)
	}
	world.settle()
	if reading := world.read(world.phone); len(reading.Approvals) != 0 {
		t.Fatalf("a run's own yes is listed: %+v", reading.Approvals[0])
	}

	approvalId := world.approve(run.Use(ctx, sidecar.GitHostAskFirst), 0)
	if err := errors.Join(run.Use(ctx, sidecar.GitHostAskFirst), newRun().Use(ctx, sidecar.GitHostAskFirst)); err != nil {
		t.Fatalf("a run after the yes: %v", err)
	}
	world.settle()
	row := world.requireListed(sidecar.StandingApprovalRepository, approvalId)
	if row.Name == "" || row.RunId == nil || row.CloudComputers || row.ExpiresMs != 0 {
		t.Fatalf("the repository's row: %+v", row)
	}
	world.takeBack(world.phone, row)
	world.requireAskedAgain(newRun().Use(ctx, sidecar.GitHostAskFirst), approvalId)

	// one that the person puts on the list themselves later is no longer the request's
	if err := phone.Allow(ctx, sidecar.GitHostAddressForTest(), sidecar.GitHostAskFirst); err != nil {
		t.Fatal(err)
	}
	reading := world.read(world.phone)
	if len(reading.Approvals) != 1 || reading.Approvals[0].Id != row.Id || reading.Approvals[0].ApprovedOn != nil || len(reading.Approvals[0].ApprovalIds) != 0 {
		t.Fatalf("a repository the person added: %+v", reading.Approvals)
	}
	if _, err := world.list(world.phone).TakeBack(ctx, row.Id, sidecar.SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if reading := world.read(world.laptop); len(reading.Approvals) != 0 {
		t.Fatalf("the repository stands after it was taken back: %+v", reading.Approvals[0])
	}
}

// "Always finish work in this repository" ends from the phone as from the laptop itself, on its page of repositories and
// where the network can't be reached, and the next finish asks.
func TestStandingApprovalsFinish(t *testing.T) {
	give := func(t *testing.T) (*testStandingApprovals, *sidecar.StandingFinishForTest, sidecar.Id) {
		world := newTestStandingApprovals(t)
		finish := sidecar.NewStandingFinishForTest(t, world.laptop.host, world.records.clock)
		world.laptop.stores.Finish = finish
		first := finish.File("one", true)
		approvalId := world.approve(finish.Apply(t.Context(), first), 0)
		if err := finish.Apply(t.Context(), first); err != nil {
			t.Fatalf("the approved finish: %v", err)
		}
		world.settle()
		if err := finish.Apply(t.Context(), finish.File("two", false)); err != nil {
			t.Fatalf("a finish the repository stands for: %v", err)
		}
		world.settle()
		return world, finish, approvalId
	}
	requireEnded := func(t *testing.T, world *testStandingApprovals, finish *sidecar.StandingFinishForTest, approvalId sidecar.Id) {
		t.Helper()
		world.requireAskedAgain(finish.Apply(t.Context(), finish.File("three", false)), approvalId)
		policies := finish.Policies(t.Context())
		if len(policies) != 1 || policies[0].Standing || policies[0].ApprovalId != "" || policies[0].Practice == "" {
			t.Fatalf("what the repository remembers: %+v", policies)
		}
	}
	for _, c := range []struct {
		name   string
		device func(world *testStandingApprovals) *testStandingDevice
	}{
		{name: "on another device", device: func(world *testStandingApprovals) *testStandingDevice { return world.phone }},
		{name: "on the computer that finishes", device: func(world *testStandingApprovals) *testStandingDevice { return world.laptop }},
	} {
		t.Run(c.name, func(t *testing.T) {
			world, finish, approvalId := give(t)
			row := world.requireListed(sidecar.StandingApprovalFinish, approvalId)
			if row.Name != "web" || row.ExpiresMs != 0 || row.Uses != 0 {
				t.Fatalf("the finish's row: %+v", row)
			}
			world.takeBack(c.device(world), row)
			requireEnded(t, world, finish, approvalId)
		})
	}
	t.Run("on the page of repositories", func(t *testing.T) {
		world, finish, approvalId := give(t)
		policies := finish.Policies(t.Context())
		if len(policies) != 1 || !policies[0].Standing || policies[0].ApprovalId != approvalId.String() || policies[0].AllowedMs == 0 {
			t.Fatalf("the repository's row: %+v", policies)
		}
		if err := finish.Revoke(policies[0]); err != nil {
			t.Fatal(err)
		}
		world.settle()
		reading := world.read(world.phone)
		if len(reading.Approvals) != 0 || len(reading.Ended) != 1 || reading.Ended[0].EndedOn != world.laptop.sidecarId {
			t.Fatalf("the phone's list after the laptop ended it: %+v", reading)
		}
		requireEnded(t, world, finish, approvalId)
	})
	t.Run("with no network", func(t *testing.T) {
		world, finish, approvalId := give(t)
		row := world.requireListed(sidecar.StandingApprovalFinish, approvalId)
		world.laptop.tap.setDown(true)
		// nobody can say that it still stands, so the person is asked, and it stays as it is
		if err := finish.Apply(t.Context(), finish.File("three", false)); err == nil {
			t.Fatal("finished without asking while the log can't be read")
		}
		if policies := finish.Policies(t.Context()); len(policies) != 1 || !policies[0].Standing {
			t.Fatalf("the repository's row with no network: %+v", policies)
		}
		if _, err := world.list(world.laptop).Read(t.Context()); err == nil {
			t.Fatal("the list was read with no network")
		}
		if err := finish.Revoke(finish.Policies(t.Context())[0]); err != nil {
			t.Fatal(err)
		}
		world.laptop.tap.setDown(false)
		world.settle()
		if reading := world.read(world.phone); len(reading.Approvals) != 0 || len(reading.Ended) != 1 || reading.Ended[0].Approval.Id != row.Id {
			t.Fatalf("the phone's list once the laptop is back: %+v", reading)
		}
		requireEnded(t, world, finish, approvalId)
	})
}

// A yes given with a key held on the computer that asked shows that computer's name and the time, on every device.
func TestStandingApprovalsShowTheComputerThatApproved(t *testing.T) {
	world := newTestStandingApprovals(t)
	ctx := t.Context()
	finish := sidecar.NewStandingFinishForTest(t, world.laptop.host, world.records.clock)
	pending := (*sidecar.ApprovalPendingError)(nil)
	if err := finish.Apply(ctx, finish.File("one", true)); !errors.As(err, &pending) {
		t.Fatal(err)
	}
	world.settle()
	waiting, err := world.phone.record.Approvals().Pending(ctx)
	if err != nil || len(waiting) != 1 {
		t.Fatalf("%d requests wait: %v", len(waiting), err)
	}
	decision := world.laptop.decideOn(waiting[0].Request, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, nil)
	if _, err := world.laptop.record.Approvals().FileDecision(ctx, world.records.vaultId, decision, nil); err != nil {
		t.Fatal(err)
	}
	world.settle()
	reading := world.read(world.phone)
	if len(reading.Approvals) != 1 {
		t.Fatalf("the phone lists %+v", reading)
	}
	row := reading.Approvals[0]
	if row.Channel != "presence" || row.ApprovedOn == nil || *row.ApprovedOn != world.laptop.sidecarId || row.ApprovedOnName != "Example laptop" || row.ApprovedMs == 0 {
		t.Fatalf("the row: %+v", row)
	}
}

// What can't be read is named and never passed off as an empty list, and an id that names nothing ends nothing.
func TestStandingApprovalsUnread(t *testing.T) {
	world := newTestStandingApprovals(t)
	reading := world.read(world.phone)
	for _, kind := range []sidecar.StandingApprovalKind{sidecar.StandingApprovalProgramShare, sidecar.StandingApprovalRepository, sidecar.StandingApprovalDevice} {
		if !slices.Contains(reading.Unread, kind) {
			t.Errorf("%s isn't said to be unread: %v", kind, reading.Unread)
		}
		if _, err := world.list(world.phone).TakeBack(t.Context(), string(kind)+":example", sidecar.SidecarActConfirmed, nil); sidecar.StandingApprovalRefusalOf(err) != sidecar.StandingApprovalRefusedUnread {
			t.Errorf("%s: %v", kind, err)
		}
	}
	if slices.Contains(reading.Unread, sidecar.StandingApprovalTemplate) || slices.Contains(reading.Unread, sidecar.StandingApprovalFinish) {
		t.Errorf("the log's own kinds are unread: %v", reading.Unread)
	}
	for _, id := range []string{"", "template", "template:example", "nothing:example"} {
		if _, err := world.list(world.phone).TakeBack(t.Context(), id, sidecar.SidecarActConfirmed, nil); !errors.Is(err, sidecar.ErrStandingApprovalGone) {
			t.Errorf("%q: %v", id, err)
		}
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := world.list(world.phone).Read(ended); err == nil {
		t.Error("a cancelled reading answered a list")
	}
}
