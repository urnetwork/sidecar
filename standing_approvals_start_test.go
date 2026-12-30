//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// What a person starts at one computer stands in the list of lasting approvals and ends from that computer alone (owner
// decisions 1472 and 1558): an open port and a way out, a group's address, a higher limit, and mail to a domain whose mail
// server can't be authenticated.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

type testStandingBridge struct {
	view    *standingBridgeView
	closed  [][]byte
	egress  []*BridgeEgressRequest
	pending *ApprovalPendingError
}

func (self *testStandingBridge) standingView(ctx context.Context) (*standingBridgeView, error) {
	if self.view == nil {
		return nil, ErrBridgeFileNoState
	}
	return self.view, nil
}

func (self *testStandingBridge) Close(ctx context.Context, origin *BridgeFileOrigin, id []byte, reset bool) (*BridgeFiling, error) {
	if origin.Act != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	self.closed = append(self.closed, id)
	return &BridgeFiling{RuleId: id}, nil
}

func (self *testStandingBridge) SetEgress(ctx context.Context, origin *BridgeFileOrigin, request *BridgeEgressRequest) (*BridgeFiling, error) {
	if self.pending != nil {
		return nil, self.pending
	}
	self.egress = append(self.egress, request)
	return &BridgeFiling{}, nil
}

type testStandingMail struct {
	addresses []*MailAddressLookup
	deleted   []string
}

func (self *testStandingMail) Aliases(ctx context.Context) ([]*MailAddressLookup, error) {
	return self.addresses, nil
}

func (self *testStandingMail) DeleteGroupAddress(ctx context.Context, localPart string, expectedGroupRepoId Id, action MailConfigActionArgs) error {
	self.deleted = append(self.deleted, localPart+" of "+expectedGroupRepoId.String())
	return nil
}

// The domains that this device's mail client lets mail go to.
type testStandingServers struct {
	allowances []*SmtpTlsAllowance
	ended      []string
	// a device without mail
	err error
	// the devices that aren't this member's
	others []Id
}

func (self *testStandingServers) UnauthenticatedAllowances() ([]*SmtpTlsAllowance, error) {
	return self.allowances, nil
}

func (self *testStandingServers) endAllowance(recipientDomain string) error {
	self.ended = append(self.ended, recipientDomain)
	self.allowances = slices.DeleteFunc(self.allowances, func(allowance *SmtpTlsAllowance) bool { return allowance.RecipientDomain == recipientDomain })
	return nil
}

// The list over the world's bridge and mail, and what the log says.
type testStandingStarts struct {
	*StandingApprovals
	bridge    *testStandingBridge
	mail      *testStandingMail
	servers   *testStandingServers
	rows      []*standingApprovalFact
	cancelled []Id
	waits     map[Id]func(ctx context.Context) error
}

func newTestStandingStarts(selfId Id, now time.Time) *testStandingStarts {
	world := &testStandingStarts{bridge: &testStandingBridge{view: &standingBridgeView{selfId: selfId, mine: func(Id) bool { return true }}},
		mail: &testStandingMail{}, servers: &testStandingServers{}, waits: map[Id]func(ctx context.Context) error{}}
	world.StandingApprovals = &StandingApprovals{
		settings: DefaultStandingApprovalsSettings(), clock: &recordTestClock{at: now},
		facts: func(ctx context.Context) ([]*standingApprovalFact, error) { return world.rows, nil },
		cancel: func(ctx context.Context, approvalId Id) error {
			world.cancelled = append(world.cancelled, approvalId)
			return nil
		},
		standing: func() (Id, error) { return NewId(), nil },
		names:    func() map[Id]string { return map[Id]string{selfId: "dana-laptop"} },
		whenApproved: func(approvalId Id, again func(ctx context.Context) error) {
			world.waits[approvalId] = again
		},
	}
	bridgeOf := func() (standingBridge, error) { return world.bridge, nil }
	world.sources = []*standingApprovalSource{
		world.exposures(bridgeOf), world.egresses(bridgeOf),
		standingGroupAddresses(func() (standingMail, error) { return world.mail, nil }),
		{kinds: []StandingApprovalKind{StandingApprovalSpendingLimit}, read: world.limits},
		world.mailServers(selfId, func() (standingMailServers, error) { return world.servers, world.servers.err }, func() (func(sidecarId Id) bool, error) {
			return func(sidecarId Id) bool { return !slices.Contains(world.servers.others, sidecarId) }, nil
		}),
	}
	return world
}

// An action of requesterId that its person approved and that was used once, with ref for what came of it.
func (self *testStandingStarts) approved(t *testing.T, requesterId Id, stored *StoredCanonicalAction, ref func(approvalId Id) []byte) Id {
	t.Helper()
	kind, lasts := standingApprovalListedKind(stored.Action)
	if !lasts {
		t.Fatalf("kind %d isn't listed", stored.Action.GetKind())
	}
	approvalId := NewId()
	actionId, payloadSha256 := stored.ActionId(approvalId), stored.PayloadSha256()
	request, err := ParseStoredApprovalRequest(testRecordStored(t, &protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), ActionId: actionId[:], CanonicalAction: stored.Bytes, PayloadSha256: payloadSha256[:], Risk: uint32(SidecarRiskNormal),
		RequesterSidecarId: requesterId.Bytes(), Approvers: [][]byte{NewId().Bytes()}, NotAfterMillis: testConfigStartMs, Version: 1,
	}))
	if err != nil {
		t.Fatal(err)
	}
	fact := &standingApprovalFact{kind: kind, request: request, key: standingFactKey(kind, request), usedIndexes: map[uint32]bool{0: true}, usedMs: 2,
		decision: &StoredApprovalDecision{Decision: &protocol.ApprovalDecision{Channel: uint32(ApprovalChannelUnlock), Uses: 1}}, decidedOn: requesterId, decidedMs: 1}
	if ref != nil {
		fact.usedRef = ref(approvalId)
	}
	self.rows = append(self.rows, fact)
	return approvalId
}

// The one row of kind, nil for none.
func (self *testStandingStarts) row(t *testing.T, kind StandingApprovalKind) *StandingApproval {
	t.Helper()
	reading, err := self.Read(t.Context())
	if err != nil || slices.Contains(reading.Unread, kind) {
		t.Fatalf("the list: %v, unread %v", err, reading.Unread)
	}
	rows := slices.DeleteFunc(slices.Clone(reading.Approvals), func(approval *StandingApproval) bool { return approval.Kind != kind })
	if 1 < len(rows) {
		t.Fatalf("%d rows of %s", len(rows), kind)
	}
	if len(rows) == 0 {
		return nil
	}
	return rows[0]
}

func (self *testStandingStarts) takeBack(t *testing.T, approval *StandingApproval) *StandingApprovalTakenBack {
	t.Helper()
	taken, err := self.TakeBack(t.Context(), approval.Id, SidecarActConfirmed, nil)
	if err != nil {
		t.Fatalf("take back %s: %v", approval.Id, err)
	}
	return taken
}

// A yes that opened a port and a subnet is one row while a rule of it is in force, and Take back withdraws each.
func TestAnOpenPortIsListedAndTakenBack(t *testing.T) {
	selfId, now := NewId(), time.UnixMilli(testConfigStartMs)
	world := newTestStandingStarts(selfId, now)
	expose := testStarts(t, selfId)[4].action
	approvalId := world.approved(t, selfId, expose, nil)
	if approval := world.row(t, StandingApprovalExpose); approval != nil {
		t.Fatalf("listed without a rule: %+v", approval)
	}
	port := &BridgeLedgerRule{RuleId: []byte("port"), Owner: selfId, ApprovalId: approvalId, Map: &bridge.BridgeMapBody{TargetPort: 8080}, Expires: now.UnixMilli() + 1000}
	subnet := &BridgeLedgerRule{RuleId: []byte("subnet"), Owner: selfId, ApprovalId: approvalId,
		Route: &bridge.BridgeRouteBody{Prefixes: []*bridge.BridgeIpv4Prefix{{Address: 0xc0000200, Length: 24}}}}
	over := &BridgeLedgerRule{RuleId: []byte("over"), Owner: selfId, ApprovalId: approvalId, Map: &bridge.BridgeMapBody{TargetPort: 22}, Expires: now.UnixMilli()}
	withdrawn := &BridgeLedgerRule{RuleId: []byte("withdrawn"), Owner: selfId, ApprovalId: approvalId, Map: &bridge.BridgeMapBody{TargetPort: 23}, Withdrawn: &BridgeLedgerWithdrawal{}}
	unasked := &BridgeLedgerRule{RuleId: []byte("by the network's own rule"), Owner: selfId, Map: &bridge.BridgeMapBody{TargetPort: 24}, Standing: true}
	world.bridge.view.rules = []*BridgeLedgerRule{port, subnet, over, withdrawn, unasked}
	approval := world.row(t, StandingApprovalExpose)
	if approval == nil || approval.Name != "8080, 192.0.2.0/24" || approval.SidecarId != selfId || approval.SidecarName != "dana-laptop" || approval.EndsOn != nil ||
		approval.Channel != "unlock" || !slices.Equal(approval.ApprovalIds, []Id{approvalId}) {
		t.Fatalf("the open port: %+v", approval)
	}
	if taken := world.takeBack(t, approval); taken.AsksId != nil || len(world.bridge.closed) != 2 || !slices.Equal(world.cancelled, []Id{approvalId}) {
		t.Errorf("taken back: %+v, closed %q, cancelled %v", taken, world.bridge.closed, world.cancelled)
	}
	// another device of the person's withdraws its own
	otherId := NewId()
	port.Owner, subnet.Owner = otherId, otherId
	if approval := world.row(t, StandingApprovalExpose); approval == nil || approval.EndsOn == nil || *approval.EndsOn != otherId {
		t.Errorf("another device's port: %+v", approval)
	}
	world.bridge.view.mine = func(Id) bool { return false }
	if approval := world.row(t, StandingApprovalExpose); approval != nil {
		t.Errorf("another member's port is listed: %+v", approval)
	}
	world.bridge.view = nil
	if reading, err := world.Read(t.Context()); err != nil || !slices.Contains(reading.Unread, StandingApprovalExpose) {
		t.Errorf("a bridge nobody reads: %v, %+v", err, reading)
	}
}

// A way out that was approved stands while the device has it. Going back to automatic asks the person once more, and is done
// when they said yes, as their own act.
func TestAWayOutIsTakenBackWithTheNextYes(t *testing.T) {
	selfId := NewId()
	world := newTestStandingStarts(selfId, time.UnixMilli(testConfigStartMs))
	approvalId := world.approved(t, selfId, testStarts(t, selfId)[5].action, nil)
	exits := &BridgeLedgerEgress{Subject: selfId, Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS}
	world.bridge.view.egress = []*BridgeLedgerEgress{exits}
	if approval := world.row(t, StandingApprovalEgress); approval != nil {
		t.Errorf("another way out than the approved one is listed: %+v", approval)
	}
	exits.Mode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
	approval := world.row(t, StandingApprovalEgress)
	if approval == nil || approval.EgressMode != "none" || approval.SidecarId != selfId || approval.EndsOn != nil {
		t.Fatalf("the way out: %+v", approval)
	}
	world.bridge.pending = &ApprovalPendingError{ApprovalId: NewId()}
	taken := world.takeBack(t, approval)
	if taken.AsksId == nil || *taken.AsksId != world.bridge.pending.ApprovalId || len(world.cancelled) != 0 || len(world.bridge.egress) != 0 {
		t.Fatalf("before the yes: %+v, %d cancels, %d changes", taken, len(world.cancelled), len(world.bridge.egress))
	}
	again := world.waits[*taken.AsksId]
	if again == nil {
		t.Fatal("nothing waits for the yes")
	}
	world.bridge.pending = nil
	if err := again(context.Background()); err != nil || len(world.bridge.egress) != 1 || !slices.Equal(world.cancelled, []Id{approvalId}) {
		t.Fatalf("after the yes: %v, %d changes, cancelled %v", err, len(world.bridge.egress), world.cancelled)
	}
	if request := world.bridge.egress[0]; request.Subject != selfId || request.Mode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO {
		t.Errorf("taken back to %+v", request)
	}
	exits.Mode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO
	if err := again(context.Background()); !errors.Is(err, ErrStandingApprovalGone) {
		t.Errorf("once more: %v", err)
	}
}

// A group's address stands while it takes mail for the group.
func TestAGroupsAddressIsListedAndTakenBack(t *testing.T) {
	selfId, groupId := NewId(), NewId()
	world := newTestStandingStarts(selfId, time.UnixMilli(testConfigStartMs))
	approvalId := world.approved(t, selfId, testStarts(t, selfId)[10].action, nil)
	world.mail.addresses = []*MailAddressLookup{{Known: true, Kind: protocol.MailAddressKind_MAIL_ADDRESS_ID, Address: "billing@acme.example"}}
	if approval := world.row(t, StandingApprovalGroupAddress); approval != nil {
		t.Errorf("a person's own address of that name is listed: %+v", approval)
	}
	world.mail.addresses = []*MailAddressLookup{{Known: true, Kind: protocol.MailAddressKind_MAIL_ADDRESS_GROUP, Address: "billing@acme.example", MailboxRepoId: groupId}}
	approval := world.row(t, StandingApprovalGroupAddress)
	if approval == nil || approval.Name != "billing@acme.example" {
		t.Fatalf("the group's address: %+v", approval)
	}
	if taken := world.takeBack(t, approval); taken.AsksId != nil || !slices.Equal(world.mail.deleted, []string{"billing of " + groupId.String()}) || !slices.Equal(world.cancelled, []Id{approvalId}) {
		t.Errorf("taken back: %+v, deleted %v, cancelled %v", taken, world.mail.deleted, world.cancelled)
	}
}

// A higher limit stands from the broker's answer to its period's end, on every device that reads the log, and its cancel is
// its end. One for a run alone isn't listed.
func TestAHigherLimitIsListedAndTakenBack(t *testing.T) {
	selfId, now := NewId(), time.UnixMilli(testConfigStartMs)
	world := newTestStandingStarts(selfId, now)
	starts := testStarts(t, selfId)
	if _, lasts := standingApprovalListedKind(starts[9].action.Action); lasts {
		t.Error("a limit for one run is listed")
	}
	raise := starts[8]
	answer := &protocol.ComputeBudgetRaiseAnswer{SubjectId: raise.agentId.Bytes(), Period: approvalComputeBudgetPeriodDay, ExpireMs: now.UnixMilli() + 1000}
	approvalId := world.approved(t, selfId, raise.action, func(approvalId Id) []byte {
		answer.ApprovalId = approvalId.Bytes()
		return testRecordStored(t, answer)
	})
	approval := world.row(t, StandingApprovalSpendingLimit)
	if approval == nil || approval.Name != "$10.00" || approval.Period != StandingApprovalPeriodDay || approval.ForAgentId == nil || *approval.ForAgentId != raise.agentId ||
		approval.ExpiresMs != answer.ExpireMs {
		t.Fatalf("the higher limit: %+v", approval)
	}
	if world.takeBack(t, approval); !slices.Equal(world.cancelled, []Id{approvalId}) {
		t.Errorf("cancelled %v", world.cancelled)
	}
	for name, edit := range map[string]func(answer *protocol.ComputeBudgetRaiseAnswer){
		"over":               func(answer *protocol.ComputeBudgetRaiseAnswer) { answer.ExpireMs = now.UnixMilli() },
		"another agent's":    func(answer *protocol.ComputeBudgetRaiseAnswer) { answer.SubjectId = NewId().Bytes() },
		"the device's own":   func(answer *protocol.ComputeBudgetRaiseAnswer) { answer.DeviceOnly = true },
		"another approval's": func(answer *protocol.ComputeBudgetRaiseAnswer) { answer.ApprovalId = NewId().Bytes() },
	} {
		edited := proto.Clone(answer).(*protocol.ComputeBudgetRaiseAnswer)
		edit(edited)
		world.rows[0].usedRef = testRecordStored(t, edited)
		if approval := world.row(t, StandingApprovalSpendingLimit); approval != nil {
			t.Errorf("%s: %+v", name, approval)
		}
	}
	world.rows[0].usedRef = nil
	if approval := world.row(t, StandingApprovalSpendingLimit); approval != nil {
		t.Errorf("a yes that the broker never took: %+v", approval)
	}
}

// A domain that this device may send to without an authenticated mail server is listed with its end from what its senders
// ask, and Take back ends it there. Another device of the person's is listed from its approvals until their end, and takes
// its own back.
func TestAnUnverifiedMailServerIsListedAndTakenBack(t *testing.T) {
	selfId, now := NewId(), time.UnixMilli(testStartEnd-48*time.Hour.Milliseconds())
	world := newTestStandingStarts(selfId, now)
	stored := testStarts(t, selfId)[12].action
	domain, end := stored.Action.GetHost(), time.UnixMilli(stored.Action.GetExpiresMillis())
	approvalId := world.approved(t, selfId, stored, nil)
	if approval := world.row(t, StandingApprovalMailServer); approval != nil {
		t.Fatalf("listed though no sender may use it: %+v", approval)
	}
	// a yes since then that nothing used yet
	unused := world.approved(t, selfId, stored, nil)
	world.rows[1].usedMs, world.rows[1].usedIndexes, world.rows[1].decidedMs = 0, map[uint32]bool{}, 9
	world.servers.allowances = []*SmtpTlsAllowance{{RecipientDomain: domain, ExpireTime: end, AllowTime: now, ApprovalId: &approvalId}}
	approval := world.row(t, StandingApprovalMailServer)
	if approval == nil || approval.Name != domain || approval.SidecarId != selfId || approval.EndsOn != nil || approval.ExpiresMs != end.UnixMilli() ||
		approval.ApprovedMs != 1 || approval.Channel != "unlock" || !slices.Equal(approval.ApprovalIds, []Id{approvalId, unused}) {
		t.Fatalf("the allowed domain: %+v", approval)
	}
	if taken := world.takeBack(t, approval); taken.AsksId != nil || taken.Untold || !slices.Equal(world.servers.ended, []string{domain}) ||
		!slices.Equal(world.cancelled, []Id{approvalId, unused}) {
		t.Errorf("taken back: %+v, ended %v, cancelled %v", taken, world.servers.ended, world.cancelled)
	}
	if _, err := world.TakeBack(t.Context(), approval.Id, SidecarActConfirmed, nil); !errors.Is(err, ErrStandingApprovalGone) {
		t.Errorf("once more: %v", err)
	}

	// under a standing grant there is no approval, and one may have no end
	world.rows = nil
	world.servers.allowances = []*SmtpTlsAllowance{{RecipientDomain: domain, AllowTime: now}}
	if approval := world.row(t, StandingApprovalMailServer); approval == nil || approval.ExpiresMs != 0 || approval.ApprovedMs != now.UnixMilli() || len(approval.ApprovalIds) != 0 {
		t.Errorf("a domain that no request asked for: %+v", approval)
	}
	world.servers.allowances = nil

	phoneId := NewId()
	phones := world.approved(t, phoneId, stored, nil)
	// this one has no mail, which hides nothing
	world.servers.err = ErrMailUnbound
	approval = world.row(t, StandingApprovalMailServer)
	if approval == nil || approval.Name != domain || approval.SidecarId != phoneId || approval.EndsOn == nil || *approval.EndsOn != phoneId ||
		approval.ExpiresMs != end.UnixMilli() || !slices.Equal(approval.ApprovalIds, []Id{phones}) {
		t.Fatalf("another device's domain: %+v", approval)
	}
	if _, err := world.TakeBack(t.Context(), approval.Id, SidecarActConfirmed, nil); !errors.Is(err, ErrStandingApprovalElsewhere) {
		t.Errorf("another device's domain taken back here: %v", err)
	}
	world.servers.others = []Id{phoneId}
	if approval := world.row(t, StandingApprovalMailServer); approval != nil {
		t.Errorf("another member's domain is listed: %+v", approval)
	}
	world.servers.others = nil
	fact := world.rows[0]
	for name, edit := range map[string]func(){
		"taken back there": func() { fact.closed = true },
		"never used":       func() { fact.usedMs = 0 },
		"over":             func() { world.clock = &recordTestClock{at: end} },
		"replaced by one taken back": func() {
			world.approved(t, phoneId, stored, nil)
			world.rows[1].usedMs, world.rows[1].closed = 3, true
		},
	} {
		// each from a domain that stands
		fact.closed, fact.usedMs, world.clock, world.rows = false, 2, &recordTestClock{at: now}, world.rows[:1]
		if world.row(t, StandingApprovalMailServer) == nil {
			t.Fatalf("%s: nothing stands before it", name)
		}
		edit()
		if approval := world.row(t, StandingApprovalMailServer); approval != nil {
			t.Errorf("%s: %+v", name, approval)
		}
	}
	// this device's own can't be read, while its yes is still in force: the edits above, taken in no fixed order, can
	// leave the clock at its end
	world.clock, world.rows = &recordTestClock{at: now}, nil
	world.approved(t, selfId, stored, nil)
	if reading, err := world.Read(t.Context()); err != nil || !slices.Contains(reading.Unread, StandingApprovalMailServer) {
		t.Errorf("a device that can't read its own domains: %v, %+v", err, reading)
	}
}
