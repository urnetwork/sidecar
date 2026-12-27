//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The grants among the approvals that last (StandingApprovals.grants): a listener, a published name, a way to another
// device's port, a way to a subnet, a shell on another device and a share with another network. Each is activated by a
// checked GrantActivate, listed, taken back by a checked GrantRevoke that the listing device signs, and gone from the
// rules that every later use is judged by; and the listener's next use asks, through §16.6's own gate.
//
// Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network whose log holds one grant that an approval activated, as one device of it lists it.
type testListedGrant struct {
	t      *testing.T
	state  *AclState
	engine *AclEngine
	grant  *aclTestGrant
	// the device that lists, and the position of its next statement
	selfId Id
	n      uint64
	// the approvals whose cancel was filed
	cancelled []Id
	// what the device's log says of the grant's approval, nil for a log that doesn't hold it
	facts []*standingApprovalFact
}

func newTestListedGrant(t *testing.T, state *AclState, grant *aclTestGrant, selfId Id, n uint64) *testListedGrant {
	t.Helper()
	listed := &testListedGrant{t: t, engine: NewAclEngine(selfId, nil, nil, nil), grant: grant, selfId: selfId, n: n}
	listed.install(state)
	action := aclGrantFileParse(t, grant.actionBytes)
	kind, lasts := standingApprovalListedKind(action.Action)
	if !lasts {
		t.Fatal("a grant isn't among the approvals that last")
	}
	request := &StoredApprovalRequest{Action: action, Request: &protocol.ApprovalRequest{
		ApprovalId: grant.approvalId.Bytes(), CanonicalAction: action.Bytes, RequesterSidecarId: grant.subject.Bytes(),
	}}
	stored, err := proto.Marshal(grant.decisions[0])
	if err != nil {
		t.Fatal(err)
	}
	decision, err := ParseStoredApprovalDecision(stored)
	if err != nil {
		t.Fatal(err)
	}
	listed.facts = []*standingApprovalFact{{
		kind: kind, request: request, key: standingFactKey(kind, request), decision: decision, decidedOn: selfId, decidedMs: aclTestNow.UnixMilli(),
	}}
	return listed
}

func (self *testListedGrant) install(state *AclState) {
	self.t.Helper()
	self.state = state
	if err := self.engine.Install(state, nil); err != nil {
		self.t.Fatal(err)
	}
}

func (self *testListedGrant) grantId() []byte {
	return self.grant.activate().GetGrantId()
}

// The device's list, whose end of a grant is a GrantRevoke the network's rules check.
func (self *testListedGrant) list() *StandingApprovals {
	approvals := &StandingApprovals{
		settings: DefaultStandingApprovalsSettings(), clock: &recordTestClock{at: aclTestNow},
		facts:    func(ctx context.Context) ([]*standingApprovalFact, error) { return self.facts, nil },
		standing: func() (Id, error) { return NewId(), nil },
		names:    func() map[Id]string { return nil },
		cancel: func(ctx context.Context, approvalId Id) error {
			self.cancelled = append(self.cancelled, approvalId)
			return nil
		},
	}
	engine := func() (*AclEngine, error) { return self.engine, nil }
	approvals.sources = []*standingApprovalSource{approvals.grants(self.selfId, engine, func(ctx context.Context, grantId []byte, check SidecarPresenceCheck) error {
		self.n += 1
		statement := &AclStatement{
			Type: bridge.SignedType_SIGNED_GRANT_REVOKE, Body: &bridge.GrantRevoke{GrantId: grantId},
			Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: self.selfId}}, N: self.n, TimeMs: aclTestNow.UnixMilli(),
		}
		verdict, err := self.state.CheckStatement(statement, nil)
		if err != nil {
			return err
		}
		rows, _, err := self.state.ApplyStatement(statement, verdict)
		if err != nil {
			return err
		}
		state, err := NewAclState(rows, self.state.view)
		if err != nil {
			return err
		}
		self.install(state)
		return nil
	})}
	return approvals
}

// The one row that the device lists.
func (self *testListedGrant) row() *StandingApproval {
	self.t.Helper()
	reading, err := self.list().Read(self.t.Context())
	if err != nil || len(reading.Unread) != 0 {
		self.t.Fatalf("the list: %+v, %v", reading, err)
	}
	if len(reading.Approvals) != 1 {
		self.t.Fatalf("%d rows", len(reading.Approvals))
	}
	return reading.Approvals[0]
}

// Whether the grant is among the rules that every use is judged by.
func (self *testListedGrant) inForce() bool {
	return self.state.grantRule(self.grantId()) != nil
}

// Lists the grant as want says, refuses a program and an unconfirmed act, and takes it back, after which nothing is in
// force under it and its approval's cancel is filed.
func (self *testListedGrant) requireTakenBack(want *StandingApproval) {
	self.t.Helper()
	ctx := self.t.Context()
	if !self.inForce() {
		self.t.Fatal("the grant isn't in force")
	}
	row := self.row()
	if row.Id != standingApprovalId(want.Kind, hex.EncodeToString(self.grantId())) || row.Kind != want.Kind || row.Name != want.Name ||
		row.SidecarId != want.SidecarId || row.ExpiresMs <= aclTestNow.UnixMilli() || row.EndsOn != nil || row.AdminEnds || row.ApproverEnds ||
		(row.TargetId == nil) != (want.TargetId == nil) || row.TargetId != nil && *row.TargetId != *want.TargetId ||
		(row.NetworkId == nil) != (want.NetworkId == nil) || row.NetworkId != nil && *row.NetworkId != *want.NetworkId ||
		row.ApprovedOn == nil || *row.ApprovedOn != self.selfId || row.ApprovedMs != aclTestNow.UnixMilli() {
		self.t.Fatalf("the row: %+v, want %+v", row, want)
	}
	if _, err := self.list().Read(withSidecarProgramCaller(ctx)); !errors.Is(err, ErrSidecarActMode) {
		self.t.Errorf("a program read the list: %v", err)
	}
	if _, err := self.list().TakeBack(withSidecarProgramCaller(ctx), row.Id, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActMode) || !self.inForce() {
		self.t.Errorf("a program took the grant back: %v", err)
	}
	if _, err := self.list().TakeBack(ctx, row.Id, SidecarActUnconfirmed, nil); !errors.Is(err, ErrSidecarActMode) || !self.inForce() {
		self.t.Errorf("an unconfirmed act took the grant back: %v", err)
	}
	taken, err := self.list().TakeBack(ctx, row.Id, SidecarActConfirmed, nil)
	if err != nil || taken.Untold || taken.Approval.Id != row.Id {
		self.t.Fatalf("take the grant back: %+v, %v", taken, err)
	}
	if self.inForce() || !slices.Equal(self.cancelled, []Id{self.grant.approvalId}) {
		self.t.Fatalf("in force %t, cancelled %v", self.inForce(), self.cancelled)
	}
	for _, grant := range self.engine.Grants(AclSidecarSubject(self.grant.subject), aclTestNow) {
		if bytes.Equal(grant.GrantId, self.grantId()) {
			self.t.Error("the device still holds the grant")
		}
	}
	if _, err := self.list().TakeBack(ctx, row.Id, SidecarActConfirmed, nil); !errors.Is(err, ErrStandingApprovalGone) {
		self.t.Errorf("taken back twice: %v", err)
	}
}

// A grant's activation, checked and folded over the rows of a cast's network.
func (self *aclStatementCast) activated(t *testing.T, grant *aclTestGrant) *AclState {
	t.Helper()
	statement := self.fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, grant.activate(), grant.subject)
	state := self.fixture.state(t)
	verdict, err := state.CheckStatement(statement, &aclTestSpendCheck{})
	if err != nil {
		t.Fatal(err)
	}
	rows, _, err := state.ApplyStatement(statement, verdict)
	if err != nil {
		t.Fatal(err)
	}
	self.fixture.rows = rows
	return self.fixture.state(t)
}

// The grants of a person's laptop, which their phone lists and takes back.
func TestStandingApprovalsGrants(t *testing.T) {
	const host, socket = "blog.example", "tls/443/blog.example"
	names := []*protocol.AclTarget{{PublicName: host}, {PublicName: socket}}
	own := []*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}
	for _, c := range []struct {
		name    string
		targets []*protocol.AclTarget
		actions []protocol.AclAction
		action  func(cast *aclStatementCast, ruleId []byte) *protocol.CanonicalAction
		want    func(cast *aclStatementCast) *StandingApproval
	}{
		{
			name: "a listener", targets: names, actions: []protocol.AclAction{protocol.AclAction_ACL_ACTION_LISTEN},
			action: func(cast *aclStatementCast, ruleId []byte) *protocol.CanonicalAction {
				return aclTestGrantAction(ruleId, cast.laptop, []string{"sock:" + socket}, []string{"listen"}, 0)
			},
			want: func(cast *aclStatementCast) *StandingApproval {
				return &StandingApproval{Kind: StandingApprovalListen, Name: socket, SidecarId: cast.laptop}
			},
		},
		{
			name: "a published name", targets: names, actions: []protocol.AclAction{protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN},
			action: func(cast *aclStatementCast, ruleId []byte) *protocol.CanonicalAction {
				return (&aclGrantFileWorld{publishRule: ruleId}).publishAction(cast.laptop, host, socket, "publish", "listen")
			},
			want: func(cast *aclStatementCast) *StandingApproval {
				return &StandingApproval{Kind: StandingApprovalPublish, Name: host, SidecarId: cast.laptop}
			},
		},
		{
			name: "a port of another device", targets: own, actions: []protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL},
			action: func(cast *aclStatementCast, ruleId []byte) *protocol.CanonicalAction {
				return aclTestGrantAction(ruleId, cast.laptop, []string{aclTestDst(cast.phone)}, []string{"dial"}, 0)
			},
			want: func(cast *aclStatementCast) *StandingApproval {
				return &StandingApproval{Kind: StandingApprovalForward, SidecarId: cast.laptop, TargetId: &cast.phone}
			},
		},
		{
			name: "a subnet through another device", targets: own, actions: []protocol.AclAction{protocol.AclAction_ACL_ACTION_ROUTE},
			action: func(cast *aclStatementCast, ruleId []byte) *protocol.CanonicalAction {
				return aclTestGrantAction(ruleId, cast.laptop, []string{aclTestDst(cast.phone)}, []string{"route"}, 0)
			},
			want: func(cast *aclStatementCast) *StandingApproval {
				return &StandingApproval{Kind: StandingApprovalRoute, SidecarId: cast.laptop, TargetId: &cast.phone}
			},
		},
	} {
		t.Log(c.name)
		cast := newAclStatementCast()
		ruleId := cast.fixture.requestRule([]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)}, c.targets, c.actions,
			[]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0)
		action := buildTestAction(t, c.action(cast, ruleId))
		grant := newAclTestGrantOf(action.Bytes, cast.laptop).approve(t, cast.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, aclTestDecisionNotAfter)
		state := cast.activated(t, grant)

		// another member's device lists nothing of it, and their admin's log would
		for _, stranger := range []Id{cast.stranger, cast.adminDevice} {
			other := newTestListedGrant(t, state, grant, stranger, cast.fixture.next())
			other.facts = nil
			if reading, err := other.list().Read(t.Context()); err != nil || len(reading.Approvals) != 0 {
				t.Fatalf("another member's device lists the grant: %+v, %v", reading, err)
			}
		}
		// what this person's device knows of it without the request
		unknown := newTestListedGrant(t, state, grant, cast.phone, cast.fixture.next())
		unknown.facts = nil
		want := c.want(cast)
		if row := unknown.row(); row.Kind != want.Kind || row.SidecarId != cast.laptop || row.ApprovedOn != nil || len(row.ApprovalIds) != 0 ||
			(row.TargetId == nil) != (want.TargetId == nil) {
			t.Fatalf("the row without its request: %+v", row)
		}
		listed := newTestListedGrant(t, state, grant, cast.phone, cast.fixture.next())
		listed.requireTakenBack(want)
		if listed.engine.ActiveGrant(action, cast.laptop, aclTestNow) {
			t.Error("the grant's own action still passes")
		}
	}
}

// A name that stays until the person ends it says no day in the list, and one with an end says its own.
func TestStandingApprovalsGrantWithNoEnd(t *testing.T) {
	const host, socket = "blog.example", "tls/443/blog.example"
	cast := newAclStatementCast()
	ruleId := cast.fixture.requestRule([]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)}, []*protocol.AclTarget{{PublicName: host}, {PublicName: socket}},
		[]protocol.AclAction{protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN}, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0)
	action := buildTestAction(t, (&aclGrantFileWorld{publishRule: ruleId}).publishAction(cast.laptop, host, socket, "publish", "listen"))
	grant := newAclTestGrantOf(action.Bytes, cast.laptop).approve(t, cast.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, aclTestDecisionNotAfter)
	cast.activated(t, grant)
	day := aclTestNow.Add(24 * time.Hour).UnixMilli()
	for expiresMs, want := range map[int64]int64{AclGrantNoEnd(aclTestNow).UnixMilli(): 0, day: day} {
		found := false
		for _, rule := range cast.fixture.rows.Rules {
			if bytes.Equal(rule.RuleId, grant.activate().GetGrantId()) {
				rule.Expires, found = expiresMs, true
			}
		}
		if !found {
			t.Fatal("the grant has no rule")
		}
		listed := newTestListedGrant(t, cast.fixture.state(t), grant, cast.phone, cast.fixture.next())
		if row := listed.row(); row.Kind != StandingApprovalPublish || row.ExpiresMs != want {
			t.Errorf("%d: %+v", expiresMs, row)
		}
	}
}

// A device that can't revoke a grant says where that is done: the device that holds it, in a network whose admins alone
// approve such grants.
func TestStandingApprovalsGrantEndsElsewhere(t *testing.T) {
	cast := newAclStatementCast()
	ruleId := cast.fixture.requestRule([]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)},
		[]*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, []protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL},
		[]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN)}, 0)
	grant := newAclTestGrant(t, ruleId, cast.laptop, []string{aclTestDst(cast.phone)}, []string{"dial"}, 0).
		approve(t, cast.admin, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, aclTestDecisionNotAfter)
	state := cast.activated(t, grant)
	phone := newTestListedGrant(t, state, grant, cast.phone, cast.fixture.next())
	row := phone.row()
	if row.EndsOn == nil || *row.EndsOn != cast.laptop || row.AdminEnds {
		t.Fatalf("the phone's row: %+v", row)
	}
	if _, err := phone.list().TakeBack(t.Context(), row.Id, SidecarActConfirmed, nil); !errors.Is(err, ErrStandingApprovalElsewhere) || !phone.inForce() ||
		StandingApprovalRefusalOf(err) != StandingApprovalRefusedElsewhere {
		t.Errorf("the phone took it back: %v", err)
	}
	for _, selfId := range []Id{cast.laptop, cast.adminDevice} {
		newTestListedGrant(t, state, grant, selfId, cast.fixture.next()).requireTakenBack(
			&StandingApproval{Kind: StandingApprovalForward, SidecarId: cast.laptop, TargetId: &cast.phone})
	}
}

// Both halves of a share: another network's way to this one's device, which an admin's device ends, and this one's way to
// the other network.
func TestStandingApprovalsNetworkShare(t *testing.T) {
	for _, c := range []struct {
		name  string
		grant func(t *testing.T, x *aclShareGrantNet, other Id) *aclTestGrant
		want  func(x *aclShareGrantNet, other Id) *StandingApproval
	}{
		{
			name: "their way in",
			grant: func(t *testing.T, x *aclShareGrantNet, other Id) *aclTestGrant {
				return x.inbound(t, aclTestImplicitSharesRule(), x.ownerDevice, x.laptop, other)
			},
			want: func(x *aclShareGrantNet, other Id) *StandingApproval {
				return &StandingApproval{Kind: StandingApprovalNetwork, SidecarId: x.ownerDevice, TargetId: &x.laptop, NetworkId: &other}
			},
		},
		{
			name: "our way out",
			grant: func(t *testing.T, x *aclShareGrantNet, other Id) *aclTestGrant {
				return x.outbound(t, aclTestImplicitSharesRule(), x.ownerDevice, other)
			},
			want: func(x *aclShareGrantNet, other Id) *StandingApproval {
				return &StandingApproval{Kind: StandingApprovalNetwork, SidecarId: x.ownerDevice, NetworkId: &other}
			},
		},
	} {
		t.Log(c.name)
		x, other := newAclShareGrantNet(t, "listed share", nil), testConfigId("another network")
		grant := c.grant(t, x, other).approve(t, x.owner, aclTestDeviceChannel, aclTestDecisionNotAfter)
		x.activate(t, grant, x.ownerDevice)
		newTestListedGrant(t, x.state(t), grant, x.ownerDevice, x.position).requireTakenBack(c.want(x, other))
	}
}

// A shell on another device, which the device that asked for it ends.
func TestStandingApprovalsDeviceAccess(t *testing.T) {
	net := newTestEnclaveNet(t)
	host := net.incarnation("authorized recipient")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(host, net.member, testConfigId("explicit enclave")))
	target, at := host.sidecarId, time.UnixMilli(net.timeMs)
	state, grantId := testHarnessActivated(t, net, target, at)
	engine := NewAclEngine(net.owner.sidecarId, nil, nil, nil)
	install := func(state *AclState) {
		if err := engine.Install(state, nil); err != nil {
			t.Fatal(err)
		}
	}
	current := testConsentReplayAcl(t, state)
	install(current)
	approvals := &StandingApprovals{
		settings: DefaultStandingApprovalsSettings(), clock: &recordTestClock{at: at},
		facts:    func(ctx context.Context) ([]*standingApprovalFact, error) { return nil, nil },
		standing: func() (Id, error) { return NewId(), nil }, names: func() map[Id]string { return nil },
	}
	approvals.sources = []*standingApprovalSource{approvals.grants(net.owner.sidecarId, func() (*AclEngine, error) { return engine, nil },
		func(ctx context.Context, revoked []byte, check SidecarPresenceCheck) error {
			statement := &AclStatement{
				Type: bridge.SignedType_SIGNED_GRANT_REVOKE, Body: &bridge.GrantRevoke{GrantId: revoked},
				Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: net.owner.sidecarId}}, N: 1 << 20, TimeMs: at.UnixMilli(),
			}
			verdict, err := current.CheckStatement(statement, nil)
			if err != nil {
				return err
			}
			rows, _, err := current.ApplyStatement(statement, verdict)
			if err != nil {
				return err
			}
			if current, err = NewAclState(rows, current.view); err != nil {
				return err
			}
			install(current)
			return nil
		})}
	reading, err := approvals.Read(t.Context())
	if err != nil || len(reading.Approvals) != 1 {
		t.Fatalf("the list: %+v, %v", reading, err)
	}
	row := reading.Approvals[0]
	if row.Kind != StandingApprovalDevice || row.SidecarId != net.owner.sidecarId || row.TargetId == nil || *row.TargetId != target || row.ExpiresMs == 0 || row.EndsOn != nil {
		t.Fatalf("the row: %+v", row)
	}
	from, to := AclSidecarSubject(net.owner.sidecarId), AclSidecarSubject(target)
	if !bytes.Equal(current.requestedHarnessGrant(from, to, at, nil), grantId) {
		t.Fatal("the shell isn't granted")
	}
	if _, err := approvals.TakeBack(withSidecarProgramCaller(t.Context()), row.Id, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("a program took the shell back: %v", err)
	}
	if _, err := approvals.TakeBack(t.Context(), row.Id, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if current.requestedHarnessGrant(from, to, at, nil) != nil {
		t.Fatal("the shell is still granted")
	}
	// and it leaves the list by itself once its time is up
	install(testConsentReplayAcl(t, state))
	approvals.clock = &recordTestClock{at: at.Add(time.Hour)}
	if reading, err := approvals.Read(t.Context()); err != nil || len(reading.Approvals) != 0 {
		t.Fatalf("a grant past its end is listed: %+v, %v", reading, err)
	}
}

// Through the gate: the approved listener is listed and taken back, and the next listen asks afresh.
func TestStandingApprovalsListenAsksAgain(t *testing.T) {
	world := newTestListenGateWorld(t)
	world.requests("tls/443/blog")
	settings := &SocketListenSettings{Weight: 250}
	_, err := world.listen("tls/443/blog", settings)
	request := world.pendingRequest(err)
	world.approve(request)
	listener, err := world.listen("tls/443/blog", settings)
	if err != nil {
		t.Fatalf("the approved listen: %v", err)
	}
	listener.Close()
	world.install()
	world.advance(time.Minute)

	cancelled := []Id{}
	approvals := &StandingApprovals{
		settings: DefaultStandingApprovalsSettings(), clock: world.clock,
		facts: func(ctx context.Context) ([]*standingApprovalFact, error) {
			decision, err := world.approvals.Decision(ctx, request.ApprovalId())
			if err != nil {
				return nil, err
			}
			kind, _ := standingApprovalListedKind(request.Action.Action)
			return []*standingApprovalFact{{kind: kind, request: request, key: standingFactKey(kind, request), decision: decision,
				decidedOn: world.laptop.sidecarId, decidedMs: world.clock.Now().UnixMilli()}}, nil
		},
		standing: func() (Id, error) { return NewId(), nil }, names: func() map[Id]string { return nil },
		cancel: func(ctx context.Context, approvalId Id) error {
			cancelled = append(cancelled, approvalId)
			return nil
		},
	}
	filer := NewAclGrantFiler(world.sidecar, world.engine)
	approvals.sources = []*standingApprovalSource{approvals.grants(world.hostId, func() (*AclEngine, error) { return world.engine, nil },
		func(ctx context.Context, grantId []byte, check SidecarPresenceCheck) error {
			err := filer.Revoke(ctx, grantId, SidecarActConfirmed, check)
			world.install()
			return err
		})}
	reading, err := approvals.Read(t.Context())
	if err != nil || len(reading.Approvals) != 1 || reading.Approvals[0].Kind != StandingApprovalListen || reading.Approvals[0].Name != "tls/443/blog" ||
		reading.Approvals[0].SidecarId != world.hostId {
		t.Fatalf("the list: %+v, %v", reading, err)
	}
	if _, err := approvals.TakeBack(t.Context(), reading.Approvals[0].Id, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cancelled, []Id{request.ApprovalId()}) {
		t.Errorf("cancelled %v", cancelled)
	}
	_, err = world.listen("tls/443/blog", settings)
	if next := world.pendingRequest(err); next.ApprovalId() == request.ApprovalId() {
		t.Error("the listen presented the approval that was taken back")
	}
}
