//go:build !sidecar_http && !ios_extension

// What an agents' enclave may publish (acl_enclave_publish.go), and nothing beside it.

package sidecar

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network with a member's agents' enclave and a requests rule that takes a publish from a member's devices.
type aclEnclavePublishWorld struct {
	cast    *aclStatementCast
	enclave Id
	rule    []byte
}

func newAclEnclavePublishWorld() *aclEnclavePublishWorld {
	cast := newAclStatementCast()
	// the address for assistants is made of the network's id, which its Genesis names
	cast.fixture.configRepo(cast.ownerDevice, cast.owner)
	cast.fixture.view.genesis.NetworkId = NewId().Bytes()
	enclave := testPredicateEnclave(cast.fixture, cast.member, cast.laptop)
	cast.fixture.admission(enclave).Row.Sponsor = cast.member.Bytes()
	cast.fixture.view.sponsors[enclave] = cast.member
	rule := cast.fixture.requestRule([]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)},
		[]*protocol.AclTarget{{PublicName: "*"}, {PublicName: "tls/443/*"}},
		[]protocol.AclAction{protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN},
		[]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0)
	return &aclEnclavePublishWorld{cast: cast, enclave: enclave, rule: rule}
}

func (self *aclEnclavePublishWorld) state(t *testing.T) *AclState {
	t.Helper()
	return testPredicateState(t, self.cast.fixture, AuthFeatureEnclaves)
}

// A publish of host's tls/443 name for subject, as its approvers said yes to it.
func (self *aclEnclavePublishWorld) grant(t *testing.T, subject Id, host string, audience protocol.AclAudience, approvers ...Id) *protocol.GrantActivate {
	t.Helper()
	action := aclTestSignInPublishAction(self.rule, subject, host, audience, false, protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF)
	grant := newAclTestGrantOf(testConfigMarshal(t, action), subject)
	for _, approver := range approvers {
		grant.approve(t, approver, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, aclTestDecisionNotAfter)
	}
	return grant.activate()
}

// Folds a statement into the world's rows.
func (self *aclEnclavePublishWorld) fold(t *testing.T, statement *AclStatement) {
	t.Helper()
	state := self.state(t)
	verdict, err := state.CheckStatement(statement, &aclTestSpendCheck{})
	if err != nil {
		t.Fatal(err)
	}
	rows, _, err := state.ApplyStatement(statement, verdict)
	if err != nil {
		t.Fatal(err)
	}
	self.cast.fixture.rows = rows
}

// An agents' enclave asks a name as its sponsor's device does, its sponsor decides, it signs the grant itself, and holds
// that name and nothing beside it while it stands. It ends its own grant.
func TestAclEnclavePublishes(t *testing.T) {
	world := newAclEnclavePublishWorld()
	cast, fixture := world.cast, world.cast.fixture
	members := protocol.AclAudience_ACL_AUDIENCE_MEMBERS
	subject := AclSidecarSubject(world.enclave)

	before := world.state(t)
	if before.MayPublish(subject, "shop", aclTestNow).Allowed || before.EnclavePublishesFor(world.enclave, cast.member, aclTestNow) {
		t.Error("an enclave publishes with no grant")
	}
	approvers := before.ResolveApprovers([][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF).Bytes()}, subject, nil, aclTestNow)
	if len(approvers.MemberIds) != 1 || approvers.MemberIds[0] != cast.member || approvers.Autogroups != 0 {
		t.Errorf("what is asked on an enclave waits for %+v, not for its person", approvers)
	}

	activate := world.grant(t, world.enclave, "shop", members, cast.member)
	world.fold(t, fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate, world.enclave))
	state := world.state(t)
	grant, decision := state.PublishGrant(subject, "tls/443/shop", protocol.AclAppMode_ACL_APP_MODE_HTTP, aclTestNow)
	if !decision.Allowed || grant == nil || grant.Audience != members {
		t.Fatalf("the granted name: %+v, %+v", decision, grant)
	}
	if !state.MayPublish(subject, "shop", aclTestNow).Allowed || !state.MayListen(subject, AclSocketName{PublicName: "tls/443/shop"}, aclTestNow).Allowed ||
		!state.MayEdgeFind("tls/443/shop", aclTestNow).Allowed || !state.EnclavePublishesFor(world.enclave, cast.member, aclTestNow) {
		t.Error("a check of the granted name refuses the enclave")
	}
	if names := state.PublishedNames(aclTestNow); len(names) != 1 || names[0].Host != "shop" {
		t.Errorf("the published names: %+v", names)
	}
	scope := AclScope{Label: "team", MemberId: cast.member}
	if !state.MayPublishInScope(subject, "shop", scope, aclTestNow).Allowed ||
		state.MayPublishInScope(subject, "shop", AclScope{Label: "team", MemberId: cast.admin}, aclTestNow).Allowed {
		t.Error("a member scope takes the name of another member's enclave, or not of its own member's")
	}

	// nothing beside the name
	if state.MayPublish(subject, "other", aclTestNow).Allowed || state.MayListen(subject, AclSocketName{PublicName: aclMailReceiverName}, aclTestNow).Allowed ||
		state.MaySend(subject, aclTestNow).Allowed || state.MayDialSocket(subject, []byte("token"), aclTestNow).Allowed ||
		state.EnclavePublishesFor(world.enclave, cast.admin, aclTestNow) || state.EnclavePublishesFor(cast.laptop, cast.member, aclTestNow) {
		t.Error("a publish grant gave the enclave more than its name")
	}
	if resolved := state.resolve(&subject, aclTestNow.UnixMilli()); resolved.deny != AclReasonUnadmitted {
		t.Errorf("every other check reads the enclave as %v", resolved.deny)
	}
	if state.ConsentedFor(world.enclave, cast.member) || state.ApprovalCapable(world.enclave) {
		t.Error("a publish grant gave the enclave its sponsor's authority")
	}
	after := aclTestNow.Add(2 * time.Hour)
	if state.MayPublish(subject, "shop", after).Allowed || state.MayEdgeFind("tls/443/shop", after).Allowed {
		t.Error("the name outlived the enclave's admission")
	}

	// a stop of the enclave, or of its person, ends the name at once
	for name, suspended := range map[string]Id{"the enclave": world.enclave, "its person": cast.member} {
		rows := proto.Clone(fixture.rows).(*protocol.AclRows)
		fixture.rows.Suspensions = append(fixture.rows.Suspensions, &protocol.AclSuspension{Subject: suspended.Bytes(), SuspendId: aclTestSuspendId(name)})
		if stopped := world.state(t); stopped.MayPublish(subject, "shop", aclTestNow).Allowed || stopped.MayEdgeFind("tls/443/shop", aclTestNow).Allowed {
			t.Errorf("a suspension of %s leaves the name", name)
		}
		fixture.rows = rows
	}

	world.fold(t, fixture.statement(bridge.SignedType_SIGNED_GRANT_REVOKE, &bridge.GrantRevoke{GrantId: activate.GetGrantId()}, world.enclave))
	if world.state(t).MayPublish(subject, "shop", aclTestNow).Allowed {
		t.Error("the enclave's own revoke left the name")
	}
}

// The world's view as a replay of the log reads it, which says of the features whether the log counts them
// (aclRecordedFeatureView).
type aclTestLogView struct {
	*testPredicateView
}

func (self *aclTestLogView) recordedFeatureOn(feature AuthFeature) bool {
	return self.AuthFeatureOn(feature)
}

// The fixture's state as a check of a log with features on reads it.
func aclTestLogState(t *testing.T, fixture *aclTestFixture, features AuthFeature) *AclState {
	t.Helper()
	view := &aclTestLogView{testPredicateView: &testPredicateView{aclTestView: fixture.view, features: features}}
	state, err := NewAclState(fixture.rows, view)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// A change of subject's publication of host, which it holds under grantId, to its person's own devices, as its approvers
// said yes to it (acl_grant.go's version-7 re-file).
func (self *aclEnclavePublishWorld) refile(t *testing.T, subject Id, host string, grantId []byte, approvers ...Id) *AclStatement {
	t.Helper()
	action := aclTestSignInPublishAction(self.rule, subject, host, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE, false,
		protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF)
	action.Version = 0
	action.PredecessorGrantId = grantId
	action.PublishGeneration = bytes.Repeat([]byte{0x67}, canonicalActionPublishGenerationByteCount)
	action.ExpiresMillis = self.state(t).grantRule(grantId).expiresMs
	stored := buildTestAction(t, action)
	if stored.Action.GetVersion() != canonicalActionVersionTlsRefile {
		t.Fatalf("the re-file built at version %d", stored.Action.GetVersion())
	}
	grant := newAclTestGrantOf(stored.Bytes, subject)
	for _, approver := range approvers {
		grant.approve(t, approver, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, aclTestDecisionNotAfter)
	}
	return self.cast.fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, grant.activate(), subject)
}

// The log judges a change of a publication by the enclave's own admission, whatever became of its person: the enclave's
// own change stands, and nobody else's of a name that the enclave holds too does. A Suspend that names the enclave turns
// both, before team_roles and after it. The enclave itself starts no change while its person is suspended.
func TestAclEnclaveRefileInTheLogIgnoresItsPersonsSuspend(t *testing.T) {
	world := newAclEnclavePublishWorld()
	cast, fixture := world.cast, world.cast.fixture
	members := protocol.AclAudience_ACL_AUDIENCE_MEMBERS
	granted := func(subject Id, host string, approver Id) []byte {
		activate := world.grant(t, subject, host, members, approver)
		world.fold(t, fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate, subject))
		return activate.GetGrantId()
	}
	desk := granted(world.enclave, "desk", cast.member)
	granted(world.enclave, "shop", cast.member)
	shop := granted(cast.stranger, "shop", cast.strangerUser)
	// an admin answers for an enclave whose person is suspended, so both say yes
	own := world.refile(t, world.enclave, "desk", desk, cast.member, cast.admin)
	other := world.refile(t, cast.stranger, "shop", shop, cast.strangerUser)

	unsuspended := fixture.rows
	for _, c := range []struct {
		name      string
		suspended Id
		own       bool
		other     bool
		starts    bool
	}{
		{name: "nobody suspended", own: true, starts: true},
		{name: "its person suspended", suspended: cast.member, own: true},
		{name: "the enclave suspended", suspended: world.enclave, other: true},
	} {
		fixture.rows = proto.Clone(unsuspended).(*protocol.AclRows)
		if c.suspended != (Id{}) {
			fixture.rows.Suspensions = append(fixture.rows.Suspensions, &protocol.AclSuspension{Subject: c.suspended.Bytes(), SuspendId: aclTestSuspendId(c.name)})
		}
		for _, features := range []AuthFeature{AuthFeatureEnclaves, AuthFeatureEnclaves | AuthFeatureTeamRoles} {
			state := aclTestLogState(t, fixture, features)
			for _, change := range []struct {
				of        string
				statement *AclStatement
				takes     bool
			}{
				{of: "the enclave's", statement: own, takes: c.own},
				{of: "another device's", statement: other, takes: c.other},
			} {
				_, err := state.CheckStatement(change.statement, &aclTestSpendCheck{})
				if change.takes && err != nil || !change.takes && !errors.Is(err, ErrConfigAuthority) {
					t.Errorf("%s, features %d: %s change: %v, want it taken %t", c.name, features, change.of, err, change.takes)
				}
			}
			_, _, err := tlsRefilePredecessorAt(state, world.enclave, "tls/443/desk", desk, aclTestNow)
			if c.starts && err != nil || !c.starts && !errors.Is(err, ErrTlsRefileRefused) {
				t.Errorf("%s, features %d: the enclave starts a change: %v, want it to %t", c.name, features, err, c.starts)
			}
		}
	}
}

// What an agents' enclave can't sign, ask or take: another's grant, another ask, a yes that its person did not give, and
// a name of a rule that names its tag.
func TestAclEnclavePublishRefusals(t *testing.T) {
	world := newAclEnclavePublishWorld()
	cast, fixture := world.cast, world.cast.fixture
	members, public := protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_PUBLIC
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
	self := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)
	dial := fixture.requestRule([]Id{member}, []*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)},
		[]protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL}, []Id{self}, 0)
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	dialGrant := newAclTestGrant(t, dial, world.enclave, []string{aclTestDst(cast.laptop) + ":tcp:22"}, []string{"dial"}, 0).approve(t, cast.member, device, aclTestDecisionNotAfter)
	state := world.state(t)
	for _, c := range []struct {
		name     string
		activate *protocol.GrantActivate
		signer   Id
		refusal  error
	}{
		{name: "its sponsor's yes", activate: world.grant(t, world.enclave, "shop", members, cast.member), signer: world.enclave},
		{name: "a name anybody may reach, by its sponsor alone", activate: world.grant(t, world.enclave, "shop", public, cast.member), signer: world.enclave, refusal: ErrConfigAuthority},
		{name: "a name anybody may reach, by an admin too", activate: world.grant(t, world.enclave, "shop", public, cast.member, cast.admin), signer: world.enclave},
		{name: "another member's yes", activate: world.grant(t, world.enclave, "shop", members, cast.strangerUser), signer: world.enclave, refusal: ErrConfigAuthority},
		{name: "a grant for its sponsor's laptop", activate: world.grant(t, cast.laptop, "shop", members, cast.member), signer: world.enclave, refusal: ErrConfigAuthority},
		{name: "a dial", activate: dialGrant.activate(), signer: world.enclave, refusal: ErrConfigAuthority},
	} {
		_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, c.activate, c.signer), &aclTestSpendCheck{})
		if c.refusal == nil && err != nil || c.refusal != nil && !errors.Is(err, c.refusal) {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}
	off := testPredicateState(t, fixture, 0)
	statement := fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, world.grant(t, world.enclave, "shop", members, cast.member), world.enclave)
	if _, err := off.CheckStatement(statement, &aclTestSpendCheck{}); !errors.Is(err, ErrConfigAuthority) {
		t.Errorf("with cloud computers off: %v", err)
	}

	// the laptop's grant is not the enclave's to end
	laptops := world.grant(t, cast.laptop, "desk", members, cast.member)
	world.fold(t, fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, laptops, cast.laptop))
	revoke := fixture.statement(bridge.SignedType_SIGNED_GRANT_REVOKE, &bridge.GrantRevoke{GrantId: laptops.GetGrantId()}, world.enclave)
	if _, err := world.state(t).CheckStatement(revoke, &aclTestSpendCheck{}); !errors.Is(err, ErrConfigAuthority) {
		t.Errorf("the enclave ends its sponsor's laptop's name: %v", err)
	}
	suspend := fixture.statement(bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Subject: cast.phone.Bytes(), SuspendId: aclTestSuspendId("by the enclave")}, world.enclave)
	if _, err := world.state(t).CheckStatement(suspend, &aclTestSpendCheck{}); err == nil {
		t.Error("the enclave suspends a device")
	}

	// a rule of the document that names its tag, or it, gives no name
	for name, atom := range map[string]Id{"its tag": EnclaveTagAtom(), "itself": fixture.sidecarAtom(world.enclave)} {
		fixture.rows.Rules = append(fixture.rows.Rules, fixture.rule([]Id{atom}, []*protocol.AclTarget{{PublicName: "wide"}, {PublicName: "tls/443/wide"}},
			protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN))
		if world.state(t).MayPublish(AclSidecarSubject(world.enclave), "wide", aclTestNow).Allowed {
			t.Errorf("a rule that names %s gives the enclave a name", name)
		}
	}
}
