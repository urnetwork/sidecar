//go:build !sidecar_http && !ios_extension

// The address of a person's cloud computer for outside assistants (acl_assistant_publish.go; owner decision 1613): it is
// theirs alone to give, on that computer alone, and theirs alone to take back.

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

// How many names the clean-up of public names takes for ones without an end; nil on a page, which has no clean-up.
var aclAssistantNamesLeft func(state *AclState, sidecarId Id) int

func (self *aclEnclavePublishWorld) assistantHost(t *testing.T, sidecarId Id) string {
	t.Helper()
	networkId, err := IdFromBytes(self.state(t).view.Genesis().GetNetworkId())
	if err != nil {
		t.Fatal(err)
	}
	return AssistantHost(networkId, sidecarId, "")
}

// The ask as the computer files it (sidecarAssistantCloudBackend.ask), for subject and under a rule of the caller's choice.
func (self *aclEnclavePublishWorld) assistantGrant(t *testing.T, ruleId []byte, subject Id, host string) *aclTestGrant {
	t.Helper()
	action := aclTestSignInPublishAction(ruleId, subject, host, protocol.AclAudience_ACL_AUDIENCE_PUBLIC, false, 0)
	action.Version, action.ExpiresMillis = 1, AclGrantNoEnd(aclTestNow).UnixMilli()
	return newAclTestGrantOf(testConfigMarshal(t, action), subject)
}

// Its person says yes, and where the address would bring the network's own certificate with it, an admin too: a member's own
// computer gets that by an admin alone.
func TestAclAssistantAddressIsItsPersonsAlone(t *testing.T) {
	world := newAclEnclavePublishWorld()
	cast := world.cast
	admins := testPredicateEnclave(cast.fixture, cast.admin, cast.adminDevice)
	cast.fixture.admission(admins).Row.Sponsor = cast.admin.Bytes()
	cast.fixture.view.sponsors[admins] = cast.admin
	device, presence := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
	harness := protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS
	host, laptops := world.assistantHost(t, world.enclave), world.assistantHost(t, cast.laptop)
	ask := func(ruleId []byte, subject Id, host string, channel protocol.ApprovalChannel, approvers ...Id) *protocol.GrantActivate {
		grant := world.assistantGrant(t, ruleId, subject, host)
		for _, approver := range approvers {
			grant.approve(t, approver, channel, aclTestDecisionNotAfter)
		}
		return grant.activate()
	}
	ours := aclAssistantRequestId
	for _, documentless := range []bool{false, true} {
		if documentless {
			// a network without a document of its own has the rule too, and no plan is asked
			cast.fixture.rows.Requests = nil
		}
		state := world.state(t)
		for _, test := range []struct {
			name     string
			activate *protocol.GrantActivate
			signer   Id
			allowed  bool
		}{
			{name: "a plain member's key alone, right under the network's name", activate: ask(ours, world.enclave, host, device, cast.member), signer: world.enclave},
			{name: "a plain member's presence alone, right under the network's name", activate: ask(ours, world.enclave, host, presence, cast.member), signer: world.enclave},
			{name: "a plain member's key and an admin's", activate: ask(ours, world.enclave, host, device, cast.member, cast.admin), signer: world.enclave, allowed: true},
			{name: "a plain member's presence and an admin's", activate: ask(ours, world.enclave, host, presence, cast.member, cast.admin), signer: world.enclave, allowed: true},
			{name: "a plain member's key and another plain member's", activate: ask(ours, world.enclave, host, device, cast.member, cast.strangerUser), signer: world.enclave},
			{name: "a member's key alone, under a scope", activate: ask(ours, world.enclave, host+".crew", device, cast.member), signer: world.enclave, allowed: true},
			{name: "an admin's own key, for their own cloud computer", activate: ask(ours, admins, world.assistantHost(t, admins), device, cast.admin), signer: admins, allowed: true},
			{name: "an admin alone, for a member's", activate: ask(ours, world.enclave, host, device, cast.admin), signer: world.enclave},
			{name: "an admin alone, for a member's under a scope", activate: ask(ours, world.enclave, host+".crew", device, cast.admin), signer: world.enclave},
			{name: "a prompt in a session", activate: ask(ours, world.enclave, host, harness, cast.member, cast.admin), signer: world.enclave},
			{name: "nobody", activate: ask(ours, world.enclave, host, device), signer: world.enclave},
			{name: "another computer's address", activate: ask(ours, world.enclave, laptops, device, cast.member, cast.admin), signer: world.enclave},
			{name: "the person's own laptop, which needs no grant", activate: ask(ours, cast.laptop, laptops, device, cast.member, cast.admin), signer: cast.laptop},
			{name: "an ordinary name under this rule", activate: ask(ours, world.enclave, "shop", device, cast.member, cast.admin), signer: world.enclave},
			{name: "this address under a rule of the document", activate: ask(world.rule, world.enclave, host, device, cast.member, cast.admin), signer: world.enclave},
		} {
			_, err := state.CheckStatement(cast.fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, test.activate, test.signer), &aclTestSpendCheck{})
			if test.allowed != (err == nil) {
				t.Errorf("%s, without a document %t: %v", test.name, documentless, err)
			}
		}
	}
	off := testPredicateState(t, cast.fixture, 0)
	statement := cast.fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, ask(ours, world.enclave, host, device, cast.member, cast.admin), world.enclave)
	if _, err := off.CheckStatement(statement, &aclTestSpendCheck{}); err == nil {
		t.Error("with cloud computers off it is given")
	}
}

// It stands for that computer at that host while its person does, a new base of the document keeps it, it takes nothing of
// the plan, and the person or the computer ends it.
func TestAclAssistantAddressEndsWithItsPersonsWord(t *testing.T) {
	world := newAclEnclavePublishWorld()
	cast, fixture := world.cast, world.cast.fixture
	host := world.assistantHost(t, world.enclave)
	if world.state(t).assistantGrant(world.enclave, host, aclTestNow) != nil {
		t.Fatal("it serves before anybody was asked")
	}
	activate := world.assistantGrant(t, aclAssistantRequestId, world.enclave, host).
		approve(t, cast.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, aclTestDecisionNotAfter).
		approve(t, cast.admin, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, aclTestDecisionNotAfter).activate()
	world.fold(t, fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate, world.enclave))
	state := world.state(t)
	if !bytes.Equal(state.assistantGrant(world.enclave, host, aclTestNow), activate.GetGrantId()) {
		t.Fatal("the person's yes doesn't stand")
	}
	if state.assistantGrant(world.enclave, world.assistantHost(t, cast.laptop), aclTestNow) != nil || state.assistantGrant(cast.laptop, host, aclTestNow) != nil {
		t.Error("the yes counts for another computer, or for another address")
	}
	if state.MaySend(AclSidecarSubject(world.enclave), aclTestNow).Allowed || state.ConsentedFor(world.enclave, cast.member) {
		t.Error("the yes gave the computer more than its address")
	}
	if aclCountsTlsEndpoint("tls/443/"+host) || !aclCountsTlsEndpoint("tls/443/shop") || !aclCountsTlsEndpoint("tls/8443/"+host) {
		t.Error("the plan counts another name than the ones it should")
	}
	index := len(fixture.rows.Rules) - 1
	if aclGrantKeptAt(fixture.rows.Rules[index], map[Id]bool{}, aclTestNow.UnixMilli()) == nil {
		t.Error("a new document, which can't name the rule, ends it")
	}
	if aclAssistantNamesLeft != nil {
		if left := aclAssistantNamesLeft(state, world.enclave); left != 0 {
			t.Errorf("the clean-up of public names takes it for one: %d", left)
		}
	}
	if later := aclTestNow.Add(2 * time.Hour); state.assistantGrant(world.enclave, host, later) != nil {
		t.Error("it outlived the computer's admission")
	}
	for name, suspended := range map[string]Id{"the computer": world.enclave, "its person": cast.member} {
		rows := proto.Clone(fixture.rows).(*protocol.AclRows)
		fixture.rows.Suspensions = append(fixture.rows.Suspensions, &protocol.AclSuspension{Subject: suspended.Bytes(), SuspendId: aclTestSuspendId(name)})
		if world.state(t).assistantGrant(world.enclave, host, aclTestNow) != nil {
			t.Errorf("a suspension of %s leaves it", name)
		}
		fixture.rows = rows
	}

	given := proto.Clone(fixture.rows).(*protocol.AclRows)
	revoke := &bridge.GrantRevoke{GrantId: activate.GetGrantId()}
	for name, signer := range map[string]Id{"the computer": world.enclave, "the person's laptop": cast.laptop} {
		fixture.rows = proto.Clone(given).(*protocol.AclRows)
		world.fold(t, fixture.statement(bridge.SignedType_SIGNED_GRANT_REVOKE, revoke, signer))
		if world.state(t).assistantGrant(world.enclave, host, aclTestNow) != nil {
			t.Errorf("%s took it back, and it stands", name)
		}
	}
	fixture.rows = given
	if _, err := world.state(t).CheckStatement(fixture.statement(bridge.SignedType_SIGNED_GRANT_REVOKE, revoke, cast.stranger), &aclTestSpendCheck{}); !errors.Is(err, ErrConfigAuthority) {
		t.Errorf("another member's device takes it back: %v", err)
	}
}

// Through the network's own log: the sockets service gives a cloud computer its address once its person's yes and, for
// a plain member's, an admin's are there, and no longer once it is taken back, also where a new base folded the yes.
func TestAssistantEvidenceIsAnApprovedCloudComputer(t *testing.T) {
	net := newTestEnclaveNet(t)
	_, cloud := net.sponsorVaultRunner(true)
	settings := testConfigLogSettings()
	settings.AclSpendCheck = &aclTestSpendCheck{}
	log, err := NewConfigLog(settings, net.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range net.entries {
		if _, err := log.Apply(entry, net.source); err != nil {
			t.Fatal(err)
		}
	}
	net.log = log
	host := AssistantHost(net.log.State().NetworkId(), cloud.sidecarId, "")
	evidence := func() *AssistantEvidence {
		state := net.log.State()
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		return (&AclGateSnapshot{Config: state, Acl: acl, Pin: state.Pin()}).AssistantEvidence(state.NetworkId(), cloud.sidecarId, time.UnixMilli(state.TimeMs()))
	}
	if evidence() != nil {
		t.Fatal("it has its address before anybody was asked")
	}

	action := aclTestSignInPublishAction(aclAssistantRequestId, cloud.sidecarId, host, protocol.AclAudience_ACL_AUDIENCE_PUBLIC, false, 0)
	action.Version, action.ExpiresMillis = 1, AclGrantNoEnd(time.UnixMilli(net.timeMs)).UnixMilli()
	activate := newAclTestGrantOf(testConfigMarshal(t, action), cloud.sidecarId).
		approve(t, net.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, net.timeMs+60*60*1000).
		approve(t, net.ownerMemberId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, net.timeMs+60*60*1000).activate()
	activate.Header = net.header()
	net.mustPost(cloud, bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate)
	if held := evidence(); !held.Holds(host) || held.Holds(AssistantHost(net.log.State().NetworkId(), net.sponsorDevice.sidecarId, "")) {
		t.Fatal("after its person's yes it doesn't have its address, or has another")
	}
	net.withAclRows(func(rows *protocol.AclRows) {})
	if !evidence().Holds(host) {
		t.Error("a new base of the network's rules ended it")
	}

	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_GRANT_REVOKE, &bridge.GrantRevoke{Header: net.header(), GrantId: activate.GetGrantId()})
	if evidence() != nil {
		t.Error("its person took it back, and it has its address")
	}
}
