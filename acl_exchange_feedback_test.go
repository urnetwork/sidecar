//go:build !ios_extension

// The feedback audience's table on TEAM's log (DESIGN-COMPUTE §28.10, §28.11; SUP-M13-08): a member's device and an
// agents' enclave take every feedback scope in their member's thread, a tagged sidecar send and its own items in its
// sponsor's while it has one, the network's indexer enclave the auto tier alone in no member's thread, and a read_only
// device, a revoked one, a forwarding client and one bound to no sidecar none; the repo table grants nothing at the
// feedback audience. Pure, on every leg.

package sidecar

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Every feedback scope, and two that are not the table's, as a device asks.
var testFeedbackScopesAsked = []string{
	AclFeedbackScopeSend, AclFeedbackScopeAuto, AclFeedbackScopeReadOwn, AclFeedbackScopeReadMember, "feedback:triage", "repo:x:r",
}

// The table's answer for a sidecar at the tip's time.
func testFeedbackGrant(net *testEnclaveNet, sidecarId Id, scopes ...string) (*AclFeedbackGrant, error) {
	return AclFeedbackScopes(net.log.State(), &AclExchangeRequest{
		SidecarId: sidecarId, Audience: AclTokenAudienceFeedback, Scopes: scopes, Now: time.UnixMilli(net.timeMs),
	})
}

// Whether a grant is the sender's, files in memberId's thread and gave exactly granted, refusing the rest.
func testFeedbackCheck(t *testing.T, name string, grant *AclFeedbackGrant, err error, sender AclFeedbackSender, memberId Id, granted []string, refused []string) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	if grant.Sender != sender || grant.MemberId != memberId || !slices.Equal(grant.Scopes, granted) || !slices.Equal(grant.Refused, refused) {
		t.Errorf("%s: sender %d member %s granted %v refused %v; want %d %s %v %v", name, grant.Sender, grant.MemberId, grant.Scopes,
			grant.Refused, sender, memberId, granted, refused)
	}
}

// Only the scopes permitted to the current device may follow its feedback grant.
func TestFeedbackAudienceScopesByDevice(t *testing.T) {
	net := newTestEnclaveNet(t)
	notTheTables := []string{"feedback:triage", "repo:x:r"}
	everyScope := []string{AclFeedbackScopeSend, AclFeedbackScopeAuto, AclFeedbackScopeReadOwn, AclFeedbackScopeReadMember}

	// the member's consented device: every scope, in its member's thread
	grant, err := testFeedbackGrant(net, net.sponsorDevice.sidecarId, testFeedbackScopesAsked...)
	testFeedbackCheck(t, "a member's device", grant, err, AclFeedbackSenderDevice, net.member, everyScope, notTheTables)
	if err == nil && grant.ProjVersion != net.log.State().Pin().GetVersion() {
		t.Errorf("proj_v %d", grant.ProjVersion)
	}

	// an agents' enclave's incarnation: one of its sponsor's devices (CO-43)
	incarnation := net.incarnation("support enclave incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, testConfigId("support enclave")))
	grant, err = testFeedbackGrant(net, incarnation.sidecarId, testFeedbackScopesAsked...)
	testFeedbackCheck(t, "an agents' enclave", grant, err, AclFeedbackSenderEnclave, net.member, everyScope, notTheTables)

	// a tagged sidecar its member sponsors: send and its own items, in its sponsor's thread
	tagId := testConfigId("tag support ci")
	net.withTagOwner(tagId, net.member)
	runner := net.device("support ci runner", Id{})
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(runner, []Id{tagId}, false, net.timeMs+60*60*1000, 0))
	grant, err = testFeedbackGrant(net, runner.sidecarId, testFeedbackScopesAsked...)
	testFeedbackCheck(t, "a tagged sidecar", grant, err, AclFeedbackSenderTagged, net.member,
		[]string{AclFeedbackScopeSend, AclFeedbackScopeReadOwn},
		[]string{AclFeedbackScopeAuto, AclFeedbackScopeReadMember, "feedback:triage", "repo:x:r"})

	// the network's indexer enclave: the auto tier alone, in no member's thread
	indexer := net.incarnation("support indexer incarnation")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(indexer, testConfigId("support indexer")))
	grant, err = testFeedbackGrant(net, indexer.sidecarId, testFeedbackScopesAsked...)
	testFeedbackCheck(t, "the indexer enclave", grant, err, AclFeedbackSenderIndexer, Id{}, []string{AclFeedbackScopeAuto},
		[]string{AclFeedbackScopeSend, AclFeedbackScopeReadOwn, AclFeedbackScopeReadMember, "feedback:triage", "repo:x:r"})

	// a read_only device takes no feedback token, whatever it asks
	readOnly := net.device("support read only", net.member)
	net.admitDevice(net.owner, readOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	if _, err := testFeedbackGrant(net, readOnly.sidecarId, AclFeedbackScopeReadMember); !errors.Is(err, ErrAclFeedbackRefused) {
		t.Errorf("a read_only device: %v", err)
	}

	// nor a revoked device, a sidecar the state never admitted, a forwarding client or a client bound to no sidecar
	second := net.device("support revoked", net.member)
	net.admitDevice(net.sponsorDevice, second, 0)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(second, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if _, err := testFeedbackGrant(net, second.sidecarId, AclFeedbackScopeSend); !errors.Is(err, ErrAclFeedbackRefused) {
		t.Errorf("a revoked device: %v", err)
	}
	if _, err := testFeedbackGrant(net, testConfigId("support never admitted"), AclFeedbackScopeSend); !errors.Is(err, ErrAclFeedbackRefused) {
		t.Errorf("an unadmitted sidecar: %v", err)
	}
	state := net.log.State()
	if _, err := AclFeedbackScopes(state, &AclExchangeRequest{SidecarId: net.sponsorDevice.sidecarId, Audience: AclTokenAudienceFeedback,
		Scopes: []string{AclFeedbackScopeSend}, ForwardOnly: true, Now: time.UnixMilli(net.timeMs)}); !errors.Is(err, ErrAclFeedbackRefused) {
		t.Errorf("a forwarding client: %v", err)
	}
	if _, err := AclFeedbackScopes(state, &AclExchangeRequest{Audience: AclTokenAudienceFeedback, Scopes: []string{AclFeedbackScopeSend},
		Now: time.UnixMilli(net.timeMs)}); !errors.Is(err, ErrAclFeedbackRefused) {
		t.Errorf("no sidecar: %v", err)
	}
	if _, err := AclFeedbackScopes(state, &AclExchangeRequest{SidecarId: net.sponsorDevice.sidecarId, Audience: AclTokenAudienceEvs,
		Scopes: []string{AclFeedbackScopeSend}}); !errors.Is(err, ErrAclExchangeScope) {
		t.Errorf("another audience: %v", err)
	}
	if _, err := AclFeedbackScopes(nil, &AclExchangeRequest{Audience: AclTokenAudienceFeedback}); !errors.Is(err, ErrAclExchangeScope) {
		t.Errorf("no state: %v", err)
	}

	// the repo table grants nothing at the feedback audience, and its evs and gkm rows stand as before
	configR := aclExchangeScope(Id(state.Genesis().GetConfigRepoId()), "r")
	repoGrant, err := AclExchangeScopes(state, &AclExchangeRequest{SidecarId: net.sponsorDevice.sidecarId, Audience: AclTokenAudienceFeedback,
		Scopes: []string{configR}, Now: time.UnixMilli(net.timeMs)})
	if err != nil || len(repoGrant.Scopes) != 0 || !slices.Equal(repoGrant.Refused, []string{configR}) {
		t.Errorf("a repo scope at the feedback audience: %+v, %v", repoGrant, err)
	}
	repoGrant, err = AclExchangeScopes(state, &AclExchangeRequest{SidecarId: net.sponsorDevice.sidecarId, Audience: AclTokenAudienceEvs,
		Scopes: []string{configR}, Now: time.UnixMilli(net.timeMs)})
	if err != nil || !slices.Equal(repoGrant.Scopes, []string{configR}) {
		t.Errorf("the config's r at evs: %+v, %v", repoGrant, err)
	}

	// a tagged sidecar whose sponsor is removed has no thread, and so no token
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: net.member.Bytes()})
	if _, err := testFeedbackGrant(net, runner.sidecarId, AclFeedbackScopeSend); !errors.Is(err, ErrAclFeedbackRefused) {
		t.Errorf("a tagged sidecar with no sponsor: %v", err)
	}
}
