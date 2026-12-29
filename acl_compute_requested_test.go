//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The new version has no alternate interpretation as a directory
// endorsement, a listen, a standing action or an expandable template.
func TestHarnessRequestedActionStrictVersion(t *testing.T) {
	src, dst := NewId(), NewId()
	action := &protocol.CanonicalAction{Kind: uint32(SidecarActionAccessRequest), Version: 8, Subject: src.Bytes(), GrantDst: []string{aclTestDst(dst)}, GrantAllow: []string{"ssh"}, RuleId: NewId().Bytes(), ExpiresMillis: aclTestDecisionNotAfter}
	stored, err := NewCanonicalAction(action)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseStoredCanonicalAction(stored.Bytes, func(version uint32) bool { return version <= 7 }); err == nil {
		t.Fatal("a prior reader accepted a version 8 grant")
	}
	if _, err := ParseStoredCanonicalAction(append(bytes.Clone(stored.Bytes), 0x60, 8)); err == nil {
		t.Fatal("a repeated version passed")
	}
	meaning := approvalRenderMeaning(stored.Action)
	for _, want := range []string{"manage existing sessions", aclTestDst(dst), "until", "budget", "cannot start"} {
		if !strings.Contains(meaning, want) {
			t.Fatalf("missing %q in %q", want, meaning)
		}
	}
	for _, change := range []func(*protocol.CanonicalAction){
		func(a *protocol.CanonicalAction) { a.Version = 3 },
		func(a *protocol.CanonicalAction) { a.Kind = uint32(SidecarActionListen) },
		func(a *protocol.CanonicalAction) { a.Scope = true },
		func(a *protocol.CanonicalAction) { a.GrantAllow = []string{"dial"} },
		func(a *protocol.CanonicalAction) { a.GrantAllow = []string{"ssh", "ssh"} },
		func(a *protocol.CanonicalAction) { a.GrantAllow = []string{"ssh", "dial"} },
		func(a *protocol.CanonicalAction) { a.GrantDst = []string{aclTestDst(dst) + ":tcp:22"} },
		func(a *protocol.CanonicalAction) { a.GrantDst = []string{aclTestDst(dst), aclTestDst(src)} },
		func(a *protocol.CanonicalAction) { a.GrantDst = []string{aclTestDst(src)} },
		func(a *protocol.CanonicalAction) { a.GrantDst = []string{"network:" + strings.Repeat("a", 32)} },
		func(a *protocol.CanonicalAction) { a.ExpiresMillis = 0 },
		func(a *protocol.CanonicalAction) { a.Subject = nil },
		func(a *protocol.CanonicalAction) { a.RuleId = nil },
		func(a *protocol.CanonicalAction) { a.SealedDetail = []byte{1} },
		func(a *protocol.CanonicalAction) { a.ShareNetworkId = NewId().Bytes() },
	} {
		changed := proto.Clone(action).(*protocol.CanonicalAction)
		change(changed)
		if _, err := NewCanonicalAction(changed); err == nil {
			t.Fatal("accepted a malformed Harness action")
		}
		if _, err := ParseStoredCanonicalAction(testConfigMarshal(t, changed)); err == nil {
			t.Fatal("accepted malformed stored bytes")
		}
	}
}

// The rows of net with a document whose one rule lets the owner's device ask for the agents on target.
func testHarnessRequestRows(t *testing.T, net *testEnclaveNet, target Id) (*protocol.AclRows, *protocol.AclRequestRule) {
	t.Helper()
	return testHarnessRequestRowsFrom(t, net, net.owner.sidecarId, target)
}

// testHarnessRequestRows, src asking.
func testHarnessRequestRowsFrom(t *testing.T, net *testEnclaveNet, src Id, target Id) (*protocol.AclRows, *protocol.AclRequestRule) {
	t.Helper()
	rows := aclRowsCopy(testConsentReplayAcl(t, net.log.State()).rows)
	rows.HasDocument = true
	source := AclDerivedAtom(AclDerivedAtomSidecar, src.Bytes())
	if !slices.ContainsFunc(rows.GetAtoms(), func(row *protocol.AclAtom) bool { return bytes.Equal(row.GetAtom(), source.Bytes()) }) {
		rows.Atoms = append(rows.Atoms, &protocol.AclAtom{Atom: source.Bytes(), SidecarIds: [][]byte{src.Bytes()}})
	}
	owner := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_DST_OWNER)
	admin := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN)
	request := &protocol.AclRequestRule{
		RuleId: NewId().Bytes(), SrcAtoms: [][]byte{source.Bytes()}, Targets: []*protocol.AclTarget{{SidecarId: target.Bytes()}},
		Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_SSH)}, ApproverAtoms: [][]byte{owner.Bytes(), admin.Bytes()},
		Approvers: 1,
	}
	rows.Requests = append(rows.Requests, request)
	return rows, request
}

// Build a signed-admission fixture with a synthetic explicit policy. The
// spend fixture substitutes only for the cryptographic decision verifier.
// Matching, quorum, grant activation, replay and row checks run normally.
func testHarnessActivated(t *testing.T, net *testEnclaveNet, target Id, at time.Time) (*ConfigState, []byte) {
	t.Helper()
	current, src := net.log.State(), net.owner.sidecarId
	rows, request := testHarnessRequestRows(t, net, target)
	acl, err := NewAclState(rows, current)
	if err != nil {
		t.Fatal(err)
	}
	expiry := at.Add(time.Minute).UnixMilli()
	grant := func(member Id, channel protocol.ApprovalChannel) *aclTestGrant {
		return newAclTestGrant(t, request.RuleId, src, []string{aclTestDst(target)}, []string{"ssh"}, expiry).rewrite(t, func(action *protocol.CanonicalAction) {
			action.Kind = uint32(SidecarActionAccessRequest)
			action.Version = canonicalActionVersionHarnessGrant
		}).approve(t, member, channel, expiry)
	}
	statement := &AclStatement{Type: bridge.SignedType_SIGNED_GRANT_ACTIVATE, TimeMs: at.UnixMilli(), Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: src}}}
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	for _, denied := range []*protocol.GrantActivate{grant(net.ownerMemberId, device).activate(), grant(net.member, device).activate(), grant(net.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS).approve(t, net.ownerMemberId, device, expiry).activate()} {
		statement.Body = denied
		if _, err := acl.CheckGrantActivate(statement, &aclTestSpendCheck{}); !errors.Is(err, ErrConfigAuthority) {
			t.Fatalf("invalid approver = %v", err)
		}
	}
	accepted := grant(net.member, device).approve(t, net.ownerMemberId, device, expiry).activate()
	statement.Body = accepted
	if _, err := acl.CheckGrantActivate(statement, &aclTestSpendCheck{refused: map[Id]bool{net.member: true}}); err == nil {
		t.Fatal("unspendable owner decision admitted")
	}
	verdict, err := acl.CheckGrantActivate(statement, &aclTestSpendCheck{})
	if err != nil {
		t.Fatal(err)
	}
	state := configCopyState(current)
	state.aclRows, err = aclFoldGrantActivate(rows, verdict)
	if err != nil {
		t.Fatal(err)
	}
	activated := testConsentReplayAcl(t, state)
	from, to := AclSidecarSubject(src), AclSidecarSubject(target)
	id := activated.requestedHarnessGrant(from, to, at, nil)
	if id == nil || !bytes.Equal(id, accepted.GrantId) || activated.requestedHarnessGrant(from, to, at.Add(time.Minute), nil) != nil ||
		activated.requestedHarnessGrant(to, from, at, nil) != nil || activated.requestedHarnessGrant(from, to, at, []byte("other")) != nil {
		t.Fatal("activated grant did not bind destination, source, id and exact expiry")
	}
	from.Deny = AclReasonAbuseHalt
	if activated.requestedHarnessGrant(from, to, at, id) != nil {
		t.Fatal("hard deny ignored")
	}
	if _, err := activated.CheckGrantActivate(statement, &aclTestSpendCheck{}); !errors.Is(err, ErrConfigReplay) {
		t.Fatalf("replayed action = %v", err)
	}
	return state, id
}

// No ownerless tagged device inherits an approval. A live authorized
// incarnation is checked against the sponsor's exact signed admission.
func TestAclRequestedHarnessEnclaveOwner(t *testing.T) {
	net := newTestEnclaveNet(t)
	host := net.incarnation("authorized recipient")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(host, net.member, testConfigId("explicit enclave")))
	state, id := testHarnessActivated(t, net, host.sidecarId, time.UnixMilli(net.timeMs))
	acl := testConsentReplayAcl(t, state)
	from, to := AclSidecarSubject(net.owner.sidecarId), AclSidecarSubject(host.sidecarId)
	at := time.UnixMilli(net.timeMs)
	to.Deny = AclReasonAbuseHalt
	if acl.requestedHarnessGrant(from, to, at, id) != nil {
		t.Fatal("destination denial ignored")
	}
	to.Deny = 0
	for _, deny := range []func(*aclSidecarState){
		func(d *aclSidecarState) { d.suspended = true },
		func(d *aclSidecarState) { d.parked = true },
		func(d *aclSidecarState) { d.revoked = true },
		func(d *aclSidecarState) { d.notAfterMs = at.UnixMilli() },
		func(d *aclSidecarState) { d.memberGone = true },
		func(d *aclSidecarState) { d.memberId = net.ownerMemberId },
	} {
		candidate, err := NewAclState(acl.rows, state)
		if err != nil {
			t.Fatal(err)
		}
		deny(candidate.sidecarState(host.sidecarId))
		if candidate.requestedHarnessGrant(from, to, at, id) != nil {
			t.Fatal("inactive or substituted incarnation retained its grant")
		}
	}
	// another member approved the requester's device as its own member's, whose consent it still needs
	candidate, err := NewAclState(acl.rows, state)
	if err != nil {
		t.Fatal(err)
	}
	candidate.sidecarState(from.Id).hasConsent = false
	if candidate.requestedHarnessGrant(from, to, at, id) != nil {
		t.Fatal("a device its member never consented to kept another member's grant")
	}
	row := acl.rows.GetRequests()[len(acl.rows.GetRequests())-1]
	if owner, ok := acl.destinationOwner(row.GetTargets(), time.UnixMilli(net.timeMs)); ok && owner == net.member {
		t.Fatal("a Harness grant changed ordinary tagged destination ownership")
	}
}
