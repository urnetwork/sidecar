//go:build !ios_extension && !sidecar_http

// A member's removal as a device signs it (config_member_remove.go), on config_member_remove_test.go's network: what was
// shown is what is signed, one statement goes out, and its effects run where it completes. The iPhone's extension and the
// page's small part sign none (config_member_remove_none.go), so these are no tests of theirs.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The check that a removal here is signed with. None in an app and in ur, whose person confirmed it before it reached the
// core and whose log asks for none. A page's device holds its person's key, so the log asks for that one, and they answer.
func (self *testMemberRemoveAuthority) person(t *testing.T) SidecarPresenceCheck {
	t.Helper()
	if !harnessSavesInBrowser {
		return nil
	}
	key, keyId := addTestPresenceKey(t, self.testActAuthority)
	self.edit(func() {
		self.covered[bridge.SignedType_SIGNED_MEMBER_REVOKE], self.covered[bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL] = true, true
	})
	return testPresenceCheck(t, key, keyId, &[]byte{})
}

// What a person confirmed is what is signed: a device of the member's that joined after they saw the plan makes it
// another one, which signs nothing until it was shown too, and an entry about somebody else changes nothing.
func TestSignMemberRevokeSignsOnlyThePlanThatWasShown(t *testing.T) {
	net, member, _, _ := newTestConfigMemberRemoveNet(t)
	sidecar, authority, deltaApi, _ := newTestMemberRemover(t, net)
	ctx := context.Background()
	shown := testMemberRevokePlanId(t, sidecar, member)

	net.consentedMember("somebody else")
	authority.setState(net.log.State())
	if now := testMemberRevokePlanId(t, sidecar, member); now != shown {
		t.Errorf("another person's admission made the plan %s, was %s", now, shown)
	}
	second := net.device("the member's second device", member)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(second, nil, false, 0, 0))
	authority.setState(net.log.State())
	if _, err := sidecar.SignMemberRevoke(ctx, member, shown, SidecarActConfirmed, nil); !errors.Is(err, ErrMemberPlanChanged) {
		t.Errorf("the plan from before the second device: %v", err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted for a plan that changed", len(posts))
	}
	revocation, err := sidecar.SignMemberRevoke(ctx, member, testMemberRevokePlanId(t, sidecar, member), SidecarActConfirmed, authority.person(t))
	if err != nil || !slices.Contains(revocation.Plan.DeviceIds, second.sidecarId) {
		t.Fatalf("the plan as it is now: %+v, %v", revocation, err)
	}
}

// Two admins remove two people at the same moment. The first removal leaves two admins, so the second would no longer
// wait for another admin's signature: it isn't what its person was shown any more, and nothing is signed. A removal
// that the first leaves as it was is signed.
func TestSignMemberRevokeBesideAnotherAdminsRemoval(t *testing.T) {
	team := newTestConfigTeam(t)
	member, _ := team.consentedMember("leaving too")
	sidecar, authority, deltaApi, _ := newTestMemberRemover(t, team.testConfigNet)
	ctx := context.Background()
	shownAdmin, shownMember := testMemberRevokePlanId(t, sidecar, team.adminC.memberId), testMemberRevokePlanId(t, sidecar, member)

	verdict, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: team.header(), MemberId: team.adminB.memberId.Bytes()})
	if !verdict.Accepted() || !team.cosign(team.adminC, proposalId).Accepted() || team.log.State().Member(team.adminB.memberId) != nil {
		t.Fatalf("the first removal: %+v", verdict)
	}
	if k, n := team.log.State().Threshold(); k != 1 || n != 2 {
		t.Fatalf("after it %d of %d sign", k, n)
	}
	authority.setState(team.log.State())
	if _, err := sidecar.SignMemberRevoke(ctx, team.adminC.memberId, shownAdmin, SidecarActConfirmed, nil); !errors.Is(err, ErrMemberPlanChanged) {
		t.Errorf("the second admin's removal: %v", err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted", len(posts))
	}
	if _, err := sidecar.SignMemberRevoke(ctx, member, shownMember, SidecarActConfirmed, authority.person(t)); err != nil {
		t.Errorf("the removal of somebody else: %v", err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 1 {
		t.Fatalf("%d statements posted", len(posts))
	}
}

// The act: never through MCP, a hook or an unconfirmed call; on a person's confirmation one MemberRevoke of the
// member, which lands and is tracked at its position; and its effects at a landed entry commit each device the entry
// revoked, then track the position.
func TestSignMemberRevokePostsOneMemberRevoke(t *testing.T) {
	net, member, first, _ := newTestConfigMemberRemoveNet(t)
	sidecar, authority, deltaApi, effects := newTestMemberRemover(t, net)
	ctx := context.Background()
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if _, err := sidecar.SignMemberRevoke(ctx, member, testMemberRevokePlanId(t, sidecar, member), origin, nil); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %d: %v", origin, err)
		}
	}
	// nor without a plan that was shown, or with another member's
	for _, planId := range []string{"", testMemberRevokePlanId(t, sidecar, net.owner.memberId)} {
		if _, err := sidecar.SignMemberRevoke(ctx, member, planId, SidecarActConfirmed, nil); !errors.Is(err, ErrMemberPlanChanged) {
			t.Errorf("the plan %q: %v", planId, err)
		}
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted before the confirmed call", len(posts))
	}
	revocation, err := sidecar.SignMemberRevoke(ctx, member, testMemberRevokePlanId(t, sidecar, member), SidecarActConfirmed, authority.person(t))
	if err != nil {
		t.Fatal(err)
	}
	posts := deltaApi.postsSoFar()
	if len(posts) != 1 {
		t.Fatalf("posted %d statements", len(posts))
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(posts[0], signed); err != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_MEMBER_REVOKE {
		t.Fatalf("the posted statement: %v %v", signed.GetType(), err)
	}
	revoke := &bridge.MemberRevoke{}
	postedBody(t, signed, revoke)
	if !bytes.Equal(revoke.GetMemberId(), member.Bytes()) || revocation.Entry == nil || revocation.ProposalId != nil || revocation.Pending {
		t.Fatalf("the revocation: %+v, %+v", revoke, revocation)
	}
	if !slices.Equal(revocation.Plan.DeviceIds, []Id{first.sidecarId}) {
		t.Errorf("the plan signed: %v", revocation.Plan.DeviceIds)
	}
	// the harness's api lands it at a position the test network never held, where no device is revoked: tracked
	// alone
	calls, positions := effects.snapshot()
	if !slices.Equal(calls, []string{"track"}) || positions[0] != revocation.Entry.GetVersion() {
		t.Errorf("the effects: %v at %v", calls, positions)
	}

	// at the entry where the network's log applied it, the device that entry revoked is committed first
	landed := net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: member.Bytes()})
	authority.setState(net.log.State())
	sidecar.runMemberRevokeEffects(ctx, member, landed.Pin)
	calls, positions = effects.snapshot()
	if !slices.Equal(calls, []string{"track", "commit", "track"}) || positions[1] != landed.Pin.GetVersion() {
		t.Errorf("the effects: %v at %v", calls, positions)
	}
	if !slices.Equal(effects.sidecars, []Id{first.sidecarId}) {
		t.Errorf("committed %v", effects.sidecars)
	}
}

// At k = 2, an AdminSet member's removal, the act posts an AuthorityProposal of the MemberRevoke and runs no effect; a MemberRevoke of the member that
// lands while the proposal still pends runs none either; the entry where it completes runs them.
func TestSignMemberRevokeAtK2WaitsForItsCompletion(t *testing.T) {
	team := newTestConfigTeam(t)
	member := team.adminC.memberId
	sidecar, authority, deltaApi, effects := newTestMemberRemover(t, team.testConfigNet)
	ctx := context.Background()
	revocation, err := sidecar.SignMemberRevoke(ctx, member, testMemberRevokePlanId(t, sidecar, member), SidecarActConfirmed, authority.person(t))
	if err != nil {
		t.Fatal(err)
	}
	posts := deltaApi.postsSoFar()
	signed := &bridge.Signed{}
	if len(posts) != 1 || proto.Unmarshal(posts[0], signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL {
		t.Fatalf("posted %d statements", len(posts))
	}
	proposal := &protocol.AuthorityProposal{}
	postedBody(t, signed, proposal)
	if bridge.SignedType(proposal.GetStatementType()) != bridge.SignedType_SIGNED_MEMBER_REVOKE || revocation.Entry != nil || len(revocation.ProposalId) != 32 {
		t.Fatalf("the proposal: type %d, entry %v, id %x", proposal.GetStatementType(), revocation.Entry, revocation.ProposalId)
	}
	if calls, _ := effects.snapshot(); len(calls) != 0 {
		t.Fatalf("effects before the completion: %v", calls)
	}
	body, _ := proto.Marshal(&bridge.MemberRevoke{MemberId: member.Bytes()})
	entry := func(n uint64) *SidecarAuthorityEntry {
		return &SidecarAuthorityEntry{
			Pin:     &bridge.AuthPin{Version: n, Chain: countingBytes(byte(n), 32)},
			TimeMs:  sidecar.clock.Now().UnixMilli(),
			Applied: true,
			Effects: []*SidecarAuthorityEffect{{Type: bridge.SignedType_SIGNED_MEMBER_REVOKE, Body: body}},
		}
	}
	func() {
		authority.stateLock.Lock()
		defer authority.stateLock.Unlock()
		authority.pending[string(revocation.ProposalId)] = true
	}()
	authority.apply(entry(50))
	if calls, _ := effects.snapshot(); len(calls) != 0 {
		t.Fatalf("effects while the proposal pends: %v", calls)
	}
	func() {
		authority.stateLock.Lock()
		defer authority.stateLock.Unlock()
		delete(authority.pending, string(revocation.ProposalId))
	}()
	authority.apply(entry(51))
	select {
	case <-effects.done:
	case <-time.After(10 * time.Second):
		t.Fatal("no effects at the completing entry")
	}
	if calls, positions := effects.snapshot(); !slices.Equal(calls, []string{"track"}) || positions[0] != 51 {
		t.Errorf("the effects: %v at %v", calls, positions)
	}
	// the watch ended there: a later entry runs nothing
	authority.apply(entry(52))
	if calls, _ := effects.snapshot(); len(calls) != 1 {
		t.Errorf("a second run: %v", calls)
	}
}
