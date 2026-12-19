//go:build !ios_extension && !sidecar_http && !js

// The same signed mailbox and configuration feed both ends of a search.
package sidecar

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Recheck the current page and the asker's exact recipient list.
func (self *testIndexerGrantWorld) requireSearch(t *testing.T, indexer, requester, repo Id, now int64, services MailIndexerServices, allowed bool) {
	t.Helper()
	state := self.net.log.State()
	listed := state.searchIndexersAt(requester, repo, services, now)
	served, ok := searchRemoteConfigVerdictAt(state, indexer, requester, repo, services, now)
	if ok != allowed || slices.Contains(listed, indexer) != allowed || searchRemoteServes(served) != allowed {
		t.Fatalf("owner search at %d returned %v and %s, expected allowed=%t", now, listed, served, allowed)
	}
}

// A sealed SEARCH designation alone is insufficient. The seat supports
// an owner-device read but does not confer member consent or a vault.
func TestIndexerMailboxSearchSeat(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	net := world.net
	owner := net.sponsorDevice.sidecarId
	indexer, ok := net.log.State().EnclaveIndexer(net.timeMs, 0, nil)
	if !ok || !indexer.HasRunning {
		t.Fatal("no standing indexer")
	}
	id := indexer.Running
	check := func(allowed bool) {
		t.Helper()
		world.requireSearch(t, id, owner, world.mailbox, net.timeMs, world.grant.Services, allowed)
	}
	check(false)
	plan := testIndexerSeat(t, world)
	check(true)
	state := net.log.State()
	acl, err := state.Acl()
	if err != nil || acl.ConsentedFor(id, net.member) || len(state.Indexers()) != 0 || !searchRemoteServesSearchAt(state, id, world.grant.Services, net.timeMs) {
		t.Fatal("wrong ordinary indexer, consent or SEARCH capability", err)
	}
	for _, other := range []Id{testConfigId("owner mailbox"), world.config.vaultId, NewId()} {
		world.requireSearch(t, id, owner, other, net.timeMs, world.grant.Services, false)
	}
	world.requireSearch(t, id, net.owner.sidecarId, world.mailbox, net.timeMs, world.grant.Services, false)
	for _, services := range []MailIndexerServices{nil, func(ConfigIndexer) ([]protocol.IndexerService, bool) {
		return []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_MAIL}, true
	}} {
		world.requireSearch(t, id, owner, world.mailbox, net.timeMs, services, false)
		if searchRemoteServesSearchAt(state, id, services, net.timeMs) {
			t.Fatal("advertised without SEARCH")
		}
	}
	expires := state.SidecarRow(id).GetNotAfter()
	world.requireSearch(t, id, owner, world.mailbox, expires, world.grant.Services, false)
	if err := world.grant.Revoke(t.Context(), plan.Consent, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	check(false)
}

// No cursor follows a replacement. The successor needs its own current
// approval evidence, seat and unambiguous designation.
func TestIndexerMailboxSearchHandoff(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	first := testIndexerSeat(t, world)
	net := world.net
	next := net.incarnation("replacement for search")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(next, first.Consent.EnclaveId))
	world.grant.Receives = func(id Id) bool { return id == next.sidecarId }
	second := testIndexerSeat(t, world)
	check := func(id Id, allowed bool) {
		t.Helper()
		world.requireSearch(t, id, net.sponsorDevice.sidecarId, world.mailbox, net.timeMs, world.grant.Services, allowed)
	}
	check(first.SidecarId, false)
	check(second.SidecarId, false)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(testConfigDevice{sidecarId: first.SidecarId}, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	check(first.SidecarId, false)
	check(second.SidecarId, true)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.sponsorDevice, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	check(second.SidecarId, false)
}

// An ordinary indirect or unbounded share cannot stand for the
// short-lived, direct mailbox seat even with other reader authority.
func TestIndexerMailboxSearchExactSeat(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	plan := testIndexerSeat(t, world)
	net := world.net
	state := net.log.State()
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	repo := acl.repos[world.mailbox]
	if repo == nil || len(repo.shares) != 1 {
		t.Fatal("no exact seat")
	}
	original := repo.shares[0]
	for _, change := range []func(*aclRepoShare){
		func(s *aclRepoShare) { s.valid = false },
		func(s *aclRepoShare) { s.subject = EnclaveIdTagAtom(plan.Consent.EnclaveId) },
		func(s *aclRepoShare) { s.expiresMs = 0 },
		func(s *aclRepoShare) { s.expiresMs = net.timeMs },
		func(s *aclRepoShare) { s.expiresMs++ },
	} {
		seat := original
		change(&seat)
		ok := state.currentEnclaveSearchShare(acl, seat, plan.SidecarId, net.member, net.timeMs, state.SidecarRow(plan.SidecarId).GetNotAfter())
		if ok {
			t.Fatal("accepted a changed seat")
		}
	}
	world.requireSearch(t, plan.SidecarId, net.sponsorDevice.sidecarId, world.mailbox, net.timeMs, world.grant.Services, true)
}
