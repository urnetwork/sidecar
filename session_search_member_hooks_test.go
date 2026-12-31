//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestSessionSearchForMemberDiscardsAnEncodedReplyAfterSameNetworkPairing(t *testing.T) {
	testSessionMemberSearchDiscard(t, errSessionSearchVault, func(world *testSessionMemberSearch) {
		world.bind(2, true)
	})
}

func TestSessionSearchForMemberDiscardsAnEncodedReplyAfterAdmissionLoss(t *testing.T) {
	testSessionMemberSearchDiscard(t, errSessionSearchVault, func(world *testSessionMemberSearch) {
		world.core.records.record.writer.authFunc = nil
	})
}

func TestSessionSearchForMemberDiscardsAnEncodedReplyAfterSignedWriterRevocation(t *testing.T) {
	world := testSessionMemberSearchDiscard(t, errSessionSearchSnapshot, func(world *testSessionMemberSearch) {
		net, record := world.net, world.core.records.record
		before := record.writer.auth().Pin()
		net.mustPost(world.writer, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
			net.revocation(world.writer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		scope, err := record.SessionReader().searchScope()
		if err != nil || scope.member != net.ownerMemberId || scope.vault != world.vaultId || !scope.writerAllowed(world.writer.sidecarId) {
			t.Fatal("the revocation must retain the historical attribution and the searching device's vault")
		}
		after := scope.auth.Pin()
		row := net.log.State().SidecarRow(world.writer.sidecarId)
		if after.GetVersion() != before.GetVersion()+1 || bytes.Equal(after.GetChain(), before.GetChain()) ||
			row.GetRevokedAt() != after.GetVersion() {
			t.Fatal("the signed writer revocation must advance the scan's authorization pin")
		}
	})
	testSessionMemberSearchMatch(t, world)
}

func TestSessionSearchForMemberDiscardsAnEncodedReplyAfterErasure(t *testing.T) {
	testSessionMemberSearchDiscard(t, errSessionSearchSnapshot, func(world *testSessionMemberSearch) {
		reader := world.core.records.record.reader
		log := reader.logs[world.vaultId]
		entryId, revision := log.ordered[0].EntryId, log.searchRevision
		reader.noteErased(world.vaultId, []Id{entryId}, nil)
		if log.searchRevision <= revision || log.ordered[0].State != RecordEntryErased || len(log.ordered[0].Body) != 0 {
			t.Fatal("the erasure must advance the held log and clear the matched body")
		}
	})
}

func TestSessionSearchForMemberDiscardsAnEncodedReplyBeforeGenesisRefusalEvent(t *testing.T) {
	testSessionMemberSearchDiscard(t, errSessionSearchVault, func(world *testSessionMemberSearch) {
		follower := world.core.ConfigFollower()
		follower.stateLock.Lock()
		follower.genesisRefused = true
		follower.stateLock.Unlock()
		if follower.Client() == nil {
			t.Fatal("the follower must still report its client before the refusal event")
		}
	})
}

func TestSessionSearchForMemberDiscardsAnEncodedReplyAfterClientClose(t *testing.T) {
	testSessionMemberSearchDiscard(t, errSessionSearchVault, func(world *testSessionMemberSearch) {
		world.core.ConfigFollower().Client().Close()
	})
}

func TestSessionSearchForMemberDiscardsAnEncodedReplyAfterReplicaCancellation(t *testing.T) {
	testSessionMemberSearchDiscard(t, errSessionSearchVault, func(world *testSessionMemberSearch) {
		world.core.MemberReplica().cancel()
	})
}

// A config entry that arrives while an app's own process searches starts the search again, and the person has the answer
// of the new state without asking twice.
func TestSessionSearchForMemberStartsAgainWhereItsStateMoved(t *testing.T) {
	world := newTestSessionMemberSearch(t)
	deliveryCount := 0
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name != "session.search.member.delivery.before" {
			return
		}
		deliveryCount += 1
		if deliveryCount == 1 {
			testSessionSearchMovesConfig(world.net, "moved under an app's search")
		}
	}})
	defer SetTestHooks(nil)
	testSessionMemberSearchMatch(t, world)
	if deliveryCount != 2 {
		t.Fatalf("one moved state made %d searches, want 2", deliveryCount)
	}
}

// Posts one signed entry of the network's config that changes nothing the member may read: a repo of theirs that label
// names.
func testSessionSearchMovesConfig(net *testConfigNet, label string) {
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: testConfigId(label).Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
}

// Retires the scope after the held scan and encoding but before the native caller receives the reply.
func testSessionMemberSearchDiscard(t *testing.T, expected error, retire func(*testSessionMemberSearch)) *testSessionMemberSearch {
	t.Helper()
	world := newTestSessionMemberSearch(t)
	world.core.settings.Session = DefaultSessionSettings()
	world.core.settings.Session.SearchAttemptCount = 1
	testSessionMemberSearchMatch(t, world)
	reachedDelivery := false
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "session.search.member.delivery.before" {
			reachedDelivery = true
			retire(world)
		}
	}})
	defer SetTestHooks(nil)
	if answer, err := world.search(world.net.ownerMemberId); !reachedDelivery || answer != "" || !errors.Is(err, expected) {
		t.Fatalf("a retired search scope returned %q, %v at delivery=%v", answer, err, reachedDelivery)
	}
	return world
}

// A freshly submitted search retains the held run and the writer it was filed under.
func testSessionMemberSearchMatch(t *testing.T, world *testSessionMemberSearch) {
	t.Helper()
	answer, err := world.search(world.net.ownerMemberId)
	var result SessionSearchResult
	if err != nil || json.Unmarshal([]byte(answer), &result) != nil || len(result.Runs) != 1 ||
		result.Runs[0].RunId != world.runId || result.Runs[0].WriterSidecarId != world.writer.sidecarId ||
		result.Incomplete != nil {
		t.Fatalf("a fresh search returned %q, %v", answer, err)
	}
}
