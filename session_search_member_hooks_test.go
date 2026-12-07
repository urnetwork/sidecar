//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"errors"
	"testing"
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

func TestSessionSearchForMemberDiscardsAnEncodedReplyAfterWriterRemoval(t *testing.T) {
	testSessionMemberSearchDiscard(t, errSessionSearchSnapshot, func(world *testSessionMemberSearch) {
		record := world.core.records.record
		auth := record.writer.auth()
		record.writer.authFunc = func() RecordAuthView {
			return testSessionMemberSearchRemovedWriter{RecordAuthView: auth, writerId: world.writerId}
		}
		scope, err := record.SessionReader().searchScope()
		if err != nil || scope.member != world.net.ownerMemberId || scope.vault != world.vaultId || scope.writerAllowed(world.writerId) {
			t.Fatal("the writer removal must leave this device's vault readable")
		}
	})
}

// Withdraws just the matched writer from the authorization view at the record boundary.
type testSessionMemberSearchRemovedWriter struct {
	RecordAuthView
	writerId Id
}

func (self testSessionMemberSearchRemovedWriter) Member(sidecarId Id) (Id, bool) {
	if sidecarId == self.writerId {
		return Id{}, false
	}
	return self.RecordAuthView.Member(sidecarId)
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

// Retires the scope after the held scan and encoding but before the native caller receives the reply.
func testSessionMemberSearchDiscard(t *testing.T, expected error, retire func(*testSessionMemberSearch)) {
	t.Helper()
	world := newTestSessionMemberSearch(t)
	answer, err := world.search(world.net.ownerMemberId)
	var result SessionSearchResult
	if err != nil || json.Unmarshal([]byte(answer), &result) != nil || len(result.Runs) != 1 ||
		result.Runs[0].RunId != world.runId || result.Runs[0].WriterSidecarId != world.writerId {
		t.Fatalf("the control search returned %q, %v", answer, err)
	}
	reachedDelivery := false
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "session.search.member.delivery.before" {
			reachedDelivery = true
			retire(world)
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	if answer, err := world.search(world.net.ownerMemberId); !reachedDelivery || answer != "" || !errors.Is(err, expected) {
		t.Fatalf("a retired search scope returned %q, %v at delivery=%v", answer, err, reachedDelivery)
	}
}
