//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A device's connections whose connection.json is kept in evs through the signed helpers, as a Sidecar keeps it: the
// fixture's world gives the device its keys and consent, and evs's repo is the one a save creates.
type testConnectionEvsRepos struct {
	connectionRepos
	custody *testDeviceSealWorld
	writer  *evsTestWriter
}

func (self *testConnectionEvsRepos) createRepo(ctx context.Context, memberId Id, confirmed bool) (Id, error) {
	repoId := self.writer.world.repoId
	self.custody.stateLock.Lock()
	defer self.custody.stateLock.Unlock()
	self.custody.repos[repoId] = &testDeviceSealRepo{owner: memberId, kind: protocol.RepoKind_REPO_KIND_SECRET, files: map[string]*testDeviceSealFile{}}
	return repoId, nil
}

func (self *testConnectionEvsRepos) readFile(ctx context.Context, repoId Id, path string, maxByteCount int) (*deviceSealFile, error) {
	return readDeviceSealFile(ctx, self.writer.test.client, repoId, path, maxByteCount)
}

func (self *testConnectionEvsRepos) write(ctx context.Context, repoId Id, writes []*deviceSealWrite, head *evsSecretWriteHead) error {
	return writeDeviceSealPaths(ctx, self.writer.test.client, repoId, writes, head)
}

// A connection saved in evs, and its store. Later cut-overs have a generation each to go to.
func newTestConnectionInEvs(t *testing.T, cutOverCount int) (*evsTestWriter, *ConnectionStore, Id) {
	t.Helper()
	custody, member, _, desktop := newTestConnectionWorld(t)
	writer := newEvsTestWriter(t)
	writer.gkm.newest, writer.world.generation = uint64(cutOverCount+1), uint64(cutOverCount+1)
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_SECRET
	writer.world.config.repo.OwnerMemberId = member.Bytes()
	writer.world.headOnlyExact = true
	writer.server.know(connectionFileName)
	writer.server.format2 = true
	writer.server.uploadMs = writer.test.clock.Now().UnixMilli()
	writer.test.client.EnableFormat2Reader()
	writer.test.client.SetFormat2Source(func() bool { return true })
	desktop.store.repos = &testConnectionEvsRepos{connectionRepos: desktop.store.repos, custody: custody, writer: writer}
	entry, err := desktop.store.Save(t.Context(), testConnectionGoogleSave(t, "personal", []byte("a refresh token")))
	if err != nil {
		t.Fatal(err)
	}
	return writer, desktop.store, entry.RepoId
}

// MODEL-7. Once a device is reported lost the others change the repo's key and map its paths for it, while the person
// replaces the login the device could read. The map is the version that lands between the change's read and its push, so
// evs answers for the path epoch and never comes to the base. The change reads again and lands: it ended there, the login
// ended at its company and still standing in the record, and the person was told that only a person signs in.
func TestConnectionUpdateReadsAgainPastAPathEpoch(t *testing.T) {
	writer, store, repoId := newTestConnectionInEvs(t, 1)
	posted := len(writer.server.postedPushIds(t))
	writer.cutOverAtPushes(2)
	decisions := 0
	updated, err := store.Update(t.Context(), repoId, func(connection *Connection) (*Connection, error) {
		decisions += 1
		connection.State, connection.Reason = ConnectionStateRejected, ConnectionReasonInvalidGrant
		return connection, nil
	})
	if err != nil {
		t.Fatalf("a change a cut-over came before: %v", err)
	}
	if pushes := len(writer.server.postedPushIds(t)) - posted; decisions != 2 || pushes != 2 {
		t.Fatalf("%d decisions and %d pushes, want 2 and 2", decisions, pushes)
	}
	exact := uint32(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD)
	for index, epoch := range []uint64{1, 2} {
		statement, err := ParseEvsStatement(writer.server.postedStatements[posted+index])
		if err != nil || statement.Push.GetPathEpoch() != epoch || statement.Push.GetFlags()&exact == 0 {
			t.Fatalf("push %d in epoch %d with flags %x, want epoch %d at an exact head: %v",
				index, statement.Push.GetPathEpoch(), statement.Push.GetFlags(), epoch, err)
		}
	}
	standing, err := store.Read(t.Context(), repoId)
	if err != nil || updated.Connection.State != ConnectionStateRejected || standing.Connection.State != ConnectionStateRejected {
		t.Fatalf("the record after: %+v, %v", standing, err)
	}
}

// A record that keeps moving ends the change at the store's own bound as an overtaken one, and what the person of a plan
// reads says so.
func TestConnectionUpdateOvertakenByEveryPathEpochSaysItChanged(t *testing.T) {
	tryCount := DefaultOauthSettings().ConnectionWriteRetryCount + 1
	writer, store, repoId := newTestConnectionInEvs(t, tryCount)
	posted := len(writer.server.postedPushIds(t))
	epochs := []uint64{}
	for index := range tryCount {
		epochs = append(epochs, uint64(index+2))
	}
	writer.cutOverAtPushes(epochs...)
	_, err := store.Update(t.Context(), repoId, func(connection *Connection) (*Connection, error) {
		connection.Generic = false
		return connection, nil
	})
	if !errors.Is(err, errDeviceSealConflict) || !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH) {
		t.Fatalf("a change every try of which was overtaken: %v", err)
	}
	if pushes := len(writer.server.postedPushIds(t)) - posted; pushes != tryCount {
		t.Fatalf("%d pushes, want %d", pushes, tryCount)
	}
	if answered := PlanControlError(err); answered != ErrPlanLoginChanged {
		t.Fatalf("the person reads %v", answered)
	}
}

// An index push held to the head it was built at met a mapper's cut-over: a conflict, which its build answers by building
// again, not an error that ends the pass.
func TestIndexExactPushPastAPathEpochIsAConflict(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.gkm.newest, writer.world.generation = 2, 2
	writer.world.headOnlyExact = true
	writer.server.format2 = true
	writer.test.client.EnableFormat2Reader()
	writer.test.client.SetFormat2Source(func() bool { return true })
	path := indexNewPaths(false, indexRootNumber).lock()
	writer.server.know(path)
	writer.seed(t)
	store := newIndexEvsStore(writer.repo, nil, false)
	commit := func() error {
		head, err := store.Head(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Commit(t.Context(), &indexPush{
			pushId: NewId(), baseVersion: head.version, indexEpoch: head.indexEpoch, signedTimeMs: writer.test.clock.Now().UnixMilli(),
			files: []*indexPushFile{{path: path, plaintext: []byte("an index file")}}, exact: true,
		})
		return err
	}
	writer.cutOverAtPushes(2)
	if err := commit(); !isIndexRefusal(err, indexRefusalConflict) {
		t.Fatalf("an exact push a cut-over came before: %v", err)
	}
	if posted := writer.server.postedPushIds(t); len(posted) != 1 {
		t.Fatalf("%d pushes of one exact push", len(posted))
	}
	if err := commit(); err != nil {
		t.Fatalf("the push built again: %v", err)
	}
}
