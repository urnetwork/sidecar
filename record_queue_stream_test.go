//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The private EVS fixture expects its fake principal even though the client is using a peer-authenticated
// holder link. Supply that principal only inside the fixture and drop the first reply after the engine commits.
type recordQueueTestLink struct {
	world    *recordEvsWorld
	holderId sidecar.Id
	repoId   sidecar.Id
	token    sidecar.EvsServiceTokenFunction
	posts    atomic.Int32
}

func (self *recordQueueTestLink) HintHolderId() sidecar.Id { return self.holderId }

func (self *recordQueueTestLink) StorageGenesisSha256() [32]byte { return [32]byte{1} }

func (self *recordQueueTestLink) FeedHints(context.Context, *sidecar.PushHolderLane, func()) (func(), error) {
	return func() {}, nil
}

func (self *recordQueueTestLink) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Header.Get("Authorization") != "" {
		return nil, errors.New("unexpected client token at a remote holder")
	}
	scope := "repo:" + self.repoId.String() + ":rw"
	token, err := self.token(request.Context(), "https://evs.example", []string{scope})
	if err != nil {
		return nil, err
	}
	local := request.Clone(request.Context())
	local.Header.Set("Authorization", "Bearer "+token)
	response, err := self.world.RoundTrip(local)
	if err == nil && strings.HasSuffix(request.URL.Path, "/push") && self.posts.Add(1) == 1 && response.StatusCode == http.StatusOK {
		response.Body.Close()
		return nil, errors.New("lost the committed stream reply")
	}
	return response, err
}

func TestRecordQueueResolvesStreamFromHistoryAfterRestart(t *testing.T) {
	t.Run("lost reply", func(t *testing.T) { testRecordQueueStreamRestart(t, false) })
	t.Run("interrupted before and after first POST", func(t *testing.T) { testRecordQueueStreamRestart(t, true) })
}

func testRecordQueueStreamRestart(t *testing.T, interrupt bool) {
	world := newRecordEvsWorld(t)
	ctx := t.Context()
	repoId, err := world.NewRepo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writerId := world.ownerId
	signer := world.signer(writerId)
	view := sidecartest.NewFakeRecordAuth().Append(&sidecartest.FakeRecordAuthFixture{
		IdentityKeys: map[sidecar.Id][]byte{writerId: signer.PublicKey()},
		Members:      map[sidecar.Id]sidecar.Id{writerId: world.memberId},
		Vaults:       map[sidecar.Id]sidecar.Id{world.memberId: repoId},
		Repos: map[sidecar.Id]*sidecartest.FakeRecordRepoAuth{
			repoId: {Readers: []sidecar.Id{writerId}, Writers: []sidecar.Id{writerId}, Consented: []sidecar.Id{writerId}},
		},
	})
	link := &recordQueueTestLink{world: world, holderId: sidecar.NewId(), repoId: repoId}
	evsStore, recordStore := sidecartest.NewFakeStore().Root(), sidecartest.NewFakeStore().Root()
	stopped := errors.New("stopped before handing the saved request to transport")
	open := func() (*sidecar.EvsClient, *sidecar.SidecarRecord) {
		client := world.newClient(writerId, evsStore, func(args *sidecar.EvsClientArgs) {
			link.token = args.ServiceToken
			args.Transport, args.PeerAuthenticated = link, true
			args.ServiceToken = nil
			if interrupt {
				args.QueueFirst = func(context.Context) error {
					saved, err := evsStore.List("queue/sent/")
					if err != nil {
						return err
					}
					if len(saved) != 0 {
						return stopped
					}
					return nil
				}
			}
		})
		record, err := sidecar.NewSidecarRecord(&sidecar.SidecarRecordArgs{
			SidecarId: writerId, IdentityPublicKey: signer.PublicKey(), Sign: signer.Sign,
			Store: recordStore, Spool: newTestRecordSpool(), Clock: world.clock,
			Streams:  world.streamsOn(writerId, client, recordStore),
			Auth:     func() sidecar.RecordAuthView { return testRecordEvsPinnedAuth{RecordAuthView: view, world: world} },
			Settings: sidecar.DefaultSidecarSettings().Record,
		})
		if err != nil {
			t.Fatal(err)
		}
		return client, record
	}
	client, record := open()
	if err := record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	first := testRecordAppend(t, record, testRecordNote(nil, "before restart"))
	err = record.Flush(ctx)
	if interrupt {
		if !errors.Is(err, stopped) || link.posts.Load() != 0 {
			t.Fatalf("interruption before transport: %v, %d posts", err, link.posts.Load())
		}
		interrupt = false
		client, record = open()
		err = client.DeliverQueue(ctx)
	}
	if err == nil || link.posts.Load() != 1 {
		t.Fatalf("the dropped answer caused %d posts and %v", link.posts.Load(), err)
	}
	waiting, err := client.QueueWaiting(true)
	if err != nil || len(waiting) != 1 || waiting[0].Kind != sidecar.EvsQueueKindRecord {
		t.Fatalf("unanswered stream push: %v, %v", waiting, err)
	}
	client, record = open()
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	outcome, ok, err := client.QueueEntry(waiting[0].QueueId)
	if err != nil || !ok || outcome.State != sidecar.EvsQueueCommitted || outcome.CommitVersion != 1 || link.posts.Load() != 1 {
		t.Fatalf("verified stream settlement: %+v, %v, %d posts", outcome, err, link.posts.Load())
	}
	if err := record.Land(ctx, []*sidecar.RecordEntryRef{first}); err != nil {
		t.Fatal(err)
	}
	next := testRecordAppend(t, record, testRecordNote(nil, "after restart"))
	if next.Seq != first.Seq+1 || next.Spooled {
		t.Fatalf("writer skipped sequence %d after recovery: %+v", first.Seq+1, next)
	}
	if err := record.Flush(ctx); err != nil || link.posts.Load() != 2 {
		t.Fatalf("subsequent stream push: %v, %d posts", err, link.posts.Load())
	}
}
