//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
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
	// how many of the next pushes are answered 412 PATH_EPOCH, as one that a cut-over of its ref came before
	overtaken atomic.Int32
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
	if strings.HasSuffix(request.URL.Path, "/push") && 0 <= self.overtaken.Add(-1) {
		request.Body.Close()
		refusal, err := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH})
		if err != nil {
			return nil, err
		}
		answer := httptest.NewRecorder()
		answer.WriteHeader(http.StatusPreconditionFailed)
		answer.Write(refusal)
		response := answer.Result()
		response.Request = request
		return response, nil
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
	t.Log("case lost reply")
	testRecordQueueStreamRestart(t, false)
	t.Log("case interrupted before and after first POST")
	testRecordQueueStreamRestart(t, true)
}

// A writer of its own vault, whose pushes go through the queue of a store that another device holds.
type testRecordQueueStream struct {
	world       *recordEvsWorld
	link        *recordQueueTestLink
	signer      *sidecartest.FakeGkmSigner
	view        sidecar.RecordAuthView
	evsStore    sidecar.SidecarStore
	recordStore sidecar.SidecarStore
}

func newTestRecordQueueStream(t *testing.T) *testRecordQueueStream {
	t.Helper()
	world := newRecordEvsWorld(t)
	repoId, err := world.NewRepo(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	writerId := world.ownerId
	signer := world.signer(writerId)
	return &testRecordQueueStream{
		world: world, signer: signer,
		link: &recordQueueTestLink{world: world, holderId: sidecar.NewId(), repoId: repoId},
		view: sidecartest.NewFakeRecordAuth().Append(&sidecartest.FakeRecordAuthFixture{
			IdentityKeys: map[sidecar.Id][]byte{writerId: signer.PublicKey()},
			Members:      map[sidecar.Id]sidecar.Id{writerId: world.memberId},
			Vaults:       map[sidecar.Id]sidecar.Id{world.memberId: repoId},
			Repos: map[sidecar.Id]*sidecartest.FakeRecordRepoAuth{
				repoId: {Readers: []sidecar.Id{writerId}, Writers: []sidecar.Id{writerId}, Consented: []sidecar.Id{writerId}},
			},
		}),
		evsStore: sidecartest.NewFakeStore().Root(), recordStore: sidecartest.NewFakeStore().Root(),
	}
}

// The writer on its stores as a start finds them. queueFirst is what its queue asks before each send, nil for nothing.
func (self *testRecordQueueStream) open(t *testing.T, queueFirst func(context.Context) error) (*sidecar.EvsClient, *sidecar.SidecarRecord) {
	t.Helper()
	writerId := self.world.ownerId
	client := self.world.newClient(writerId, self.evsStore, func(args *sidecar.EvsClientArgs) {
		self.link.token = args.ServiceToken
		args.Transport, args.PeerAuthenticated = self.link, true
		args.ServiceToken = nil
		args.QueueFirst = queueFirst
	})
	record, err := sidecar.NewSidecarRecord(&sidecar.SidecarRecordArgs{
		SidecarId: writerId, IdentityPublicKey: self.signer.PublicKey(), Sign: self.signer.Sign,
		Store: self.recordStore, Spool: newTestRecordSpool(), Clock: self.world.clock,
		Streams: self.world.streamsOn(writerId, client, self.recordStore),
		Auth: func() sidecar.RecordAuthView {
			return testRecordEvsPinnedAuth{RecordAuthView: self.view, world: self.world}
		},
		Settings: sidecar.DefaultSidecarSettings().Record,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client, record
}

// A path epoch that moves under a queued stream push spends its statement and no more: the flush that met it plans it again
// in its own place of the queue and lands the entry, and nothing is left waiting.
func TestRecordQueueLandsPastAPathEpoch(t *testing.T) {
	stream := newTestRecordQueueStream(t)
	ctx := t.Context()
	client, record := stream.open(t, nil)
	if err := record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	// the link drops the answer of its first commit alone, which this test doesn't want
	stream.link.posts.Store(1)
	stream.link.overtaken.Store(2)
	entry := testRecordAppend(t, record, testRecordNote(nil, "over a cut-over"))
	if err := record.Land(ctx, []*sidecar.RecordEntryRef{entry}); err != nil {
		t.Fatalf("a cut-over under a queued push: %v", err)
	}
	if posts := stream.link.posts.Load(); posts != 2 || 0 <= stream.link.overtaken.Load() {
		t.Fatalf("%d pushes reached evs, %d refusals left", posts-1, stream.link.overtaken.Load())
	}
	if waiting, err := client.QueueWaiting(true); err != nil || len(waiting) != 0 {
		t.Fatalf("still waiting: %v, %v", waiting, err)
	}
}

func testRecordQueueStreamRestart(t *testing.T, interrupt bool) {
	stream := newTestRecordQueueStream(t)
	ctx, link := t.Context(), stream.link
	stopped := errors.New("stopped before handing the saved request to transport")
	open := func() (*sidecar.EvsClient, *sidecar.SidecarRecord) {
		if !interrupt {
			return stream.open(t, nil)
		}
		return stream.open(t, func(context.Context) error {
			saved, err := stream.evsStore.List("queue/sent/")
			if err != nil {
				return err
			}
			if len(saved) != 0 {
				return stopped
			}
			return nil
		})
	}
	client, record := open()
	if err := record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	first := testRecordAppend(t, record, testRecordNote(nil, "before restart"))
	err := record.Flush(ctx)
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
