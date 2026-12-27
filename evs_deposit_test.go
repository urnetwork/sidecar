// EVS1-M2-29's root tests: §16.8's read-receipt gate fails closed until a depositor is installed, and then deposits
// before anything a read names is decrypted, a refused deposit refusing the read; a writer reads with no receipt. The
// deposits' end-to-end cases, FS-23's M2 case on T2, are sidecartest/evs_deposit_test.go's. And a deposit evs took is
// answered as taken though this device could not keep its head.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The receipt gate over a mailbox: a reader that does not write it is refused with no depositor; a depositor sees the
// read's objects before they are decrypted and the read goes on; a depositor's refusal refuses the read; and a
// writer reads without one.
func TestEvsReceiptGate(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "", children: []string{"m"}}, &evsTestChange{path: "m", content: []byte("mail"), segment: true})
	world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	readerId := evsTestId("receipt reader")
	world.config.readers = append(world.config.readers, readerId)
	reader := world.reader(t, readerId)
	if _, _, err := evsTestRead(t, reader, world, "m"); !errors.Is(err, ErrEvsReceiptGate) {
		t.Fatalf("no depositor: %v", err)
	}
	deposited := [][][]byte{}
	reader.client.SetReceiptDepositor(func(ctx context.Context, repoId Id, refId Id, objectIds [][]byte) error {
		deposited = append(deposited, objectIds)
		return nil
	})
	content, _, err := evsTestRead(t, reader, world, "m")
	if err != nil || !bytes.Equal(content, []byte("mail")) || len(deposited) != 1 || len(deposited[0]) != 1 {
		t.Fatalf("with a depositor: %q %v, %d receipts", content, err, len(deposited))
	}
	refused := errors.New("evs answered 429")
	reader.client.SetReceiptDepositor(func(ctx context.Context, repoId Id, refId Id, objectIds [][]byte) error { return refused })
	if _, _, err := evsTestRead(t, reader, world, "m"); !errors.Is(err, ErrEvsReceiptGate) || !errors.Is(err, refused) {
		t.Fatalf("a refused receipt: %v", err)
	}
	writer := world.reader(t, world.signer.sidecarId)
	writer.client.SetReceiptDepositor(nil)
	if _, _, err := evsTestRead(t, writer, world, "m"); err != nil {
		t.Fatalf("a writer: %v", err)
	}
}

// The writer's keys with one drop key, which every ask gives.
type evsDepositTestGkm struct {
	GkmClient
	drop *GkmDropKey
}

func (self *evsDepositTestGkm) DropKey(context.Context, Id) (*GkmDropKey, error) {
	return self.drop, nil
}

// A store on a disk too full for a deposit's head while full is set, and for nothing else.
type evsDepositTestStore struct {
	SidecarStore
	full bool
}

func (self *evsDepositTestStore) Create(name string) (SidecarStoreWriter, error) {
	if self.full && strings.HasPrefix(name, evsDepositHeadDirectory) {
		return nil, errBlobTestStore
	}
	return self.SidecarStore.Create(name)
}

// §11.12's deposits: a deposit evs took stands, so its sender is told so though this device's disk could not keep the
// ref's head: an answer that it failed had a mail server's peer or an agent send the same message again, a copy more at
// each try. The next deposit finds the head by BASE_STALE, and one whose head was kept is posted once.
func TestEvsDepositStandsThoughItsHeadIsNotKept(t *testing.T) {
	writer := newEvsTestWriter(t)
	client := writer.test.client
	repoId := writer.world.repoId
	key, err := evsTestRepoKey(repoId, 1).DropKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	client.args.Gkm = &evsDepositTestGkm{GkmClient: writer.gkm, drop: &GkmDropKey{
		RepoId: repoId, GroupId: evsTestId("full disk deposit group"), Generation: 1,
		Commitment: evsTestBytes("full disk deposit commitment", 32), PublicKey: key.PublicKey().Bytes(),
		NotAfter: writer.test.clock.Now().Add(time.Hour),
	}}
	store := &evsDepositTestStore{SidecarStore: client.args.Store, full: true}
	client.args.Store = store

	// a deposit ref: each push commits on its newest version alone
	version, posts := uint64(0), 0
	headAt := func(version uint64) *protocol.EvsDepositHead {
		chain := evsTestBytes(fmt.Sprint("full disk deposit chain ", version), 32)
		if version == 0 {
			start := EvsChainStart(repoId, EvsDepositRefId(repoId, writer.world.signer.sidecarId))
			chain = start[:]
		}
		return &protocol.EvsDepositHead{Version: version, Chain: chain}
	}
	client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPut {
			writer.server.serveSegment(response, request)
			return
		}
		posts += 1
		body, err := io.ReadAll(request.Body)
		message := &protocol.EvsPushRequest{}
		if err != nil || proto.Unmarshal(body, message) != nil {
			t.Errorf("a deposit's request: %v", err)
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		statement, err := ParseEvsStatementFormat2(message.GetStatement())
		if err != nil {
			t.Errorf("a deposit's statement: %v", err)
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		push := statement.Push
		if push.GetBaseVersion() != version || !bytes.Equal(push.GetBaseChain(), headAt(version).GetChain()) {
			evsTestRefuse(response, &evsTestRefusal{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{
				PushId: push.GetPushId(), Code: protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, DepositHead: headAt(version),
			}})
			return
		}
		version += 1
		reply, err := proto.Marshal(&protocol.EvsPushReply{Version: version, DepositHead: headAt(version)})
		if err != nil {
			t.Error(err)
		}
		response.WriteHeader(http.StatusOK)
		response.Write(reply)
	})})

	for _, c := range []struct {
		full  bool
		posts int
	}{
		{full: true, posts: 1},
		// its base is the start still, which the refusal's head corrects
		{full: false, posts: 2},
		{full: false, posts: 1},
	} {
		store.full = c.full
		committed, posted := version, posts
		body := fmt.Appendf(nil, "message %d", committed+1)
		result, err := writer.repo.Deposit(t.Context(), &EvsDepositArgs{Body: bytes.NewReader(body), Size: int64(len(body))})
		if err != nil {
			t.Fatalf("deposit %d, which evs took: %v", committed+1, err)
		}
		if version != committed+1 || result.Version != version || result.EntryId == (EvsToken{}) || result.Queued != nil {
			t.Errorf("deposit %d committed at %d and answered %+v", committed+1, version, result)
		}
		if posts-posted != c.posts {
			t.Errorf("deposit %d took %d posts, not %d", committed+1, posts-posted, c.posts)
		}
	}
}
