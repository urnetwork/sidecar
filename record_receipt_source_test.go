//go:build !ios_extension

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

type scopedReceiptTestStreams struct {
	RecordStreamsUnavailable
	store  recordReceiptStore
	pushes []Id
}

func (self *scopedReceiptTestStreams) bindReceiptStore(ctx context.Context) (context.Context, recordReceiptStore, error) {
	return ctx, self.store, nil
}

func (self *scopedReceiptTestStreams) Deposit(_ context.Context, _ Id, deposit *RecordStreamDeposit) (*RecordStreamCommit, error) {
	self.pushes = append(self.pushes, deposit.PushId)
	return &RecordStreamCommit{Version: uint64(len(self.pushes))}, nil
}

type scopedReceiptTestAuth struct {
	RecordAuthUnavailable
}

func (self scopedReceiptTestAuth) Deposits(Id, Id) bool {
	return true
}

func (self scopedReceiptTestAuth) Pin() *bridge.AuthPin {
	return &bridge.AuthPin{Version: 1, Chain: make([]byte, 32)}
}

// Fails the named receipt or entry write at a specific attempt.
type scopedReceiptTestStore struct {
	SidecarStore
	failName string
	failAt   int
	writes   int
}

var errScopedReceiptTestWrite = errors.New("the scoped receipt's test write failed")

func (self *scopedReceiptTestStore) Create(name string) (SidecarStoreWriter, error) {
	if name == self.failName {
		self.writes += 1
		if self.writes == self.failAt {
			return nil, errScopedReceiptTestWrite
		}
	}
	return self.SidecarStore.Create(name)
}

func newScopedReceiptTestRecord(t *testing.T, sidecarId Id, store SidecarStore, streams RecordStreams) *RecordReceipts {
	t.Helper()
	key := bridge.TestSigningKey("scoped record receipt")
	record, err := NewSidecarRecord(&SidecarRecordArgs{
		SidecarId: sidecarId, IdentityPublicKey: key.PublicKey(), Store: store,
		Sign: func(purpose string, kind bridge.SignedType, body []byte, _ *Id) (*bridge.Signed, error) {
			return &bridge.Signed{
				Body: body, Type: uint32(kind), SignerId: sidecarId.Bytes(), Signature: key.Sign(purpose, kind, body),
			}, nil
		},
		Clock: newTestConfigClock(), Settings: DefaultSidecarSettings().Record, Streams: streams,
		Auth: func() RecordAuthView { return scopedReceiptTestAuth{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	return record.Receipts()
}

// The same object and purpose need separate receipts in two stores, including with a cold local receipt index.
func TestRecordReceiptStoreCoverageSurvivesRestart(t *testing.T) {
	logId, sidecarId := NewId(), NewId()
	store := newTestConfigClientStore()
	source := recordReceiptStore{HolderId: NewId(), GenesisSha256: [32]byte{1}}
	streams := &scopedReceiptTestStreams{store: source}
	request := &RecordReceiptRequest{RepoId: logId, Purpose: RecordReadPurposeRead, ObjectIds: [][]byte{NewId().Bytes()}, NoSession: true}
	if err := newScopedReceiptTestRecord(t, sidecarId, store, streams).Deposit(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	streams.store.GenesisSha256[0] = 2
	if err := newScopedReceiptTestRecord(t, sidecarId, store, streams).Deposit(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	streams.store = source
	if err := newScopedReceiptTestRecord(t, sidecarId, store, streams).Deposit(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	if len(streams.pushes) != 2 || streams.pushes[0] == streams.pushes[1] {
		t.Fatalf("wanted one receipt in each store, got %v", streams.pushes)
	}
}

// A store that moved whole to another device holds the receipts made at its first holder, so a read there needs none
// again, on a device that restarted too. Another store needs its own.
func TestRecordReceiptMovesWithItsStore(t *testing.T) {
	logId, sidecarId := NewId(), NewId()
	store := newTestConfigClientStore()
	streams := &scopedReceiptTestStreams{store: recordReceiptStore{HolderId: NewId(), GenesisSha256: [32]byte{1}}}
	request := &RecordReceiptRequest{RepoId: logId, Purpose: RecordReadPurposeRead, ObjectIds: [][]byte{NewId().Bytes()}, NoSession: true}
	receipts := newScopedReceiptTestRecord(t, sidecarId, store, streams)
	if err := receipts.Deposit(t.Context(), request); err != nil || len(streams.pushes) != 1 {
		t.Fatalf("the first receipt: %d sends, %v", len(streams.pushes), err)
	}
	streams.store.HolderId = NewId()
	for _, reader := range []*RecordReceipts{receipts, newScopedReceiptTestRecord(t, sidecarId, store, streams)} {
		if err := reader.Deposit(t.Context(), request); err != nil || len(streams.pushes) != 1 {
			t.Fatalf("the same read at the next holder: %d sends, %v", len(streams.pushes), err)
		}
	}
	streams.store.GenesisSha256[0] = 2
	if err := receipts.Deposit(t.Context(), request); err != nil || len(streams.pushes) != 2 {
		t.Fatalf("the same read in another store: %d sends, %v", len(streams.pushes), err)
	}
}

// Preparing an origin without a journal spends no sequence. After journaling it retains its origin and ids.
func TestRecordReceiptPreparedStoreRecoversBeforeSend(t *testing.T) {
	for _, journaled := range []bool{false, true} {
		name := "before journal"
		if journaled {
			name = "after journal"
		}
		func(t *testing.T) {
			t.Logf("case %v", name)
			logId, sidecarId := NewId(), NewId()
			store := &scopedReceiptTestStore{SidecarStore: newTestConfigClientStore(), failAt: 1, failName: recordJournalName(logId, 1)}
			if journaled {
				store.failName, store.failAt = recordReceiptName(logId, 1), 2
			}
			source := recordReceiptStore{HolderId: NewId(), GenesisSha256: [32]byte{3}}
			streams := &scopedReceiptTestStreams{store: source}
			request := &RecordReceiptRequest{RepoId: logId, Purpose: RecordReadPurposeRead, ObjectIds: [][]byte{NewId().Bytes()}, NoSession: true}
			receipts := newScopedReceiptTestRecord(t, sidecarId, store, streams)
			if err := receipts.Deposit(t.Context(), request); !errors.Is(err, errScopedReceiptTestWrite) || len(streams.pushes) != 0 {
				t.Fatalf("the failed write gave %d sends and %v", len(streams.pushes), err)
			}
			documents, err := receipts.readDocuments(logId)
			if err != nil || len(documents) != 1 || !documents[0].Prepared {
				t.Fatalf("the prepared receipt was not durable: %v, %v", documents, err)
			}
			firstId := documents[0].PushId
			restarted := newScopedReceiptTestRecord(t, sidecarId, store, streams)
			if journaled {
				streams.store.GenesisSha256[0] = 4
				if err := restarted.Deposit(t.Context(), request); !errors.Is(err, ErrRecordReceiptRefused) || len(streams.pushes) != 0 {
					t.Fatalf("the other store got %d sends and %v", len(streams.pushes), err)
				}
				streams.store = source
			}
			if err := restarted.Deposit(t.Context(), request); err != nil || len(streams.pushes) != 1 {
				t.Fatalf("the original store got %d sends and %v", len(streams.pushes), err)
			}
			if (streams.pushes[0] == firstId) != journaled {
				t.Fatalf("receipt id %s recovered as %s", firstId, streams.pushes[0])
			}
			documents, err = restarted.readDocuments(logId)
			if err != nil || len(documents) != 1 || documents[0].Seq != 1 || documents[0].CommittedDay == "" {
				t.Fatalf("the first sequence did not commit: %v, %v", documents, err)
			}
		}(t)
	}
}
