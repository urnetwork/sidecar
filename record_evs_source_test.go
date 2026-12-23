//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A restarted device keeps the old attempt while a revocation is pending or a different store is selected.
func TestRecordEvsJournalHoldsSourceAndRevocationOrder(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: client, Store: client.args.Store})
	if err != nil {
		t.Fatal(err)
	}
	repoId := writer.world.repoId
	push := &RecordStreamPush{
		PushId:          NewEvsPushId(),
		WriterSidecarId: client.args.Identity().SidecarId,
		SlotId:          NewId(),
		SlotRows:        []*RecordSlotRow{{Row: make([]byte, RecordSlotRowByteCount)}},
		Entries:         []*RecordStreamEntry{{Path: "e/0/0/1", Entry: BlobOf([]byte("synthetic entry"))}},
		AuthPin:         client.args.Config().Pin(),
	}
	defer push.Entries[0].Entry.Close()
	digest, err := recordEvsPushDigest(repoId, push)
	if err != nil {
		t.Fatal(err)
	}
	source, err := client.queueSource(client.http.currentEndpoint())
	if err != nil {
		t.Fatal(err)
	}
	if err := streams.writeJournal(repoId, &recordEvsJournal{
		Kind: recordEvsJournalPush, PushId: push.PushId, Digest: digest, Source: &source,
	}); err != nil {
		t.Fatal(err)
	}
	writer.restart(t)
	client = writer.test.client
	streams, err = NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: client, Store: client.args.Store})
	if err != nil {
		t.Fatal(err)
	}

	// A refusal from the revocation path is not an EVS refusal of the saved record statement.
	refusal := &EvsError{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}
	client.args.QueueFirst = func(context.Context) error { return refusal }
	if _, err := streams.Append(t.Context(), repoId, push); !errors.Is(err, errEvsQueueFirst) {
		t.Fatalf("the pending revocation allowed the send: %v", err)
	} else if _, refused := RecordStreamRefusalCode(err); refused {
		t.Fatalf("the revocation spent the record push: %v", err)
	}
	client.args.QueueFirst = nil
	other := &evsQueueTestHolder{next: writer.holder.next, holderId: writer.holder.holderId, genesis: [32]byte{2}}
	if err := client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: other, PeerAuthenticated: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := streams.Append(t.Context(), repoId, push); !errors.Is(err, errEvsQueueStoreChanged) {
		t.Fatalf("another Genesis accepted the saved statement: %v", err)
	}
	if held, err := streams.readJournal(repoId, push.PushId); err != nil || held == nil || held.Source == nil || *held.Source != source {
		t.Fatalf("the original journal was lost: %+v %v", held, err)
	}
	if writer.holder.pushCount() != 0 || other.pushCount() != 0 {
		t.Fatal("the record reached a holder before its source and revocations were checked")
	}
}

// If the store changes during a read's receipt check, the read exposes no plaintext from the old store.
func TestRecordGatedEvsReadUsesOriginalEndpoint(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	const path = "receipt.txt"
	content := []byte("receipted contents")
	writer.commit(t, path, content)
	client := writer.test.client
	source := &evsQueueTestHolder{next: writer.holder.next, holderId: writer.holder.holderId, genesis: [32]byte{2}}
	seen := false
	client.SetPreDecrypt(func(_ context.Context, _, _ Id, _ [][]byte) error {
		seen = true
		return client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: source, PeerAuthenticated: true})
	})
	var out bytes.Buffer
	if _, err := writer.repo.ReadHead(t.Context(), &EvsReadArgs{Path: path}, &out); !errors.Is(err, errEvsQueueStoreChanged) || !seen || out.Len() != 0 {
		t.Fatalf("the cross-store read checked a receipt = %t, returned %d bytes and %v", seen, out.Len(), err)
	}
	client.SetPreDecrypt(nil)
	if _, err := writer.repo.ReadHead(t.Context(), &EvsReadArgs{Path: path}, &out); err != nil || !bytes.Equal(out.Bytes(), content) {
		t.Fatalf("a new read on the active endpoint returned %d bytes and %v", out.Len(), err)
	}
}

// A device signs out while a record is on its way to its stream: every write of the streams answers that the device has no
// identity, which is no refusal of the record, so its journal keeps it for the next start.
func TestRecordEvsWritesStopWithoutIdentity(t *testing.T) {
	client := newEvsQueueTestWriter(t).test.client
	streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: client, Store: client.args.Store})
	if err != nil {
		t.Fatal(err)
	}
	sidecarId, repoId, migrationId, pin := client.args.Identity().SidecarId, NewId(), NewId(), client.args.Config().Pin()
	client.args.Identity = func() *SidecarIdentity { return nil }
	entry := BlobOf([]byte("synthetic entry"))
	defer entry.Close()
	push := &RecordStreamPush{PushId: NewEvsPushId(), WriterSidecarId: sidecarId, Entries: []*RecordStreamEntry{{Path: "e/0/0/1", Entry: entry}}, AuthPin: pin}
	deposit := &RecordStreamDeposit{DepositId: NewId(), DepositorSidecarId: sidecarId, Batch: entry, AuthPin: pin}
	consume := &RecordStreamConsume{DepositorSidecarId: sidecarId, DepositIds: []Id{NewId()}}
	for what, write := range map[string]func() (*RecordStreamCommit, error){
		"a push":    func() (*RecordStreamCommit, error) { return streams.Append(t.Context(), repoId, push) },
		"a deposit": func() (*RecordStreamCommit, error) { return streams.Deposit(t.Context(), repoId, deposit) },
		"a merge deposit": func() (*RecordStreamCommit, error) {
			return streams.MergeDeposit(t.Context(), repoId, migrationId, deposit)
		},
		"a merged push": func() (*RecordStreamCommit, error) {
			return streams.AppendMerged(t.Context(), repoId, migrationId, push)
		},
		"a merge consume": func() (*RecordStreamCommit, error) {
			return streams.ConsumeMerge(t.Context(), repoId, migrationId, consume)
		},
	} {
		_, err := write()
		if _, refused := RecordStreamRefusalCode(err); refused || !errors.Is(err, ErrSidecarNoIdentity) {
			t.Errorf("%s of a device with no identity: %v", what, err)
		}
	}
}
