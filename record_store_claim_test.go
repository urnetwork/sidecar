//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"testing"
	"time"
)

// Only descriptors are needed. No files, keys or device are opened.
func testRecordClaimInstance(ctx context.Context) *SidecarInstance {
	return &SidecarInstance{
		ctx: ctx, backend: &osStoreBackend{}, state: NewMonitorValue(SidecarInstanceOpen),
	}
}

func testRecordClaimStore(t *testing.T, instance *SidecarInstance, id Id) *sealedStore {
	t.Helper()
	store, err := instance.Store(&id).Directory(recordComponentName, recordComponentName)
	if err != nil {
		t.Fatal(err)
	}
	return store.(*sealedStore)
}

func testRecordClaimReleased(t *testing.T, claim *recordStoreClaim) {
	t.Helper()
	select {
	case <-claim.release():
		testEvsReceiptDrained(t, claim.lifetime.done, true)
	case <-time.After(10 * time.Second):
		t.Fatal("store claim did not finish")
	}
}

func TestRecordStoreClaimScope(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	instance := testRecordClaimInstance(ctx)
	id := Id{1}
	client := &EvsClient{args: &EvsClientArgs{NetworkId: id}}
	store := testRecordClaimStore(t, instance, id)
	writer := make(chan struct{})
	other := testRecordClaimInstance(ctx)
	memory := testRecordClaimInstance(ctx)
	memory.backend = NewSidecarMemoryBackend()
	wrongClass, nested := *store, *store
	wrongClass.class = "other"
	nested.directory += "/other"
	for _, invalid := range []SidecarStore{
		nil, (*sealedStore)(nil), instance.Store(nil), scratchStoreOf(store), &wrongClass, &nested,
		testRecordClaimStore(t, instance, Id{2}), testRecordClaimStore(t, other, id), testRecordClaimStore(t, memory, id),
	} {
		if claim, err := instance.claimRecordStore(invalid, client, writer); err != errRecordPayloadMode || claim != nil {
			t.Fatalf("invalid store admitted, error %v", err)
		}
	}
	if claim, err := memory.claimRecordStore(testRecordClaimStore(t, memory, id), client, writer); err != errRecordPayloadMode || claim != nil {
		t.Fatalf("memory store admitted, error %v", err)
	}
	if claim, err := instance.claimRecordStore(store, client, nil); err != ErrEvsReceiptGate || claim != nil {
		t.Fatalf("missing writer join admitted, error %v", err)
	}
	instance.state.Set(SidecarInstanceLocked)
	if claim, err := instance.claimRecordStore(store, client, writer); err != ErrSidecarStoreLocked || claim != nil {
		t.Fatalf("locked instance admitted, error %v", err)
	}
	instance.state.Set(SidecarInstanceOpen)
	cancel()
	if claim, err := instance.claimRecordStore(store, client, writer); err != ErrSidecarClosed || claim != nil {
		t.Fatalf("closed instance admitted, error %v", err)
	}
	if instance.recordStoreClaims != nil || client.receiptOwner != nil || client.preDecryptHook != nil {
		t.Fatal("refusal changed instance or client ownership")
	}
}

func TestRecordStoreClaimPending(t *testing.T) {
	instance := testRecordClaimInstance(t.Context())
	id, other := Id{1}, Id{2}
	client := &EvsClient{args: &EvsClientArgs{NetworkId: id}}
	peer := &EvsClient{args: &EvsClientArgs{NetworkId: id}}
	neighbor := &EvsClient{args: &EvsClientArgs{NetworkId: other}}
	store, alias := testRecordClaimStore(t, instance, id), testRecordClaimStore(t, instance, id)
	writer, next := make(chan struct{}), make(chan struct{})
	claim, err := instance.claimRecordStore(store, client, writer)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := instance.claimRecordStore(alias, peer, next); err != errRecordStoreClaimed || got != nil {
		t.Fatalf("same prefix admitted before preparation, error %v", err)
	}
	distinct, err := instance.claimRecordStore(testRecordClaimStore(t, instance, other), neighbor, next)
	if err != nil {
		t.Fatal(err)
	}
	token, err := client.installReceiptDepositor(func(context.Context, Id, Id, [][]byte) error {
		t.Fatal("pending gate opened")
		return nil
	}, claim.lifetime)
	if err != nil {
		t.Fatal(err)
	}
	done := claim.release()
	testEvsReceiptDrained(t, token.done, true)
	testEvsReceiptDrained(t, done, false)
	if done != claim.release() || client.receiptOwner != nil || client.preDecryptHook != nil {
		t.Fatal("pending rollback did not restore the prior gate once")
	}
	if got, err := instance.claimRecordStore(alias, peer, next); err != errRecordStoreClaimed || got != nil {
		t.Fatalf("hook restoration released a busy writer, error %v", err)
	}
	close(writer)
	testRecordClaimReleased(t, claim)
	replacement, err := instance.claimRecordStore(alias, peer, next)
	if err != nil {
		t.Fatal(err)
	}
	if claim.release() != done || replacement.done == done || instance.recordStoreClaims[id] != replacement.done ||
		instance.recordStoreClaims[other] != distinct.done {
		t.Fatal("late release changed a different attempt")
	}
	close(next)
	testRecordClaimReleased(t, replacement)
	testRecordClaimReleased(t, distinct)
	if instance.recordStoreClaims != nil {
		t.Fatal("empty claim map retained")
	}
}

func TestRecordStoreClaimCallback(t *testing.T) {
	client, world := testEvsReceiptOwner(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	instance := testRecordClaimInstance(ctx)
	store := testRecordClaimStore(t, instance, client.NetworkId())
	writer := make(chan struct{})
	claim, err := instance.claimRecordStore(store, client, writer)
	if err != nil {
		t.Fatal(err)
	}
	released := make(chan (<-chan struct{}), 1)
	resume := make(chan struct{})
	token, err := client.installReceiptDepositor(func(ctx context.Context, _ Id, _ Id, _ [][]byte) error {
		released <- claim.release()
		select {
		case <-resume:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}, claim.lifetime)
	if err != nil || claim.lifetime.activate() != nil {
		t.Fatalf("receipt installation failed, error %v", err)
	}
	result := make(chan error, 1)
	go func() { result <- client.preDecrypt(ctx, world.VaultId, Id{}, nil) }()
	select {
	case done := <-released:
		if done != claim.release() {
			t.Fatal("release returned different completion channels")
		}
	case <-ctx.Done():
		t.Fatal("release waited for its own callback")
	}
	close(writer)
	testEvsReceiptDrained(t, token.done, false)
	testEvsReceiptDrained(t, claim.done, false)
	if got, err := instance.claimRecordStore(store, client, make(chan struct{})); err != errRecordStoreClaimed || got != nil {
		t.Fatalf("writer completion released an active callback, error %v", err)
	}
	close(resume)
	select {
	case err := <-result:
		if err != ErrEvsReceiptGate {
			t.Fatalf("retired receipt allowed the read, error %v", err)
		}
	case <-ctx.Done():
		t.Fatal("callback did not return")
	}
	testRecordClaimReleased(t, claim)
	if instance.recordStoreClaims != nil {
		t.Fatal("retired claim retained")
	}
}

func TestRecordStoreClaimContenders(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	instance := testRecordClaimInstance(ctx)
	id := Id{1}
	stores := []*sealedStore{testRecordClaimStore(t, instance, id), testRecordClaimStore(t, instance, id)}
	type result struct {
		claim *recordStoreClaim
		err   error
	}
	start := make(chan struct{})
	writer := make(chan struct{})
	results := make(chan result, len(stores))
	for _, store := range stores {
		go func() {
			client := &EvsClient{args: &EvsClientArgs{NetworkId: id}}
			<-start
			claim, err := instance.claimRecordStore(store, client, writer)
			results <- result{claim: claim, err: err}
		}()
	}
	close(start)
	var winner *recordStoreClaim
	for range stores {
		select {
		case got := <-results:
			switch {
			case winner == nil && got.claim != nil && got.err == nil:
				winner = got.claim
			case got.claim == nil && got.err == errRecordStoreClaimed:
			default:
				t.Fatalf("unexpected claim result, error %v", got.err)
			}
		case <-ctx.Done():
			t.Fatal("claim contenders did not finish")
		}
	}
	if winner == nil {
		t.Fatal("no store owner")
	}
	stopped := make(chan (<-chan struct{}), 2)
	for range 2 {
		go func() { stopped <- winner.release() }()
	}
	for range 2 {
		select {
		case done := <-stopped:
			if done != winner.done {
				t.Fatal("different release attempts")
			}
		case <-ctx.Done():
			t.Fatal("release waited for the writer")
		}
	}
	cancel()
	testEvsReceiptDrained(t, winner.done, false)
	if instance.recordStoreClaims[id] != winner.done {
		t.Fatal("instance cancellation discarded a live claim")
	}
	close(writer)
	testRecordClaimReleased(t, winner)
}
