//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The real receipt decision for a read-only device on a synthetic vault.
// These clients have no HTTP transport.
func testEvsReceiptOwner(t *testing.T) (*EvsClient, *DirectoryAuthTestNetwork) {
	t.Helper()
	world := NewDirectoryAuthTestNetwork(t)
	state := world.net.log.State()
	client := &EvsClient{args: &EvsClientArgs{
		NetworkId: state.NetworkId(),
		Config:    func() GkmAuthView { return state },
		Identity:  func() *SidecarIdentity { return &SidecarIdentity{SidecarId: world.ReadOnly} },
	}}
	client.verifier = newEvsVerifier(client)
	if err := client.preDecrypt(t.Context(), world.VaultId, Id{}, nil); err != ErrEvsReceiptGate {
		t.Fatalf("expected the default receipt refusal, got %v", err)
	}
	return client, world
}

func testEvsReceiptDrained(t *testing.T, done <-chan struct{}, want bool) {
	t.Helper()
	select {
	case <-done:
		if !want {
			t.Fatal("the receipt owner signaled during an admitted call")
		}
	default:
		if want {
			t.Fatal("the receipt owner did not signal after the final call")
		}
	}
}

func TestEvsReceiptOwnerRecord(t *testing.T) {
	client, world := testEvsReceiptOwner(t)
	if owner, err := client.ownRecordReceipts(nil); owner != nil || err != ErrEvsReceiptGate || client.preDecryptHook != nil {
		t.Fatalf("accepted missing receipts, error %v", err)
	}
	receipts := newRecordReceipts(newRecordWriter(&SidecarRecordArgs{
		SidecarId: world.ReadOnly, Store: newTestConfigClientStore(), Settings: defaultSidecarRecordSettings(),
	}))
	owner, err := client.ownRecordReceipts(receipts)
	if err != nil {
		t.Fatal(err)
	}
	stale := client.preDecryptHook
	if err := client.preDecrypt(t.Context(), world.VaultId, Id{}, nil); err != nil {
		t.Fatalf("an empty read failed, error %v", err)
	}
	// The real depositor validates objects before any chain or store I/O.
	err = client.preDecrypt(t.Context(), world.VaultId, Id{}, [][]byte{{1}})
	if !errors.Is(err, ErrRecordReceiptInvalid) || !errors.Is(err, ErrEvsReceiptGate) {
		t.Fatalf("lost the receipt validation error %v", err)
	}
	testEvsReceiptDrained(t, owner.release(), true)
	if client.preDecryptHook != nil || client.receiptOwner != nil ||
		client.preDecrypt(t.Context(), world.VaultId, Id{}, nil) != ErrEvsReceiptGate ||
		stale(t.Context(), world.VaultId, Id{}, nil) != ErrEvsReceiptGate {
		t.Fatal("release did not restore the closed default and invalidate the old snapshot")
	}
}

func TestEvsReceiptOwnerRestore(t *testing.T) {
	client, world := testEvsReceiptOwner(t)
	prior := errors.New("prior depositor")
	client.SetReceiptDepositor(func(context.Context, Id, Id, [][]byte) error { return prior })
	read := func() error { return client.preDecrypt(t.Context(), world.VaultId, Id{2}, nil) }
	if !errors.Is(read(), prior) {
		t.Fatal("missing ordinary predecessor")
	}
	calls := 0
	deposit := func(context.Context, Id, Id, [][]byte) error {
		calls++
		return nil
	}
	first, err := client.ownReceiptDepositor(deposit)
	if err != nil {
		t.Fatal(err)
	}
	if next, err := client.ownReceiptDepositor(deposit); next != nil || err != ErrEvsReceiptGate {
		t.Fatalf("stacked private owners, error %v", err)
	}
	if err := read(); err != nil || calls != 1 {
		t.Fatalf("owner deposit returned %v after %d calls", err, calls)
	}
	done := first.release()
	if first.release() != done || !errors.Is(read(), prior) {
		t.Fatal("double release changed the predecessor")
	}
	second, err := client.ownReceiptDepositor(deposit)
	if err != nil {
		t.Fatal(err)
	}
	first.release()
	if err := read(); err != nil || calls != 2 {
		t.Fatalf("old owner retired the new binding, error %v", err)
	}
	// Setting nil explicitly supersedes both private and previous gates.
	client.SetPreDecrypt(nil)
	testEvsReceiptDrained(t, second.release(), true)
	if client.preDecryptHook != nil || read() != ErrEvsReceiptGate {
		t.Fatal("release resurrected the previous gate")
	}
}

func TestEvsReceiptOwnerWithdrawal(t *testing.T) {
	client, world := testEvsReceiptOwner(t)
	prior := errors.New("ordinary gate")
	client.SetPreDecrypt(func(context.Context, Id, Id, [][]byte) error { return prior })
	read := func() error { return client.preDecrypt(t.Context(), world.VaultId, Id{}, nil) }
	// Watch for self-wait while changing the owner inside an admitted read.
	guarded := func() error {
		t.Helper()
		result := make(chan error, 1)
		go func() { result <- read() }()
		select {
		case err := <-result:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("receipt withdrawal blocked its own callback")
			return nil
		}
	}
	var owner *evsReceiptOwner
	calls := 0
	deposit := func(context.Context, Id, Id, [][]byte) error {
		calls++
		if calls > 1 {
			return errors.New("unexpected second deposit")
		}
		// The callback requests withdrawal itself. Do not block it or
		// restore another writer before this callback returns.
		select {
		case <-owner.release():
			return errors.New("drained inside active callback")
		default:
		}
		if err := read(); err != ErrEvsReceiptGate {
			return errors.New("nested read during withdrawal")
		}
		return nil
	}
	var err error
	owner, err = client.ownReceiptDepositor(deposit)
	if err != nil {
		t.Fatal(err)
	}
	if err := guarded(); err != ErrEvsReceiptGate || calls != 1 || read() != prior {
		t.Fatalf("withdrawal during deposit returned %v after %d deposits", err, calls)
	}
	testEvsReceiptDrained(t, owner.release(), true)

	owner, err = client.ownReceiptDepositor(deposit)
	if err != nil {
		t.Fatal(err)
	}
	identity := client.args.Identity
	client.args.Identity = func() *SidecarIdentity {
		owner.release()
		return identity()
	}
	if err := guarded(); !errors.Is(err, ErrEvsReceiptGate) || calls != 1 || read() != prior {
		t.Fatalf("a deposit followed withdrawal at identity lookup, error %v", err)
	}
	testEvsReceiptDrained(t, owner.release(), true)

	client.args.Identity = identity
	replacement := errors.New("new gate during deposit")
	owner, err = client.ownReceiptDepositor(func(context.Context, Id, Id, [][]byte) error {
		client.SetPreDecrypt(func(context.Context, Id, Id, [][]byte) error { return replacement })
		select {
		case <-owner.done:
			return errors.New("signaled before the replaced callback returned")
		default:
			return nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := guarded(); err != ErrEvsReceiptGate {
		t.Fatalf("ordinary replacement during deposit still granted access, error %v", err)
	}
	testEvsReceiptDrained(t, owner.release(), true)
	if read() != replacement {
		t.Fatal("release restored a displaced ordinary gate")
	}

	owner, err = client.ownReceiptDepositor(func(context.Context, Id, Id, [][]byte) error {
		owner.release()
		panic("deposit stopped")
	})
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if recover() != "deposit stopped" {
				t.Fatal("callback panic did not propagate")
			}
		}()
		read()
	}()
	testEvsReceiptDrained(t, owner.release(), true)
	if read() != replacement {
		t.Fatal("panic lost the latest ordinary predecessor")
	}
}

func TestEvsReceiptOwnerDrain(t *testing.T) {
	client, world := testEvsReceiptOwner(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	entered := make(chan struct{}, 2)
	resume := make(chan struct{})
	results := make(chan error, 2)
	deposit := func(ctx context.Context, repoId Id, refId Id, objectIds [][]byte) error {
		entered <- struct{}{}
		select {
		case <-resume:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	owner, err := client.ownReceiptDepositor(deposit)
	if err != nil {
		t.Fatal(err)
	}
	stale := client.preDecryptHook
	for range 2 {
		go func() { results <- client.preDecrypt(ctx, world.VaultId, Id{}, nil) }()
	}
	for range 2 {
		select {
		case <-entered:
		case err := <-results:
			t.Fatalf("receipt returned before deposit, error %v", err)
		case <-ctx.Done():
			t.Fatal("concurrent deposits could not enter")
		}
	}
	done := owner.release()
	testEvsReceiptDrained(t, done, false)
	replacement := errors.New("new ordinary hook")
	client.SetPreDecrypt(func(context.Context, Id, Id, [][]byte) error { return replacement })
	if err := client.preDecrypt(ctx, world.VaultId, Id{}, nil); err != replacement {
		t.Fatalf("ordinary setter did not take effect immediately, error %v", err)
	}
	if next, err := client.ownReceiptDepositor(deposit); next != nil || err != ErrEvsReceiptGate {
		t.Fatalf("reused a private slot before drain, error %v", err)
	}
	for i := range 2 {
		select {
		case resume <- struct{}{}:
		case <-ctx.Done():
			t.Fatal("deposit callback could not resume")
		}
		select {
		case err := <-results:
			if err != ErrEvsReceiptGate {
				t.Fatalf("call %d from the withdrawn owner returned %v", i, err)
			}
		case <-ctx.Done():
			t.Fatal("deposit callback could not release")
		}
		testEvsReceiptDrained(t, done, i == 1)
	}
	close(resume)
	next, err := client.ownReceiptDepositor(func(context.Context, Id, Id, [][]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	owner.release()
	if err := stale(ctx, world.VaultId, Id{}, nil); err != ErrEvsReceiptGate || !next.current() {
		t.Fatalf("old callback or repeated release disturbed the new owner, error %v", err)
	}
	testEvsReceiptDrained(t, next.release(), true)
	if err := client.preDecrypt(ctx, world.VaultId, Id{}, nil); err != replacement {
		t.Fatalf("failed to retain the most recent ordinary setter, error %v", err)
	}
}
