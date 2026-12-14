//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func testReceiptLifetime(t *testing.T, client *EvsClient) (*evsReceiptLifetime, func()) {
	t.Helper()
	writer := make(chan struct{})
	drained := sync.OnceFunc(func() { close(writer) })
	lifetime, err := newEvsReceiptLifetime(client, writer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		lifetime.stop()
		drained()
	})
	return lifetime, drained
}

func testReceiptRetired(t *testing.T, lifetime *evsReceiptLifetime, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("retirement did not finish")
	}
	if lifetime.stop() != done || lifetime.preflight() != nil {
		t.Fatal("retirement did not keep its original completion")
	}
}

func TestEvsReceiptLifetimeInstall(t *testing.T) {
	client, world := testEvsReceiptOwner(t)
	prior := errors.New("ordinary predecessor")
	client.SetPreDecrypt(func(context.Context, Id, Id, [][]byte) error { return prior })
	read := func() error { return client.preDecrypt(t.Context(), world.VaultId, Id{}, nil) }
	if _, err := newEvsReceiptLifetime(client, nil); err != ErrEvsReceiptGate {
		t.Fatal("missing writer completion accepted")
	}
	lifetime, drained := testReceiptLifetime(t, client)
	receipts := newRecordReceipts(newRecordWriter(&SidecarRecordArgs{
		SidecarId: world.ReadOnly, Store: newTestConfigClientStore(), Settings: defaultSidecarRecordSettings(),
	}))
	if lifetime.prepare(nil) != ErrEvsReceiptGate || lifetime.activate() != ErrEvsReceiptGate || read() != prior {
		t.Fatal("invalid preparation changed the live gate")
	}
	if err := lifetime.prepare(receipts); err != nil {
		t.Fatal(err)
	}
	pending := client.preDecryptHook
	if read() != ErrEvsReceiptGate || lifetime.prepare(receipts) != ErrEvsReceiptGate {
		t.Fatal("unacknowledged or duplicate installer admitted")
	}
	if err := lifetime.activate(); err != nil || lifetime.activate() != ErrEvsReceiptGate {
		t.Fatalf("activation: %v", err)
	}
	active := client.preDecryptHook
	if err := read(); err != nil || pending(t.Context(), world.VaultId, Id{}, nil) != ErrEvsReceiptGate {
		t.Fatalf("pending snapshot followed activation: %v", err)
	}
	done := lifetime.stop()
	if read() != prior || active(t.Context(), world.VaultId, Id{}, nil) != ErrEvsReceiptGate {
		t.Fatal("predecessor or active snapshot changed incorrectly")
	}
	testEvsReceiptDrained(t, lifetime.token.done, true)
	testEvsReceiptDrained(t, done, false)
	if lifetime.preflight() != errEvsReceiptBusy {
		t.Fatal("ordinary writer still running")
	}
	drained()
	testReceiptRetired(t, lifetime, done)
	if lifetime.prepare(receipts) != ErrEvsReceiptGate || lifetime.activate() != ErrEvsReceiptGate || read() != prior {
		t.Fatal("retired attempt was reused")
	}
}

func TestEvsReceiptLifetimeRollback(t *testing.T) {
	client, world := testEvsReceiptOwner(t)
	install := func(lifetime *evsReceiptLifetime) error {
		_, err := client.installReceiptDepositor(func(context.Context, Id, Id, [][]byte) error {
			t.Fatal("pending installer called its writer")
			return nil
		}, lifetime)
		return err
	}
	canceled, idle := testReceiptLifetime(t, client)
	done := canceled.stop()
	if install(canceled) != ErrEvsReceiptGate || client.receiptOwner != nil || client.preDecryptHook != nil {
		t.Fatal("late install after stop")
	}
	idle()
	testReceiptRetired(t, canceled, done)

	first, finish := testReceiptLifetime(t, client)
	if err := install(first); err != nil {
		t.Fatal(err)
	}
	other, release := testReceiptLifetime(t, client)
	if install(other) != ErrEvsReceiptGate || other.token != nil {
		t.Fatal("second installer displaced an owner")
	}
	otherDone := other.stop()
	release()
	testReceiptRetired(t, other, otherDone)
	if client.receiptOwner != first.token || !first.token.current() {
		t.Fatal("uninstalled attempt retired another owner")
	}
	replacement := errors.New("new ordinary hook")
	client.SetPreDecrypt(func(context.Context, Id, Id, [][]byte) error { return replacement })
	if first.activate() != ErrEvsReceiptGate {
		t.Fatal("stale activation")
	}
	done = first.stop()
	finish()
	testReceiptRetired(t, first, done)
	if err := client.preDecrypt(t.Context(), world.VaultId, Id{}, nil); err != replacement {
		t.Fatalf("rollback displaced replacement: %v", err)
	}
}

func TestEvsReceiptLifetimeDrain(t *testing.T) {
	client, world := testEvsReceiptOwner(t)
	lifetime, drained := testReceiptLifetime(t, client)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	first, second := Id{1}, Id{2}
	entered := make(chan struct{}, 2)
	startStop := make(chan struct{})
	resume := make(chan struct{})
	stopping := make(chan (<-chan struct{}), 1)
	results := make(chan error, 2)
	fault := errors.New("admitted writer failure")
	token, err := client.installReceiptDepositor(func(ctx context.Context, _, ref Id, _ [][]byte) error {
		entered <- struct{}{}
		if ref == first {
			select {
			case <-startStop:
			case <-ctx.Done():
				return ctx.Err()
			}
			if lifetime.preflight() != errEvsReceiptBusy {
				return errors.New("preflight accepted its own callback")
			}
			stopping <- lifetime.stop()
			return nil
		}
		select {
		case <-resume:
			return fault
		case <-ctx.Done():
			return ctx.Err()
		}
	}, lifetime)
	if err != nil || lifetime.activate() != nil {
		t.Fatalf("install: %v", err)
	}
	for _, ref := range []Id{first, second} {
		go func() { results <- client.preDecrypt(ctx, world.VaultId, ref, nil) }()
	}
	for range 2 {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("concurrent calls did not enter")
		}
	}
	close(startStop)
	var done <-chan struct{}
	select {
	case done = <-stopping:
	case <-ctx.Done():
		t.Fatal("stop waited for its callback")
	}
	select {
	case err := <-results:
		if err != ErrEvsReceiptGate {
			t.Fatalf("withdrawn success granted a read: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("first callback did not leave")
	}
	drained()
	if done != lifetime.stop() || lifetime.preflight() != errEvsReceiptBusy ||
		client.preDecrypt(ctx, world.VaultId, first, nil) != ErrEvsReceiptGate {
		t.Fatal("admission reopened during retirement")
	}
	wait, abandon := context.WithCancel(ctx)
	abandon()
	select {
	case <-wait.Done():
	case <-done:
		t.Fatal("a canceled observer ended retirement")
	}
	testEvsReceiptDrained(t, token.done, false)
	testEvsReceiptDrained(t, done, false)
	newer := errors.New("ordinary replacement")
	client.SetPreDecrypt(func(context.Context, Id, Id, [][]byte) error { return newer })
	close(resume)
	select {
	case err := <-results:
		if !errors.Is(err, fault) || !errors.Is(err, ErrEvsReceiptGate) {
			t.Fatalf("lost writer failure: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("last callback did not leave")
	}
	testReceiptRetired(t, lifetime, done)
	if err := client.preDecrypt(ctx, world.VaultId, first, nil); err != newer {
		t.Fatalf("late stop changed the replacement: %v", err)
	}
}

func TestEvsReceiptLifetimePendingStop(t *testing.T) {
	client, world := testEvsReceiptOwner(t)
	idle := make(chan struct{})
	close(idle)
	if _, err := newEvsReceiptLifetime(client, idle); err != ErrEvsReceiptGate {
		t.Fatal("prepared a writer already gone")
	}
	noCall := func(context.Context, Id, Id, [][]byte) error {
		t.Fatal("retired gate called a writer")
		return nil
	}
	early, writerGone := testReceiptLifetime(t, client)
	writerGone()
	if _, err := client.installReceiptDepositor(noCall, early); err != ErrEvsReceiptGate || client.receiptOwner != nil {
		t.Fatal("installed after writer shutdown")
	}
	testReceiptRetired(t, early, early.stop())
	late, lost := testReceiptLifetime(t, client)
	if _, err := client.installReceiptDepositor(noCall, late); err != nil {
		t.Fatal(err)
	}
	lost()
	if late.activate() != ErrEvsReceiptGate || client.preDecrypt(t.Context(), world.VaultId, Id{}, nil) != ErrEvsReceiptGate {
		t.Fatal("activated after writer shutdown")
	}
	testReceiptRetired(t, late, late.stop())

	lifetime, drained := testReceiptLifetime(t, client)
	if _, err := client.installReceiptDepositor(noCall, lifetime); err != nil {
		t.Fatal(err)
	}
	old := client.preDecryptHook
	start := make(chan struct{})
	signals := make(chan (<-chan struct{}), 2)
	for range 2 {
		go func() {
			<-start
			signals <- lifetime.stop()
		}()
	}
	close(start)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var done <-chan struct{}
	for range 2 {
		select {
		case signal := <-signals:
			if done != nil && done != signal {
				t.Fatal("concurrent stops did not share completion")
			}
			done = signal
		case <-ctx.Done():
			t.Fatal("pending stop waited for writer shutdown")
		}
	}
	if lifetime.activate() != ErrEvsReceiptGate || client.receiptOwner != nil || client.preDecryptHook != nil {
		t.Fatal("pending gate survived stop")
	}
	testEvsReceiptDrained(t, done, false)
	drained()
	testReceiptRetired(t, lifetime, done)
	next, err := client.ownReceiptDepositor(noCall)
	if err != nil {
		t.Fatal(err)
	}
	defer next.release()
	if lifetime.preflight() != nil || !next.current() || old(ctx, world.VaultId, Id{}, nil) != ErrEvsReceiptGate {
		t.Fatal("stale lifetime affected a replacement token")
	}
}
