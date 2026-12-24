// The daemon starts a network's mail of its own accord, once the keychain gives the Sidecar its identity.

package main

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A network's mail attaches as its enrollment lands, again at a restart, and at the unlock where the keychain is locked
// then, with nobody asking for mail in between. Before this it was tried once, which a locked keychain refuses.
func TestDaemonAttachesMailOnceTheKeychainOpens(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	attached := make(chan error, 4)
	instance, err := world.net.StartInstance("mail", &sidecartest.TestInstanceArgs{
		Start: func(running *sidecar.Sidecar) error {
			go func() { attached <- attachUrHostedMail(world.ctx, running) }()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	await := func(when string) {
		t.Helper()
		select {
		case err := <-attached:
			if err != nil {
				t.Fatalf("mail %s: %v", when, err)
			}
		case <-world.ctx.Done():
			t.Fatalf("mail never started %s", when)
		}
	}
	networkId := world.networks[0].NetworkId()
	if _, err := instance.AddSidecarIn(networkId, nil); err != nil {
		t.Fatal(err)
	}
	await("as the enrollment landed")
	if err := instance.Restart(); err != nil {
		t.Fatal(err)
	}
	await("at a restart")

	locked, err := world.net.StartInstance("locked mail", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(locked.Close)
	running, err := locked.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	// one that had its identity keeps it under the lock, so the network is hosted again under it, as a daemon's start does
	if err := running.CloseAndWait(world.ctx); err != nil {
		t.Fatal(err)
	}
	locked.Instance().Lock()
	if running, err = locked.HostAgain(networkId); err != nil {
		t.Fatal(err)
	}
	if err := sidecartest.AwaitSidecarState(world.ctx, running, sidecar.SidecarStateLocked); err != nil {
		t.Fatal(err)
	}
	if _, err := running.StartMail(); err == nil {
		t.Fatal("mail started under a locked keychain")
	}
	ended, end := context.WithCancel(world.ctx)
	end()
	if err := attachUrHostedMail(ended, running); !errors.Is(err, context.Canceled) {
		t.Fatalf("a daemon that ends while it waits for the unlock: %v", err)
	}
	go func() { attached <- attachUrHostedMail(world.ctx, running) }()
	if err := locked.Instance().Unlock(nil); err != nil {
		t.Fatal(err)
	}
	await("at the unlock")
}
