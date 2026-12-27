//go:build !ios_extension && !js

package sidecar

// A person's call while the store's clients are made.

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A person's call made while this device goes over to another store waits for that store's clients and then goes on; past
// the setting's bound it is refused in words, and at any other time it does not wait at all.
func TestAPersonsCallWaitsForTheClientsOfTheStoreGoneOverTo(t *testing.T) {
	clock, settings := newTestConfigClock(), validSidecarSettings()
	bound := settings.Storage.Device.StoreClientsTimeout
	if bound != 20*time.Second {
		t.Fatalf("the bound is %s", bound)
	}
	sidecar := &Sidecar{ctx: t.Context(), clock: clock, settings: settings}
	if err := sidecar.AwaitStoreClients(t.Context()); err != nil {
		t.Fatalf("a call at a quiet time is refused: %v", err)
	}
	call := func(ctx context.Context) <-chan error {
		t.Helper()
		answered := make(chan error, 1)
		go func() { answered <- sidecar.AwaitStoreClients(ctx) }()
		if armed := <-clock.armed; armed != bound {
			t.Fatalf("the call waits %s", armed)
		}
		return answered
	}

	sidecar.storageJoin().rebinding.Store(true)
	first, second := call(t.Context()), call(t.Context())
	// a change of the clients on the way is not the end of it
	sidecar.memberReplicaChanged()
	select {
	case err := <-first:
		t.Fatalf("the call went on before the clients stood: %v", err)
	default:
	}
	sidecar.storageJoin().rebinding.Store(false)
	sidecar.memberReplicaChanged()
	for _, answered := range []<-chan error{first, second} {
		if err := <-answered; err != nil {
			t.Fatalf("a call is refused once the clients stand: %v", err)
		}
	}

	sidecar.storageJoin().rebinding.Store(true)
	late := call(t.Context())
	clock.Advance(bound)
	if err := <-late; !errors.Is(err, ErrStorageStoreUnreachable) || err.Error() != "this device is still changing over to the storage it uses now, try again in a moment" {
		t.Fatalf("a call past the bound is answered %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	given := call(ctx)
	cancel()
	if err := <-given; !errors.Is(err, context.Canceled) {
		t.Fatalf("a call given up is answered %v", err)
	}
}
