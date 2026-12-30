//go:build !js

package storageengines

import (
	"bytes"
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The code of a network's first device counts on it once it is bound, though nobody sends it a team hint: the page with its
// words says "on" only then, and the next read of the log without a hint is an hour away.
func TestTheFirstDevicesCodeCountsWithoutAHint(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.NewId()
	api.SetPersonalOwner(networkId, sidecar.NewId())
	stopTime := passTestTimeAt(ctx, net, restoreTestSecond)
	first := newTestIsland(t, ctx, net, networkId, "first")
	first.startNetwork()
	// from here on the network's time stands, so no hourly read comes to help
	stopTime()
	code, err := sidecar.NewRecoveryCode(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// a code gives its keys once, so the hash comes from the same words typed again
	words, err := code.Words()
	if err != nil {
		t.Fatal(err)
	}
	typed, err := sidecar.ParseRecoveryCode(strings.Join(words, " "))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := typed.Keys()
	if err != nil {
		t.Fatal(err)
	}
	want := keys.KeySha256()
	keys.Erase()
	if current, known := first.running.CurrentRecoveryKey(); !known || current != nil {
		t.Fatalf("before the code %x counts, known %t", current, known)
	}
	rotation, err := first.running.BindRecoveryCode(ctx, code, false, sidecar.SidecarActConfirmed, nil)
	if err != nil || rotation.Entry == nil {
		t.Fatalf("the code's binding: %+v, %v", rotation, err)
	}
	// it reads its own statement in the log now, as fast as this machine lets it, and not when the network's time goes on
	for wait, stop := context.WithTimeout(ctx, 20*time.Second); ; {
		current, known := first.running.CurrentRecoveryKey()
		if known && bytes.Equal(current, want) {
			stop()
			return
		}
		select {
		case <-wait.Done():
			t.Fatalf("20 s after the code was bound %x counts and not %x, known %t", current, want, known)
		case <-time.After(20 * time.Millisecond):
		}
	}
}
