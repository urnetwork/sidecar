//go:build sidecar_testhooks

package dnsservice_test

import (
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

// Changed's channel closes only once the key is published and the signer marked up, so a feed loop it
// wakes finds the signer usable. Held between publishing the key and marking the signer up, the channel
// taken before the key was set is still open; it used to close at the key's publication, which let a
// loop check in that gap, find the signer down, and wait out its whole backoff with nothing to wake it.
func TestDnsSignerClientWakesChangedOnlyOnceTheSignerIsUsable(t *testing.T) {
	driver := sidecartest.NewBarrierDriver(nil)
	remove, err := sidecartest.InstallTestHooks(nil, driver.Hit)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	socket := signerTestSocket(t)
	settings := signerTestSettings(t, socket)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	newSignerTestService(t, settings, clock, keys.zsk)
	before := "dnsservice.signer_client_key.before"
	after := "dnsservice.signer_client_key.after"
	if err := driver.Arm(before, "", 0); err != nil {
		t.Fatal(err)
	}
	client, _, _ := newSignerTestClient(t, settings, clock)
	// cleanups run last first: the driver lets a goroutine it holds go before the client's Close waits
	// for it, so a failure here fails rather than hangs
	t.Cleanup(driver.Close)
	if err := driver.AwaitHeld(t.Context(), before, ""); err != nil {
		t.Fatal(err)
	}
	changed := client.Changed()
	if err := driver.Arm(after, "", 0); err != nil {
		t.Fatal(err)
	}
	if err := driver.Release(before); err != nil {
		t.Fatal(err)
	}
	if err := driver.AwaitHeld(t.Context(), after, ""); err != nil {
		t.Fatal(err)
	}
	if !keys.zsk.PublicKey.Equal(client.Public()) {
		t.Fatal("the key is not published at the barrier after it")
	}
	select {
	case <-changed:
		t.Fatal("Changed closed with the key published and the signer not yet marked up")
	default:
	}
	if err := driver.Release(after); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	case <-t.Context().Done():
		t.Fatal("Changed never closed")
	}
	if up, _ := client.Up(); !up {
		t.Error("Changed woke a caller to a signer still down")
	}
	if violations := driver.Violations(); len(violations) != 0 {
		t.Errorf("violations %v", violations)
	}
}
