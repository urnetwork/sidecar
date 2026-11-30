//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

package sidecartest_test

import (
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/mailworld"
)

// This ordinary-quota mailbox exercise is additional to FS-78's curated case: the arm with a hold on the mailbox.
func TestFs78MailboxHeldCiphertextExpires(t *testing.T) {
	testFs78MailboxHoldExpiry(t, true)
}

// The same exercise's arm with no hold on the mailbox.
func TestFs78MailboxHeldCiphertextExpiresWithoutHold(t *testing.T) {
	testFs78MailboxHoldExpiry(t, false)
}

// One arm of the exercise, on a net and world of its own that the test's cleanup closes.
func testFs78MailboxHoldExpiry(t *testing.T, held bool) {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	world := mailworld.NewM10World(t, net, &mailworld.M10WorldSettings{Purge: "on"})
	mailworld.RunM10Fs78MailboxHoldExpiry(t, world, held)
}
