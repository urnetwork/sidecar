//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

package sidecartest_test

import (
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/mailworld"
)

// This ordinary-quota mailbox exercise is additional to FS-78's curated case.
func TestFs78MailboxHeldCiphertextExpires(t *testing.T) {
	for _, arm := range []struct {
		name string
		held bool
	}{{"held", true}, {"no_hold", false}} {
		t.Run(arm.name, func(t *testing.T) {
			net := sidecartest.NewNet(t.Context(), nil)
			t.Cleanup(net.Close)
			world := mailworld.NewM10World(t, net, &mailworld.M10WorldSettings{Purge: "on"})
			mailworld.RunM10Fs78MailboxHoldExpiry(t, world, arm.held)
		})
	}
}
