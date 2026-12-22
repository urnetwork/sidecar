//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

package fault

// FS-148's send case on T2 (fs148_send.go), each run on a Net of its own.

import (
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

// The desktop receiver queues a paired device's internet send in its own outbox.
func TestFs148SendDesktopReceiverQueuesTheSend(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	Fs148SendDesktopReceiverQueuesTheSend(t, net)
}

// A phone receiver has the paired desktop prove its own send.
func TestFs148SendPhoneReceiverHasTheDesktopProve(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	Fs148SendPhoneReceiverHasTheDesktopProve(t, net)
}
