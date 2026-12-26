//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

package fault

// FS-148's send case on T2 (fs148_send.go); server's sidecart3 runs both on T3 as TestFs148SendOnT3.

import (
	"testing"
)

func TestFs148SendDesktopReceiverQueuesTheSend(t *testing.T) {
	Fs148SendDesktopReceiverQueuesTheSend(t, nil)
}

func TestFs148SendPhoneReceiverHasTheDesktopProve(t *testing.T) {
	Fs148SendPhoneReceiverHasTheDesktopProve(t, nil)
}
