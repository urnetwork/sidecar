//go:build !sidecar_http && !ios_extension

// The external RECORD suite's sealed store on the keychain crash fixture.

package sidecar

import "testing"

// RecordCaptureStoreForTest supplies a real sealed store, a fault after the capture rename,
// and a power cut that loses directory changes still awaiting sync.
func RecordCaptureStoreForTest(t *testing.T) (SidecarStore, func(), func() SidecarStore) {
	t.Helper()
	world := enrolledCrashWorld(t)
	backend := &syncFaultBackend{SidecarStoreBackend: &crashBackend{world: world}}
	open := func() *SidecarInstance {
		instance := newInstanceOn(t, backend, world.keyStore())
		if err := instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		return instance
	}
	instance := open()
	failSync := func() {
		backend.failNextSync(networkFilePath(testNetworkId, "record/"+recordCaptureFile))
	}
	powerCut := func() SidecarStore {
		instance.Close()
		world.reboot(true)
		instance = open()
		return storeOf(t, instance, testNetworkId, "record")
	}
	return storeOf(t, instance, testNetworkId, "record"), failSync, powerCut
}
