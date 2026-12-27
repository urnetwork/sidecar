//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import "testing"

// A person at this computer answers for what a cloud's delete signs with the key that its own authenticator holds. A
// daemon without one asks nobody, and the log then refuses what it covers.
func TestDaemonCloudDeleteCarriesThePersonsKey(t *testing.T) {
	bare := &DaemonCall{daemon: &Daemon{}, Sidecar: &Sidecar{}}
	if ctx := daemonCloudPresence(t.Context(), bare); ctx.Value(enclavePresenceKey{}) != nil {
		t.Fatal("a key from nowhere")
	}
	if ctx := daemonCloudPresence(t.Context(), &DaemonCall{Sidecar: &Sidecar{}}); ctx.Value(enclavePresenceKey{}) != nil {
		t.Fatal("a key without a daemon")
	}
	held := &DaemonCall{daemon: &Daemon{}, Sidecar: &Sidecar{}}
	held.daemon.SetPresenceProvider(testCloudPresenceProvider{})
	check, _ := daemonCloudPresence(t.Context(), held).Value(enclavePresenceKey{}).(SidecarPresenceCheck)
	if check == nil {
		t.Fatal("the authenticator's key doesn't reach the delete")
	}
}

type testCloudPresenceProvider struct{ PresenceProvider }
