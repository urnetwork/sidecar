//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FS-144 on T2 (fs144.go): TestFs144 is the convention's test, the case under every rule §22.8 gives it; the other runs
// the fixed schedule once, on a fresh Net.

package fault

import (
	"testing"
)

// The kept credential's grant, the cloud's refusals outside it, no sharing, the console's removal and a sign-in again,
// and the credential in the keychain alone, under FI-35.
func TestFs144(t *testing.T) {
	RunRow(t, "FS-144", "", nil)
}

func TestFs144KeptCredentialInsideItsGrantAlone(t *testing.T) {
	fsCloudRun(t, "FS-144", Fs144KeptCredential)
}
