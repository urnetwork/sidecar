//go:build !ios_extension && !sidecar_http && !js

package sidecar

import "testing"

// The spend labeler must be able to ask the enrolled Sidecar for the verified
// cards its member can read. Exercise production registrations and defaults.
func TestComputeLabelSourcesInstallAgentCards(t *testing.T) {
	device := newSidecarBase(nil, cheapKeychainSettings())
	sources := newComputeLabelSources(device, computeLabelSourcesRegistrations)
	if sources.Agents == nil {
		t.Fatal("the device's spend view has no source of readable agent cards")
	}
}
