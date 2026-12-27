//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"testing"
)

// A device hears of an erasure on another by the entries of the log, and
// looks at once at what its runs hold.
func TestHumanInputSavedUsesHearTheLog(t *testing.T) {
	_, _, _, device := newTestConnectionWorld(t)
	running := testComputeSidecar()
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	running.ctx = ended
	running.compute.Store(newSidecarComputeComponents(running, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(connectionComponentName, func(*Sidecar) (*ConnectionStore, error) { return device.store, nil }, nil),
	}))
	store, heard := &humanSecretStore{store: device.store}, 0
	stop := store.Watch(func() { heard += 1 })
	authority := newTestActAuthority()
	remove := running.InstallAuthority(authority)
	defer remove()
	if heard != 1 {
		t.Fatalf("a new state was heard %d times", heard)
	}
	entry := &SidecarAuthorityEntry{Pin: authority.Pin(), TimeMs: 1, Applied: true}
	running.notifySidecarEntryListeners(entry)
	if heard != 2 {
		t.Fatalf("a new state and an entry of the log were heard %d times", heard)
	}
	stop()
	running.notifySidecarEntryListeners(entry)
	if heard != 2 {
		t.Fatal("a holder that ended still hears")
	}
}
