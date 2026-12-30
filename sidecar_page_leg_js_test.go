//go:build js && wasm && sidecar_page && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

// What a page can't do is left out of its program, and says so where it is asked for. The move of the network's storage is
// offered all the same: another device makes it, and the page goes on without that one (storageMoveWithout).
func TestPageLeavesOutWhatItCantDo(t *testing.T) {
	if newStorageTeamMover != nil {
		t.Error("a page has the mover, and with it the storage service")
	}
	state := &SidecarStorageState{}
	hosted := false
	state.readHosted(&QuotaLimits{Tier: storageTierPro, StorageHosted: &hosted, StorageMoveOpen: true}, true)
	if !state.CanMoveToHosted {
		t.Error("the move isn't offered")
	}
	page := &Sidecar{}
	if _, _, err := page.PublishTlsListen(t.Context(), &TlsPublishSettings{}, nil); !errors.Is(err, ErrTlsComponentAbsent) {
		t.Errorf("a published name: %v", err)
	}
	if _, err := NewConnectLoopback("notes", nil); err == nil {
		t.Error("a sign-in waits for a redirect that can't reach a page")
	}
}
