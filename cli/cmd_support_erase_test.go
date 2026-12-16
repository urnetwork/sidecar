package main

// cmd_support_erase.go's support.erase and support.erase_progress (QD-1761; AN-48) on an admitted device's daemon
// methods: support.erase a Network Confirm method, erase_progress a Network read; an unconfirmed call, a caller the
// daemon cannot name and a session other than control refused as the person's own; a confirmed call for an item not
// deleted refused by the core with nothing erased; once deleted, the call reaching the device's record, which this
// world gives no vault (no author), so it fails closed with no erasure journaled; and an id never begun or unreadable
// answering unknown. The erasure itself running to done is support_erase_test.go's, on sidecartest's streams.
// Synthetic values only.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestUrSupportEraseIsThePersonsConfirmedSecondAct(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	running, _ := newTestUrSupportReading(t, ctx)
	network := running.Identity().NetworkId
	methods := map[string]*sidecar.DaemonMethod{}
	for _, method := range urDaemonMethods("default", &testUrDaemonTarget{}, osKeyStoreKeyFile, nil) {
		methods[method.Name] = method
	}
	if erase := methods[urMethodSupportErase]; erase == nil || !erase.Network || !erase.Confirm {
		t.Fatalf("support.erase registration = %+v", erase)
	}
	if progress := methods[urMethodSupportEraseProgress]; progress == nil || !progress.Network || progress.Confirm {
		t.Fatalf("support.erase_progress registration = %+v", progress)
	}
	call := func(name string, params map[string]any, mode string, peerPid int64, confirmed bool) (any, error) {
		t.Helper()
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		return methods[name].Handler(ctx, &sidecar.DaemonCall{
			Hello:  &sidecar.DaemonHello{Mode: mode, PeerPid: peerPid},
			Params: encoded, NetworkId: network, Sidecar: running, Confirmed: confirmed,
		})
	}
	peerPid := int64(os.Getpid())
	erase := map[string]any{"network": network.String(), "entry": "100171"}
	for _, refused := range []struct {
		mode      string
		peerPid   int64
		confirmed bool
	}{
		{mode: sidecar.DaemonModeControl, peerPid: peerPid, confirmed: false},
		{mode: sidecar.DaemonModeControl, peerPid: 0, confirmed: true},
		{mode: sidecar.DaemonModeMcp, peerPid: peerPid, confirmed: true},
	} {
		if answer, err := call(urMethodSupportErase, erase, refused.mode, refused.peerPid, refused.confirmed); answer != nil || !errors.Is(err, errUrSupportPersonOnly) {
			t.Fatalf("support.erase as %+v = %+v, %v", refused, answer, err)
		}
	}
	if _, err := call(urMethodSupportErase, erase, sidecar.DaemonModeControl, peerPid, true); !errors.Is(err, sidecar.ErrSupportEraseNotDeleted) {
		t.Fatalf("support.erase of an item not deleted: %v", err)
	}

	// the item deleted, as the client's Delete notes it
	client, err := running.Support()
	if err != nil {
		t.Fatal(err)
	}
	eraser, err := client.RecordEraser(running.Record)
	if err != nil {
		t.Fatal(err)
	}
	if err := eraser.NoteDeleted("100171"); err != nil {
		t.Fatal(err)
	}
	// this world's device has no author, so no vault: the deleted item's erasure fails closed, nothing journaled
	answer, err := call(urMethodSupportErase, erase, sidecar.DaemonModeControl, peerPid, true)
	if answer != nil || err == nil || errors.Is(err, sidecar.ErrSupportEraseNotDeleted) {
		t.Fatalf("support.erase of a deleted item with no vault = %+v, %v", answer, err)
	}
	if _, err := call(urMethodSupportEraseProgress, map[string]any{"network": network.String(), "erasure_id": "not an id"},
		sidecar.DaemonModeControl, peerPid, false); !errors.Is(err, sidecar.ErrSupportEraseUnknown) {
		t.Fatalf("support.erase_progress of an unreadable id: %v", err)
	}
	if _, err := call(urMethodSupportEraseProgress, map[string]any{"network": network.String(), "erasure_id": sidecar.NewId().String()},
		sidecar.DaemonModeControl, peerPid, false); !errors.Is(err, sidecar.ErrSupportEraseUnknown) {
		t.Fatalf("support.erase_progress of an erasure never begun: %v", err)
	}
	if answer, err := call(urMethodSupportEraseProgress, map[string]any{"erasure_id": sidecar.NewId().String()},
		sidecar.DaemonModeControl, 0, false); answer != nil || !errors.Is(err, errUrSupportPersonOnly) {
		t.Fatalf("support.erase_progress from a caller the daemon cannot name = %+v, %v", answer, err)
	}
}
