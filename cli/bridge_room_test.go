// The sink adapter over a posture store that has no room: what was not kept is named as that, so the root hands it
// again (sidecar.ErrBridgeStateNotKept), and what the posture refuses is not.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A posture store that takes no record while it is full.
type testUrFullPostureStore struct {
	device.PostureStore
	full bool
}

func (self *testUrFullPostureStore) Write(name string, write func(writer io.Writer) error) error {
	if self.full {
		return fmt.Errorf("%w: no space left on device", device.ErrPostureStoreFailed)
	}
	return self.PostureStore.Write(name, write)
}

func TestBridgeSinkNamesWhatItsStoreDidNotKeep(t *testing.T) {
	files, err := device.NewFilePostureStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := &testUrFullPostureStore{PostureStore: files, full: true}
	deviceBridge, err := device.NewBridge(t.Context(), store, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer deviceBridge.Close()
	sink := &urBridgeSink{bridge: deviceBridge}
	networkId := sidecar.NewId()
	pending := &bridge.Pending{NetworkId: networkId[:], GenesisSha256: bytes.Repeat([]byte{7}, 32)}
	if err := sink.SetPending(pending); !errors.Is(err, sidecar.ErrBridgeStateNotKept) || sink.Decision().State != sidecar.BridgeSinkLegacy {
		t.Fatalf("an anchor on a full disk: %v, the role %v", err, sink.Decision().State)
	}
	// a role with no anchor refuses a state, whatever its disk has
	if err := sink.SetState(&bridge.BridgeState{}, &sidecar.BridgeStateLog{}); err == nil || errors.Is(err, sidecar.ErrBridgeStateNotKept) {
		t.Fatalf("a state before any anchor: %v", err)
	}
	store.full = false
	if err := sink.SetPending(pending); err != nil || sink.Decision().State != sidecar.BridgeSinkPending {
		t.Fatalf("the anchor with room: %v, the role %v", err, sink.Decision().State)
	}
}
