//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A claimed confirmation alone is never a person's request.
package sidecar

import (
	"errors"
	"testing"
)

// Before decoding any params the daemon requires a verified peer and
// the network selected for this session to still belong to the daemon.
func TestFileEditorRefusesUnverifiedControl(t *testing.T) {
	call := &DaemonCall{Sidecar: &Sidecar{}, Confirmed: true, NetworkId: NewId(), Hello: &DaemonHello{Mode: DaemonModeControl}, Params: []byte("invalid")}
	for _, method := range DaemonFileEditorMethods(func() []DaemonNetwork { return nil }) {
		for _, pid := range []int64{0, 1} {
			call.Hello.PeerPid = pid
			if _, err := method.Handler(t.Context(), call); !errors.Is(err, ErrSidecarActRefused) {
				t.Fatalf("%s reached editor with unverified peer %d: %v", method.Name, pid, err)
			}
		}
	}
}
