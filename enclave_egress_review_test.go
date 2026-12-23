//go:build !ios_extension && !sidecar_http

// QD-1991 requires a fresh review when leaving none. A decision for an
// earlier policy cannot be reused after the applicable policy changes.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Without evidence of the running incarnation's inputs, leave none in force.
// Check the tag and the higher priority device-specific row independently.
func TestEnclaveEgressDirectNeedsCurrentInput(t *testing.T) {
	id, guest := NewEnclaveId(), NewId()
	key := sha256.Sum256([]byte("synthetic gate effect"))
	for _, subject := range []Id{EnclaveIdTagAtom(id), guest} {
		world := &testEnclaveEgressWorld{
			file:      &EnclaveSettingsFile{Version: 1, EnclaveId: id, Role: "agents", Egress: "none"},
			specs:     []*BridgeLedgerEgress{{Subject: subject, Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}},
			effectKey: key[:],
		}
		egress := newTestEnclaveEgress(t, world)
		err := egress.Direct(t.Context(), &EnclaveEgressDirectRequest{EnclaveId: id, IncarnationId: guest, Incarnation: 1})
		if !errors.Is(err, ErrEnclaveEgressRefused) || len(world.actions) != 0 || world.version != 0 || world.file.Egress != "none" {
			t.Error("unverified change from none", err, len(world.actions), world.version)
		}
	}
}

// A device policy can change while the approval is waiting. The old
// decision must leave the policy and sponsor's settings untouched.
func TestEnclaveEgressDirectChecksPolicyAtEffect(t *testing.T) {
	id, guest := NewEnclaveId(), NewId()
	exits, none := bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
	for name, came := range map[string][]*BridgeLedgerEgress{
		"a requirement on its device":    {{Subject: guest, Mode: exits, ExitSidecarIds: []Id{NewId()}, RequireDefaultEgress: true}},
		"none on its device":             {{Subject: guest, Mode: none}},
		"none for every enclave":         {{Subject: EnclaveTagAtom(), Mode: none}},
		"none behind its device's exits": {{Subject: EnclaveTagAtom(), Mode: none}, {Subject: guest, Mode: exits, ExitSidecarIds: []Id{NewId()}}},
	} {
		world := &testEnclaveEgressWorld{
			file:    &EnclaveSettingsFile{Version: 1, EnclaveId: id, Role: "agents", Egress: "auto"},
			pending: true,
		}
		egress := newTestEnclaveEgress(t, world)
		request := &EnclaveEgressDirectRequest{EnclaveId: id, IncarnationId: guest, Incarnation: 1}
		var pending *ApprovalPendingError
		if err := egress.Direct(t.Context(), request); !errors.As(err, &pending) || len(world.actions) != 1 {
			t.Fatal(name, "approval", err)
		}
		world.specs = came
		key := sha256.Sum256([]byte("synthetic gate effect"))
		_, err := world.actions[0].Effect.Run(context.Background(), key[:])
		if !errors.Is(err, ErrSidecarEffectNotDone) || !errors.Is(err, ErrEnclaveEgressRefused) || world.version != 0 || world.file.Egress != "auto" {
			t.Fatal(name, "stale policy changed settings", world.version, err)
		}
		// and nothing is asked of the person while the rule stands
		if err := egress.Direct(t.Context(), request); !errors.Is(err, ErrEnclaveEgressRefused) || len(world.actions) != 1 {
			t.Fatal(name, "asked under the rule", err)
		}
	}
}
