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
	world := &testEnclaveEgressWorld{
		file:    &EnclaveSettingsFile{Version: 1, EnclaveId: id, Role: "agents", Egress: "auto"},
		pending: true,
	}
	egress := newTestEnclaveEgress(t, world)
	var pending *ApprovalPendingError
	if err := egress.Direct(t.Context(), &EnclaveEgressDirectRequest{EnclaveId: id, IncarnationId: guest, Incarnation: 1}); !errors.As(err, &pending) || len(world.actions) != 1 {
		t.Fatal("approval", err)
	}
	world.specs = []*BridgeLedgerEgress{{Subject: guest, Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, RequireDefaultEgress: true}}
	key := sha256.Sum256([]byte("synthetic gate effect"))
	_, err := world.actions[0].Effect.Run(context.Background(), key[:])
	if !errors.Is(err, ErrSidecarEffectNotDone) || world.version != 0 || world.file.Egress != "auto" {
		t.Fatal("stale policy changed settings", world.version, err)
	}
}
