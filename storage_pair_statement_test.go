//go:build !sidecar_http && !ios_extension && !js

// A pairing that follows its own Sidecar's pending statement (storage_pair.go), on a device that holds an island. A
// browser's island, a page's or the extension's, pairs with none and lists none (D-SDK-40; TestStoragePairSidecarReadsItsModeAndConfig).

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A Sidecar's own statement drives both: kept while the log is out of reach it lists as waiting, in a later run too, and
// the log's refusal takes the pairing back.
func TestStoragePairFollowsItsPendingStatement(t *testing.T) {
	sidecar, authority, deltaApi := newActTestSidecar(t)
	identity := sidecar.currentIdentity()
	authority.sidecars[identity.SidecarId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: identity.SidecarId.Bytes()}, MemberId: NewId()}
	islandPairTestIslandMode(t, sidecar)
	peerId, ctx := NewId(), context.Background()
	held, err := sidecar.holdIslandPairingAdmit(ctx, peerId, bridge.TestSigningKey("pair-test-peer").PublicKey(), SidecarActConfirmed, nil)
	if err != nil {
		t.Fatal(err)
	}
	deltaApi.answers = []string{"lost", "refused"}
	if err := held.File(ctx); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("a post whose answer was lost: %v", err)
	}
	listed := func() *IslandPairing {
		pairings, err := sidecar.islandPairings().list(ctx)
		if err != nil || len(pairings.Pairings) != 1 || pairings.Pairings[0].PeerId != peerId {
			t.Fatalf("the pairings: %+v %v", pairings, err)
		}
		return pairings.Pairings[0]
	}
	if pairing := listed(); pairing.State != IslandPairingConfirming || !pairing.FilingPending {
		t.Fatalf("while its statement is pending: %+v", pairing)
	}
	sidecar.PostPendingStatements(ctx)
	if pairing := listed(); pairing.State != IslandPairingEnded || !pairing.NotFiled {
		t.Fatalf("once the log refused it: %+v", pairing)
	}
}
