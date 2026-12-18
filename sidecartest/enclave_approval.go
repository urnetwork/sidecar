//go:build !sidecar_http && !ios_extension

// Synthetic signed-input fixtures used by the in-memory orchestrator
// and the broker's private PostgreSQL and Redis tests.
package sidecartest

import (
	"bytes"
	"crypto/sha256"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Seal a synthetic detail with a fresh temporary generation. The effect
// key computed from its stored bytes is exactly the one the broker checks.
func EnclaveLaunchApproval(networkId sidecar.Id, fields *protocol.EnclaveFields, role protocol.EnclaveRole) (*sidecar.StoredCanonicalAction, error) {
	chain := sha256.Sum256([]byte("test enclave authorization"))
	holders := sha256.Sum256([]byte("test enclave holders"))
	key, _, err := sidecar.NewGkmFirstGeneration(sidecar.NewId(), sidecar.NewId(), &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest,
		Auth:  &bridge.AuthPin{Version: 1, Chain: chain[:]},
		Time:  DefaultClockStart(), HoldersSha256: holders[:],
	})
	if err != nil {
		return nil, err
	}
	return sidecar.NewSealedCanonicalAction5(&protocol.CanonicalAction{
		Kind:       uint32(sidecar.SidecarActionEnclaveCreate),
		EgressMode: uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO),
		Enclave:    fields,
	}, &protocol.CanonicalActionDetail5{Name: "test enclave", Role: uint32(role)}, key, networkId, bytes.NewReader(bytes.Repeat([]byte{0x24}, 24)))
}
