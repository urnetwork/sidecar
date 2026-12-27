//go:build ios_extension || sidecar_http

package sidecar

import (
	"context"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Forwarding and Worker roles open standing designations with installed
// config keys alone. They never ask a store join for another generation.
func (*Sidecar) indexerHeldConfigKey(Id, uint64) *EvsRepoKey {
	return nil
}

// These roles hold no enclave's settings either, so a retired designation ends no keeper here (enclave_keeper_end.go).
func (*Sidecar) endRetiredEnclaveKeeping(context.Context, []*bridge.AuthPin, ...protocol.IndexerScope) {
}
