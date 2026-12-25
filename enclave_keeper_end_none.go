//go:build ios_extension || sidecar_http

package sidecar

import (
	"context"

	"github.com/urnetwork/sidecar/protocol"
)

// Forwarding and Worker roles hold no enclave's settings and stand as no indexer.
func (*Sidecar) endRetiredEnclaveKeeping(context.Context, ...protocol.IndexerScope) {}
