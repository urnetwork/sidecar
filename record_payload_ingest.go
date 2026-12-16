//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/sha256"
)

// Use the same reader's metadata for every ingest decision. The
// ingester checks the writer's rights before asking for a refresh.
type recordPayloadIngestReader struct {
	binding *recordPayloadEnrollment
}

// Syncs logId through the binding.
func (self *recordPayloadIngestReader) Sync(ctx context.Context, logId Id) error {
	return self.binding.syncLog(ctx, logId)
}

// The reader lock protects the live erasure journal and per-stream
// copies. Neither lookup needs a payload lease or a body snapshot.
func (self *recordPayloadIngestReader) Erased(logId Id, entryId Id) bool {
	return self.binding.record.reader.Erased(logId, entryId)
}

// Whether the resident reader holds leaf in logId's stream streamId.
func (self *recordPayloadIngestReader) HoldsIn(logId Id, streamId Id, leaf [sha256.Size]byte) bool {
	return self.binding.record.reader.HoldsIn(logId, streamId, leaf)
}
