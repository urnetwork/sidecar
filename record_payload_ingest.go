//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/sha256"
)

// The unpublished record has one vault and no team log monitor. Use
// the same reader's metadata for every ingest decision. The ingester
// already checks the writer's rights before asking for a refresh.
type recordPayloadIngestReader struct {
	binding *recordPayloadEnrollment
}

func (self *recordPayloadIngestReader) Sync(ctx context.Context, logId Id) error {
	if logId != self.binding.owner.logId {
		// A newly routed vault also invalidates the old reservation.
		if err := self.binding.checkVault(true); err != nil {
			return err
		}
		return errRecordPayloadMode
	}
	return self.binding.sync(ctx)
}

// The reader lock protects the live erasure journal and per-stream
// copies. Neither lookup needs a payload lease or a body snapshot.
func (self *recordPayloadIngestReader) Erased(logId Id, entryId Id) bool {
	return self.binding.record.reader.Erased(logId, entryId)
}

func (self *recordPayloadIngestReader) HoldsIn(logId Id, streamId Id, leaf [sha256.Size]byte) bool {
	return self.binding.record.reader.HoldsIn(logId, streamId, leaf)
}
