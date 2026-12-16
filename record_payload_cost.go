//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
)

// Read one already synced generation. Discard all staged output on a storage
// failure. Membership lookups can reenter sync after the lease is released.
func (self *recordPayloadGeneration) costEntries(ctx context.Context, auth RecordAuthView) ([]*RecordCostEntry, error) {
	staged := newRecordCostProjection()
	if err := self.stageCosts(ctx, staged); err != nil {
		return nil, err
	}
	return staged.resolve(auth), nil
}

// Stages the generation's cost rows into staged, under one generation reference.
func (self *recordPayloadGeneration) stageCosts(ctx context.Context, staged *recordCostProjection) (err error) {
	if err = self.acquire(); err != nil {
		return err
	}
	defer func() {
		if cleanup := self.finish(); cleanup != nil {
			err = errors.Join(err, cleanup)
		}
	}()
	for _, ref := range self.rows[:self.visible] {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Match the ordinary inline cursor, including its exclusion of
		// above-threshold, erased and generic bodies.
		if !ref.inline || ref.inner == nil {
			continue
		}
		entry := ref.entry
		input, ok := staged.selectRow(entry.Header, self.visibleState(entry), entry.BodyInvalid)
		if !ok {
			continue
		}
		if self.revoked() {
			return errRecordPayloadBusy
		}
		data, err := RecordStreamBytes(ref.inner)
		if err != nil {
			return err
		}
		staged.take(input, data)
		clear(data)
	}
	return ctx.Err()
}
