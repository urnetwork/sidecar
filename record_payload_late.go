//go:build !js && !ios_extension && !sidecar_http

package sidecar

import "context"

// The preceding admin check belongs to the caller. A scheduled look
// consumes an already published prefix. Refreshing it would schedule a
// second look. No lease spans the intervening stream and journal reads.
func (self *recordPayloadEnrollment) lateJournalRead(ctx context.Context, eraser *RecordEraser, logId Id, sync bool) (recordEraseLateRead, error) {
	if eraser.record != self.record || logId != self.owner.logId {
		return nil, errRecordPayloadMode
	}
	if sync {
		if err := self.sync(ctx); err != nil {
			return nil, recordCardFailure(ctx, err)
		}
	} else if err := self.checkVault(false); err != nil {
		return nil, err
	}
	return func(named map[Id]Id, journaled map[Id]bool, held map[RecordSlotKey]bool) (*recordEraseLateGroups, error) {
		done := ctx.Done()
		snapshot, err := self.journalMetadata(ctx, logId, recordPayloadJournalQuery{
			read: recordPayloadJournalLate, named: named, journaled: journaled, held: held,
		})
		if err != nil {
			return nil, err
		}
		out := newRecordEraseLateGroups()
		for _, item := range snapshot.late {
			select {
			case <-done:
				return nil, recordCardFailure(ctx, context.Canceled)
			default:
			}
			out.add(item.erasureId, item.entryId, item.key)
		}
		return out, nil
	}, nil
}
