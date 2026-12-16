//go:build !js && !ios_extension && !sidecar_http

package sidecar

import "context"

// Refresh exactly the journal's log. Callers keep their own role checks
// and read schedule. This neither ingests deposits nor advances the
// journal. A later metadata read must still check its own publication.
func (self *recordPayloadEnrollment) syncJournal(ctx context.Context, journal *recordEraseJournal) error {
	if journal == nil {
		return errRecordPayloadMode
	}
	logId := journal.LogId
	reader := self.record.reader
	owner := self.owner
	if logId != owner.logId {
		return self.refreshLog(recordPayloadReadTarget{logId: logId, journal: true}, func() error {
			return reader.Sync(ctx, logId)
		})
	}
	done := ctx.Done()
	if err := self.sync(ctx); err != nil {
		return recordCardFailure(ctx, err)
	}
	// An observer can retire a committed generation. Require a current
	// published prefix before returning success, even for an empty log.
	err := func() error {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		owner.lock.Lock()
		defer owner.lock.Unlock()
		select {
		case <-done:
			return context.Canceled
		default:
		}
		log := reader.logs[logId]
		if log == nil || !log.payloadReserved || log.logId != logId || owner.pinHost == nil ||
			reader.pinSession != owner.pinHost || owner.pinHost.payload != owner {
			return errRecordPayloadMode
		}
		if err := owner.currentPrefixWithLock(reader, log, log.searchRevision); err != nil {
			return err
		}
		if owner.visible != len(log.ordered) || owner.visible != len(owner.rows) {
			return errRecordPayloadBusy
		}
		return nil
	}()
	return recordCardFailure(ctx, err)
}
