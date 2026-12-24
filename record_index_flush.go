//go:build !ios_extension

package sidecar

import "context"

// flushRecord for a host that ends this Sidecar by its context, as a daemon does after a signal: CloseAndWait then finds
// nothing that still sends. Nothing once the Sidecar has ended.
func (self *Sidecar) FlushRecord(ctx context.Context) {
	if self.ctx == nil || self.ctx.Err() != nil {
		return
	}
	self.flushRecord(ctx)
}

// Sends what the record's logs still hold before this device stops or its app leaves the foreground, deposits that would
// wait DepositInterval among them (RECORD.md 5.3's deposits row), then the index files the record's streams and the git
// repos' journals (repo_index.go) owe (15.2.9's when row), all within RecordIndexSettings.FlushTimeout, ctx and the
// Sidecar's own life, whichever ends first. Nothing where no record is built or it has no streams, as while the device is
// offline. What does not make it waits for the next start, which replays the journal and owes every log a build, so a
// failure is only logged.
func (self *Sidecar) flushRecord(ctx context.Context) {
	flushRepoIndex := self.flushRepoIndex.Load()
	record := func() *SidecarRecord {
		self.records.stateLock.Lock()
		defer self.records.stateLock.Unlock()
		return self.records.record
	}()
	if record == nil && flushRepoIndex == nil {
		return
	}
	settings := self.settings.RecordIndex
	if settings == nil {
		settings = DefaultRecordIndexSettings()
	}
	flushCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopTimer := ClockAfterFuncAtAsync(self.clock, self.clock.Now().Add(settings.FlushTimeout), cancel)
	defer stopTimer()
	stopLife := context.AfterFunc(self.ctx, cancel)
	defer stopLife()
	if record != nil {
		if err := record.flushWithin(flushCtx); err != nil {
			self.log.Infof("[record]the entries not sent wait for the next start: %s", err)
		}
		if err := record.FlushIndex(flushCtx); err != nil {
			self.log.Infof("[record]the index files wait for the next start: %s", err)
		}
	}
	if flushRepoIndex != nil {
		if err := (*flushRepoIndex)(flushCtx); err != nil {
			self.log.Infof("[index]the git repos' index files wait for the next start: %s", err)
		}
	}
}

// Writes the receipts still held in memory, then Flush, ended by ctx also while a push of the loop's own gets no answer:
// the entries stay journaled.
func (self *SidecarRecord) flushWithin(ctx context.Context) error {
	if self.writer.boundStreams() == nil {
		return nil
	}
	sent := make(chan error, 1)
	go func() {
		// first what is held in memory: a reach or a visit still counted, whose receipt is not written yet (13.7)
		if reach := self.reachIfMade(); reach != nil {
			reach.Flush()
		}
		for _, write := range self.writer.heldCallbacks.Get() {
			write()
		}
		sent <- self.Flush(ctx)
	}()
	select {
	case err := <-sent:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
