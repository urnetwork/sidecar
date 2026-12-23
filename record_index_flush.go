//go:build !ios_extension

package sidecar

import "context"

// Pushes the index files the record's streams, and then the git repos' journals (repo_index.go), owe before this device stops or its app leaves the foreground (15.2.9's
// when row), within RecordIndexSettings.FlushTimeout, ctx and the Sidecar's own life, whichever ends first. Nothing where
// no record is built or none of its index is bound, as while the device is offline. Files that do not make it wait for
// the next start, which owes every log a build, so a failure is only logged.
func (self *Sidecar) flushRecordIndex(ctx context.Context) {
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
