//go:build sidecar_testhooks

// Whether a sync of a log holds it, for a case that holds one at its barrier: the log itself stays whole meanwhile.

package sidecar

// Whether this reader has logId's sync lock taken now.
func (self *RecordReader) SyncingForTest(logId Id) bool {
	log := func() *recordReadLog {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.logs[logId]
	}()
	if log == nil || !log.syncLock.TryLock() {
		return log != nil
	}
	log.syncLock.Unlock()
	return false
}
