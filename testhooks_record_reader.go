//go:build sidecar_testhooks && !ios_extension

package sidecar

// Whether a sync or a body fetch of this reader's reads logId now, which nothing else says: what its last sync found stands
// meanwhile, and a barrier's site names the log alone.
func (self *RecordReader) ReadingForTest(logId Id) bool {
	log := func() *recordReadLog {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.logs[logId]
	}()
	if log == nil {
		return false
	}
	if log.syncLock.TryLock() {
		log.syncLock.Unlock()
		return false
	}
	return true
}
