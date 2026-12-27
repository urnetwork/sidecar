//go:build !ios_extension && !sidecar_http

// What a test of the schedule sheet asks of the record.
package sidecar

// Whether record is sealing an entry, or bars every other's meanwhile.
func RecordSealingForTest(record *SidecarRecord) bool {
	if !record.writer.sealLock.TryLock() {
		return true
	}
	record.writer.sealLock.Unlock()
	return false
}
