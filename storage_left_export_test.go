//go:build !sidecar_http && !ios_extension

package sidecar

import "io"

// Writes the lines of what record sealed for logId and evs has not taken, as ExportStorageLeft writes a log left
// (storage_left_record_test.go).
func WriteJournaledRecordForTest(record *SidecarRecord, w io.Writer, logId Id) (int, error) {
	entries, err := record.writer.chain.Pending(logId)
	if err != nil {
		return 0, err
	}
	log := &storageLeftLog{entries: entries}
	defer clearStorageLeftLogs([]*storageLeftLog{log})
	for _, entry := range entries {
		if err := record.writeJournaled(w, entry); err != nil {
			return 0, err
		}
	}
	return len(entries), nil
}
