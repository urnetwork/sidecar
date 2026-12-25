//go:build !sidecar_http && !ios_extension

package sidecar

// The writing out of a left log's journaled record, for the tests outside the package.

import (
	"context"
	"os"
)

// Writes what record sealed for logId and evs has not taken into dir, as ExportStorageLeft writes a log left
// (storage_left_record_test.go).
func ExportJournaledRecordForTest(ctx context.Context, record *SidecarRecord, dir string, logId Id) (*StorageLeftExport, error) {
	entries, err := record.writer.chain.Pending(logId)
	if err != nil {
		return nil, err
	}
	log := &storageLeftLog{entries: entries, item: &StorageLeftItem{Kind: StorageLeftKindRecord, RepoId: logId, Count: len(entries)}}
	defer clearStorageLeftLogs([]*storageLeftLog{log})
	out := &storageLeftExporter{record: func() (*SidecarRecord, error) { return record, nil }, export: &StorageLeftExport{Dir: dir}}
	if out.root, err = os.OpenRoot(dir); err != nil {
		return nil, err
	}
	defer out.root.Close()
	return out.export, out.run(ctx, nil, []*storageLeftLog{log})
}
