//go:build sidecar_testhooks && !ios_extension && !js

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"testing"
)

// Pushes record's index files through evs until the test ends, as the config follower of a daemon does for the record
// it binds (record_replica.go's bindRecord). A test's device that binds its record itself has no follower to do it.
func (self *Sidecar) PushRecordIndexForTest(t testing.TB, record *SidecarRecord, evs *EvsClient) {
	t.Helper()
	stop, err := self.bindRecordIndex(t.Context(), record, evs)
	if err != nil {
		t.Fatalf("push the record's index files: %v", err)
	}
	t.Cleanup(stop)
}

// One file of a repo's shared index, as its push states it.
type RecordIndexTestFile struct {
	Path            string
	SignerSidecarId Id
	ByteCount       int
	// The length evs is told.
	PaddedSize uint64
}

// ReadSearchTestEvsCompanionFiles for what each file's push says of it: who signed it, and how long evs is told it is.
func ReadRecordIndexTestFiles(ctx context.Context, repo *EvsRepo) ([]*RecordIndexTestFile, error) {
	store := newIndexEvsStore(repo, nil, true)
	refId, err := store.refId(ctx)
	if err != nil {
		return nil, err
	}
	listing, err := store.List(ctx, 0)
	if err != nil {
		return nil, err
	}
	files := []*RecordIndexTestFile{}
	for listed := range slices.Chunk(listing.files, DefaultEvsFormatSettings().ReadMaxPathCount) {
		paths := []string{}
		for _, file := range listed {
			paths = append(paths, file.path)
		}
		result, err := repo.read(ctx, refId, paths, 0, false)
		if err != nil {
			return nil, err
		}
		result.objects.close()
		for index, verified := range result.replies {
			if verified.Entry == nil {
				return nil, fmt.Errorf("the index file %s went after it was listed", paths[index])
			}
			files = append(files, &RecordIndexTestFile{
				Path: paths[index], SignerSidecarId: listed[index].signerSidecarId, ByteCount: listed[index].byteCount,
				PaddedSize: verified.Entry.GetPaddedSize(),
			})
		}
	}
	return files, nil
}
