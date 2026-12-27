//go:build !sidecar_http && !ios_extension

// The weekly BASE of a running device (record_retention.go's base row): bound to its evs client with each client generation, it takes
// the files of entries whose erasure is complete out of the live set of each writer's stream (evs_base.go). Which those are is
// RecordReader.retentionBasePaths' answer alone, and evs takes a BASE from the log's admins. It frees no bytes: the content of what
// it removed can't be read any more, since its keys are gone.

package sidecar

import (
	"context"
	"slices"
)

// The most files one BASE names, so that a log's first one after a long time isn't one push of them all. What an earlier BASE of the
// same pass removed stays removed where a later one fails, and the next pass names the rest.
const recordRetentionBasePathCount = 1024

// Runs the BASEs through client from now on.
func (self *RecordRetention) bindEvs(client *EvsClient) {
	self.SetBase(func(ctx context.Context, logId Id, streamSidecarId Id, paths []string) (int, error) {
		return recordRetentionBaseParts(paths, func(part []string) (int, error) {
			// this device may have read an entry before another admin's BASE took its file
			result, err := client.Repo(logId).Base(ctx, &EvsBaseArgs{
				RefName: RecordStreamRefName(streamSidecarId), Paths: part, PassAbsent: true,
			})
			if err != nil {
				return 0, err
			}
			return result.RemovedCount, nil
		})
	})
}

// Hands base the paths, at most recordRetentionBasePathCount at once, and answers how many files it says it removed.
func recordRetentionBaseParts(paths []string, base func(part []string) (int, error)) (int, error) {
	removed := 0
	for part := range slices.Chunk(paths, recordRetentionBasePathCount) {
		count, err := base(part)
		if err != nil {
			return removed, err
		}
		removed += count
	}
	return removed, nil
}
