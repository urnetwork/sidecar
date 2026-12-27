//go:build !ios_extension

package sidecar

import (
	"context"
	"fmt"
)

// The Signed EvsPushes of the config repo's main ref for the versions after `after` through `through`, oldest first, as
// evs serves them. Nothing is judged here: whoever takes them walks their chain to a head a base names
// (CheckConfigPushes).
func (self *EvsClient) ReadConfigPushes(ctx context.Context, configRepoId Id, after uint64, through uint64) ([][]byte, error) {
	if through <= after {
		return nil, nil
	}
	refId, err := self.Repo(configRepoId).resolveRefId(ctx, nil, nil)
	if err != nil {
		return nil, err
	}
	blob, _, err := self.spoolLog(ctx, configRepoId, refId, after+1, evsLogPageLimits{through: through}, evsLogConfig)
	if err != nil {
		return nil, err
	}
	defer self.closeLogTranscript(blob)
	cursor := newEvsLogCursor(blob)
	defer cursor.reader.Close()
	pushes := [][]byte{}
	for version := after + 1; version <= through; version += 1 {
		statement, err := cursor.next(ctx)
		if err != nil {
			return nil, err
		}
		if statement == nil || statement.GetVersion() != version {
			return nil, fmt.Errorf("%w: the config repo's log has no version %d", ErrConfigHeadUnavailable, version)
		}
		pushes = append(pushes, statement.GetStatement())
	}
	return pushes, nil
}
