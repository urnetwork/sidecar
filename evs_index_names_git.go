//go:build !ios_extension && !sidecar_http

// Reuse the bundled git's exact and similarity pairing, including its
// file-size refusal and its normal rename threshold.
package sidecar

import (
	"cmp"
	"context"
	"io"
	"slices"
)

// No filesystem or process is opened by this adapter.
func init() {
	indexGitNameMoves = indexGitMovesOf
}

// Compare the prior state of each deletion with additions in that same
// push. Never pair a modification, a copy or an unavailable source.
func indexGitMovesOf(ctx context.Context, changes []*indexNameChange) (map[string]string, error) {
	if !slices.ContainsFunc(changes, func(c *indexNameChange) bool { return c.state.removed }) ||
		!slices.ContainsFunc(changes, func(c *indexNameChange) bool { return !c.state.removed }) {
		return nil, nil
	}
	settings := DefaultGitSettings()
	files := []*GitDiffFile{}
	sources := map[EvsGitOid]*indexContentState{}
	for _, change := range changes {
		if change.unit.version <= 1 {
			continue
		}
		before, err := change.ref.content.State(ctx, change.name, change.unit.version-1)
		if err != nil {
			return nil, err
		}
		state := change.state
		if state.removed {
			state = before
		} else if before != nil && before.version != 0 && !before.removed {
			continue
		}
		if state == nil || state.content == nil || state.unopenable || state.byteCount > uint64(settings.FileByteCount) {
			continue
		}
		oid, err := EvsGitBlobOid(io.NewSectionReader(state.content, 0, int64(state.byteCount)), int64(state.byteCount))
		if err != nil {
			return nil, err
		}
		sources[oid] = state
		if change.state.removed {
			files = append(files, &GitDiffFile{Status: GitDiffDeleted, OldPath: change.name, OldMode: 0o100644, OldOid: &oid})
		} else {
			files = append(files, &GitDiffFile{Status: GitDiffAdded, NewPath: change.name, NewMode: 0o100644, NewOid: &oid})
		}
	}
	slices.SortFunc(files, func(a, b *GitDiffFile) int { return cmp.Compare(a.OldPath+a.NewPath, b.OldPath+b.NewPath) })
	pairs, _, err := GitRenames(ctx, files, func(ctx context.Context, oid EvsGitOid) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		state := sources[oid]
		return io.ReadAll(io.NewSectionReader(state.content, 0, int64(state.byteCount)))
	}, settings.RenameDiffLimit, settings)
	if err != nil {
		return nil, err
	}
	moved := map[string]string{}
	for _, file := range pairs {
		if file.Status == GitDiffRenamed {
			moved[file.NewPath] = file.OldPath
		}
	}
	return moved, nil
}
