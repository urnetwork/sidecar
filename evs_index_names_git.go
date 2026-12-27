//go:build !ios_extension && !sidecar_http

// The files a git push moved, as the bundled git pairs a removal with an addition of the same push: its exact and
// similarity passes, its file-size refusal and its rename threshold and limit (DESIGN-COMPUTE §39.5's file id row).
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Gives the index companion git's rename detection, and the hosts a search remote whose repos an indexer serves.
func init() {
	evsGitMoves = evsGitMovesOf
	repoIndexServesSearch = searchRemoteServesSearch
}

// Where each path the changes moved a file to had it before. Never a modification or a copy. A blob too large to compare,
// or that source or ctx did not give, pairs by its id alone, and the error says that some were not read.
func evsGitMovesOf(ctx context.Context, changes []*EvsGitPathChange, source EvsGitBlobSource) (map[string]string, error) {
	settings := DefaultGitSettings()
	files := []*GitDiffFile{}
	deletedCount := 0
	for _, change := range changes {
		stood, stands := change.Stood == protocol.EvsEntryKind_EVS_ENTRY_FILE, change.Kind == protocol.EvsEntryKind_EVS_ENTRY_FILE
		switch {
		case stood && !stands:
			oid := change.StoodOid
			files = append(files, &GitDiffFile{Status: GitDiffDeleted, OldPath: change.Path, OldMode: EvsGitModeFile, OldOid: &oid})
			deletedCount += 1
		case !stood && stands:
			oid := change.Oid
			files = append(files, &GitDiffFile{Status: GitDiffAdded, NewPath: change.Path, NewMode: EvsGitModeFile, NewOid: &oid})
		}
	}
	if deletedCount == 0 || deletedCount == len(files) {
		return nil, nil
	}
	slices.SortFunc(files, func(a *GitDiffFile, b *GitDiffFile) int {
		return strings.Compare(a.OldPath+a.NewPath, b.OldPath+b.NewPath)
	})
	var readErr error
	pairs, _, err := GitRenames(context.WithoutCancel(ctx), files, func(_ context.Context, oid EvsGitOid) ([]byte, error) {
		if readErr == nil {
			readErr = ctx.Err()
		}
		content := &evsGitMoveBlob{limit: settings.FileByteCount}
		if readErr == nil {
			if _, err := source.CopyBlob(ctx, oid, content); err != nil && !errors.Is(err, ErrGitFileTooLarge) {
				readErr, content.bytes = err, nil
			}
		}
		return content.bytes, nil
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
	return moved, readErr
}

// A blob held to compare, empty for one past limit, which no pass takes for like another.
type evsGitMoveBlob struct {
	limit int64
	bytes []byte
}

// See io.Writer.
func (self *evsGitMoveBlob) Write(data []byte) (int, error) {
	if self.limit < int64(len(self.bytes)+len(data)) {
		self.bytes = nil
		return 0, ErrGitFileTooLarge
	}
	self.bytes = append(self.bytes, data...)
	return len(data), nil
}
