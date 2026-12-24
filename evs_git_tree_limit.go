//go:build !ios_extension

// What one walk of a git tree by its paths may take (DESIGN-DETAILS 8.2.4's limits row, 8.2.5; DESIGN-COMPUTE §13.7).
// What a walk gathers is held to how deep the folders go, how many folders and files it meets, each counted once for each
// path to it, and how long those paths are together. The bundled git's walks take their limits from GitSettings, a push
// to evs takes them from DefaultEvsGitTreeSettings.
//
// An evsGitTreeTally is one walk's, not safe for concurrent use.

package sidecar

import (
	"errors"
	"fmt"
)

// A tree past what a walk takes, which the walk's caller names its own refusal beside.
var ErrEvsGitTreeTooLarge = errors.New("git: a tree past its limits")

// The limits of one walk. Every number must be positive.
type EvsGitTreeSettings struct {
	// The most folders inside one another below the root: 2,048, stock git's core.maxTreeDepth.
	DepthCount int
	// The most files met: 1,048,576, the entries one push writes (§11.8's parts row).
	FileCount int
	// The most folders met, the root among them: 1,048,576, for the same reason.
	FolderCount int
	// The most bytes of the files' paths together, and of the folders': 512 MiB, room for the most files of a push at
	// some 500 bytes each.
	PathByteCount int64
}

// The one source of a push's limits.
func DefaultEvsGitTreeSettings() *EvsGitTreeSettings {
	entryCount := evsPushMaxEntryWriteCount(DefaultEvsFormatSettings())
	return &EvsGitTreeSettings{
		DepthCount:    2048,
		FileCount:     entryCount,
		FolderCount:   entryCount,
		PathByteCount: 512 * 1024 * 1024,
	}
}

// What a walk has met so far. The zero settings pointer counts without a limit, for a tree whose every path an earlier
// check held already.
type evsGitTreeTally struct {
	settings *EvsGitTreeSettings

	depth           int
	files           int
	folders         int
	fileByteCount   int64
	folderByteCount int64
}

// Enters a folder whose path takes pathByteCount bytes, the root's none, before its tree is read; left by leave.
func (self *evsGitTreeTally) enter(pathByteCount int) error {
	self.folders += 1
	self.folderByteCount += int64(pathByteCount)
	self.depth += 1
	switch settings := self.settings; {
	case settings == nil:
	case settings.DepthCount < self.depth-1:
		return fmt.Errorf("%w: folders more than %d deep", ErrEvsGitTreeTooLarge, settings.DepthCount)
	case settings.FolderCount < self.folders:
		return fmt.Errorf("%w: more than %d folders", ErrEvsGitTreeTooLarge, settings.FolderCount)
	case settings.PathByteCount < self.folderByteCount:
		return fmt.Errorf("%w: folders whose paths take more than %d bytes", ErrEvsGitTreeTooLarge, settings.PathByteCount)
	}
	return nil
}

// Leaves the folder entered last.
func (self *evsGitTreeTally) leave() {
	self.depth -= 1
}

// Takes a file whose path takes pathByteCount bytes, before it is kept.
func (self *evsGitTreeTally) file(pathByteCount int) error {
	self.files += 1
	self.fileByteCount += int64(pathByteCount)
	switch settings := self.settings; {
	case settings == nil:
	case settings.FileCount < self.files:
		return fmt.Errorf("%w: more than %d files", ErrEvsGitTreeTooLarge, settings.FileCount)
	case settings.PathByteCount < self.fileByteCount:
		return fmt.Errorf("%w: files whose paths take more than %d bytes", ErrEvsGitTreeTooLarge, settings.PathByteCount)
	}
	return nil
}
