//go:build !ios_extension

// What a walk of git's objects may take (DESIGN-DETAILS 8.2.4's limits row, 8.2.5; DESIGN-COMPUTE §13.7).
//
//	by path  a walk of a tree, or of two side by side, reads every tree through evsGitTreeTally.openTrees, which takes all
//	         its entries before the walk looks at one. What the walk gathers is held to how deep the folders go, how many
//	         folders and files it meets, each counted once for each path to it, and how long those paths are together;
//	         what it reads, to the trees it holds open at once and to all it reads. The bundled git's walks take their
//	         limits from GitSettings, a push to evs takes them from DefaultEvsGitTreeSettings
//	by oid   a walk that reads each object once keeps those still to read in an evsGitObjectQueue, where each waits once
//
// An evsGitTreeTally and an evsGitObjectQueue are one walk's, not safe for concurrent use.

package sidecar

import (
	"errors"
	"fmt"
	"runtime"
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
	// The most memory of the trees held open at once, those from the root to where the walk stands, both sides'
	// together: 256 MiB, some two million entries, and 64 MiB on a phone and in a page.
	OpenByteCount int64
	// The most memory of all trees read, each as often as it is read: 2 GiB, some twenty million entries, those alike on
	// both sides among them, and 512 MiB on a phone and in a page.
	ReadByteCount int64
}

// The one source of a push's limits.
func DefaultEvsGitTreeSettings() *EvsGitTreeSettings {
	entryCount := evsPushMaxEntryWriteCount(DefaultEvsFormatSettings())
	settings := &EvsGitTreeSettings{
		DepthCount:    2048,
		FileCount:     entryCount,
		FolderCount:   entryCount,
		PathByteCount: 512 * 1024 * 1024,
		OpenByteCount: 256 * 1024 * 1024,
		ReadByteCount: 2 * 1024 * 1024 * 1024,
	}
	if runtime.GOOS == "ios" || runtime.GOOS == "android" || runtime.GOOS == "js" {
		settings.OpenByteCount = 64 * 1024 * 1024
		settings.ReadByteCount = 512 * 1024 * 1024
	}
	return settings
}

// The memory a tree's entries take: each one's header, mode and name.
func evsGitTreeEntriesByteCount(entries []EvsGitRawEntry) int64 {
	byteCount := int64(len(entries)) * int64(len(EvsGitOid{})+evsGitTreeEntryOverheadByteCount)
	for _, entry := range entries {
		byteCount += int64(len(entry.ModeText) + len(entry.Name))
	}
	return byteCount
}

// What a walk has met so far. The zero settings pointer counts without a limit, for a tree whose every path an earlier
// check held already.
type evsGitTreeTally struct {
	settings *EvsGitTreeSettings
	// What the walk's caller calls a refusal, said before ErrEvsGitTreeTooLarge; nil for no other name.
	refusal error

	// the memory of the trees open at each depth, the deepest last, and of all of them
	openByteCounts []int64
	openByteCount  int64
	readByteCount  int64

	files           int
	folders         int
	fileByteCount   int64
	folderByteCount int64
}

// A refusal, by the caller's name for it too.
func (self *evsGitTreeTally) refuse(format string, args ...any) error {
	err := fmt.Errorf("%w: %s", ErrEvsGitTreeTooLarge, fmt.Sprintf(format, args...))
	if self.refusal != nil {
		return fmt.Errorf("%w: %w", self.refusal, err)
	}
	return err
}

// Enters the folder whose path takes pathByteCount bytes, the root's none, and reads the trees that stand there: one, or
// the two sides of a comparison, nil for a side with none. Every entry is counted here, one alike on both sides too, so
// what the walk holds open is held to its limit before it goes further down. leave ends what a success began.
func (self *evsGitTreeTally) openTrees(pathByteCount int, read func(oid EvsGitOid) ([]EvsGitRawEntry, error), trees ...*EvsGitOid) ([][]EvsGitRawEntry, error) {
	self.folders += 1
	self.folderByteCount += int64(pathByteCount)
	switch settings := self.settings; {
	case settings == nil:
	case settings.DepthCount < len(self.openByteCounts):
		return nil, self.refuse("folders more than %d deep", settings.DepthCount)
	case settings.FolderCount < self.folders:
		return nil, self.refuse("more than %d folders", settings.FolderCount)
	case settings.PathByteCount < self.folderByteCount:
		return nil, self.refuse("folders whose paths take more than %d bytes", settings.PathByteCount)
	}
	self.openByteCounts = append(self.openByteCounts, 0)
	sides := make([][]EvsGitRawEntry, len(trees))
	for side, tree := range trees {
		if tree == nil {
			continue
		}
		entries, err := read(*tree)
		if err == nil {
			err = self.hold(entries)
		}
		if err != nil {
			self.leave()
			return nil, err
		}
		sides[side] = entries
	}
	return sides, nil
}

// Takes the entries of a tree read at the folder entered last.
func (self *evsGitTreeTally) hold(entries []EvsGitRawEntry) error {
	byteCount := evsGitTreeEntriesByteCount(entries)
	self.openByteCounts[len(self.openByteCounts)-1] += byteCount
	self.openByteCount += byteCount
	self.readByteCount += byteCount
	switch settings := self.settings; {
	case settings == nil:
	case settings.OpenByteCount < self.openByteCount:
		return self.refuse("folders inside one another whose entries take more than %d bytes", settings.OpenByteCount)
	case settings.ReadByteCount < self.readByteCount:
		return self.refuse("folders whose entries take more than %d bytes", settings.ReadByteCount)
	}
	return nil
}

// Leaves the folder entered last.
func (self *evsGitTreeTally) leave() {
	last := len(self.openByteCounts) - 1
	self.openByteCount -= self.openByteCounts[last]
	self.openByteCounts = self.openByteCounts[:last]
}

// Takes a file whose path takes pathByteCount bytes, before it is kept.
func (self *evsGitTreeTally) file(pathByteCount int) error {
	self.files += 1
	self.fileByteCount += int64(pathByteCount)
	switch settings := self.settings; {
	case settings == nil:
	case settings.FileCount < self.files:
		return self.refuse("more than %d files", settings.FileCount)
	case settings.PathByteCount < self.fileByteCount:
		return self.refuse("files whose paths take more than %d bytes", settings.PathByteCount)
	}
	return nil
}

// The objects a walk has still to read, each waiting once however many name it.
type evsGitObjectQueue struct {
	// Whether the walk is through with an object, or leaves it out.
	done func(oid EvsGitOid) bool

	oids    []EvsGitOid
	waiting map[EvsGitOid]struct{}
}

// A queue of oids. done answers for an object the walk took already, which take leaves to the walk to note.
func newEvsGitObjectQueue(done func(oid EvsGitOid) bool, oids ...EvsGitOid) *evsGitObjectQueue {
	queue := &evsGitObjectQueue{done: done, waiting: map[EvsGitOid]struct{}{}}
	queue.push(oids...)
	return queue
}

// Adds what neither waits nor is done.
func (self *evsGitObjectQueue) push(oids ...EvsGitOid) {
	for _, oid := range oids {
		if _, waits := self.waiting[oid]; !waits && !self.done(oid) {
			self.waiting[oid] = struct{}{}
			self.oids = append(self.oids, oid)
		}
	}
}

// How many wait.
func (self *evsGitObjectQueue) count() int {
	return len(self.oids)
}

// Takes the one added last; one must wait.
func (self *evsGitObjectQueue) takeLast() EvsGitOid {
	last := len(self.oids) - 1
	oid := self.oids[last]
	self.oids = self.oids[:last]
	delete(self.waiting, oid)
	return oid
}

// Takes the one added first; one must wait.
func (self *evsGitObjectQueue) takeFirst() EvsGitOid {
	oid := self.oids[0]
	self.oids = self.oids[1:]
	delete(self.waiting, oid)
	return oid
}
