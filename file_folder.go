//go:build !ios_extension && !sidecar_http

// The daemon's private names. A search borrows snapshots only from the
// current enrollment. Another network or an external harness sees none.
package sidecar

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"sync"
)

// One device's folders, isolated by identity even over a re-enrollment.
type fileFolderSet struct {
	stateLock sync.Mutex
	folders   map[string]*fileFolder
	// Original spellings name a registered watch, never a new target
	// selected by a later change to a parent directory.
	spellings map[string]*fileFolder
}

// One mounted folder. Only its watcher mutates the published snapshots.
type fileFolder struct {
	indexing bool
	revision uint64
	// Serialize the person’s local compare-and-swap saves.
	saveLock  sync.Mutex
	cancel    context.CancelFunc
	deviceId  Id
	root      string
	anchor    fs.FileInfo
	names     *workspaceNames
	stateLock sync.Mutex
	ready     bool
	warning   string
	// The folder as its person writes it, "~/notes".
	label string
	// How far the scan in progress is, of the names it expects. The first scan and one that repairs a gap in the
	// events say so to a find. passed is negative for every other scan.
	passed    int
	total     int
	fileTotal int
}

// Register the next snapshot and its coverage together. A failed scan
// keeps the prior snapshot out of results until the watch recovers.
func (self *fileFolder) status(ready bool, warning string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ready, self.warning = ready, warning
	self.indexing = false
	self.passed = -1
	self.revision++
}

// A scan a find should be told of begins. total is what it expects to pass, 0 while that is not known.
func (self *fileFolder) expect(total, fileTotal int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.passed, self.total, self.fileTotal = 0, total, fileTotal
}

// The scan has passed this many names.
func (self *fileFolder) advance(passed int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 <= self.passed {
		self.passed = passed
	}
}

// Check coverage without retaining a lock across ranking or I/O.
func (self *fileFolder) coverage() (bool, string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.indexing || self.passed < 0 || self.label == "" {
		return self.ready, self.warning
	}
	percent := 0
	if 0 < self.total {
		// Files can appear while the scan runs. It is done only once it says so.
		percent = min(99, 100*self.passed/self.total)
	}
	text := fmt.Sprintf("Indexing %s: %d%%", self.label, percent)
	if 0 < self.fileTotal {
		text += " (" + fileCount(self.fileTotal) + " files)"
	}
	return self.ready, text
}

// Current registry. Do not ask the host for permission or names here.
func (self *Sidecar) folderSet() *fileFolderSet {
	if held, ok := self.fileFolders.Load().(*fileFolderSet); ok {
		return held
	}
	self.fileFolders.CompareAndSwap(nil, &fileFolderSet{folders: map[string]*fileFolder{}})
	return self.fileFolders.Load().(*fileFolderSet)
}

// Snapshots owned by this device, never folders from another enrollment.
func (self *fileFolderSet) held(device Id) []*fileFolder {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var out []*fileFolder
	for _, folder := range self.folders {
		if folder.deviceId == device {
			out = append(out, folder)
		}
	}
	return out
}

// The working directory is a scope, never a request to access that
// directory. Resolve the complete, canonical folder before selecting rows.
func (self *Sidecar) folderSets(ctx context.Context, args FileFindArgs) ([]*fileNameSet, []string, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, nil, errHarnessDesignNotAllowed
	}
	var sets []*fileNameSet
	var partial []string
	selected := args.Path == ""
	for _, folder := range self.folderSet().held(identity.SidecarId) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		relative := "."
		if args.Path != "" && args.Path != folder.root {
			inside, ok := strings.CutPrefix(args.Path, folder.root+"/")
			if !ok || !indexNameAllowed(inside) {
				continue
			}
			relative = inside
		}
		selected = true
		ready, warning := folder.coverage()
		if warning != "" {
			partial = append(partial, warning)
		}
		if !ready {
			continue
		}
		set, held := folder.names.findSetUnder(relative, DefaultFileFindSettings())
		if !held {
			continue
		}
		set.scope.where = 3
		set.prefix = folder.root + "/"
		if relative != "." {
			set.prefix += relative + "/"
		}
		set.own = args.from != "" && (args.from == folder.root || strings.HasPrefix(args.from, folder.root+"/"))
		sets = append(sets, set)
	}
	if !selected {
		return nil, nil, errHarnessDesignNotAllowed
	}
	return sets, partial, nil
}
