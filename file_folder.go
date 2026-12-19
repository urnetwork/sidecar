//go:build !ios_extension && !sidecar_http

// The daemon's private names. A search borrows snapshots only from the
// current enrollment. Another network or an external harness sees none.
package sidecar

import (
	"context"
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
}

// Register the next snapshot and its coverage together. A failed scan
// keeps the prior snapshot out of results until the watch recovers.
func (self *fileFolder) status(ready bool, warning string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ready, self.warning = ready, warning
	self.indexing = false
	self.revision++
}

// Check coverage without retaining a lock across ranking or I/O.
func (self *fileFolder) coverage() (bool, string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ready, self.warning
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
func (self *Sidecar) folderCandidates(ctx context.Context, args FileFindArgs) ([]*fileCandidate, []string, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, nil, errHarnessDesignNotAllowed
	}
	var rows []*fileCandidate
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
		candidates, err := folder.names.snapshot().candidates(relative, DefaultFileFindSettings())
		if err != nil {
			continue
		}
		prefix := folder.root + "/"
		if relative != "." {
			prefix += relative + "/"
		}
		for _, candidate := range candidates {
			candidate.scope.where = 3
			candidate.relative = candidate.file.Path
			candidate.file.Path = prefix + candidate.file.Path
			rows = append(rows, candidate)
		}
	}
	if !selected {
		return nil, nil, errHarnessDesignNotAllowed
	}
	return rows, partial, nil
}
