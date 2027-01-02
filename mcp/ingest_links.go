//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The attached session's folder is the restore point's proved worktree.
// Reuse its snapshots and event scans. Never trust a reported path alone,
// open a path in response to a transcript or retain a redacted spelling.
package mcp

import (
	"crypto/rand"
	"crypto/sha256"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Current files only, beneath the run's own working directory. A hook's
// edit claim alone never establishes a file.
func (self *RestorePoint) linkPaths() []string {
	return self.linkPathsWithWatch(nil, nil)
}

// The opening restore manifest covers only dirty paths. Clean tracked
// files come from the host's own verified snapshot. A later scan still
// takes precedence over either source, including a removal or a symlink.
func (self *RestorePoint) linkPathsWithWatch(watched map[string]sidecar.Id, digests map[string][]byte) []string {
	relative, err := filepath.Rel(self.root, self.cwd)
	if len(watched) > 0 && (err != nil || !filepath.IsLocal(relative)) {
		canonical, resolveErr := filepath.EvalSymlinks(self.cwd)
		if resolveErr != nil {
			return nil
		}
		relative, err = filepath.Rel(self.root, canonical)
	}
	if err != nil || !filepath.IsLocal(relative) || self.root == "" {
		return nil
	}
	prefix := ""
	if relative != "." {
		prefix = filepath.ToSlash(relative) + "/"
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.manifest == nil || self.ledger == nil {
		return nil
	}
	current := map[string]*RestoreFileState{}
	verified := &RestoreFileState{Kind: RestoreKindFile}
	for name, id := range watched {
		if id != (sidecar.Id{}) && name != "." && fs.ValidPath(name) && !strings.Contains(name, "\\") {
			current[prefix+name] = verified
		}
	}
	for name, base := range self.manifest.Files {
		current[name] = base.State
	}
	for name := range self.ledger.Paths {
		if state, ok := self.lastKnownWithLock(name); ok {
			current[name] = state
		}
	}
	names := []string{}
	for name, state := range current {
		folded := strings.ToLower("/" + name + "/")
		if state == nil || state.Kind != RestoreKindFile || restoreHiddenPath(name) || strings.Contains(folded, "/.git/") || strings.Contains(folded, "/.ur-index/") {
			continue
		}
		if inside, ok := strings.CutPrefix(name, prefix); ok {
			names = append(names, inside)
			// An edit after the last scan invalidates the held digest
			// until another independent scan confirms the content.
			observations := self.ledger.Paths[name]
			if digests != nil && len(state.Sha256) == sha256.Size && (len(observations) == 0 || observations[len(observations)-1].Kind == RestoreObservationScan) {
				digests[inside] = state.Sha256
			}
		}
	}
	return names
}

// Keep ids in the run's sealed map. An absent path loses its mapping,
// so a later creation under the same name cannot inherit a deleted file.
func (self *Ingest) linkEntryWithLock(run *ingestRun, body proto.Message) {
	switch body.(type) {
	case *protocol.TranscriptBody, *protocol.ToolCallBody:
	default:
		return
	}
	network, ok := run.network.(interface {
		Identity() *sidecar.SidecarIdentity
	})
	if !ok || self.restore == nil {
		return
	}
	identity := network.Identity()
	if identity == nil {
		return
	}
	point, ok := self.restore.Point(run.networkId, run.runId)
	if !ok {
		return
	}
	redactor, err := self.redactor(run.network)
	if err != nil {
		return
	}
	var watched map[string]sidecar.Id
	if host, ok := run.network.(interface {
		FileFolderIds(string) map[string]sidecar.Id
	}); ok {
		watched = host.FileFolderIds(point.cwd)
	}
	current := map[string]sidecar.Id{}
	index := &sidecar.FileLinkIndex{}
	digests := map[string][]byte{}
	names := point.linkPathsWithWatch(watched, digests)
	for _, name := range names {
		if _, matches := redactor.Redact([]byte(name)); len(matches) != 0 {
			continue
		}
		id, ok := run.fileIds[name]
		if held, exists := watched[name]; exists && (!ok || held != id) {
			id = held
			run.dirty, run.fileIdsDirty = true, true
		} else if !ok {
			rand.Read(id[:])
			run.dirty, run.fileIdsDirty = true, true
		}
		current[name] = id
		index.AddFolderFileDigest(identity.SidecarId, &sidecar.FileName{Path: name, FileId: id, Kind: "file"}, digests[name])
	}
	if len(current) != len(run.fileIds) {
		run.dirty, run.fileIdsDirty = true, true
	}
	run.fileIds = current
	index.CheckBareFolderNames(names)
	switch held := body.(type) {
	case *protocol.TranscriptBody:
		index.LinkTranscript(held)
	case *protocol.ToolCallBody:
		index.LinkToolCall(held)
	}
}

// The restore point's checked directory, never the raw hook payload.
// Missing or disabled file-event capture does not opt the run into
// recording changes. This watch updates only the local names.
func (self *Ingest) watchFolderWithLock(run *ingestRun) {
	if self.restore == nil || self.home == "" || self.fileWatch == nil {
		return
	}
	host, ok := run.network.(interface {
		WatchCheckedFilePaths(string, string, string, os.FileInfo, func(string, func(string)) (func(), error)) error
	})
	if !ok {
		return
	}
	point, ok := self.restore.Point(run.networkId, run.runId)
	if !ok || point.root == "" {
		return
	}
	info, err := os.Lstat(point.cwd)
	if err != nil || !info.IsDir() || !sidecar.PinFileInfo(info) || !filepath.IsAbs(point.cwd) || filepath.Clean(point.cwd) != point.cwd {
		return
	}
	root, err := filepath.EvalSymlinks(point.root)
	if err != nil {
		return
	}
	cwd, err := filepath.EvalSymlinks(point.cwd)
	if err != nil {
		return
	}
	relative, err := filepath.Rel(root, cwd)
	if err != nil || !filepath.IsLocal(relative) {
		return
	}
	// The host pins its resolved root and the original spelling used
	// by FileFolderIds. Resolving that spelling here would lose the key.
	_ = host.WatchCheckedFilePaths(point.cwd, self.home, cwd, info, func(root string, changed func(string)) (func(), error) {
		return self.fileWatch(root, self.settings.FileEventDirectoryCount, &IngestFileWatchSink{Change: func(change *IngestFileChange) { changed(change.Path) }, Lost: func() { changed("") }})
	})
}
