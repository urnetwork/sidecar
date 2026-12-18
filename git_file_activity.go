//go:build !ios_extension && !sidecar_http && !js

// Collect the workspace mutations Git actually performs. An index write,
// a pathspec or a printed message alone cannot prove a move or deletion.
package sidecar

import (
	"os"
	"path"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// One local command owns its worktree and this bounded list. The recorder
// sees the list only after both the command and the names rescan succeed.
type gitFileActivity struct {
	GitFileSystem
	workspace *harnessWorkspace
	dir       string
	agentId   Id
	links     []*protocol.FileLink
}

// The worktree has checked its own paths. Require an eligible spelling
// in the agent's workspace too, excluding Git's private files.
func (self *gitFileActivity) name(relative string) string {
	name := path.Join(self.dir, relative)
	if held, err := harnessWorkspacePath(name); err != nil || held != name || !indexNameAllowed(held) {
		return ""
	}
	return name
}

// Remember only a known regular file whose object and metadata still
// match the indexed row. Never open a path to supply a missing hash.
func (self *gitFileActivity) capture(source, target string) {
	settings := DefaultRecordBodySettings()
	if len(self.links) >= min(settings.ToolPathCount, settings.FileLinkCount) || self.agentId == (Id{}) {
		return
	}
	names := &self.workspace.names
	names.stateLock.Lock()
	row, deviceId := names.paths[source], names.deviceId
	names.stateLock.Unlock()
	if row == nil || row.info == nil || row.file.Kind != "file" || row.file.FileId == (Id{}) || deviceId == (Id{}) {
		return
	}
	relative := source
	if self.dir != "." {
		relative = strings.TrimPrefix(source, self.dir+"/")
	}
	info, err := self.Lstat(relative)
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(info, row.info) || info.Size() != row.info.Size() || !info.ModTime().Equal(row.info.ModTime()) {
		return
	}
	kind := uint32(5)
	if target == "" {
		kind, target = 6, source
	}
	link := &protocol.FileLink{Kind: kind, Who: 2, AgentId: self.agentId.Bytes(), Where: 2, SidecarId: deviceId.Bytes(), FileId: row.file.FileId.Bytes(), Written: source, Path: target, Sha256: row.digest}
	if recordFileLinkValid(link, settings) {
		self.links = append(self.links, link)
	}
}

// Use the same mutation order as the workspace's file tools, taking two
// locks in lexical order so simultaneous moves cannot wait on one another.
func (self *gitFileActivity) Rename(oldName, newName string) error {
	from, to := self.name(oldName), self.name(newName)
	if from == "" || to == "" || from == to {
		return self.GitFileSystem.Rename(oldName, newName)
	}
	return self.workspace.withMutation(min(from, to), func() error {
		return self.workspace.withMutation(max(from, to), func() error {
			if info, err := self.Lstat(oldName); err == nil && info.IsDir() {
				var paths []string
				for name, row := range self.workspace.names.snapshot().paths {
					if strings.HasPrefix(name, from+"/") && row.file.Kind == "file" {
						paths = append(paths, name)
					}
				}
				slices.Sort(paths)
				for _, name := range paths {
					self.capture(name, to+strings.TrimPrefix(name, from))
				}
			} else {
				self.capture(from, to)
			}
			return self.GitFileSystem.Rename(oldName, newName)
		})
	})
}

// A cached removal never reaches this file-system operation. The index's
// own locks and pruned directories are excluded as well.
func (self *gitFileActivity) Remove(name string) error {
	held := self.name(name)
	if held == "" {
		return self.GitFileSystem.Remove(name)
	}
	return self.workspace.withMutation(held, func() error {
		self.capture(held, "")
		return self.GitFileSystem.Remove(name)
	})
}

// The completed rescan must confirm the same device, disappearance of the
// old name and, for a move, the same identity at the destination.
func (self *gitFileActivity) publish(call *HarnessCall) {
	if len(self.links) == 0 {
		return
	}
	current := self.workspace.names.snapshot()
	var links []*protocol.FileLink
	for _, link := range self.links {
		if current.deviceId != Id(link.SidecarId) || current.paths[link.Written] != nil {
			continue
		}
		if link.Kind == 5 {
			row := current.paths[link.Path]
			if row == nil || row.file.Kind != "file" || row.file.FileId != Id(link.FileId) {
				continue
			}
		}
		links = append(links, link)
	}
	call.noteFileActivity(&self.workspace.names, links...)
}
