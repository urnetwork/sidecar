//go:build !ios_extension && !sidecar_http

// Publication is shared by the native worktree and the page's memory
// workspace. Each supplies its own evidence for the actual mutation.
package sidecar

import "github.com/urnetwork/sidecar/protocol"

// One local command owns its worktree and this bounded list. The recorder
// sees the list only after both the command and the names rescan succeed.
type gitFileActivity struct {
	GitFileSystem
	workspace *harnessWorkspace
	dir       string
	agentId   Id
	links     []*protocol.FileLink
}

// Construct a link only from a proven, previously indexed file. The
// size and identity checks happen before this immutable row is used.
func (self *gitFileActivity) remember(source, target string, row *fileCandidate, deviceId Id) {
	settings := DefaultRecordBodySettings()
	if len(self.links) >= min(settings.ToolPathCount, settings.FileLinkCount) || self.agentId == (Id{}) ||
		row == nil || row.file == nil || row.file.Kind != "file" || row.file.FileId == (Id{}) || deviceId == (Id{}) {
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
