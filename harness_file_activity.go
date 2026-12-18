//go:build !ios_extension && !sidecar_http

// Structured activity is recorded only after the tool confirms the read
// or write. An argument that failed to execute is just a mention.
package sidecar

import (
	"context"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Model-supplied call ids are local to one agent's run. Other agents can
// share this workspace, and a later run can reuse an earlier call id.
type fileActivityKey struct {
	agentId Id
	runId   Id
	callId  string
}

// Calls without a verified run cannot contribute activity to its journal.
func (self *HarnessCall) fileActivityKey() fileActivityKey {
	if self.Run() == nil {
		return fileActivityKey{}
	}
	return fileActivityKey{agentId: self.AgentId(), runId: self.Run().Id(), callId: self.ToolCallId()}
}

// One successful tool call, consumed by the recorder under its own id.
func (self *workspaceNames) activity(key fileActivityKey, links ...*protocol.FileLink) {
	if key.callId == "" || key.runId == (Id{}) || key.agentId == (Id{}) || len(links) == 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.calls == nil {
		self.calls = map[fileActivityKey][]*protocol.FileLink{}
	}
	self.calls[key] = links
}

// Never attribute one call's file to another by arrival time.
func (self *workspaceNames) takeActivity(key fileActivityKey) []*protocol.FileLink {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	links := self.calls[key]
	delete(self.calls, key)
	var held []*protocol.FileLink
	for _, link := range links {
		if link == nil || link.Where == 2 && (len(link.SidecarId) != len(Id{}) || self.deviceId == (Id{}) || Id(link.SidecarId) != self.deviceId) {
			continue
		}
		held = append(held, link)
	}
	return held
}

// Direct workspace activity names a path, even without an extension.
func (self *workspaceNames) localActivity(ctx context.Context, callId, held string, kind uint32) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || callId == "" || callId != call.ToolCallId() {
		return
	}
	snapshot := self.snapshot()
	row := snapshot.paths[held]
	if row == nil {
		return
	}
	link := &protocol.FileLink{Kind: kind, Who: 2, AgentId: call.AgentId().Bytes(), Where: 2, SidecarId: snapshot.deviceId.Bytes(), FileId: row.file.FileId.Bytes(), Written: held, Path: held, Sha256: row.digest}
	self.activity(call.fileActivityKey(), link)
}

// Cache only paths whose read guard succeeded. A later query resolves
// each link through a newly authorized snapshot, never these spellings.
func (self *workspaceNames) rememberRepos(rows []*fileCandidate) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.remotes == nil {
		self.remotes = map[string]*fileCandidate{}
	}
	for _, row := range rows {
		if row.scope.where == 1 && row.file.FileId != (Id{}) && !row.file.Tainted && !row.file.Outside {
			self.remotes[row.file.Path] = row
		}
	}
}

// A ref read or push can race another writer. Attach an identity only
// when its signed entry version agrees with the completed operation.
func harnessEvsActivity(ctx context.Context, call *HarnessCall, network harnessDesignNetwork, repoId Id, ref, name string, version uint64, kind uint32) {
	if call == nil || call.workspace == nil || call.ToolCallId() == "" || network.RepoKind(repoId) != protocol.RepoKind_REPO_KIND_GENERAL {
		return
	}
	target := harnessEvsTarget(ctx, network, repoId, harnessRepoRead, name)
	if ref != "" {
		target.Ref = ref
	}
	if harnessGuard([]harnessGuardTarget{target}) != nil {
		return
	}
	remote, ok := network.EvsRepoRemotes(map[Id]protocol.RepoKind{repoId: protocol.RepoKind_REPO_KIND_GENERAL})[repoId]
	if !ok || remote.Url == "" {
		return
	}
	source, ok := network.EvsRepo(repoId).(interface {
		FileNames(context.Context, []byte, bool) (*FileNames, error)
	})
	if !ok {
		return
	}
	var branch []byte
	if ref != "" {
		branch = []byte(ref)
		remote.Url += "@" + ref
	}
	snapshot, err := source.FileNames(ctx, branch, remote.RefMode == "git")
	if err != nil || snapshot.RepoId != repoId {
		return
	}
	for _, file := range snapshot.Files {
		if file.Path != name || file.Version != version || file.FileId == (Id{}) {
			continue
		}
		display := *file
		display.Path = remote.Url + "/" + name
		row := &fileCandidate{scope: fileScope{where: 1, repoId: repoId, refId: snapshot.RefId}, file: &display, folded: fileFoldName(name)}
		call.workspace.names.rememberRepos([]*fileCandidate{row})
		call.workspace.names.activity(call.fileActivityKey(), &protocol.FileLink{Kind: kind, Who: 2, AgentId: call.AgentId().Bytes(), Where: 1, RepoId: repoId.Bytes(), RefId: snapshot.RefId.Bytes(), FileId: file.FileId.Bytes(), Written: name, Path: name, Version: version})
		return
	}
}

// Local turns can use the new activity immediately, even before a
// companion push. A failed redaction drops the activity entirely.
func (self *harnessRecorder) fileActivity(node *HarnessJournalNode, agentId Id, callId string, now time.Time) ([]*protocol.FileLink, []string) {
	if node.names == nil {
		return nil, nil
	}
	var links []*protocol.FileLink
	var paths []string
	settings := DefaultRecordBodySettings()
	key := fileActivityKey{agentId: agentId, runId: node.RunId, callId: callId}
	for _, link := range node.names.takeActivity(key) {
		if !recordFileLinkValid(link, settings) || link.Who != 2 || agentId == (Id{}) || Id(link.AgentId) != agentId {
			continue
		}
		if self.redact(link.Path) != link.Path || self.redact(link.Written) != link.Written {
			continue
		}
		links = append(links, link)
		paths = append(paths, link.Path)
		if len(links) == min(settings.ToolPathCount, settings.FileLinkCount) {
			break
		}
	}
	if len(links) != 0 {
		node.names.remember([]fileWords{{paths: paths}}, links, now, node.Tainted, node.Marks != 0)
	}
	return links, paths
}

// A canonical uri is a distinct exact spelling. The basename participates
// in the same ambiguity rule as local files.
func (self *FileLinkIndex) addRemote(row *fileCandidate) {
	if !strings.HasPrefix(row.file.Path, "ur://") {
		return
	}
	file := *row.file
	_, inside, ok := strings.Cut(strings.TrimPrefix(file.Path, "ur://"), "/")
	if !ok {
		return
	}
	_, relative, ok := strings.Cut(inside, "/")
	if !ok || !indexNameAllowed(relative) {
		return
	}
	if self.paths == nil {
		self.paths = map[string]*fileSpelling{}
		self.bare = map[string]*fileSpelling{}
	}
	spelling := &fileSpelling{key: fileIdentity{scope: row.scope, id: file.FileId}, name: relative, version: file.Version}
	self.paths[file.Path] = spelling
	parts := strings.Split(relative, "/")
	base := parts[len(parts)-1]
	if _, ok := self.bare[base]; ok {
		self.bare[base] = nil
	} else {
		self.bare[base] = spelling
	}
}
