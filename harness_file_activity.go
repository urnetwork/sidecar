//go:build !ios_extension && !sidecar_http

// Structured activity is recorded only after the tool confirms the read
// or write. An argument that failed to execute is just a mention.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"path"
	"slices"
	"strings"
	"sync/atomic"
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

// One execution owns one set of links. A tool result carries it to its
// own journal node, so two calls may have even the same model-supplied id.
type fileCallActivity struct {
	key      fileActivityKey
	names    *workspaceNames
	links    []*protocol.FileLink
	consumed atomic.Bool
}

// Attach activity to the actual call, never to a shared workspace slot.
func (self *HarnessCall) noteFileActivity(names *workspaceNames, links ...*protocol.FileLink) {
	key := self.fileActivityKey()
	if key.callId == "" || key.runId == (Id{}) || key.agentId == (Id{}) || len(links) == 0 || self.workspace == nil || &self.workspace.names != names {
		return
	}
	self.files.Store(&fileCallActivity{key: key, names: names, links: links})
}

// A replay or a different agent, run, device or workspace is ineligible.
func (self *fileCallActivity) take(names *workspaceNames, key fileActivityKey) []*protocol.FileLink {
	if self == nil || names == nil || self.names != names || self.key != key || !self.consumed.CompareAndSwap(false, true) {
		return nil
	}
	links := self.links
	self.links = nil
	names.stateLock.Lock()
	deviceId := names.deviceId
	names.stateLock.Unlock()
	var held []*protocol.FileLink
	for _, link := range links {
		if link == nil || link.Where == 2 && (len(link.SidecarId) != len(Id{}) || deviceId == (Id{}) || Id(link.SidecarId) != deviceId) {
			continue
		}
		held = append(held, link)
	}
	return held
}

// The journal may refuse a node or have no recorder. Drop the unused
// payload without mutating the tool descriptor a journal may retain.
func (self *fileCallActivity) discard() {
	if self != nil && self.consumed.CompareAndSwap(false, true) {
		self.links = nil
	}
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
	link := &protocol.FileLink{Kind: kind, Who: 2, AgentId: call.AgentId().Bytes(), Where: snapshot.where(), SidecarId: snapshot.deviceId.Bytes(), FileId: row.file.FileId.Bytes(), Written: held, Path: held, Sha256: row.digest}
	call.noteFileActivity(self, link)
}

// Cache only paths whose read guard succeeded. A later query resolves
// each link through a newly authorized snapshot, never these spellings.
func (self *workspaceNames) rememberRepos(sets []*fileNameSet) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.remotes == nil {
		self.remotes = map[string]*fileCandidate{}
	}
	for _, set := range sets {
		if set.scope.where != 1 {
			continue
		}
		for _, layout := range set.layouts {
			for _, row := range layout.rows {
				file := row.file
				if file.FileId == (Id{}) || file.Tainted || file.Outside {
					continue
				}
				name := set.full(file.Path)
				if held := self.remotes[name]; held != nil && held.scope == set.scope && held.file.FileId == file.FileId && held.file.Version == file.Version {
					continue
				}
				display := *file
				display.Path = name
				self.remotes[name] = &fileCandidate{scope: set.scope, file: &display, folded: row.folded}
			}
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
		set := newFileNameSet(fileScope{where: 1, repoId: repoId, refId: snapshot.RefId}, remote.Url+"/", &fileCandidate{file: file, folded: fileFoldName(name)})
		call.workspace.names.rememberRepos([]*fileNameSet{set})
		call.noteFileActivity(&call.workspace.names, &protocol.FileLink{Kind: kind, Who: 2, AgentId: call.AgentId().Bytes(), Where: 1, RepoId: repoId.Bytes(), RefId: snapshot.RefId.Bytes(), FileId: file.FileId.Bytes(), Written: name, Path: name, Version: version})
		return
	}
}

// Local turns can use the new activity immediately, even before a
// companion push. A failed redaction drops the activity entirely.
func (self *harnessRecorder) fileActivity(node *HarnessJournalNode, agentId Id, callId string, now time.Time) ([]*protocol.FileLink, []string) {
	if node.names == nil || node.Tool == nil {
		return nil, nil
	}
	var links []*protocol.FileLink
	var paths []string
	settings := DefaultRecordBodySettings()
	key := fileActivityKey{agentId: agentId, runId: node.RunId, callId: callId}
	for _, link := range node.Tool.files.take(node.names, key) {
		if !recordFileLinkValid(link, settings) || link.Who != 2 || agentId == (Id{}) || Id(link.AgentId) != agentId {
			continue
		}
		if self.redact(node.RunId, "session_entry", link.Path) != link.Path || self.redact(node.RunId, "session_entry", link.Written) != link.Written {
			continue
		}
		links = append(links, link)
		paths = append(paths, link.Path)
		if len(links) == min(settings.ToolPathCount, settings.FileLinkCount) {
			break
		}
	}
	if len(links) != 0 {
		node.names.remember(node.session, []fileWords{{paths: paths}}, links, now, node.Tainted, node.Marks != 0)
	}
	return links, paths
}

// Text links to a file no tool has been to yet: by a ur:// name a message writes out, and by a bare name such as
// budget.md in the person's own words. Read the refs' names for it first, under the agent's own access. A name that does
// not read, or not in time, is text with no link. An agent's bare names link only what its session has met, so its every
// message does not wait for the repos.
func (self *harnessAgent) rememberMentions(ctx context.Context, entry *HarnessPiEntry) {
	names, message := self.workspaceNames(), entry.Message()
	if names == nil || self.harness.network == nil || message == nil || message.Role() != HarnessPiRoleUser && message.Role() != HarnessPiRoleAssistant {
		return
	}
	item, err := json.Marshal(entry)
	if err != nil || message.Role() == HarnessPiRoleAssistant && !bytes.Contains(item, []byte("ur://")) {
		return
	}
	settings := DefaultFileFindSettings()
	written, bare := names.unknownMentions(fileVisibleWords(item), settings.LinkCount)
	if len(written) == 0 && len(bare) == 0 {
		return
	}
	limit, cancel := context.WithTimeout(ctx, settings.MentionTimeout)
	defer cancel()
	repos := harnessFindRepos(limit, self.harness.network, self.harness.clock)
	for _, name := range written {
		sets, _, _, err := fileRepoSets(limit, FileFindArgs{Path: name}, repos)
		if err != nil {
			continue
		}
		for _, set := range sets {
			// A set that is still under the name has a folder's names, and the text names no one file.
			if set.under == "" {
				names.rememberRepos([]*fileNameSet{set})
			}
		}
	}
	if 0 < len(bare) {
		names.rememberRepos(fileBareNames(limit, repos, bare))
	}
}

// The names in words that the session has not met: the ur:// names written out, and the bare file names of the
// person's words.
func (self *workspaceNames) unknownMentions(words []fileWords, limit int) (written []string, bare map[string]bool) {
	var known *FileLinkIndex
	bare = map[string]bool{}
	for _, part := range words {
		for _, token := range fileMentionPattern.FindAllString(part.text, limit) {
			token = strings.TrimRight(token, ".:")
			name, explicit := strings.CutPrefix(token, "@")
			if strings.HasPrefix(name, "ur://") {
				if !self.remembers(name) && !slices.Contains(written, name) {
					written = append(written, name)
				}
				continue
			}
			if !part.user || explicit || !fileBareName(name) || !indexNameAllowed(name) {
				continue
			}
			if known == nil {
				known = self.linkIndex()
			}
			// a name the session has met stands for that file, or for none where it met two
			if _, met := known.bare[name]; !met {
				bare[name] = true
			}
		}
	}
	return written, bare
}

// The file of each bare name that exactly one file in the repos has (Q-FILE-7). The path guard is asked of the matches
// alone, since a network holds many more names.
func fileBareNames(ctx context.Context, repos []*FileFindRepo, bare map[string]bool) []*fileNameSet {
	found := map[string][]*fileNameSet{}
	offline := false
	for _, repo := range repos {
		if repo.Remote.Url == "" || !repo.Allow("") || repo.Away != nil && repo.Away(ctx, nil) != "" {
			continue
		}
		var snapshot *FileNames
		var err error
		if offline && repo.Held != nil {
			snapshot, err = repo.Held(ctx, nil)
		} else {
			snapshot, err = repo.Names(ctx, nil, repo.Remote.RefMode == "git")
		}
		if ctx.Err() != nil {
			// a repo not looked in can have a file of the name too
			return nil
		}
		if err != nil || !repo.Allow("") {
			continue
		}
		offline = offline || snapshot.OfflineSince != ""
		for _, file := range snapshot.Files {
			base := path.Base(file.Path)
			if !bare[base] || file.Kind == "folder" || !indexNameAllowed(file.Path) || !repo.Allow(file.Path) {
				continue
			}
			found[base] = append(found[base], newFileNameSet(fileScope{where: 1, repoId: snapshot.RepoId, refId: snapshot.RefId}, repo.Remote.Url+"/",
				&fileCandidate{file: file, folded: fileFoldName(file.Path)}))
		}
	}
	sets := []*fileNameSet{}
	for _, matches := range found {
		if len(matches) == 1 {
			sets = append(sets, matches[0])
		}
	}
	return sets
}

// Whether a name written out in full is known already.
func (self *workspaceNames) remembers(name string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.remotes[name] != nil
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
