//go:build !ios_extension && !sidecar_http && !js

// Only retained turns in the signed member's own held vault can supply
// links. Every displayed spelling comes from a currently authorized name.
package sidecar

import (
	"context"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The signed membership and the caller's live Harness have the same
// lifetime as this one search. No object body or listing is fetched.
type sessionSearchAccess struct {
	sidecar    *Sidecar
	secret     func([]byte) bool
	workspaces map[Id]*sessionSearchWorkspace
	repos      map[fileScope]map[Id]string
}

// A member can have two agents with the same relative spelling.
type sessionSearchWorkspace struct {
	device Id
	paths  map[Id]string
}

// Failure to load redaction policy withholds links, including from the
// matcher. It never grants access to another device's file system.
func (self *Sidecar) sessionFileAccess() *sessionSearchAccess {
	if self.settings == nil || self.settings.Mcp == nil {
		return nil
	}
	secret, err := (&harnessSidecarNetwork{sidecar: self}).SecretMatcher()
	if err != nil || secret == nil {
		return nil
	}
	return &sessionSearchAccess{sidecar: self, secret: secret, workspaces: map[Id]*sessionSearchWorkspace{}, repos: map[fileScope]map[Id]string{}}
}

// Resolve by identity so a new file reusing the same name cannot inherit
// the earlier file's history. A workspace must still be open on this host.
func (self *sessionSearchAccess) workspace(agentId Id) *sessionSearchWorkspace {
	if current, ok := self.workspaces[agentId]; ok {
		return current
	}
	self.workspaces[agentId] = nil
	target, err := self.sidecar.fileWorkspace(agentId.String(), self.sidecar.fileEditorSettings())
	if err != nil {
		return nil
	}
	snapshot := target.agent.workspace.names.snapshot()
	held := &sessionSearchWorkspace{device: snapshot.deviceId, paths: map[Id]string{}}
	for path, row := range snapshot.paths {
		if row != nil && row.file != nil && row.file.Kind == "file" && !row.file.Outside && indexNameAllowed(path) {
			held.paths[row.file.FileId] = path
		}
	}
	self.workspaces[agentId] = held
	return held
}

// Use the sealed current names partition only. Prefix-protected repos,
// mailboxes and unheld or ambiguous refs supply no derived spelling.
func (self *sessionSearchAccess) repo(ctx context.Context, scope fileScope, link *protocol.FileLink) map[Id]string {
	if current, ok := self.repos[scope]; ok {
		return current
	}
	candidate := link.Path
	if !isEvsPlaceText(candidate) {
		candidate = link.Written
	}
	network := &harnessSidecarNetwork{sidecar: self.sidecar}
	if !isEvsPlaceText(candidate) {
		// a tool's link says its path in the repo it named. One on another ref than the repo's first resolves to none below.
		remote, ok := network.EvsRepoRemotes(map[Id]protocol.RepoKind{scope.repoId: protocol.RepoKind_REPO_KIND_GENERAL})[scope.repoId]
		if !ok || remote.Url == "" {
			return nil
		}
		candidate = remote.Url + "/" + link.Path
	}
	file, err := self.sidecar.fileTarget("", self.sidecar.fileAddress(ctx, candidate), self.sidecar.fileEditorSettings())
	target, ok := file.(*fileEvsTarget)
	if err != nil || !ok || target.repoId != scope.repoId {
		return nil
	}
	if harnessDesignAllow(network, self.sidecar.clock.Now(), harnessDesignRepoAccess(scope.repoId, protocol.AclAction_ACL_ACTION_READ)) != nil {
		return nil
	}
	client := self.sidecar.EvsClient()
	if client == nil {
		return nil
	}
	repo := client.Repo(scope.repoId)
	row, err := repo.repoRow()
	if err != nil || row.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || AclRepoIsInbox(row) || len(row.GetPrefixRules()) != 0 {
		return nil
	}
	var ref []byte
	if target.ref != "" {
		ref = []byte(target.ref)
	}
	id, err := repo.resolveRefId(ctx, ref, nil)
	if err != nil || id != scope.refId {
		return nil
	}
	self.repos[scope] = nil
	names, err := repo.heldFileNames(scope.refId, "offline")
	if err != nil || names.RepoId != scope.repoId || names.RefId != scope.refId {
		return nil
	}
	paths := map[Id]string{}
	for _, name := range names.Files {
		if name == nil || name.Kind != "file" || name.Outside || name.Tainted || !indexNameAllowed(name.Path) {
			continue
		}
		if harnessGuardRecipientPath(name.Path) || MailAgentGroupPath(name.Path) || harnessGuardAgentsInboxPath(name.Path) {
			continue
		}
		guard := harnessEvsTarget(ctx, network, scope.repoId, harnessRepoRead, name.Path)
		if target.ref != "" {
			guard.Ref = target.ref
		}
		if harnessGuard([]harnessGuardTarget{guard}) == nil {
			paths[name.FileId] = target.remote + "/" + name.Path
		}
	}
	self.repos[scope] = paths
	return paths
}

// The first appearance of each link determines its order in the UI.
type sessionSearchFiles struct {
	access *sessionSearchAccess
	agent  *Id
	limit  int
	paths  []string
}

// Bind one authorized lookup cache to this search and its own agent to
// each run. A missing policy still permits the held-text search.
func (self *Sidecar) sessionMemberFileSearch() func(*Id) sessionSearchFileMatcher {
	access := self.sessionFileAccess()
	if access == nil {
		return nil
	}
	limit := DefaultFileFindSettings().LinkCount
	return func(agent *Id) sessionSearchFileMatcher {
		return &sessionSearchFiles{access: access, agent: agent, limit: limit}
	}
}

// The native result keeps the bounded display order.
func (self *sessionSearchFiles) resolvedPaths() []string {
	return self.paths
}

// A mention by itself never authorizes a path. Unheld and revoked names
// are absent even when the interface still shows the original text.
func (self *sessionSearchFiles) add(ctx context.Context, link *protocol.FileLink) string {
	key, ok := fileLinkIdentity(link)
	if !ok || self.access == nil || ctx.Err() != nil {
		return ""
	}
	var name string
	switch key.scope.where {
	case 1:
		name = self.access.repo(ctx, key.scope, link)[key.id]
	case 2:
		if self.agent == nil {
			return ""
		}
		held := self.access.workspace(*self.agent)
		if held == nil || held.device != key.scope.deviceId {
			return ""
		}
		name = held.paths[key.id]
	}
	if name == "" || strings.ContainsAny(name, "\r\n\x00") || self.access.secret([]byte(name)) {
		return ""
	}
	if len(self.paths) < self.limit && !slices.Contains(self.paths, name) {
		self.paths = append(self.paths, name)
	}
	return name
}
