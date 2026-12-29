//go:build !ios_extension && !sidecar_http

// What there is, for an answer that has nothing else to give (DESIGN-COMPUTE §31.5): the repositories that a call may read,
// and where a search that found nothing looked.
package sidecar

import (
	"cmp"
	"context"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A repository that a call may read, as the tools name it.
type harnessReadableRepo struct {
	repoId Id
	// Its name, and id:<id> where it has none, where another has the same, and where the name is no part of a path.
	name string
	kind protocol.RepoKind
}

// The repositories with a person's files that a call may read at now, in the order of their names. Nothing else is told
// of: not that another one stands, nor its name.
func harnessReadableRepos(ctx context.Context, network harnessDesignNetwork, now time.Time) []*harnessReadableRepo {
	repos := []*harnessReadableRepo{}
	if network == nil {
		return repos
	}
	names := map[Id]string{}
	if named, ok := network.(harnessNamedNetwork); ok {
		// without them the ids still open the repositories
		if read, err := named.repoNames(ctx); err == nil {
			names = read
		}
	}
	nameCounts := map[string]int{}
	for _, repoId := range network.RepoIds() {
		kind := network.RepoKind(repoId)
		if !slices.Contains(scriptOpenKinds, kind) || harnessDesignAllow(network, now, harnessDesignRepoAccess(repoId, scriptReads)) != nil ||
			harnessGuard([]harnessGuardTarget{harnessEvsTarget(ctx, network, repoId, harnessRepoName, "")}) != nil {
			continue
		}
		repo := &harnessReadableRepo{repoId: repoId, name: names[repoId], kind: kind}
		if repo.name == "" && kind != protocol.RepoKind_REPO_KIND_GENERAL {
			repo.name = harnessRepoKindName(kind)
		}
		nameCounts[repo.name] += 1
		repos = append(repos, repo)
	}
	for _, repo := range repos {
		if repo.name == "" || 1 < nameCounts[repo.name] || strings.Contains(repo.name, "/") {
			repo.name = "id:" + repo.repoId.String()
		}
	}
	slices.SortFunc(repos, func(a *harnessReadableRepo, b *harnessReadableRepo) int {
		// the ones that have a name first
		return cmp.Or(cmp.Compare(strings.Count(a.name, "id:"), strings.Count(b.name, "id:")), strings.Compare(a.name, b.name))
	})
	return repos
}

// The names of the repositories that the call's agent can clone, git's own: none where it can't be told now.
func harnessClonableRepoNames(ctx context.Context, network harnessDesignNetwork, now time.Time) []string {
	names, kinds := []string{}, map[Id]protocol.RepoKind{}
	repos := harnessReadableRepos(ctx, network, now)
	for _, repo := range repos {
		if EvsRepoKindHasRemote(repo.kind) {
			kinds[repo.repoId] = repo.kind
		}
	}
	if len(kinds) == 0 {
		return names
	}
	remotes := network.EvsRepoRemotes(kinds)
	for _, repo := range repos {
		if remotes[repo.repoId].RefMode == scriptRefModeGit {
			names = append(names, repo.name)
		}
	}
	return names
}

// A search that found nothing: what it looked at, from which its answer says what else there is.
type harnessEmptySearch struct {
	harness   *Harness
	workspace *harnessWorkspace
	// The folder of the workspace that was searched, "." for all of it, "" where only the network was.
	folder string
	// The network was searched, or a part of it that the call named.
	network bool
	// Names were searched, and not what is in the files.
	names bool
	// The words that all have to be in a name.
	query string
}

// The lines after the search's own first one, none where that says it all. Only what this call may read is named.
func (self *harnessEmptySearch) lines(ctx context.Context) []string {
	lines := []string{}
	if 1 < len(strings.Fields(self.query)) {
		lines = append(lines, "Every word of the query has to fit, with OR between them too: try one word at a time.")
	}
	folders := harnessEvsFolders(ctx, self.harness)
	workspace := ""
	switch {
	case self.folder == "":
	case harnessWorkspaceEmpty(self.workspace):
		workspace = "the workspace, which is empty"
	case self.folder != ".":
		workspace = strconv.Quote(self.folder) + " of the workspace"
	case 0 < len(folders):
		workspace = "the workspace"
	}
	call, _ := HarnessCallFromContext(ctx)
	scripts := harnessCallHasTool(call, self.harness, HarnessToolUrBash)
	switch {
	case self.network:
		if workspace != "" && 0 < len(folders) {
			lines = append(lines, "Looked at the names of files in "+workspace+", and in "+harnessPlainNames(folders)+".")
		}
		if self.names && scripts {
			lines = append(lines, "To look inside files, use ur_bash: grep -ril <word> /evs")
		}
	case workspace != "":
		line := "Looked only in " + workspace + "."
		if 0 < len(folders) {
			line += " Your person's repositories are " + harnessPlainNames(folders)
			switch {
			case self.names:
				line += ", whose names everywhere:true searches too"
			case scripts:
				line += ", which ur_bash searches: grep -rin <word> /evs"
			}
		}
		lines = append(lines, line)
	}
	return lines
}

// ls's answer for a folder of the workspace that holds nothing. For the workspace itself it names what there is elsewhere,
// since an agent looks there for its person's files.
func harnessEmptyFolderText(ctx context.Context, held string) string {
	const empty = "(empty directory)"
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.agent == nil || held != "." {
		return empty
	}
	folders := harnessEvsFolders(ctx, call.agent.harness)
	if len(folders) == 0 {
		return empty
	}
	return empty + "\nYour person's repositories are not in the workspace: " + harnessPlainNames(folders)
}

// The folders of /evs that the call may read, none for a Harness without a network.
func harnessEvsFolders(ctx context.Context, harness *Harness) []string {
	folders := []string{}
	if harness == nil || harness.network == nil || harness.clock == nil {
		return folders
	}
	for _, repo := range harnessReadableRepos(ctx, harness.network, harness.clock.Now()) {
		folders = append(folders, "/evs/"+repo.name)
	}
	return folders
}

// Whether a workspace holds nothing, false where that can't be read.
func harnessWorkspaceEmpty(workspace *harnessWorkspace) bool {
	if workspace == nil {
		return false
	}
	entries, err := fs.ReadDir(workspace.walkFS(), ".")
	return err == nil && len(entries) == 0
}

// Whether the call's agent has the tool, or could load it.
func harnessCallHasTool(call *HarnessCall, harness *Harness, name string) bool {
	if call == nil || harness == nil || harness.tools == nil {
		return false
	}
	if call.agent != nil && call.agent.toolSet != nil {
		_, _, held := call.agent.toolSet.tool(name)
		return held
	}
	_, _, registered := harness.tools.Tool(name, call.Profile())
	return registered
}
