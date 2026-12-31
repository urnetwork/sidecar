//go:build !ios_extension && !sidecar_http

// What there is, for an answer that has nothing else to give (DESIGN-COMPUTE §31.5): the repositories that a call could
// clone, and where a search that found nothing looked. evs_repo_named_words.go has the repositories that it can read.
package sidecar

import (
	"context"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// How many repositories that this device hasn't opened yet an answer asks who writes them.
const harnessAskedRepoCount = 6

// The folders of the Git repositories that a call may read, and of those that have no commit yet.
func harnessGitFolders(ctx context.Context, network harnessDesignNetwork, now time.Time) []string {
	names := []string{}
	places, gitIds := harnessGitRepoIds(ctx, network, now)
	for _, repoId := range gitIds {
		names = append(names, places.Path(repoId, ""))
	}
	return names
}

// The same repositories, and the places that name them. One whose writer isn't known is among them.
func harnessGitRepoIds(ctx context.Context, network harnessDesignNetwork, now time.Time) (places *EvsPlaces, gitIds []Id) {
	kinds := map[Id]protocol.RepoKind{}
	if network == nil {
		return nil, nil
	}
	places = harnessPlacesOf(ctx, network, now)
	repoIds := places.readableIds()
	for _, repoId := range repoIds {
		if kind := network.RepoKind(repoId); EvsRepoKindHasRemote(kind) {
			kinds[repoId] = kind
		}
	}
	if len(kinds) == 0 {
		return places, nil
	}
	remotes, askedCount := network.EvsRepoRemotes(kinds), 0
	for _, repoId := range repoIds {
		mode := remotes[repoId].RefMode
		if mode == "" && kinds[repoId] == protocol.RepoKind_REPO_KIND_GENERAL && askedCount < harnessAskedRepoCount {
			askedCount += 1
			mode = harnessRepoMode(ctx, network, repoId)
		}
		if mode == scriptRefModeGit || mode == "" && kinds[repoId] == protocol.RepoKind_REPO_KIND_GENERAL {
			gitIds = append(gitIds, repoId)
		}
	}
	return places, gitIds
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
	lines := findWordsNotice(self.query)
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

// How a search of names reads a query of more than one word, none for any other.
func findWordsNotice(query string) []string {
	if len(strings.Fields(query)) < 2 {
		return []string{}
	}
	return []string{"Every word of the query has to fit, with OR between them too: try one word at a time."}
}

// The folders of /evs that the call may read, none for a Harness without a network.
func harnessEvsFolders(ctx context.Context, harness *Harness) []string {
	if harness == nil || harness.network == nil || harness.clock == nil {
		return []string{}
	}
	return harnessPlacesOf(ctx, harness.network, harness.clock.Now()).readableFolders()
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
