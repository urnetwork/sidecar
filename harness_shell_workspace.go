//go:build !ios_extension && !sidecar_http

// The agent's workspace as the folder that its scripts call /tmp (DESIGN-COMPUTE §31.5, §61.7): what a script writes there
// is what read, edit and git find, and a clone that git made is there for the next script.
//
//	.git     git's own, whatever command asks and whatever link leads there: a script may read it. Else one could point
//	         a clone's push at another repository, or take away the mark on what came from outside (gitMarkUntrusted)
//	size     what a script writes counts against the workspace's limit
//	page     ur.io's page keeps a workspace in memory. Scripts have a /tmp of their own there, and the tools say so
//	taint    the run's: what a script reads marks the run before the script sees it, so what it keeps here is a tainted
//	         run's, as a file that write made is

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// The workspace of an agent as a script has it.
type HarnessScriptWorkspace struct {
	// The folder on this device's disk. No link in it may lead a script out.
	Directory string
	// Nil for a folder that is no agent's, which has no limit and no review.
	workspace *harnessWorkspace
	ctx       context.Context
	// Whether the script changed any file.
	wrote atomic.Bool

	linksLock sync.Mutex
}

// The call's workspace for its script, nil where it has none on this device's disk.
func harnessScriptWorkspace(ctx context.Context, workspace *harnessWorkspace) *HarnessScriptWorkspace {
	if !harnessShellHolds(workspace) || workspace.usable() != nil {
		return nil
	}
	return &HarnessScriptWorkspace{Directory: workspace.HostPath(), workspace: workspace, ctx: ctx}
}

// Whether scripts have the workspace as their /tmp.
func harnessShellHolds(workspace *harnessWorkspace) bool {
	return workspace != nil && !workspace.inContainer() && workspace.HostPath() != ""
}

// Whether a name in the folder is that of the working copies of /evs (harness_copies.go) or is in it.
func (*HarnessScriptWorkspace) IsCopies(name string) bool {
	return harnessInCopies(name)
}

// Whether a name in the folder is git's own, in any spelling that a disk opens as .git.
func (*HarnessScriptWorkspace) IsGit(name string) bool {
	return harnessInGit(name)
}

// Runs act while nothing else of ours makes or moves a link in the folder.
func (self *HarnessScriptWorkspace) HoldLinks(act func() error) error {
	self.linksLock.Lock()
	defer self.linksLock.Unlock()
	if self.workspace == nil {
		return act()
	}
	return self.workspace.holdLinks(act)
}

// Where a name in the folder lands with its links followed (harnessLinkedName).
func (*HarnessScriptWorkspace) Landed(name string, readlink func(name string) (string, error)) string {
	return harnessLinkedName(name, readlink)
}

// Whether a name in the folder is the mark of a clone that brought what others wrote, or a folder of git's that holds it.
func (*HarnessScriptWorkspace) HoldsMark(name string) bool {
	components := strings.Split(name, "/")
	at := slices.IndexFunc(components, harnessGitPathComponent)
	if at < 0 {
		return false
	}
	inside, mark := components[at+1:], strings.Split(gitUntrustedName, "/")[1:]
	return len(inside) <= len(mark) && slices.EqualFunc(inside, mark[:len(inside)], strings.EqualFold)
}

// Called before a script changes the file name, which a run's delivery review compares with what stands afterwards.
func (self *HarnessScriptWorkspace) Changing(name string) {
	self.wrote.Store(true)
	held, err := harnessWorkspacePath(name)
	if err != nil || self.workspace == nil {
		return
	}
	if call, ok := HarnessCallFromContext(self.ctx); ok {
		call.wroteScripted(held)
	}
	if info, _, err := self.workspace.Stat(held); err == nil && info.IsDir() || err != nil && !errors.Is(err, fs.ErrNotExist) {
		return
	}
	_ = self.workspace.withMutation(held, func() error {
		harnessKeepReviewBase(self.ctx, self.workspace, held)
		return nil
	})
}

// A path of a script's /tmp as the workspace's, where scripts have the workspace there.
func harnessShellPath(workspace *harnessWorkspace, given string) (held string, ok bool) {
	if !harnessInShellFolder(given) || !harnessShellHolds(workspace) {
		return "", false
	}
	held = strings.TrimLeft(strings.TrimPrefix(given, harnessShellFolder), "/")
	if held == "" {
		return ".", true
	}
	return held, true
}

// Whether a path stands in what scripts call /tmp.
func harnessInShellFolder(given string) bool {
	return given == harnessShellFolder || strings.HasPrefix(given, harnessShellFolder+"/")
}

// The path that a script has for one of the workspace.
func harnessScriptPath(held string) string {
	return path.Join(harnessShellFolder, held)
}
