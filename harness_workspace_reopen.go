//go:build !ios_extension && !sidecar_http

// The workspace a run taken up again goes on in (DESIGN-COMPUTE §7.5, §24.7; owner decision 1168): its own folder as it
// left it, where it still stands on this device, so a commit that wasn't pushed when the app was closed is still there.
//
//	named     the run's sealed record names the folder by its last part, and it is looked for where workspaces stand now
//	shared    a child that worked in its parent's workspace does so again
//	held      a folder another process works in refuses the reopening, and the run stays registered
//	gone      a folder that isn't there, or isn't this user's own directory, is replaced by an empty one
//	said      before its next model call the agent hears which of the two it is, but for a folder it left empty
//
// The browser's workspace is memory, so there it is always gone.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
)

// What an agent hears of its workspace after its run was taken up again. Trusted: no name or content is in either.
const (
	harnessWorkspaceStandsNote = "This session was taken up again after a restart. Your files are still in your working folder, as you left them."
	harnessWorkspaceGoneNote   = "This session was taken up again after a restart. Your earlier working folder is gone, and with it any files in it and any commits you hadn't pushed. You start with an empty folder."
)

// The production registry names each run's workspace folder.
type harnessWorkspaceRegistry interface {
	// The rest of the run's record stays as it stands.
	workspaceUpdate(runId Id, name string) error
	// Every folder named, an error where a record doesn't read.
	workspaceNames() (map[string]bool, error)
}

// A network whose outside repositories' stores go with their last worktree.
type harnessGitStoreLeaver interface {
	leaveGitHostStores(ctx context.Context)
}

// The workspace a reopened run goes on in.
type harnessReopenedWorkspace struct {
	ref *harnessWorkspaceRef
	// What its agent hears of it, "" for nothing.
	note string
	// It is an agent's that is open already.
	shared bool
	// It is the run's own folder, as it left it.
	taken bool
}

// The workspace open goes on in, as the file header says.
func (self *Harness) reopenWorkspace(ctx context.Context, open *harnessOpenRun) (*harnessReopenedWorkspace, error) {
	if self.profile() != HarnessProfileLocal {
		// a container's files are its own to keep
		workspace, err := self.agentWorkspace(ctx)
		if err != nil {
			return nil, err
		}
		return &harnessReopenedWorkspace{ref: &harnessWorkspaceRef{workspace: workspace, owners: 1}}, nil
	}
	named := harnessWorkspaceFolderName(open.Workspace)
	// the note where the folder stands
	stands := func(workspace *harnessWorkspace) string {
		if workspace.empty() {
			return ""
		}
		return harnessWorkspaceStandsNote
	}
	if ref := self.sharedWorkspace(open); ref != nil {
		reopened := &harnessReopenedWorkspace{ref: ref, note: harnessWorkspaceGoneNote, shared: true}
		if named && ref.workspace.folderName() == open.Workspace {
			reopened.note = stands(ref.workspace)
		}
		return reopened, nil
	}
	args := self.workspaceArgs()
	if named {
		workspace, err := takeHarnessWorkspace(args, open.Workspace)
		if err == nil {
			return &harnessReopenedWorkspace{ref: &harnessWorkspaceRef{workspace: workspace, owners: 1}, note: stands(workspace), taken: true}, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	workspace, err := newHarnessWorkspace(args)
	if err != nil {
		return nil, err
	}
	return &harnessReopenedWorkspace{ref: &harnessWorkspaceRef{workspace: workspace, owners: 1}, note: harnessWorkspaceGoneNote}, nil
}

// The workspace of an open agent that open goes on in: the one with the folder its record names, or its parent's where
// it shared that. Nil for none.
func (self *Harness) sharedWorkspace(open *harnessOpenRun) *harnessWorkspaceRef {
	ref := func() *harnessWorkspaceRef {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if harnessWorkspaceFolderName(open.Workspace) {
			for _, agent := range self.agents {
				if agent.workspace.folderName() == open.Workspace {
					return agent.workspaceRef
				}
			}
		}
		if open.SharedWorkspace && open.Parent != nil {
			if parent := self.agents[*open.Parent]; parent != nil {
				return parent.workspaceRef
			}
		}
		return nil
	}()
	if ref == nil {
		return nil
	}
	held, err := ref.acquire()
	if err != nil {
		// it is closing: the folder is taken, or refused, as any other
		return nil
	}
	return held
}

// Names the folder in the run's record where it is another than the record's.
func (self *harnessReopenedWorkspace) register(harness *Harness, open *harnessOpenRun) error {
	name := self.ref.workspace.folderName()
	registry, ok := harness.openRuns.(harnessWorkspaceRegistry)
	if !ok || name == open.Workspace {
		return nil
	}
	return registry.workspaceUpdate(open.RunId, name)
}

// Lets go of the workspace of a run that did not reopen: it stays as it was, and an empty one made for it goes.
func (self *harnessReopenedWorkspace) abandon() error {
	if self.shared || self.taken {
		return self.ref.leave(harnessRunStays)
	}
	return self.ref.workspace.Remove()
}

// Has the workspace's folder say whose it is.
func (self *harnessAgent) nameWorkspace() {
	if self.profile != HarnessProfileLocal {
		return
	}
	if err := self.workspace.leftBy(&harnessFolderSession{RunId: self.run.Id(), AgentId: self.id, Name: self.name, Tainted: true}); err != nil {
		// a path may be in the error, so it is not said (I-13)
		self.harness.log.Warningf("[harness]a workspace's lock file was not written")
	}
}

// Tells a reopened agent of its workspace, once.
func (self *harnessAgent) tellWorkspace(ctx context.Context, messages *[]*HarnessPiMessage) error {
	note := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.workspaceNote
	}()
	if note == "" {
		return nil
	}
	if err := self.steerAmplifier(ctx, nil, note, messages); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.workspaceNote = ""
	return nil
}
