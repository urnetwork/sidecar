//go:build !ios_extension && !sidecar_http

// The terminal may request the actual path only for a file already
// resident on this device and the same version the editor opened.
package sidecar

import "context"

// Scope is the workspace or repository. Default-branch Harness tools
// never wait on an unrelated branch or another agent's workspace.
type fileHoldKey struct {
	workspace *harnessWorkspace
	repo      Id
	ref       string
	path      string
}

// A folder added to the host is outside Harness write authority.
func fileHoldIdentity(target fileOpenTarget, base *fileEditorVersion) fileHoldKey {
	switch held := target.(type) {
	case *fileEvsTarget:
		return fileHoldKey{repo: held.repoId, ref: held.ref, path: base.link.Path}
	case *fileWorkspaceTarget:
		return fileHoldKey{workspace: held.agent.workspace, path: base.link.Path}
	}
	return fileHoldKey{}
}

// A new edit starts a new wait. A save or a leave releases all watchers
// of the exact interval they observed.
func (self *fileEditors) hold(editor *fileOpenSession, hold bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if hold && editor.released == nil {
		editor.released = make(chan struct{})
	}
	if !hold && editor.released != nil {
		close(editor.released)
		editor.released = nil
	}
}

// Capture hold and signal together, so a save immediately before
// harness.Wait starts still wakes the call.
func (self *fileEditors) held(device Id, key fileHoldKey) <-chan struct{} {
	if key.path == "" {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, editor := range self.sessions {
		if editor.device == device && editor.holdKey == key && editor.released != nil {
			return editor.released
		}
	}
	return nil
}

// The native target validates the path immediately before the terminal
// starts its editor and refreshes it after a possible atomic rename.
type fileInPlace interface {
	external(ctx context.Context, base *fileEditorVersion, finished bool) (*fileEditorVersion, error)
}

// An external editor has already saved in place. Record what changed
// without replaying a write over anything that arrived since it closed.
func (self *Sidecar) fileExternal(ctx context.Context, id string, finished bool) (*FileEditorResult, error) {
	editor, err := self.editor(id)
	if err != nil {
		return nil, err
	}
	session := editor.session
	if err := session.begin(); err != nil {
		return nil, err
	}
	defer session.end()
	if workspace, ok := editor.store.fileOpenTarget.(*fileWorkspaceTarget); ok && workspace.agent.workspace.HostPath() == "" {
		return nil, ErrFileHostAway
	}
	target, ok := editor.store.fileOpenTarget.(fileInPlace)
	if !ok || editor.external != finished || session.mine != nil || editor.store.checkpoint == nil {
		return nil, ErrFileEditorReadOnly
	}
	if !finished {
		session.setHold(true)
	} else {
		defer session.setHold(false)
		editor.external = false
	}
	revision, err := target.external(ctx, session.base, finished)
	if err != nil || revision == nil || revision.token == "" || (!finished && revision.token != session.base.token) {
		session.setHold(false)
		if err != nil {
			return nil, err
		}
		return nil, ErrFileVersionChanged
	}
	state := "unchanged"
	if !finished {
		editor.external = true
		state = "external"
	} else if revision.token != session.base.token {
		if err := self.recordFileChange(ctx, session.base, revision); err != nil {
			return nil, err
		}
		session.base = revision
		state = "saved"
	}
	name := revision.path
	if workspace, ok := editor.store.fileOpenTarget.(*fileWorkspaceTarget); ok {
		name = workspace.agent.workspace.HostPath() + "/" + name
	}
	return &FileEditorResult{State: state, Path: name, SessionId: id, Version: revision.token}, nil
}
