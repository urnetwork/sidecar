//go:build !ios_extension && !sidecar_http

// Only a viewer of the exact editing interval can see a waiting writer.
package sidecar

import "context"

// Each parked call unregisters its own notice, even for the same agent.
type fileEditWaiter struct {
	released <-chan struct{}
	name     string
}

// Register while harness.Wait owns the parked call. A stale channel
// cannot match a subsequent edit or another device's session.
func (self *fileEditors) announce(released <-chan struct{}, name string) func() {
	waiter := &fileEditWaiter{released: released, name: name}
	self.stateLock.Lock()
	if self.waiters == nil {
		self.waiters = map[*fileEditWaiter]struct{}{}
	}
	self.waiters[waiter] = struct{}{}
	self.stateLock.Unlock()
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.waiters, waiter)
	}
}

// Resolve the first waiting name without exposing the names
// of callers waiting on another file.
func (self *fileEditors) waiter(editor *fileOpenSession) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if editor.released == nil {
		return ""
	}
	var first string
	for waiter := range self.waiters {
		if waiter.released == editor.released && (first == "" || waiter.name < first) {
			first = waiter.name
		}
	}
	return first
}

// Read a change without advancing the expected version. If the viewer
// started typing in the meantime its next Save still has the old base.
// The UI reopens only while clean and preserves its cursor.
func (self *Sidecar) fileEditorStatus(ctx context.Context, id string) (*FileEditorResult, error) {
	editor, err := self.editor(id)
	if err != nil {
		return nil, err
	}
	session := editor.session
	if err := session.begin(); err != nil {
		return nil, err
	}
	defer session.end()
	base := session.base
	result := &FileEditorResult{SessionId: id, State: "unchanged", Version: base.token, Path: base.path, Waiter: self.editors().waiter(editor)}
	if session.waiting {
		result.State = "waiting"
		return result, nil
	}
	if session.conflict != nil {
		content := session.conflict.data
		if !fileKindIsBinary(session.settings.kind(session.conflict.path, content)) {
			content = fileEditorMerge(base.data, session.mine, content).Content
		}
		result = session.result("conflict", session.conflict, content)
		result.SessionId = id
		result.EditByteCount = session.settings.EditByteCount
		return result, nil
	}
	if session.mine != nil {
		result.State = "draft"
	}
	if editor.external || result.Waiter != "" || session.mine != nil {
		return result, nil
	}
	current, err := session.store.read(ctx, base.path)
	if err != nil {
		return nil, err
	}
	if current == nil || current.path != base.path || current.token == "" {
		return nil, ErrFileVersionChanged
	}
	if current.token != base.token {
		result.State = "changed"
	}
	return result, nil
}
