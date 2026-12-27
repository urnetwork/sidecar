//go:build !ios_extension && !sidecar_http

// The terminal may request the actual path only for a file already
// resident on this device and the same version the editor opened.
package sidecar

import (
	"context"
	"crypto/sha256"
	"path/filepath"

	"google.golang.org/protobuf/proto"
)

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

// The restore point holds all attached versions. An active editor only
// needs the latest independently attributed write to the exact path.
// A nil payload permits a history notice only (QD-2026).
type fileObservedWrite struct {
	digest  [sha256.Size]byte
	content []byte
}

// Observe only the interval during which the terminal owns the file.
// Consume its one pending observation even on an unsuccessful refresh.
func (self *fileEditors) watchExternal(editor *fileOpenSession, name string) *fileObservedWrite {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	previous := editor.observed
	editor.watchPath, editor.observed = name, nil
	return previous
}

// The attached-session scanner supplies the file's own hash and at
// most the bytes already sealed without redaction. No file reads here.
func (self *Sidecar) FileObservedWrite(name string, digest, sealed []byte) {
	identity := self.Identity()
	if identity == nil || !filepath.IsAbs(name) || len(digest) != sha256.Size {
		return
	}
	active, ok := self.fileEditors.Load().(*fileEditors)
	if !ok {
		return
	}
	name = filepath.ToSlash(filepath.Clean(name))
	digestOnly := &fileObservedWrite{digest: [sha256.Size]byte(digest)}
	var verified *fileObservedWrite
	active.stateLock.Lock()
	defer active.stateLock.Unlock()
	for _, editor := range active.sessions {
		if editor.device != identity.SidecarId || editor.watchPath != name {
			continue
		}
		editor.observed = digestOnly
		if sealed != nil && len(sealed) <= editor.session.settings.EditByteCount {
			if verified == nil {
				if sha256.Sum256(sealed) != digestOnly.digest {
					sealed = nil
					continue
				}
				verified = &fileObservedWrite{digest: digestOnly.digest, content: append([]byte{}, sealed...)}
			}
			editor.observed = verified
		}
	}
}

// Check the active redactor again at exit. Content made sensitive since
// the scan must never enter a terminal's recovery prompt.
func fileExternalOffer(redactor *Redactor, result *FileEditorResult, observed *fileObservedWrite, current *fileEditorVersion, settings *FileEditorSettings) {
	result.State = "external_conflict"
	result.Text = ""
	result.ReadOnly = "See file history"
	if observed.content == nil || current.viewOnly != "" || fileKindIsBinary(settings.kind(current.path, current.data)) || fileEditorDecode(current.data, settings).reason != "" {
		return
	}
	if redactor == nil {
		return
	}
	if _, matches := redactor.Redact(observed.content); len(matches) != 0 {
		return
	}
	text := fileEditorDecode(observed.content, settings)
	if text.reason == "" {
		result.Text, result.ReadOnly = text.text, ""
	}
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
		self.editors().openIn(editor, "", nil)
	}
	revision, err := target.external(ctx, session.base, finished)
	var observed *fileObservedWrite
	if finished {
		observed = self.editors().watchExternal(editor, "")
	}
	if err != nil || revision == nil || revision.token == "" || (!finished && revision.token != session.base.token) {
		session.setHold(false)
		if err != nil {
			return nil, err
		}
		return nil, ErrFileVersionChanged
	}
	name := revision.path
	if workspace, ok := editor.store.fileOpenTarget.(*fileWorkspaceTarget); ok {
		name = filepath.ToSlash(filepath.Join(workspace.agent.workspace.HostPath(), name))
	}
	result := &FileEditorResult{State: "unchanged", Path: name, SessionId: id, Version: revision.token}
	result.describe(revision)
	if !finished {
		editor.external = true
		self.editors().watchExternal(editor, name)
		result.State = "external"
		return result, nil
	}
	if observed != nil && observed.digest == sha256.Sum256(revision.data) {
		// The attached writer's version is still on disk. Never claim it.
		session.base = revision
		result.State = "changed"
		return result, nil
	}
	if revision.token != session.base.token || observed != nil {
		before := session.base
		if observed != nil {
			before = &fileEditorVersion{path: session.base.path}
			if observed.content != nil {
				before.data = observed.content
				before.link = proto.CloneOf(session.base.link)
				before.link.Sha256 = observed.digest[:]
				before.token = fileVersionToken(before.link)
			}
		}
		told, err := self.recordFileChange(ctx, editor.store.sessionAgent(), before, revision)
		if err != nil {
			return nil, err
		}
		result.Told = told
		if before.token != "" {
			// an intervening version whose bytes were withheld has no lines to count
			result.countLines(session.settings.projected(before.path, before.data), session.settings.projected(revision.path, revision.data))
		}
		session.base = revision
		result.State = "saved"
		editor.store.sessionAgent().emitFile(result.File())
	}
	if observed != nil {
		_, redactor, _, _ := self.fileRecorder()
		fileExternalOffer(redactor, result, observed, revision, session.settings)
	}
	return result, nil
}
