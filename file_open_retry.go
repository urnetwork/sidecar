//go:build !ios_extension && !sidecar_http

// An earlier explicit Save survives leaving the editor. Reconnection
// never turns an ordinary checkpoint into permission to commit a file.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// A native host also recovers abandoned temporary copies.
var fileRecoverCopies func(*Sidecar, context.Context, *filePersonDrafts)

// A retry is authorized only while its original checkpoint remains live.
// A drop or another device's edit invalidates this request.
func (self *fileOpenStore) reconnectSave(ctx context.Context, vault *filePersonDrafts) error {
	checkpoint := self.checkpoint
	if checkpoint.id == (Id{}) || checkpoint.body == nil || !checkpoint.body.Waiting {
		return ErrFileDraftChanged
	}
	data, version, err := checkpoint.vault.load(ctx, checkpoint.id)
	if err != nil {
		return err
	}
	if version != checkpoint.version {
		return ErrFileDraftChanged
	}
	return self.reconnect(vault, data)
}

// Take a complete snapshot of handles before using a session or its
// storage. If any editor is busy, defer the scan to the next wakeup.
func (self *fileEditors) retryActive(ctx context.Context, vault *filePersonDrafts) (map[Id]bool, bool) {
	self.stateLock.Lock()
	handles := make([]*fileOpenSession, 0, len(self.sessions))
	for _, handle := range self.sessions {
		if handle.device == vault.device {
			handles = append(handles, handle)
		}
	}
	self.stateLock.Unlock()
	active := map[Id]bool{}
	for _, handle := range handles {
		if err := ctx.Err(); err != nil {
			return nil, false
		}
		session := handle.session
		if err := session.begin(); err != nil {
			return nil, false
		}
		checkpoint := handle.store.checkpoint
		if checkpoint != nil && checkpoint.id != (Id{}) {
			active[checkpoint.id] = true
			if pending, ok := checkpoint.vault.(*filePendingDrafts); ok && checkpoint.version&fileDraftLocalRevision != 0 {
				if pending.publish(ctx, checkpoint.id, checkpoint) != nil {
					session.end()
					continue
				}
				active[checkpoint.id] = true
				session.waiting = session.waiting && checkpoint.body.Waiting
			}
			if session.waiting && handle.store.reconnectSave(ctx, vault) == nil {
				result, err := session.commit(ctx, session.mine, "")
				if err == nil {
					handle.store.sessionAgent().emitFile(result.File())
				}
				if err == nil && result.State == "conflict" {
					// An unresolved conflict is never an instruction to retry on restart.
					_ = handle.store.draft(ctx, session.base, session.mine, false)
				}
			}
		}
		session.end()
	}
	return active, true
}

// On restart a draft's thread supplies the path. The body, still sealed,
// must agree with an independent read of its target and the device
// issuing the request before anything can be written.
func (self *Sidecar) retryFileThread(ctx context.Context, vault *filePersonDrafts, id Id, path string) error {
	local, err := vault.local()
	if err != nil {
		return err
	}
	data, version, err := local.load(ctx, id)
	if err != nil {
		return err
	}
	if version&fileDraftLocalRevision != 0 {
		return ErrFileHostAway
	}
	if !fileDraftWaiting(data) {
		return nil
	}
	route, err := vault.saveRoute(id, path, data)
	if err != nil {
		return err
	}
	session, store, err := self.fileDraftSession(ctx, vault, local, route, id, path)
	if err != nil {
		return err
	}
	if !session.waiting || store.checkpoint.version != version {
		return ErrFileDraftChanged
	}
	result, err := session.retry(ctx)
	if err != nil {
		return err
	}
	store.sessionAgent().emitFile(result.File())
	if result.State == "conflict" {
		// A subsequent explicit save must resolve the crossing changes.
		return store.draft(ctx, session.base, session.mine, false)
	}
	return nil
}

// The editor's session over a draft that the vault holds, with its file read and checked anew.
func (self *Sidecar) fileDraftSession(ctx context.Context, vault *filePersonDrafts, local fileDraftVault, route fileSaveRoute, id Id, path string) (*fileEditorSession, *fileOpenStore, error) {
	target, err := self.fileRouteTarget(route, path, vault.settings)
	if err != nil {
		return nil, nil, err
	}
	current, err := target.read(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	if current.token == "" || current.viewOnly != "" {
		return nil, nil, ErrFileEditorReadOnly
	}
	checkpoint := &fileDraftCheckpoint{vault: local, clock: self.clock}
	base, edit, waiting, err := checkpoint.resume(ctx, id, current.link, path, vault.settings, false)
	if err != nil {
		return nil, nil, ErrFileDraftChanged
	}
	store := &fileOpenStore{sidecar: self, fileOpenTarget: target, checkpoint: checkpoint, route: route}
	session := &fileEditorSession{settings: vault.settings, store: store}
	session.resume(base, edit, waiting)
	return session, store, nil
}

// Whether an editor that is open on this device holds the draft.
func (self *fileEditors) editing(id Id) (bool, error) {
	self.stateLock.Lock()
	handles := make([]*fileOpenSession, 0, len(self.sessions))
	for _, handle := range self.sessions {
		handles = append(handles, handle)
	}
	self.stateLock.Unlock()
	for _, handle := range handles {
		if err := handle.session.begin(); err != nil {
			return false, err
		}
		held := handle.store.checkpoint != nil && handle.store.checkpoint.id == id
		handle.session.end()
		if held {
			return true, nil
		}
	}
	return false, nil
}

// Saves a draft as the person left it, their Finish in the review (§39.16). Changes that crossed it merge by the
// editor's own check, and where the person has to choose, or has the draft open here, it is finished in the editor.
func (self *Sidecar) finishFileDraft(ctx context.Context, id Id, path string) error {
	open, err := self.editors().editing(id)
	if err != nil {
		return err
	}
	if open {
		return ErrThreadNeedsOwner
	}
	vault, err := self.personDrafts(DefaultFileEditorSettings())
	if err != nil {
		return err
	}
	local, err := vault.local()
	if err != nil {
		return err
	}
	session, store, err := self.fileDraftSession(ctx, vault, local, fileSaveRoute{}, id, path)
	if err != nil {
		return err
	}
	result, err := session.finish(ctx)
	if result != nil {
		store.sessionAgent().emitFile(result.File())
	}
	if err == nil && result.State == "conflict" {
		return fmt.Errorf("%s changed while you edited: %w", fileDraftName(path), ErrThreadNeedsOwner)
	}
	return err
}

// Retry only this enrolled device's requests. The thread's flags, kind,
// source and single explicit target are required independently of its
// stored body. No remote daemon or agent may claim this work.
func (self *Sidecar) retryFileSaves(ctx context.Context) error {
	vault, err := self.personDrafts(DefaultFileEditorSettings())
	if err != nil {
		return err
	}
	if fileRecoverCopies != nil {
		fileRecoverCopies(self, ctx, vault)
	}
	active, ready := self.editors().retryActive(ctx, vault)
	if !ready {
		return ErrFileEditorBusy
	}
	local, err := vault.local()
	if err != nil {
		return err
	}
	ids, err := local.store.list()
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !active[id] {
			_ = local.upload(ctx, id)
		}
	}
	store, err := vault.threads()
	if err != nil {
		return err
	}
	held, err := store.List(ctx)
	if err != nil {
		return err
	}
	for _, entry := range held {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry == nil || entry.Thread == nil {
			continue
		}
		thread := entry.Thread
		if active[thread.Id] || entry.Flagged || thread.Kind != ThreadKindWork || thread.What != ThreadWhatEditorDraft || !thread.State.Counted() || len(thread.Where.Paths) != 1 || thread.Source.SidecarId == nil || *thread.Source.SidecarId != vault.device {
			continue
		}
		path := thread.Where.Paths[0]
		if strings.TrimSpace(path) == "" {
			continue
		}
		_ = self.retryFileThread(ctx, vault, thread.Id, path)
	}
	return nil
}

// Install the recovery loop once the Harness has registered its thread
// store. Local state is opened afresh after every enrollment transition.
func (self *Sidecar) watchFileSaves() {
	self.editors().recoveryOnce.Do(func() {
		go func() {
			ready := make(chan struct{}, 1)
			wake := func() {
				select {
				case ready <- struct{}{}:
				default:
				}
			}
			editors := self.editors()
			editors.stateLock.Lock()
			editors.recoveryWake = wake
			editors.stateLock.Unlock()
			defer func() {
				editors.stateLock.Lock()
				editors.recoveryWake = nil
				editors.stateLock.Unlock()
			}()
			remove := self.AddEventCallback(func(event SidecarEvent) {
				if event.Kind == SidecarEventState && event.State == SidecarStateOnline {
					wake()
				}
			})
			defer remove()
			settings := DefaultFileEditorSettings()
			for self.ctx.Err() == nil {
				_ = self.retryFileSaves(self.ctx)
				stop := self.clock.AfterFunc(settings.RetryInterval, wake)
				err := self.waitFileStore(self.ctx, ready)
				stop()
				if err != nil && !errors.Is(err, context.Canceled) {
					return
				}
			}
		}()
	})
}
