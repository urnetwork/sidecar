//go:build !ios_extension && !sidecar_http

// A device can temporarily lose its own vault while an editor is open.
// A pending checkpoint retains the shared version it last observed.
// Another device can therefore advance its copy without losing either.
package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
)

// This revision bit is private to the local adapter. It never crosses
// the vault interface or becomes part of the format-1 draft object.
const fileDraftLocalRevision uint64 = 1 << 63

// The local envelope is sealed under the enrolled network's record key.
// A nil body means that the committed file already replaced the draft.
type filePendingCheckpoint struct {
	Device Id              `json:"device"`
	Vault  Id              `json:"vault"`
	Id     Id              `json:"id"`
	Shared uint64          `json:"shared"`
	Local  uint64          `json:"local"`
	Data   json.RawMessage `json:"data,omitempty"`
}

// A store only accepts envelopes belonging to this member and vault.
type filePendingStore interface {
	read(id Id) (*filePendingCheckpoint, error)
	write(checkpoint *filePendingCheckpoint) error
	remove(id Id) error
	list() ([]Id, error)
}

// A per-draft reservation allows a slow host and unrelated saves to make
// progress independently without holding a lock across a host call.
type fileDraftClaims struct {
	stateLock sync.Mutex
	writing   map[Id]bool
}

// Do not let a late retry overwrite a newer local revision.
func (self *fileDraftClaims) begin(id Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.writing[id] {
		return false
	}
	if self.writing == nil {
		self.writing = map[Id]bool{}
	}
	self.writing[id] = true
	return true
}

// Release after the last durable local change.
func (self *fileDraftClaims) end(id Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.writing, id)
}

// The device can open an offline draft without treating its shared
// version as the version of the original target file.
type filePendingDrafts struct {
	fileDraftVault
	store  filePendingStore
	claims *fileDraftClaims
	device Id
	vault  Id
}

// Return an in-progress checkpoint only to the same enrolled device.
func (self *filePendingDrafts) pending(id Id) (*filePendingCheckpoint, error) {
	entry, err := self.store.read(id)
	if err != nil || entry == nil {
		return nil, err
	}
	if entry.Id != id || id == (Id{}) || entry.Device != self.device || entry.Vault != self.vault || entry.Local&fileDraftLocalRevision == 0 || entry.Shared&fileDraftLocalRevision != 0 {
		return nil, ErrFileDraftChanged
	}
	return entry, nil
}

// Pending edits always take precedence over a stale local copy of the
// vault's read head. A tombstone may not revive an already saved draft.
func (self *filePendingDrafts) load(ctx context.Context, id Id) ([]byte, uint64, error) {
	held, err := self.pending(id)
	if err != nil {
		return nil, 0, err
	}
	if held == nil {
		return self.fileDraftVault.load(ctx, id)
	}
	if held.Data == nil {
		return nil, 0, ErrFileDraftChanged
	}
	return bytes.Clone(held.Data), held.Local, nil
}

// Try the online path first, except when a local revision already owns
// this edit. Only a missing host may create the first offline checkpoint.
func (self *filePendingDrafts) replace(ctx context.Context, id Id, version uint64, data BlobSource) (uint64, error) {
	if id == (Id{}) || !self.claims.begin(id) {
		return 0, ErrFileEditorBusy
	}
	defer self.claims.end(id)
	held, err := self.pending(id)
	if err != nil {
		return 0, err
	}
	if held == nil {
		if version&fileDraftLocalRevision != 0 {
			return 0, ErrFileDraftChanged
		}
		remote, err := self.fileDraftVault.replace(ctx, id, version, data)
		if !errors.Is(err, ErrFileHostAway) {
			return remote, err
		}
		held = &filePendingCheckpoint{Vault: self.vault, Device: self.device, Id: id, Shared: version, Local: fileDraftLocalRevision}
	} else if held.Local != version {
		return 0, ErrFileDraftChanged
	}
	if held.Local == ^uint64(0) {
		return 0, ErrFileDraftChanged
	}
	next := *held
	next.Local++
	next.Data = nil
	if data != nil {
		whole, err := RecordStreamBytes(data)
		if err != nil {
			return 0, err
		}
		next.Data = whole
	}
	if err := self.store.write(&next); err != nil {
		return 0, err
	}
	return next.Local, nil
}

// Once the local object is durable it remains discoverable by name.
// When its thread store is also away the uploader files the thread.
func (self *filePendingDrafts) file(ctx context.Context, id Id, name string) error {
	err := self.fileDraftVault.file(ctx, id, name)
	if errors.Is(err, ErrFileHostAway) {
		if held, readErr := self.pending(id); readErr == nil && held != nil && held.Data != nil {
			return nil
		}
	}
	return err
}

// An offline close remains durably represented by the tombstone or the
// restore timestamp. The uploader retries it on the next connection.
func (self *filePendingDrafts) close(ctx context.Context, id Id, dropped bool) error {
	held, err := self.pending(id)
	if err != nil || held != nil {
		return err
	}
	return self.fileDraftVault.close(ctx, id, dropped)
}

// A retry never writes over a conflicting shared checkpoint. A crossing
// device's draft stays untouched. The local content is kept as a separate,
// unsaved edit requiring the person to make the next decision.
func (self *filePendingDrafts) upload(ctx context.Context, id Id) error {
	return self.publish(ctx, id, nil)
}

// The caller owns the active session until it installs the shared
// revision. A crossing save changes both id and authority to retry.
func (self *filePendingDrafts) publish(ctx context.Context, id Id, active *fileDraftCheckpoint) error {
	if !self.claims.begin(id) {
		return ErrFileEditorBusy
	}
	defer self.claims.end(id)
	pending, err := self.pending(id)
	if err != nil {
		return err
	}
	if active != nil && (active.id != id || pending == nil || pending.Data == nil || active.version != pending.Local || active.body == nil) {
		return ErrFileDraftChanged
	}
	if pending == nil {
		return nil
	}
	var body fileDraftBody
	if pending.Data != nil {
		if err := json.Unmarshal(pending.Data, &body); err != nil || body.Format != 1 || body.Id != hex.EncodeToString(id[:]) || body.Path == "" {
			return ErrFileDraftChanged
		}
	}
	if pending.Data == nil && pending.Shared == 0 {
		return self.store.remove(id)
	}
	target := id
	var data BlobSource
	if pending.Data != nil {
		data = BlobOf(pending.Data)
	}
	remote, err := self.fileDraftVault.replace(ctx, id, pending.Shared, data)
	if errors.Is(err, ErrFileDraftChanged) {
		current, version, loadErr := self.fileDraftVault.load(ctx, id)
		switch {
		case loadErr == nil && bytes.Equal(current, pending.Data):
			// Retry after a crash between committing the vault version and filing.
			remote, err = version, nil
		case pending.Data == nil || body.DroppedMillis != 0:
			// No current draft should be closed by an old device's deletion.
			return self.store.remove(id)
		default:
			target = newFileIdentity()
			body.Id = hex.EncodeToString(target[:])
			body.Waiting = false
			data, encodeErr := body.source()
			if encodeErr != nil {
				return encodeErr
			}
			remote, err = self.fileDraftVault.replace(ctx, target, 0, data)
		}
	}
	if err != nil {
		return err
	}
	if pending.Data == nil || body.DroppedMillis != 0 {
		err = self.fileDraftVault.close(ctx, target, body.DroppedMillis != 0)
	} else {
		err = self.fileDraftVault.file(ctx, target, body.Path)
	}
	if err != nil {
		return err
	}
	if active != nil && (remote == 0 || remote&fileDraftLocalRevision != 0) {
		return ErrFileDraftChanged
	}
	if err := self.store.remove(id); err != nil {
		return err
	}
	if active != nil {
		active.id, active.version, active.body, active.filed = target, remote, &body, true
	}
	return nil
}
