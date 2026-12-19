//go:build !ios_extension && !sidecar_http

// Each local pending envelope belongs to one enrolled device. File
// names reveal only opaque identifiers, and the existing network store
// authenticates all bytes, including each final chunk.
package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Local recovery metadata lives only under this network's record key.
type fileLocalDraftStore struct {
	store    SidecarStore
	settings *FileEditorSettings
}

// Reopen this network's sealed directory. No object can redirect it.
func (self *filePersonDrafts) local() (*filePendingDrafts, error) {
	store, err := self.sidecar.LocalStore().Directory("file-drafts", "record")
	if err != nil {
		return nil, err
	}
	return &filePendingDrafts{fileDraftVault: self, device: self.device, vault: self.vault, claims: &self.sidecar.editors().draftClaims, store: &fileLocalDraftStore{store: store, settings: self.settings}}, nil
}

// A corrupt envelope never falls back to another version.
func (self *fileLocalDraftStore) read(id Id) (*filePendingCheckpoint, error) {
	reader, err := self.store.Open(hex.EncodeToString(id[:]))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	pending := &filePendingCheckpoint{}
	if decoder.Decode(pending) != nil || decoder.Decode(new(any)) != io.EOF || pending.Id != id || len(pending.Data) > self.settings.DraftByteCount {
		return nil, ErrFileDraftChanged
	}
	return pending, nil
}

// A complete checkpoint survives restart before the editor gets success.
func (self *fileLocalDraftStore) write(entry *filePendingCheckpoint) error {
	if len(entry.Data) > self.settings.DraftByteCount {
		return ErrFileEditorReadOnly
	}
	file, err := self.store.Create(hex.EncodeToString(entry.Id[:]))
	if err != nil {
		return err
	}
	defer file.Close()
	if err := json.NewEncoder(file).Encode(entry); err != nil {
		return err
	}
	return file.Commit()
}

// A local copy may be removed after the corresponding vault update.
func (self *fileLocalDraftStore) remove(id Id) error {
	return self.store.Remove(hex.EncodeToString(id[:]))
}

// Only canonical opaque identifiers are draft keys.
func (self *fileLocalDraftStore) list() ([]Id, error) {
	rows, err := self.store.List("")
	if err != nil {
		return nil, err
	}
	ids := make([]Id, 0, len(rows))
	for _, row := range rows {
		data, err := hex.DecodeString(row.Name)
		if err == nil && len(data) == len(Id{}) && hex.EncodeToString(data) == row.Name && Id(data) != (Id{}) {
			ids = append(ids, Id(data))
		}
	}
	return ids, nil
}

// The authorized current path is the key. A matching pending deletion
// hides an older thread which is still visible on another device.
func (self *filePersonDrafts) matching(ctx context.Context, name string) ([]Id, error) {
	ids, err := self.sharedMatches(ctx, name)
	if err != nil && !errors.Is(fileEvsEditError(err), ErrFileHostAway) && !errors.Is(err, ErrThreadVaultUnavailable) {
		return nil, err
	}
	local, err := self.local()
	if err != nil {
		return nil, err
	}
	names, err := local.store.list()
	if err != nil {
		return nil, err
	}
	for _, id := range names {
		entry, err := local.pending(id)
		if err != nil || entry == nil {
			continue
		}
		ids = slices.DeleteFunc(ids, func(candidate Id) bool { return candidate == id })
		var body fileDraftBody
		if entry.Data != nil && json.Unmarshal(entry.Data, &body) == nil && body.Path == name && body.DroppedMillis == 0 {
			ids = append(ids, id)
		}
	}
	return ids, ctx.Err()
}

// A draft's display name alone cannot distinguish two agents or remote
// devices. Show a choice only after the file was independently authorized.
func (self *filePersonDrafts) forFile(ctx context.Context, name string, expected *protocol.FileLink, ids []Id) ([]Id, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	local, err := self.local()
	if err != nil {
		return nil, err
	}
	var allowed []Id
	for _, id := range ids {
		data, _, err := local.load(ctx, id)
		if err != nil {
			return nil, err
		}
		body, err := fileDraftDecode(data, id, expected, name, self.settings, self.sidecar.clock.Now())
		if err == nil && body.DroppedMillis == 0 {
			allowed = append(allowed, id)
		}
	}
	return allowed, ctx.Err()
}
