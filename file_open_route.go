//go:build !ios_extension && !sidecar_http

// Only the device on which the person explicitly saved can retry a
// detached edit. A vault draft never supplies a session or names a host.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
)

// Reuse an admitted host or the same local workspace. Credentials and
// connections are never persisted with the save.
type fileSaveRoute struct {
	Host    string
	AgentId string
}

// A device-sealed receipt binds the destination to the exact file, base,
// edited bytes and waiting decision that the person approved.
type fileSaveReceipt struct {
	Device Id
	Vault  Id
	Draft  Id
	Hash   [sha256.Size]byte
	Route  fileSaveRoute
}

// The directory is private to the enrolled network and device.
func (self *Sidecar) fileRoutes() (SidecarStore, error) {
	return self.LocalStore().Directory("file-save-routes", "record")
}

// Obtain the actual checkpoint owner instead of assuming that the
// currently enrolled device created it.
func (self *fileOpenStore) rememberSave() error {
	checkpoint := self.checkpoint
	pending, ok := checkpoint.vault.(*filePendingDrafts)
	if !ok || checkpoint.id == (Id{}) || checkpoint.body == nil || !checkpoint.body.Waiting {
		return ErrFileDraftChanged
	}
	data, err := json.Marshal(checkpoint.body)
	if err != nil {
		return err
	}
	store, err := self.sidecar.fileRoutes()
	if err != nil {
		return err
	}
	writer, err := store.Create(hex.EncodeToString(checkpoint.id[:]))
	if err != nil {
		return err
	}
	defer writer.Close()
	receipt := &fileSaveReceipt{Device: pending.device, Vault: pending.vault, Draft: checkpoint.id, Hash: sha256.Sum256(data), Route: self.route}
	if err := json.NewEncoder(writer).Encode(receipt); err != nil {
		return err
	}
	return writer.Commit()
}

// A changed or missing acknowledgment always defers to the person.
// Reaching the authenticated EOF is required even for a valid prefix.
func readFileSaveReceipt(reader io.Reader, device, vault, id Id, path string, data []byte) (fileSaveRoute, error) {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	var receipt fileSaveReceipt
	var target struct {
		Path string `json:"path"`
	}
	if decoder.Decode(&receipt) != nil || decoder.Decode(new(any)) != io.EOF ||
		device == (Id{}) || vault == (Id{}) || id == (Id{}) || receipt.Device != device || receipt.Vault != vault || receipt.Draft != id ||
		receipt.Hash != sha256.Sum256(data) || !fileDraftWaiting(data) || json.Unmarshal(data, &target) != nil || path == "" || target.Path != path || receipt.Route.Host != "" && receipt.Route.AgentId != "" {
		return fileSaveRoute{}, ErrFileDraftChanged
	}
	return receipt.Route, nil
}

// Validate the stored destination before attempting any network request.
func (self *filePersonDrafts) saveRoute(id Id, path string, data []byte) (fileSaveRoute, error) {
	store, err := self.sidecar.fileRoutes()
	if err != nil {
		return fileSaveRoute{}, err
	}
	reader, err := store.Open(hex.EncodeToString(id[:]))
	if err != nil {
		return fileSaveRoute{}, err
	}
	defer reader.Close()
	return readFileSaveReceipt(reader, self.device, self.vault, id, path, data)
}

// Clean up only after a superseding checkpoint or a committed close.
func (self *Sidecar) forgetSave(id Id) {
	if id == (Id{}) {
		return
	}
	if store, err := self.fileRoutes(); err == nil {
		_ = store.Remove(hex.EncodeToString(id[:]))
	}
}

// Re-resolve the route using current enrollment and the live host
// controller. The session checks the file id again before any mutation.
func (self *Sidecar) fileRouteTarget(route fileSaveRoute, name string, settings *FileEditorSettings) (fileOpenTarget, error) {
	if route.Host == "" {
		return self.fileTarget(route.AgentId, name, settings)
	}
	if route.AgentId != "" {
		return nil, errHarnessDesignNotAllowed
	}
	host, err := self.fileSession(route.Host)
	if err != nil {
		return nil, err
	}
	return &fileRemoteTarget{owner: self, host: host, settings: settings}, nil
}

// An active editor may resume only the original route, even if another
// controller is now available under a different label.
func (self *fileOpenStore) reconnect(vault *filePersonDrafts, data []byte) error {
	route, err := vault.saveRoute(self.checkpoint.id, self.checkpoint.body.Path, data)
	if err != nil {
		return err
	}
	expected, err := json.Marshal(self.checkpoint.body)
	if err != nil || !bytes.Equal(expected, data) || route != self.route {
		return ErrFileDraftChanged
	}
	if route.Host != "" {
		target, err := self.sidecar.fileRouteTarget(route, self.checkpoint.body.Path, vault.settings)
		if err != nil {
			return err
		}
		self.fileOpenTarget = target
	}
	return nil
}
