//go:build !ios_extension && !sidecar_http

// Only a live editor can bind a single platform reply to one version.
package sidecar

import (
	"encoding/hex"
	"path"

	"github.com/urnetwork/sidecar/protocol"
)

// A pending handoff contains only the redacted link and destination
// type. One handle permits only one outstanding platform selection.
type fileExportTicket struct {
	id     string
	action string
	link   *protocol.FileLink
	vault  Id
	// what is handed out, of the file at this place
	path string
	data []byte
}

// The handoff owns its own bytes. An empty file is an empty base64
// string on JSON surfaces. No second picker can displace the first.
func (self *fileOpenSession) prepareExport(current *fileEditorVersion, action string, link *protocol.FileLink, vault Id) (*FileExportData, error) {
	if self.export != nil {
		return nil, ErrFileEditorBusy
	}
	key := newFileIdentity()
	ticket := hex.EncodeToString(key[:])
	self.export = &fileExportTicket{id: ticket, action: action, link: link, vault: vault, path: current.path, data: current.data}
	return &FileExportData{Ticket: ticket, Name: path.Base(current.path), Content: append([]byte{}, current.data...), Version: current.token, Warning: FileExportWarning}, nil
}

// Ignore stale responses without ever consuming a later handoff.
func (self *fileOpenSession) takeExport(id string) *fileExportTicket {
	if self.export == nil || self.export.id != id {
		return nil
	}
	active := self.export
	self.export = nil
	return active
}
