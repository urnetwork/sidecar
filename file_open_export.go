//go:build !ios_extension && !sidecar_http

// Only a live editor can bind a single platform reply to one version.
package sidecar

import (
	"encoding/hex"
	"errors"
	"path"
	"slices"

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
	// What the platform did with the copy, once it said so, until the
	// person's record holds it.
	owed *FileDestination
}

// The handoff owns its own bytes. An empty file is an empty base64
// string on JSON surfaces. No second picker can displace the first, nor
// can a second copy leave before the record holds the first.
func (self *fileOpenSession) prepareExport(current *fileEditorVersion, action string, link *protocol.FileLink, vault Id) (*FileExportData, error) {
	if self.export != nil {
		return nil, ErrFileEditorBusy
	}
	key := newFileIdentity()
	ticket := hex.EncodeToString(key[:])
	self.export = &fileExportTicket{id: ticket, action: action, link: link, vault: vault, path: current.path, data: current.data}
	return &FileExportData{Ticket: ticket, Name: path.Base(current.path), Content: append([]byte{}, current.data...), Version: current.token, Warning: FileExportWarning}, nil
}

// Ends the handoff that id names. A stale response never consumes a later
// one. A copy the platform took stays owed to the record until record has
// it, so a failure there is made good at the next attempt.
func (self *fileOpenSession) endExport(id string, destination *FileDestination, record func(*fileExportTicket) error) error {
	active := self.export
	if active == nil || active.id != id {
		return ErrFileExportCanceled
	}
	if active.owed == nil {
		kinds := []string{"folder", "download"}
		if active.action == "share" {
			kinds = append(kinds, "share")
		}
		if destination == nil || !slices.Contains(kinds, destination.Kind) {
			self.export = nil
			return ErrFileExportCanceled
		}
		active.owed = destination
	}
	err := record(active)
	// a download is recorded before it starts, so one that the record didn't take has not left and is owed nothing
	if err == nil || errors.Is(err, ErrFileExportCanceled) || active.owed.Kind == "download" {
		self.export = nil
	}
	return err
}
