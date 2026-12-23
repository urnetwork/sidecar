//go:build !ios_extension && !sidecar_http

// The files of a message that waits for its decision, read from this device's outbox for its approver's card
// (approval_compute_support_files.go; DESIGN-COMPUTE §28.8), and held to what the person approved once more before the
// message leaves. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// An approved message's file is no longer the one its decision was made on: the message never leaves.
var errSupportApprovedFileChanged = errors.New("support: a file differs from the one the person approved")

// Registers the approver's read of the Sidecar's outbox.
func init() {
	registerApprovalSupportFiles(func(sidecar *Sidecar) ApprovalSupportFiles {
		return &supportApprovalFiles{support: sidecar.Support}
	})
}

// ApprovalSupportFiles over the Sidecar's support client, asked for at each read.
type supportApprovalFiles struct {
	support func() (*SupportClient, error)
}

// See ApprovalSupportFiles.
func (self *supportApprovalFiles) ApprovalSupportFile(ctx context.Context, clientRef []byte, index int, file *protocol.FileFields) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	client, err := self.support()
	if err != nil {
		return nil, err
	}
	return client.awaitingFile(hex.EncodeToString(clientRef), index, file)
}

// The file at index, from 0, of a message that waits for its decision, of the type file names.
func (self *SupportClient) awaitingFile(clientRef string, index int, file *protocol.FileFields) ([]byte, error) {
	item, err := self.outboxItem(clientRef)
	if err != nil {
		return nil, err
	}
	if item.State != supportOutboxAwaiting || index < 0 || item.FileCount <= index {
		return nil, errSupportOutboxItemAbsent
	}
	// attachment 0 is the bundle's place
	data, err := self.outboxAttachment(clientRef, index+1)
	if err != nil {
		return nil, err
	}
	fileType, err := supportFileType(&SupportFile{Name: file.GetName(), Data: data}, self.settings.FileMaxByteCount)
	if err != nil {
		return nil, err
	}
	if fileType != file.GetType() {
		return nil, errSupportApprovedFileChanged
	}
	return data, nil
}

// Holds the files of a message a decision let go to the hashes its body names, which the decision binds: nil for a
// message that needed none or names no file.
func (self *SupportClient) checkApprovedFiles(owner supportWriteOwner, item *supportOutboxItem) error {
	if len(item.Canonical) == 0 || item.FileCount == 0 {
		return nil
	}
	body := &SupportBody{}
	if err := json.Unmarshal(item.Body, body); err != nil {
		return err
	}
	// no retry mends it, so the message is given up and its person sees it as not sent
	changed := errors.Join(&supportServiceError{result: SupportLogPostResultClientError}, errSupportApprovedFileChanged)
	if len(body.Files) != item.FileCount {
		return changed
	}
	for i, file := range body.Files {
		data, err := self.readOutboxAttachment(item.ClientRef, i+1, owner.store.Open)
		if err != nil {
			return err
		}
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != file.Sha256 {
			return changed
		}
	}
	return nil
}
