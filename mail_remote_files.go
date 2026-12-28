//go:build !ios_extension

// The files of a message that a paired device sends (§15.10; DESIGN-UI.md B12): the message is made on the receiver, so
// its files go there first, as they are on the device that attached them.
//
//	asked     send_file with no bytes: how much of the file the receiver holds, and whether it holds it whole
//	sent      send_file with the next FilePartByteCount bytes, in order. A lost answer or a restarted receiver is asked
//	          again and goes on from what it holds
//	before    every file is there before this device's gate is asked, so an approval is not spent on a message that
//	          could not go. The act brings what is missing once more, since an approval can take days: failing there, it
//	          did nothing
//	held      at the receiver under a draft id of its own, made of the paired device's sidecar id and the draft's, so no
//	          paired device writes into a draft of the receiver's person or of another device
//	          (mail_remote_files_server.go). The send checks each file against the hash that was approved
//	gone      once the message went, and after FilesLifetime
//
// Nothing here logs a file's name (I-13).

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"sync"
	"time"
)

// The call that brings one file, in parts.
const MailRemoteCallSendFile = "send_file"

// What the files of paired devices are held to, both ends. Every value must be positive.
type MailRemoteFileSettings struct {
	// The bytes of a file in one call: 2 MiB, which with its base64 is well under RequestMaxByteCount, and little to
	// send again where a phone loses its connection.
	FilePartByteCount int
	// How often one file is begun again where the receiver lost what it held: 3.
	FileRestartMaxCount int
	// The most bytes a receiver holds of all its paired devices' unsent files: 200 MB, five messages at their most.
	FilesMaxByteCount int64
	// The most files that come in at the same time: 16.
	UploadMaxCount int
	// How long a receiver keeps the files of a message that was not sent: 24 h. What an approval waits longer for comes
	// again with the act.
	FilesLifetime time.Duration
}

// The one default.
func DefaultMailRemoteFileSettings() *MailRemoteFileSettings {
	return &MailRemoteFileSettings{
		FilePartByteCount:   2 * 1024 * 1024,
		FileRestartMaxCount: 3,
		FilesMaxByteCount:   200 * 1000 * 1000,
		UploadMaxCount:      16,
		FilesLifetime:       24 * time.Hour,
	}
}

// The limits on sending a message's files to the receiver, the defaults where none are set.
func (self *MailClient) remoteFileSettings() *MailRemoteFileSettings {
	if files := self.remoteSettings().Files; files != nil {
		return files
	}
	return DefaultMailRemoteFileSettings()
}

// send_file's request: the draft and the file as the sending device has them, and Data at Offset; no Data asks alone.
type mailRemoteSendFileRequest struct {
	DraftId Id             `json:"draft_id"`
	File    *MailDraftFile `json:"file"`
	Offset  int64          `json:"offset"`
	Data    []byte         `json:"data,omitempty"`
}

// send_file's reply: how much is held now, and whether that is the whole file, checked and kept.
type mailRemoteSendFileResult struct {
	HeldByteCount int64 `json:"held_byte_count"`
	Whole         bool  `json:"whole"`
}

// The files that paired devices bring, at their receiver. The zero value holds none.
type mailRemoteFiles struct {
	stateLock sync.Mutex
	// by the file's store name
	uploads map[string]*mailRemoteUpload
	// when each draft of a paired device was last written to
	draftTimes map[Id]time.Time
}

// One file on its way.
type mailRemoteUpload struct {
	// held over a part's write
	writeLock sync.Mutex
	writer    SidecarStoreWriter
	sum       hash.Hash
	byteCount int64
	// what the file comes to, which counts as held from its first byte on
	fileByteCount int64
	// it was committed or given up: a call that waited for the lock begins again
	ended bool
	// under mailRemoteFiles' lock
	time time.Time
}

// Brings every file the receiver does not hold whole. ErrMailDraftFileAbsent where a file is not on this device any more.
func (self *mailRemoteCall) sendFiles(ctx context.Context, draftId Id, files []*MailDraftFile) error {
	for _, file := range files {
		if err := self.sendFile(ctx, draftId, file); err != nil {
			return err
		}
	}
	return nil
}

// Sends one file of a draft to the receiver, going on from what it already holds and starting over a bounded number of times.
func (self *mailRemoteCall) sendFile(ctx context.Context, draftId Id, file *MailDraftFile) error {
	settings := self.client.remoteFileSettings()
	held, err := self.sendFilePart(ctx, &mailRemoteSendFileRequest{DraftId: draftId, File: file})
	if err != nil || held.Whole {
		return err
	}
	for restarts := 0; ; restarts += 1 {
		held, err = self.sendFileFrom(ctx, draftId, file, held.HeldByteCount)
		if err != nil || held.Whole {
			return err
		}
		if settings.FileRestartMaxCount <= restarts {
			return fmt.Errorf("%w: the receiver keeps losing a file", ErrMailRemoteRefused)
		}
	}
}

// Sends file from offset on, until the receiver has it whole or holds something else than was sent.
func (self *mailRemoteCall) sendFileFrom(ctx context.Context, draftId Id, file *MailDraftFile, offset int64) (*mailRemoteSendFileResult, error) {
	if offset < 0 || file.ByteCount < offset {
		return nil, fmt.Errorf("%w: a file longer than it is", ErrMailRemoteRefused)
	}
	reader, err := self.client.draftFiles.Open(mailDraftFileName(draftId, file.Id))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, ErrMailDraftFileAbsent
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	if _, err := io.CopyN(io.Discard, reader, offset); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailDraftFileAbsent, err)
	}
	part := make([]byte, self.client.remoteFileSettings().FilePartByteCount)
	for {
		size := min(int64(len(part)), file.ByteCount-offset)
		if _, err := io.ReadFull(reader, part[:size]); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMailDraftFileAbsent, err)
		}
		held, err := self.sendFilePart(ctx, &mailRemoteSendFileRequest{DraftId: draftId, File: file, Offset: offset, Data: part[:size]})
		if err != nil {
			return nil, err
		}
		offset += size
		if held.Whole || held.HeldByteCount != offset || offset == file.ByteCount {
			return held, nil
		}
	}
}

// Sends one part of a file to the receiver and returns how much of it the receiver then holds.
func (self *mailRemoteCall) sendFilePart(ctx context.Context, part *mailRemoteSendFileRequest) (*mailRemoteSendFileResult, error) {
	request, err := mailRemoteJson(part)
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, MailRemoteCallSendFile, request)
	if err != nil {
		return nil, err
	}
	held := &mailRemoteSendFileResult{}
	if err := mailRemoteReplyInto(reply, held); err != nil {
		return nil, err
	}
	return held, nil
}

// The draft id a receiver keeps a paired device's files under.
func mailRemoteDraftId(peerId Id, draftId Id) Id {
	sum := sha256.New()
	io.WriteString(sum, "urnetwork-sidecar-v1/mail-paired-files")
	sum.Write(peerId[:])
	sum.Write(draftId[:])
	id := Id{}
	copy(id[:], sum.Sum(nil))
	return id
}
