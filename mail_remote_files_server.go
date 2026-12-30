//go:build !sidecar_http && !ios_extension

// The receiver's side of the files that paired devices send (mail_remote_files.go).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"time"
)

// One send_file: what is held of the file once request's bytes are in.
func (self *MailClient) serveRemoteSendFile(ctx context.Context, request *mailRemoteSendFileRequest) (*mailRemoteSendFileResult, error) {
	peer, ok := StoragePeerOf(ctx)
	if !ok || peer.SidecarId == (Id{}) {
		return nil, ErrMailRemoteRefused
	}
	file := request.File
	if file == nil || !self.draftSettings().filesValid(request.DraftId, []*MailDraftFile{file}) || request.Offset < 0 ||
		file.ByteCount-int64(len(request.Data)) < request.Offset {
		return nil, ErrMailClientInvalid
	}
	draftId := mailRemoteDraftId(peer.SidecarId, request.DraftId)
	name := mailDraftFileName(draftId, file.Id)
	held, err := self.draftFiles.List(mailDraftFilePrefix)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(held, func(each SidecarStoreEntry) bool { return each.Name == name }) {
		// kept only once it was whole
		self.noteRemoteDraft(draftId)
		return &mailRemoteSendFileResult{HeldByteCount: file.ByteCount, Whole: true}, nil
	}
	upload, err := self.remoteUpload(draftId, name, file, held)
	if err != nil {
		return nil, err
	}
	upload.writeLock.Lock()
	defer upload.writeLock.Unlock()
	if upload.ended {
		return &mailRemoteSendFileResult{}, nil
	}
	if request.Offset != upload.byteCount || len(request.Data) == 0 && file.ByteCount != 0 {
		return &mailRemoteSendFileResult{HeldByteCount: upload.byteCount}, nil
	}
	if _, err := upload.writer.Write(request.Data); err != nil {
		self.endRemoteUpload(name, upload)
		return nil, err
	}
	upload.sum.Write(request.Data)
	upload.byteCount += int64(len(request.Data))
	if upload.byteCount < file.ByteCount {
		return &mailRemoteSendFileResult{HeldByteCount: upload.byteCount}, nil
	}
	defer self.endRemoteUpload(name, upload)
	if !bytes.Equal(upload.sum.Sum(nil), file.Sha256) {
		// not the file that was attached
		return nil, ErrMailDraftFileAbsent
	}
	if err := upload.writer.Commit(); err != nil {
		return nil, err
	}
	return &mailRemoteSendFileResult{HeldByteCount: file.ByteCount, Whole: true}, nil
}

// The upload under name, begun where there is none, within the receiver's bounds. held is what the store has.
func (self *MailClient) remoteUpload(draftId Id, name string, file *MailDraftFile, held []SidecarStoreEntry) (*mailRemoteUpload, error) {
	self.noteRemoteDraft(draftId)
	settings, now := self.remoteFileSettings(), self.clock.Now()
	files := &self.remoteFiles
	files.stateLock.Lock()
	defer files.stateLock.Unlock()
	if upload := files.uploads[name]; upload != nil {
		upload.time = now
		return upload, nil
	}
	ofDraft := mailDraftFilePrefix + draftId.String() + "/"
	draftCount, draftByteCount, byteCount := 0, file.ByteCount, file.ByteCount
	for _, each := range held {
		idText, _, _ := strings.Cut(strings.TrimPrefix(each.Name, mailDraftFilePrefix), "/")
		id, err := ParseId(idText)
		if _, paired := files.draftTimes[id]; err != nil || !paired {
			continue
		}
		byteCount += each.ByteCount
		if strings.HasPrefix(each.Name, ofDraft) {
			draftCount += 1
			draftByteCount += each.ByteCount
		}
	}
	for each, upload := range files.uploads {
		byteCount += upload.fileByteCount
		if strings.HasPrefix(each, ofDraft) {
			draftCount += 1
			draftByteCount += upload.fileByteCount
		}
	}
	// a stored file is a little more than its bytes, so a message at its most needs some room over the bound
	bounds := self.draftSettings()
	if bounds.FileMaxCount <= draftCount || bounds.FilesMaxByteCount+bounds.FilesMaxByteCount/16 < draftByteCount || settings.FilesMaxByteCount < byteCount ||
		settings.UploadMaxCount <= len(files.uploads) {
		return nil, ErrMailDraftFilesTooLarge
	}
	writer, err := self.draftFiles.Create(name)
	if err != nil {
		return nil, err
	}
	upload := &mailRemoteUpload{writer: writer, sum: sha256.New(), fileByteCount: file.ByteCount, time: now}
	if files.uploads == nil {
		files.uploads = map[string]*mailRemoteUpload{}
	}
	files.uploads[name] = upload
	return upload, nil
}

// Ends an upload, whatever came of it. With its write lock held.
func (self *MailClient) endRemoteUpload(name string, upload *mailRemoteUpload) {
	upload.ended = true
	upload.writer.Close()
	files := &self.remoteFiles
	files.stateLock.Lock()
	defer files.stateLock.Unlock()
	if files.uploads[name] == upload {
		delete(files.uploads, name)
	}
}

// Keeps the sweep of drafts that nobody kept (sweepDraftFiles) off a paired device's.
func (self *MailClient) noteRemoteDraft(draftId Id) {
	files := &self.remoteFiles
	func() {
		files.stateLock.Lock()
		defer files.stateLock.Unlock()
		if files.draftTimes == nil {
			files.draftTimes = map[Id]time.Time{}
		}
		files.draftTimes[draftId] = self.clock.Now()
	}()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.draftAttached == nil {
		self.draftAttached = map[Id]bool{}
	}
	self.draftAttached[draftId] = true
}

// The args of a paired device's send, its files found where serveRemoteSendFile put them.
func (self *MailClient) remoteSendArgs(ctx context.Context, request *mailRemoteSendRequest) (*MailSendArgs, error) {
	args := request.args()
	if len(args.Files) == 0 {
		args.DraftId = Id{}
		return args, nil
	}
	peer, ok := StoragePeerOf(ctx)
	if !ok || peer.SidecarId == (Id{}) {
		return nil, ErrMailRemoteRefused
	}
	args.DraftId = mailRemoteDraftId(peer.SidecarId, args.DraftId)
	return args, nil
}

// Takes the files of a paired device's message that went. One that stays goes with the sweep.
func (self *MailClient) dropRemoteFiles(args *MailSendArgs) {
	if len(args.Files) == 0 {
		return
	}
	if err := self.removeRemoteDraft(args.DraftId); err != nil {
		self.log.Warningf("[mail]files of a sent message were not all removed: %v", err)
	}
}

// Deletes a paired device's draft on the receiver: its stored files and what is kept in memory of it.
func (self *MailClient) removeRemoteDraft(draftId Id) error {
	stored, err := self.draftFiles.List(mailDraftFilePrefix + draftId.String() + "/")
	if err != nil {
		return err
	}
	errs := []error{}
	for _, file := range stored {
		if err := self.draftFiles.Remove(file.Name); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
			errs = append(errs, err)
		}
	}
	func() {
		files := &self.remoteFiles
		files.stateLock.Lock()
		defer files.stateLock.Unlock()
		delete(files.draftTimes, draftId)
	}()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// what could not be removed is any left draft's, which sweepDraftFiles takes
	delete(self.draftAttached, draftId)
	return errors.Join(errs...)
}

// Lets go of the files that paired devices brought for a message they did not send within FilesLifetime, and of the
// uploads that stopped.
func (self *MailClient) sweepRemoteFiles() error {
	files, now, lifetime := &self.remoteFiles, self.clock.Now(), self.remoteFileSettings().FilesLifetime
	stopped, old := map[string]*mailRemoteUpload{}, []Id{}
	func() {
		files.stateLock.Lock()
		defer files.stateLock.Unlock()
		for name, upload := range files.uploads {
			if self.remoteSettings().FileTimeout <= now.Sub(upload.time) {
				stopped[name] = upload
			}
		}
		for draftId, at := range files.draftTimes {
			if lifetime <= now.Sub(at) {
				old = append(old, draftId)
			}
		}
	}()
	for name, upload := range stopped {
		func() {
			upload.writeLock.Lock()
			defer upload.writeLock.Unlock()
			self.endRemoteUpload(name, upload)
		}()
	}
	errs := []error{}
	for _, draftId := range old {
		errs = append(errs, self.removeRemoteDraft(draftId))
	}
	return errors.Join(errs...)
}
