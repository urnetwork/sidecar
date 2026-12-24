//go:build !ios_extension && !sidecar_http

// A message's files on a device whose mail is on the receiver it is paired with (mail_file.go; mail_remote.go): the
// receiver decodes one, and this device keeps it sealed with the message's other reads, which an erasure takes. What
// arrives is judged again here, so nothing the receiver says makes a name less safe or a program less one.

package sidecar

import (
	"context"
	"fmt"
	"io"
)

// Whether files from the receiver are a message's list, each made safe here too.
func mailFilesValid(files []*MailSentFile, maxCount int) bool {
	if maxCount < len(files) {
		return false
	}
	for index, file := range files {
		if file == nil || file.Number != index+1 || file.ByteCount < 0 {
			return false
		}
		file.makeSafe()
	}
	return true
}

// The name safe to save under, and what the name and the content's type say of running code: as mailFileJudge does.
func (self *MailSentFile) makeSafe() {
	self.Name = mailFileNameOf(self.Name, self.Type)
	self.Type = mailCleanLine(self.Type, mailIndexAttachmentTypeMaxByteCount)
	self.Content = mailCleanLine(self.Content, mailIndexAttachmentTypeMaxByteCount)
	named, content := mailFileNameFamily(self.Name), mailFileContentFamily(self.Content)
	self.Runs = self.Runs || mailFileRuns(named, content)
	self.Disagrees = self.Disagrees || !mailFileAgrees(named, content)
}

// One file of the message with its bytes (MailClient.OpenFile), through the receiver.
func (self *mailRemoteCall) openFile(ctx context.Context, ref MailMessageRef, number int) (*MailOpenedFile, error) {
	reply, err := self.read(ctx, MailRemoteCallOpenFile, &mailRemoteFileRequest{
		mailRemoteMessageRequest: mailRemoteMessageRequest{Month: ref.Month, Id: ref.Id}, File: number,
	}, ref.String())
	if err != nil {
		return nil, err
	}
	defer reply.Close()
	opened := &MailOpenedFile{}
	if err := mailRemoteUnjsonReply(reply.Json, opened); err != nil {
		return nil, err
	}
	if reply.Body == nil || opened.Number != number {
		return nil, fmt.Errorf("%w: a file out of shape", ErrMailRemoteRefused)
	}
	head := &mailFileHead{}
	content, err := CopyToBlob(self.client.store, self.client.newBlobBudget(), io.TeeReader(reply.Body, head), int64(self.client.settings.ReadMaxByteCount))
	if err != nil {
		return nil, err
	}
	if content.Size() != opened.ByteCount {
		content.Close()
		return nil, fmt.Errorf("%w: a file cut short", ErrMailRemoteRefused)
	}
	opened.Name = mailFileNameOf(opened.Name, opened.Type)
	opened.Type = mailCleanLine(opened.Type, mailIndexAttachmentTypeMaxByteCount)
	opened.Content, opened.Disagrees, opened.Runs = mailFileJudge(opened.Name, head.data)
	opened.Trust = opened.Trust.received()
	opened.Bytes = content
	return opened, nil
}
