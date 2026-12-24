//go:build !ios_extension && !sidecar_http

// The files a message carries, for the person alone (DESIGN-UI.md B12; R-MAIL-13, I-13).
//
//	list      MailSentMessage.Files, made in ReadSent's own walk: each file's safe name, the type its sender gave, its
//	          size decoded, and what its first bytes say it is (mail_file_kind.go)
//	open      OpenFile gives one file's bytes, decoded into a blob that goes to the device's sealed store past its budget,
//	          so a 50 MiB file is never held whole. It opens, runs and shows nothing: the app hands the file to the
//	          system once the person asks
//	erased    each read looks at the repo's erasures afresh (MailView.Entry), and nothing of a file is kept here past its
//	          blob's Close. A paired device keeps the receiver's answer sealed with the message's other reads, which go
//	          with it (mail_remote_cache.go)
//
// An agent reads files' names, types and sizes alone (harness_mail.go), never these bytes. Nothing here logs a name or
// a byte. Safe for concurrent use.

package sidecar

import (
	"context"
	"fmt"
	"io"
)

// One file of a message, in the message's order.
type MailSentFile struct {
	// From 1: what OpenFile takes.
	Number int `json:"number"`
	// Safe to save under on any system. The sender chose it.
	Name string `json:"name"`
	// The media type the sender gave, "" for none.
	Type string `json:"type,omitempty"`
	// Decoded, as it is saved.
	ByteCount int64 `json:"byte_count"`
	// The media type its first bytes say, "" where they say nothing sure.
	Content string `json:"content,omitempty"`
	// Its content is another kind of file than its name says: show Content's.
	Disagrees bool `json:"disagrees,omitempty"`
	// Opening it can run code: a program, an installer, a script, a page or a document with macros. Offer to save it, not
	// to open it.
	Runs bool `json:"runs,omitempty"`
}

// One file with its bytes, which Close gives back.
type MailOpenedFile struct {
	MailSentFile
	// As MailSentMessage.Trust.
	Trust MailTrust `json:"trust"`
	Bytes *Blob     `json:"-"`
}

// Gives its bytes back. Safe to call again.
func (self *MailOpenedFile) Close() error {
	if self == nil || self.Bytes == nil {
		return nil
	}
	return self.Bytes.Close()
}

// The message has no file of that number.
var errMailFileAbsent = fmt.Errorf("%w: the message has no file of that number", ErrMailClientInvalid)

// Reads a file through as its bytes go to out, nil for nowhere, and says what it is. The error is out's.
func mailFileRead(leaf *mailParseLeaf, out io.Writer) (*MailSentFile, error) {
	head := &mailFileHead{}
	var into io.Writer = head
	if out != nil {
		into = io.MultiWriter(head, out)
	}
	// a decoder stops at its first error and keeps what came before, as a body's text does: words a list adds after a
	// file's own end are no part of it
	counted := &mailFileWriter{out: into}
	io.Copy(counted, mailTransferDecoder(leaf.get("Content-Transfer-Encoding"), leaf.body))
	if counted.err != nil {
		return nil, counted.err
	}
	file := &MailSentFile{
		Number: leaf.attachment, Name: mailFileNameOf(leaf.name, leaf.mediaType),
		Type: mailCleanLine(leaf.mediaType, mailIndexAttachmentTypeMaxByteCount), ByteCount: counted.byteCount,
	}
	file.Content, file.Disagrees, file.Runs = mailFileJudge(file.Name, head.data)
	return file, nil
}

// Keeps the first mailFileHeadByteCount bytes written.
type mailFileHead struct {
	data []byte
}

// See io.Writer.
func (self *mailFileHead) Write(p []byte) (int, error) {
	if left := mailFileHeadByteCount - len(self.data); 0 < left {
		self.data = append(self.data, p[:min(left, len(p))]...)
	}
	return len(p), nil
}

// Counts what is written to out, and keeps its error apart from the reader's.
type mailFileWriter struct {
	out       io.Writer
	byteCount int64
	err       error
}

// See io.Writer.
func (self *mailFileWriter) Write(p []byte) (int, error) {
	n, err := self.out.Write(p)
	self.byteCount += int64(n)
	self.err = err
	return n, err
}

// A walk to one file, whose bytes go to writer.
type mailFileWalk struct {
	number int
	writer *BlobWriter
	file   *MailSentFile
	err    error
}

// See mailParseVisitor.
func (self *mailFileWalk) multipart(mediaType string) {}

// See mailParseVisitor.
func (self *mailFileWalk) multipartEnd() {}

// See mailParseVisitor: every other leaf is read through and not decoded.
func (self *mailFileWalk) leaf(leaf *mailParseLeaf) bool {
	if leaf.attachment == self.number && self.file == nil && self.err == nil {
		self.file, self.err = mailFileRead(leaf, self.writer)
	}
	return true
}

// Whether the message is still in the mailbox: ErrMailViewEntryAbsent once it is erased or gone. For a caller that
// holds a file it opened. A paired device answers nothing sure without a whole read, so it says yes.
func (self *MailClient) CheckMessage(ctx context.Context, ref MailMessageRef) error {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		return err
	}
	_, err := self.readEntry(ctx, &MailReadArgs{Month: ref.Month, Id: ref.Id})
	return err
}

// One file of the message with its bytes, which the caller closes (the file header): number as MailSentMessage.Files
// counts it.
func (self *MailClient) OpenFile(ctx context.Context, ref MailMessageRef, number int) (*MailOpenedFile, error) {
	if number <= 0 {
		return nil, errMailFileAbsent
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.openFile(ctx, ref, number)
	}
	entry, err := self.readEntry(ctx, &MailReadArgs{Month: ref.Month, Id: ref.Id})
	if err != nil {
		return nil, err
	}
	walk := &mailFileWalk{number: number}
	content, err := writeBlob(self.store, self.newBlobBudget(), func(writer *BlobWriter) error {
		walk.writer = writer
		if err := self.visitMessage(ctx, entry.RepoId, ref, walk); err != nil {
			return err
		}
		if walk.err == nil && walk.file == nil {
			return errMailFileAbsent
		}
		return walk.err
	})
	if err != nil {
		return nil, err
	}
	opened := &MailOpenedFile{MailSentFile: *walk.file, Bytes: content, Trust: MailTrustMember}
	if MailEntryUntrusted(entry.Entry) {
		opened.Trust = MailTrustUntrusted
	}
	return opened, nil
}
