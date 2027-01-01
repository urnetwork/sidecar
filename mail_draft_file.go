//go:build !ios_extension

// The files a person attaches to a message they are writing (DESIGN-UI.md B12), kept with its draft (mail_draft.go) and
// sent with it (mail_send.go):
//
//	draft-files/<draft id>/<file id>    one file's bytes, sealed
//
//	attached    a file is copied here as it is chosen, so what goes out is what the person chose, whatever becomes of the
//	            file they chose it from. Its name, type, size and SHA-256 go into the draft
//	sent        the message is multipart/mixed: the text, then each file in base64. The action a person approves covers
//	            each file's name, type, size and hash, and its preview names them before the text. A file whose bytes are
//	            not the approved ones sends nothing
//	bounds      MailDraftSettings.FileMaxCount files and FilesMaxByteCount together, which in base64 stay under the
//	            deposit's own bound. A domain's own bound is the check's to say (MailClient.CheckSend)
//	gone        with the draft: dropped, sent or erased. The component's sweep takes those of a draft that was never kept
//	browser     a page holds them in memory alone, and they end with it (MailDraftSettings.FilesInMemory)
//	paired      a paired device keeps them as this one does, and brings them to its receiver when the message is sent
//	            (mail_remote_files.go)
//	sent on     the files of a message that is sent on are attached as any other, read from it by the app or by ur
//
// No agent attaches one: a harness's send with files is refused.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"slices"
	"strings"
)

const mailDraftFilePrefix = "draft-files/"

var (
	// One file more than a message takes, or more bytes.
	ErrMailDraftFilesTooLarge = errors.New("mail: the files are more than one message takes")
	// A file attached to a draft is not here, or not as it was attached.
	ErrMailDraftFileAbsent = errors.New("mail: a file of the message is not on this device")
)

// A file attached to a draft. Never logged.
type MailDraftFile struct {
	Id Id `json:"id"`
	// The name it goes out under, and the type its first bytes and its name say.
	Name      string `json:"name"`
	Type      string `json:"type"`
	ByteCount int64  `json:"byte_count"`
	Sha256    []byte `json:"sha256"`
}

// Whether two files have the same ID, name, type, size and hash.
func (self *MailDraftFile) equal(other *MailDraftFile) bool {
	return self.Id == other.Id && self.Name == other.Name && self.Type == other.Type && self.ByteCount == other.ByteCount && bytes.Equal(self.Sha256, other.Sha256)
}

// Whether two lists hold equal files in the same order.
func mailDraftFilesEqual(a []*MailDraftFile, b []*MailDraftFile) bool {
	return slices.EqualFunc(a, b, (*MailDraftFile).equal)
}

// What a file is sent as where nothing says more.
const mailDraftFileUnknownType = "application/octet-stream"

// The store name of a draft's file.
func mailDraftFileName(draftId Id, fileId Id) string {
	return mailDraftFilePrefix + draftId.String() + "/" + fileId.String()
}

// Copies a file of the person's to go with a draft, read to its end or to the first byte past the bound. What another
// call keeps of the draft names it (MailDraft.Files).
func (self *MailClient) AttachDraftFile(ctx context.Context, draftId Id, name string, source io.Reader) (*MailDraftFile, error) {
	return self.attachDraftFile(ctx, draftId, NewId(), name, source)
}

// A retry of the exact same agent draft can refer to the same stored file.
func (self *MailClient) attachDraftFile(ctx context.Context, draftId, fileId Id, name string, source io.Reader) (*MailDraftFile, error) {
	if draftId == (Id{}) || fileId == (Id{}) || source == nil {
		return nil, fmt.Errorf("%w: a file goes with a draft", ErrMailClientInvalid)
	}
	if _, err := self.draftMember(); err != nil {
		return nil, err
	}
	held, err := self.draftFiles.List(mailDraftFilePrefix + draftId.String() + "/")
	if err != nil {
		return nil, err
	}
	settings := self.draftSettings()
	left := settings.FilesMaxByteCount
	for _, file := range held {
		// a little over what each has, which errs on the small side
		left -= file.ByteCount
	}
	if settings.FileMaxCount <= len(held) || left <= 0 {
		return nil, ErrMailDraftFilesTooLarge
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.draftAttached == nil {
			self.draftAttached = map[Id]bool{}
		}
		self.draftAttached[draftId] = true
	}()
	file := &MailDraftFile{Id: fileId}
	storeName := mailDraftFileName(draftId, file.Id)
	writer, err := self.draftFiles.Create(storeName)
	if err != nil {
		return nil, err
	}
	defer writer.Close()
	head := &mailFileHead{}
	sum := sha256.New()
	counted := &mailFileWriter{out: io.MultiWriter(writer, sum, head)}
	if _, err := io.Copy(counted, &mailContextReader{ctx: ctx, reader: io.LimitReader(source, left+1)}); err != nil {
		return nil, err
	}
	if left < counted.byteCount {
		return nil, ErrMailDraftFilesTooLarge
	}
	if err := writer.Commit(); err != nil {
		return nil, err
	}
	file.ByteCount = counted.byteCount
	file.Sha256 = sum.Sum(nil)
	file.Type = mailDraftFileType(name, head.data)
	file.Name = mailFileNameOf(name, file.Type)
	return file, nil
}

// Reads on while ctx lasts.
type mailContextReader struct {
	ctx    context.Context
	reader io.Reader
}

// See io.Reader.
func (self *mailContextReader) Read(p []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	return self.reader.Read(p)
}

// The type a file is sent as: its content's, or its ending's where the content is no known one or says only its family,
// and the ending says no other. Always one a file's part may have (mailDraftFileTypeValid).
func mailDraftFileType(name string, head []byte) string {
	content := mailFileContentType(head)
	switch content {
	case "", "text/plain", "text/xml", "application/zip", "application/x-ole-storage", "application/vnd.openxmlformats-officedocument", "application/vnd.ms-office.macro":
		if named := mailFileEndingType[mailFileEndingOf(name)]; named != "" && mailFileAgrees(mailFileNameFamily(name), mailFileContentFamily(content)) {
			return named
		}
		if content != "text/plain" && content != "text/xml" && content != "application/zip" {
			// said here for an app's own words, and registered as no type
			return mailDraftFileUnknownType
		}
	}
	if mailFileContentFamily(content) == mailFilePage && mailFileNameFamily(name) == mailFileText {
		// a text that has a page's words in it, or a page's source kept as text
		if content = mailFileEndingType[mailFileEndingOf(name)]; content == "" {
			content = "text/plain"
		}
	}
	if !mailDraftFileTypeValid(content) {
		return mailDraftFileUnknownType
	}
	return content
}

// Takes one file off a draft. Nothing there is not an error.
func (self *MailClient) DetachDraftFile(ctx context.Context, draftId Id, fileId Id) error {
	if draftId == (Id{}) || fileId == (Id{}) {
		return fmt.Errorf("%w: a draft's file has an id", ErrMailClientInvalid)
	}
	return self.draftFiles.Remove(mailDraftFileName(draftId, fileId))
}

// Takes a draft and its files.
func (self *MailClient) removeDraft(draftId Id) error {
	// the draft first: it names no file that is gone
	if err := self.store.Remove(mailDraftName(draftId)); err != nil {
		return err
	}
	files, err := self.draftFiles.List(mailDraftFilePrefix + draftId.String() + "/")
	if err != nil {
		return err
	}
	for _, file := range files {
		if err := self.draftFiles.Remove(file.Name); err != nil {
			return err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.draftAttached, draftId)
	return nil
}

// Takes the files that no kept draft names, which an app left behind as it closed, and none of a draft that this run
// attached to.
func (self *MailClient) sweepDraftFiles(drafts []*MailDraft) error {
	files, err := self.draftFiles.List(mailDraftFilePrefix)
	if err != nil {
		return err
	}
	kept, err := self.store.List(mailDraftPrefix)
	if err != nil {
		return err
	}
	// one that does not read says of no file that it is not its own
	unread := map[Id]bool{}
	for _, file := range kept {
		if draftId, err := ParseId(strings.TrimPrefix(file.Name, mailDraftPrefix)); err == nil {
			unread[draftId] = true
		}
	}
	named := map[string]bool{}
	for _, draft := range drafts {
		delete(unread, draft.Id)
		for _, file := range draft.Files {
			named[mailDraftFileName(draft.Id, file.Id)] = true
		}
	}
	for _, file := range files {
		idText, _, _ := strings.Cut(strings.TrimPrefix(file.Name, mailDraftFilePrefix), "/")
		draftId, err := ParseId(idText)
		if err != nil || named[file.Name] || unread[draftId] {
			continue
		}
		attached := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.draftAttached[draftId]
		}()
		if attached {
			continue
		}
		if err := self.draftFiles.Remove(file.Name); err != nil {
			return err
		}
	}
	return nil
}

// Whether files may go with a message, by what their list says.
func (self *MailDraftSettings) filesValid(draftId Id, files []*MailDraftFile) bool {
	if len(files) == 0 {
		return true
	}
	if draftId == (Id{}) || self.FileMaxCount < len(files) {
		return false
	}
	byteCount := int64(0)
	for _, file := range files {
		if file == nil || file.Id == (Id{}) || file.ByteCount < 0 || self.FilesMaxByteCount < file.ByteCount || len(file.Sha256) != sha256.Size ||
			file.Name != mailFileNameOf(file.Name, file.Type) || !mailDraftFileTypeValid(file.Type) {
			return false
		}
		byteCount += file.ByteCount
	}
	return byteCount <= self.FilesMaxByteCount
}

// Whether the type is a plain media type, with no parameters, that a file can be sent as.
func mailDraftFileTypeValid(mediaType string) bool {
	parsed, parameters, err := mime.ParseMediaType(mediaType)
	return err == nil && len(parameters) == 0 && parsed == mediaType && strings.Contains(mediaType, "/") && !strings.HasPrefix(mediaType, "multipart/") &&
		!strings.HasPrefix(mediaType, "message/") && len(mediaType) <= mailIndexAttachmentTypeMaxByteCount
}

// What a message's files come to once they are written in it, by their sizes alone.
func mailSendFilesByteCount(files []*MailDraftFile) uint64 {
	if len(files) == 0 {
		return 0
	}
	// every boundary is as long as this one
	boundary := mailSendMixedBoundary("")
	byteCount := &mailSendCounter{}
	io.WriteString(byteCount, mailSendMultipartHeader(boundary)+"--"+boundary+"--\r\n")
	for _, file := range files {
		mailSendWriteFileHeader(byteCount, boundary, file)
		encoded := uint64(base64.StdEncoding.EncodedLen(int(file.ByteCount)))
		byteCount.count += encoded + 2*((encoded+mailSendBase64LineByteCount-1)/mailSendBase64LineByteCount)
	}
	return byteCount.count
}

// A writer that only counts what it is given.
type mailSendCounter struct {
	count uint64
}

// See io.Writer.
func (self *mailSendCounter) Write(p []byte) (int, error) {
	self.count += uint64(len(p))
	return len(p), nil
}

const mailSendBase64LineByteCount = 76

// The line between a message's parts. No part has it: neither quoted-printable nor base64 writes "=_".
func mailSendMixedBoundary(messageId string) string {
	sum := sha256.Sum256([]byte(messageId))
	return "=_" + hex.EncodeToString(sum[:20])
}

// What a message with files has before its text's own header.
func mailSendMultipartHeader(boundary string) string {
	return "Content-Type: multipart/mixed; boundary=\"" + boundary + "\"\r\n\r\n--" + boundary + "\r\n"
}

// Writes the boundary and headers that go before a file's content.
func mailSendWriteFileHeader(out io.Writer, boundary string, file *MailDraftFile) error {
	_, err := io.WriteString(out, "--"+boundary+"\r\nContent-Type: "+file.Type+"\r\nContent-Disposition: "+
		mime.FormatMediaType("attachment", map[string]string{"filename": file.Name})+"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	return err
}

// Writes each file as a part, and ends the message. A file whose bytes are not the ones its hash names ends the write.
func mailSendWriteFiles(out io.Writer, boundary string, files []*MailDraftFile, open func(file *MailDraftFile) (io.ReadCloser, error)) error {
	for _, file := range files {
		if err := mailSendWriteFileHeader(out, boundary, file); err != nil {
			return err
		}
		if err := func() error {
			reader, err := open(file)
			if errors.Is(err, ErrSidecarStoreAbsent) {
				return ErrMailDraftFileAbsent
			}
			if err != nil {
				return err
			}
			defer reader.Close()
			sum := sha256.New()
			lines := &mailSendLineWriter{out: out}
			encoder := base64.NewEncoder(base64.StdEncoding, lines)
			counted := &mailFileWriter{out: io.MultiWriter(encoder, sum)}
			if _, err := io.Copy(counted, io.LimitReader(reader, file.ByteCount+1)); err != nil {
				return err
			}
			if counted.byteCount != file.ByteCount || !bytes.Equal(sum.Sum(nil), file.Sha256) {
				return ErrMailDraftFileAbsent
			}
			if err := encoder.Close(); err != nil {
				return err
			}
			return lines.end()
		}(); err != nil {
			return err
		}
	}
	_, err := io.WriteString(out, "--"+boundary+"--\r\n")
	return err
}

// Opens a file attached to a draft, as mailSendWriteFiles reads it.
func (self *MailClient) draftFileOpener(draftId Id) func(file *MailDraftFile) (io.ReadCloser, error) {
	return func(file *MailDraftFile) (io.ReadCloser, error) {
		return self.draftFiles.Open(mailDraftFileName(draftId, file.Id))
	}
}

// Whether every file args names is on this device with the bytes args names it by, read as the send will read it: a
// person is not asked to approve a message that could not go.
func (self *MailClient) checkDraftFiles(args *MailSendArgs) error {
	if len(args.Files) == 0 {
		return nil
	}
	if !self.draftSettings().filesValid(args.DraftId, args.Files) {
		return fmt.Errorf("%w: files out of shape", ErrMailSendInvalid)
	}
	return mailSendWriteFiles(io.Discard, "", args.Files, self.draftFileOpener(args.DraftId))
}

// Breaks base64 into lines of 76 characters.
type mailSendLineWriter struct {
	out    io.Writer
	column int
}

// See io.Writer.
func (self *mailSendLineWriter) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		n := min(mailSendBase64LineByteCount-self.column, len(p)-written)
		if _, err := self.out.Write(p[written : written+n]); err != nil {
			return written, err
		}
		written += n
		if self.column += n; self.column == mailSendBase64LineByteCount {
			if err := self.end(); err != nil {
				return written, err
			}
		}
	}
	return written, nil
}

// Ends a line that has begun.
func (self *mailSendLineWriter) end() error {
	if self.column == 0 {
		return nil
	}
	self.column = 0
	_, err := io.WriteString(self.out, "\r\n")
	return err
}
