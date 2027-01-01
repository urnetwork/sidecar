// The files that --attach adds to a message (§15.10; DESIGN-UI.md B12), as a desktop app that uses this daemon adds them:
// each is copied to the daemon in parts under a draft of this one message (mail.attach_file), sent with it, and let go
// of whatever became of it. They are copied only after the person's yes, whose question names them. The files of a
// message that is sent on go the same way, each read from the daemon a part at a time (mail.read_file).

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// How long letting go of a sent message's files may take, once the command ends.
const urMailDropFilesTimeout = 5 * time.Second

var (
	errUrMailFilesTooLarge = errors.New("the files are more than one message takes")
	errUrMailFileChanged   = errors.New("the file changed since you were asked, so nothing was sent")
)

// A file to attach, as the question names it.
type urMailAttachment struct {
	path      string
	name      string
	byteCount int64
	// one of a message's files, in path's place
	ofMessage *urMailReadFileParams
}

// The files paths name, each a plain one and all of them within what one message takes.
func urMailAttachmentsOf(paths []string) ([]*urMailAttachment, error) {
	files := []*urMailAttachment{}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			// a pipe or a device would hold the open, and a folder has no bytes
			return nil, fmt.Errorf("%s is no plain file", sidecar.HarnessSanitizeLine(path))
		}
		files = append(files, &urMailAttachment{path: path, name: filepath.Base(path), byteCount: info.Size()})
	}
	return files, checkUrMailAttachments(files)
}

// The files of message id, as it was sent: the question names all of them, so one that can't be named is an error.
func urMailMessageAttachmentsOf(ctx context.Context, cli *urCli, network string, id string) ([]*urMailAttachment, error) {
	reply := &urMailReadSentReply{}
	if err := cli.callDaemon(ctx, urMethodMailReadSent, &urMailMessageParams{Network: network, Id: id}, false, reply); err != nil {
		return nil, err
	}
	if reply.Message == nil {
		return nil, errUrMailSaveNone
	}
	files := []*urMailAttachment{}
	for _, file := range reply.Message.Files {
		files = append(files, &urMailAttachment{
			name: file.Name, byteCount: file.ByteCount, ofMessage: &urMailReadFileParams{Network: network, Id: id, File: file.Number},
		})
	}
	err := checkUrMailAttachments(files)
	if err == nil && len(files) < reply.Message.FileCount {
		err = errUrMailFilesTooLarge
	}
	if err != nil {
		return nil, fmt.Errorf("%w. --no-files sends the message without its files, and ur mail save saves them", err)
	}
	return files, nil
}

// Whether files are within what one message takes.
func checkUrMailAttachments(files []*urMailAttachment) error {
	settings, byteCount := sidecar.DefaultMailDraftSettings(), int64(0)
	for _, file := range files {
		byteCount += file.byteCount
	}
	if settings.FileMaxCount < len(files) || settings.FilesMaxByteCount < byteCount {
		return fmt.Errorf("%w: %d files and %d MB together", errUrMailFilesTooLarge, settings.FileMaxCount, settings.FilesMaxByteCount/1_000_000)
	}
	return nil
}

// One of a message's files, read from the daemon a part at a time.
type urMailMessageFileReader struct {
	ctx    context.Context
	cli    *urCli
	params *urMailReadFileParams
	// what the file came to when the person was asked
	byteCount int64
	part      []byte
}

func (self *urMailMessageFileReader) Read(data []byte) (int, error) {
	if len(self.part) == 0 {
		if self.params.Offset == self.byteCount {
			return 0, io.EOF
		}
		part, err := readUrMailFilePart(self.ctx, self.cli, self.params)
		if err != nil {
			return 0, err
		}
		if part.File.ByteCount != self.byteCount || part.Offset != self.params.Offset || len(part.Data) == 0 ||
			self.byteCount < part.Offset+int64(len(part.Data)) {
			return 0, errUrMailFileChanged
		}
		self.part = part.Data
		self.params.Offset += int64(len(part.Data))
	}
	count := copy(data, self.part)
	self.part = self.part[count:]
	return count, nil
}

// What the question says of files, "" for none.
func urMailAttachmentWords(files []*urMailAttachment) string {
	names := []string{}
	for _, file := range files {
		names = append(names, sidecar.HarnessSanitizeLine(file.name))
	}
	switch len(names) {
	case 0:
		return ""
	case 1:
		return ", with the file " + names[0]
	}
	return fmt.Sprintf(", with %d files: %s", len(names), strings.Join(names, ", "))
}

// Copies one file to the draft draftId, part by part.
func attachUrMailFile(ctx context.Context, cli *urCli, network string, draftId sidecar.Id, file *urMailAttachment) (*sidecar.MailDraftFile, error) {
	upload := sidecar.NewId()
	var attached *sidecar.MailDraftFile
	err := file.parts(ctx, cli, func(offset int64, data []byte, last bool) error {
		reply := &urMailAttachFileReply{}
		if err := cli.callDaemon(ctx, urMethodMailAttachFile, &urMailAttachFileParams{
			Network: network, DraftId: &draftId, Upload: &upload, Name: file.name, Offset: offset, Data: data, Last: last,
		}, false, reply); err != nil {
			return err
		}
		switch {
		case reply.Reason == urMailAttachTooLarge:
			return errUrMailFilesTooLarge
		case reply.Reason != "", last && reply.File == nil:
			return errors.New("the daemon did not take the file, so nothing was sent")
		case last:
			attached = reply.File
		}
		return nil
	})
	return attached, err
}

// Read one file on the spot. Stop if the size we announced changed.
func (self *urMailAttachment) parts(ctx context.Context, cli *urCli, send func(offset int64, data []byte, last bool) error) error {
	var source io.Reader
	if self.ofMessage != nil {
		params := *self.ofMessage
		source = &urMailMessageFileReader{ctx: ctx, cli: cli, params: &params, byteCount: self.byteCount}
	} else {
		opened, err := os.Open(self.path)
		if err != nil {
			return err
		}
		defer opened.Close()
		source = opened
	}
	part := make([]byte, urMailAttachPartByteCount)
	for offset := int64(0); ; {
		count, err := io.ReadFull(source, part)
		last := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !last {
			return err
		}
		if self.byteCount < offset+int64(count) || last && offset+int64(count) != self.byteCount {
			return errUrMailFileChanged
		}
		if err := send(offset, part[:count], last); err != nil {
			return err
		}
		if last {
			return nil
		}
		offset += int64(count)
	}
}

// Attaches files to draft, under a draft id of its own. The caller calls drop once the message is sent or not, an error
// included.
func attachUrMailFiles(ctx context.Context, cli *urCli, draft *sidecar.DaemonMailDraftParams, files []*urMailAttachment) (drop func(), err error) {
	if len(files) == 0 {
		return func() {}, nil
	}
	draftId := sidecar.NewId()
	drop = func() {
		dropCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), urMailDropFilesTimeout)
		defer cancel()
		// what stays, the daemon sweeps
		cli.callDaemon(dropCtx, urMethodMailDropDraft, &urMailDropDraftParams{Network: draft.Network, Id: &draftId}, false, &urMailDoneReply{})
	}
	for _, file := range files {
		attached, err := attachUrMailFile(ctx, cli, draft.Network, draftId, file)
		if err != nil {
			return drop, fmt.Errorf("%s: %w", sidecar.HarnessSanitizeLine(file.name), err)
		}
		draft.Files = append(draft.Files, attached)
	}
	draft.DraftId = &draftId
	return drop, nil
}
