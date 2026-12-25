// The files that --attach adds to a message (§15.10; DESIGN-UI.md B12), as a desktop app that uses this daemon adds them:
// each is copied to the daemon in parts under a draft of this one message (mail.attach_file), sent with it, and let go
// of whatever became of it. They are copied only after the person's yes, whose question names them.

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
}

// The files paths name, each a plain one and all of them within what one message takes.
func urMailAttachmentsOf(paths []string) ([]*urMailAttachment, error) {
	settings := sidecar.DefaultMailDraftSettings()
	files, byteCount := []*urMailAttachment{}, int64(0)
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			// a pipe or a device would hold the open, and a folder has no bytes
			return nil, fmt.Errorf("%s is no plain file", sidecar.HarnessSanitizeLine(path))
		}
		byteCount += info.Size()
		files = append(files, &urMailAttachment{path: path, name: filepath.Base(path), byteCount: info.Size()})
	}
	if settings.FileMaxCount < len(files) || settings.FilesMaxByteCount < byteCount {
		return nil, fmt.Errorf("%w: %d files and %d MB together", errUrMailFilesTooLarge, settings.FileMaxCount, settings.FilesMaxByteCount/1_000_000)
	}
	return files, nil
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
	source, err := os.Open(file.path)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	upload, part := sidecar.NewId(), make([]byte, urMailAttachPartByteCount)
	for offset := int64(0); ; {
		count, err := io.ReadFull(source, part)
		last := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !last {
			return nil, err
		}
		if file.byteCount < offset+int64(count) || last && offset+int64(count) != file.byteCount {
			return nil, errUrMailFileChanged
		}
		reply := &urMailAttachFileReply{}
		if err := cli.callDaemon(ctx, urMethodMailAttachFile, &urMailAttachFileParams{
			Network: network, DraftId: &draftId, Upload: &upload, Name: file.name, Offset: offset, Data: part[:count], Last: last,
		}, false, reply); err != nil {
			return nil, err
		}
		switch {
		case reply.Reason == urMailAttachTooLarge:
			return nil, errUrMailFilesTooLarge
		case reply.Reason != "", last && reply.File == nil:
			return nil, errors.New("the daemon did not take the file, so nothing was sent")
		case last:
			return reply.File, nil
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
