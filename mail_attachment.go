//go:build !sidecar_http && !ios_extension

// An attachment a person saves (DESIGN-UI.md B12; DESIGN.md §15.4, §15.7): Read names a message's attachments and never
// gives their bytes, and this writes one of them to a folder of the person's, where their own programs open it. It is a
// person's act in an app: the sdk's SaveAttachment calls it in process or through ur daemon's confirmed method. An agent's
// tools list attachments and open none (DESIGN-COMPUTE.md §23.4), so nothing here is behind an MCP tool or resource.
//
//	bytes    the part Read's index names, found by the same walk, its transfer encoding undone, streamed from the
//	         message's blob to the file and never held whole. On a device paired with the Community receiver the receiver
//	         decodes it and the reply's body carries it (MailRemoteCallAttachment)
//	name     a sender's words, so its last segment alone, without what a file system or Windows gives a meaning of its
//	         own, never a hidden file's, and never one the folder holds: "report (2).pdf" stands beside "report.pdf"
//	whole    written under a hidden name first and given its own once every byte is there, so a stop midway leaves no file
//	         that looks finished. One whose encoding broke is kept as far as it went and says so (Damaged)
//	mark     macOS and Windows keep where a file came from, and ask before running a program that came from outside:
//	         each file is marked as a download is (mail_attachment_mark_*.go)
//
// Nothing here logs a name or a path, and an error holds neither (I-13).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The attachment could not be written to the folder its person chose. Holds the system's reason and no path.
var ErrMailAttachmentFolder = errors.New("mail: the attachment could not be saved in that folder")

// The most bytes of a saved attachment's name, and of what follows its last dot that a cut keeps: under every file
// system's 255 with room for a number.
const (
	mailAttachmentNameMaxByteCount      = 200
	mailAttachmentExtensionMaxByteCount = 16
)

// Which attachment SaveAttachment writes: a message as a list named it, and the attachment's place as Read gave it.
type MailAttachmentArgs struct {
	Month MailYearMonth
	Id    Id
	Index int
}

// The file SaveAttachment wrote.
type MailAttachmentSaved struct {
	// The file, by its whole path, and its name in the folder.
	Path string `json:"path"`
	Name string `json:"name"`
	// The media type its sender gave it.
	Type      string `json:"type"`
	ByteCount int64  `json:"byte_count"`
	// The message's own copy is broken: the file holds what came before that.
	Damaged bool `json:"damaged,omitempty"`
}

// Writes one attachment to a new file in directory, a folder by its whole path (the file's comment).
func (self *MailClient) SaveAttachment(ctx context.Context, args *MailAttachmentArgs, directory string) (saved *MailAttachmentSaved, returnErr error) {
	if args == nil || args.Index < 0 || !filepath.IsAbs(directory) {
		return nil, fmt.Errorf("%w: an attachment is its message, its place there and a folder by its whole path", ErrMailClientInvalid)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, mailAttachmentFolderError(err)
	}
	defer root.Close()
	partial := ".ur-attachment-" + NewId().String() + ".partial"
	file, err := root.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, mailAttachmentFolderError(err)
	}
	defer func() {
		if returnErr != nil {
			root.Remove(partial)
		}
	}()
	part, err := self.writeAttachment(ctx, args, &mailAttachmentOutput{file: file})
	syncErr := file.Sync()
	if closeErr := file.Close(); syncErr == nil {
		syncErr = closeErr
	}
	if err != nil {
		return nil, err
	}
	if syncErr != nil {
		return nil, mailAttachmentFolderError(syncErr)
	}
	// a file system that keeps no such mark still takes the file
	markMailAttachment(filepath.Join(directory, partial))
	name, err := self.nameAttachment(root, partial, mailAttachmentFileName(part, args.Index))
	if err != nil {
		return nil, err
	}
	return &MailAttachmentSaved{
		Path: filepath.Join(directory, name), Name: name, Type: part.Type, ByteCount: part.ByteCount, Damaged: part.Damaged,
	}, nil
}

// The attachment's bytes to out, from this device's store, from a message that waits, or from the receiver this device is
// paired with. ErrMailViewEntryAbsent where there is no such message or it has no such attachment.
func (self *MailClient) writeAttachment(ctx context.Context, args *MailAttachmentArgs, out io.Writer) (*MailAttachmentPart, error) {
	if args == nil || args.Index < 0 {
		return nil, fmt.Errorf("%w: no attachment", ErrMailClientInvalid)
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.writeAttachment(ctx, args, out)
	}
	view, err := self.readView()
	if err != nil {
		return nil, err
	}
	_, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	viewEntry, err := view.Entry(ctx, args.Month, args.Id)
	if errors.Is(err, ErrMailViewEntryAbsent) {
		return self.writeWaitingAttachment(ctx, args, out)
	}
	if err != nil {
		return nil, err
	}
	content, _, err := mailShownStore(parts.store(viewEntry.RepoId)).ReadBlob(ctx, MailMessagePath(args.Month, args.Id), int64(self.settings.ReadMaxByteCount))
	if err != nil {
		return nil, err
	}
	defer content.Close()
	return self.attachmentOf(content, args.Index, out)
}

// The attachment of a message that waits in a read-only mailbox.
func (self *MailClient) writeWaitingAttachment(ctx context.Context, args *MailAttachmentArgs, out io.Writer) (*MailAttachmentPart, error) {
	ingestor := self.waitingIngestor()
	if ingestor == nil || !self.mailWaits() {
		return nil, ErrMailViewEntryAbsent
	}
	var part *MailAttachmentPart
	waits, err := ingestor.readWaiting(ctx, args.Month, args.Id, func(waiting *MailWaiting, content BlobSource) (err error) {
		part, err = self.attachmentOf(content, args.Index, out)
		return
	})
	if err != nil {
		return nil, err
	}
	if !waits {
		return nil, ErrMailViewEntryAbsent
	}
	return part, nil
}

// The attachment index of a message's m/ file, found under the settings Read parsed it with, so the index names the one
// Read listed there.
func (self *MailClient) attachmentOf(content BlobSource, index int, out io.Writer) (*MailAttachmentPart, error) {
	reader := NewBlobReader(content)
	defer reader.Close()
	part, err := MailParseAttachment(reader, index, out, self.settings.Ingest.Parse)
	if err != nil {
		return nil, err
	}
	if part == nil {
		return nil, fmt.Errorf("%w: the message has no such attachment", ErrMailViewEntryAbsent)
	}
	return part, nil
}

// The receiver's answer, its body to out: never one that ended before the bytes its reply counts. A receiver that goes away
// within it is offline, as one that never answered.
func (self *mailRemoteCall) writeAttachment(ctx context.Context, args *MailAttachmentArgs, out io.Writer) (*MailAttachmentPart, error) {
	if err := self.awayError(); err != nil {
		return nil, err
	}
	request, err := mailRemoteJson(&mailRemoteAttachmentRequest{Month: args.Month, Id: args.Id, Index: args.Index})
	if err != nil {
		return nil, err
	}
	reply, err := self.sendLong(ctx, MailRemoteCallAttachment, request)
	if errors.Is(err, ErrMailClientInvalid) {
		// the request is in shape, so what the receiver does not know is the call: its build is an earlier one
		return nil, fmt.Errorf("%w: the receiver's build saves no attachments, and an update of it does", ErrMailUnbound)
	}
	if err != nil {
		return nil, err
	}
	defer reply.Close()
	part := &MailAttachmentPart{}
	if err := mailRemoteUnjsonReply(reply.Json, part); err != nil {
		return nil, err
	}
	copied := int64(0)
	if reply.Body != nil {
		if copied, err = io.Copy(out, reply.Body); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(err, ErrMailAttachmentFolder) || errors.Is(err, ErrMailRemoteRefused) {
				return nil, err
			}
			self.client.noteRemoteAnswer(false)
			return nil, self.offline(err)
		}
	}
	if copied != part.ByteCount {
		return nil, fmt.Errorf("%w: the attachment ended early", ErrMailRemoteRefused)
	}
	return part, nil
}

// The file an attachment is written to, its errors the folder's.
type mailAttachmentOutput struct {
	file *os.File
}

// See io.Writer.
func (self *mailAttachmentOutput) Write(data []byte) (int, error) {
	count, err := self.file.Write(data)
	if err != nil {
		err = mailAttachmentFolderError(err)
	}
	return count, err
}

// ErrMailAttachmentFolder with the system's reason, the path its error names left out.
func mailAttachmentFolderError(err error) error {
	var pathErr *fs.PathError
	var linkErr *os.LinkError
	switch {
	case errors.As(err, &pathErr):
		err = pathErr.Err
	case errors.As(err, &linkErr):
		err = linkErr.Err
	}
	return fmt.Errorf("%w: %w", ErrMailAttachmentFolder, err)
}

// Gives partial the first of name, "name (2)" and so on that the folder does not hold, and answers it. The name is taken
// by an empty file first, so two saves at once, or a file that appears meanwhile, never take each other's.
func (self *MailClient) nameAttachment(root *os.Root, partial string, name string) (string, error) {
	extension := filepath.Ext(name)
	stem := strings.TrimSuffix(name, extension)
	for number := 1; number <= self.settings.AttachmentNameTryMaxCount; number++ {
		if 1 < number {
			name = fmt.Sprintf("%s (%d)%s", stem, number, extension)
		}
		taken, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", mailAttachmentFolderError(err)
		}
		taken.Close()
		if err := root.Rename(partial, name); err != nil {
			root.Remove(name)
			return "", mailAttachmentFolderError(err)
		}
		return name, nil
	}
	return "", fmt.Errorf("%w: %w", ErrMailAttachmentFolder, fs.ErrExist)
}

// The names Windows gives a device in every folder, whatever follows their first dot.
var mailAttachmentDeviceNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true, "CONIN$": true, "CONOUT$": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true, "COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true, "LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// part's file name (the file's comment), the same on every system, so a file moves between a person's computers. part.Name
// is one line without controls already (mailCleanLine).
func mailAttachmentFileName(part *MailAttachmentPart, index int) string {
	name := part.Name[strings.LastIndexAny(part.Name, `/\`)+1:]
	name = strings.Map(func(character rune) rune {
		if strings.ContainsRune(`<>:"|?*`, character) {
			return '_'
		}
		return character
	}, name)
	// a leading dot hides a file, and Windows drops a trailing dot or space
	name = strings.TrimSpace(strings.TrimLeft(name, ". "))
	name = strings.TrimRight(name, ". ")
	if name == "" {
		name = fmt.Sprintf("attachment-%d", index+1)
		switch part.Type {
		case "message/rfc822":
			// a forwarded message, which mail programs attach without a name
			name += ".eml"
		case "text/calendar":
			name += ".ics"
		}
	}
	if mailAttachmentNameMaxByteCount < len(name) {
		extension := filepath.Ext(name)
		if mailAttachmentExtensionMaxByteCount < len(extension) {
			extension = ""
		}
		name = strings.TrimRight(mailCutUtf8(name, mailAttachmentNameMaxByteCount-len(extension)), ". ") + extension
	}
	device, _, _ := strings.Cut(name, ".")
	if mailAttachmentDeviceNames[strings.ToUpper(strings.TrimSpace(device))] {
		name = "_" + name
	}
	return name
}
