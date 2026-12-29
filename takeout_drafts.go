//go:build !sidecar_http && !ios_extension

// The drafts of a takeout: Mail/<address>/Drafts/<time> <subject> <id>.eml for each message that the person hasn't sent and
// that this device keeps (mail_draft.go), its files in it. The addresses are as they were typed, so one may be none, and the
// ones for Bcc are there too: nobody but the person sees the file. X-Unsent has mail programs open it to go on with. A file
// that isn't on this device any more is said in the index, and doesn't cost the text.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"slices"
	"strings"
	"time"
)

// Visits the person's drafts on this device. Their keys are after every message's and before the tables'.
func takeoutDrafts(ctx context.Context, mail *MailClient, walk takeoutWalk) error {
	drafts, err := mail.Drafts(ctx)
	if err != nil {
		return err
	}
	slices.SortFunc(drafts, func(a *MailDraft, b *MailDraft) int { return slices.Compare(a.Id[:], b.Id[:]) })
	for _, draft := range drafts {
		draftId, note := draft.Id, ""
		byteCount := int64(len(draft.Text))
		for _, file := range draft.Files {
			// as base64 has it
			byteCount += file.ByteCount * 4 / 3
		}
		if err := walk.visit(&takeoutItem{
			key: takeoutKey(TakeoutPartMail, fmt.Sprintf("1drafts/%x", draftId[:])), name: takeoutDraftName(draft), stamp: fmt.Sprint(draft.UpdatedMillis),
			byteCount: byteCount, time: time.UnixMilli(draft.UpdatedMillis),
			write: func(ctx context.Context, out io.Writer) error {
				// read again: the message that it answers may have been erased since, which takes the draft
				held, err := mail.readDraft(mailDraftName(draftId))
				if errors.Is(err, ErrSidecarStoreAbsent) {
					return errTakeoutGone
				}
				if err != nil {
					return err
				}
				note, err = takeoutDraftWrite(held.Draft, mail.draftFileOpener(draftId), out)
				return err
			},
			note: func() string { return note },
		}); err != nil {
			return err
		}
	}
	return nil
}

// Where a draft's file stands in the copy: under its sender's address, named by time, subject and id.
func takeoutDraftName(draft *MailDraft) string {
	name := time.UnixMilli(draft.UpdatedMillis).UTC().Format("2006-01-02 15.04")
	if text := takeoutMailSubject(draft.Subject); text != "" {
		name += " " + text
	}
	return takeoutPartFolder(TakeoutPartMail) + "/" + takeoutMailAddressFolder(draft.From) + "/Drafts/" + takeoutNamePart(name+" "+takeoutShortId(draft.Id)+".eml")
}

// Writes a draft as a message, and says which of its files aren't in it.
func takeoutDraftWrite(draft *MailDraft, open func(file *MailDraftFile) (io.ReadCloser, error), out io.Writer) (note string, err error) {
	files, absent := []*MailDraftFile{}, slices.Clone(draft.MissingFiles)
	for _, file := range draft.Files {
		reader, err := open(file)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			absent = append(absent, file.Name)
			continue
		}
		if err != nil {
			return "", err
		}
		reader.Close()
		files = append(files, file)
	}
	header := strings.Builder{}
	line := func(name string, value string) {
		if value = promptLine(value); value != "" {
			fmt.Fprintf(&header, "%s: %s\r\n", name, mime.QEncoding.Encode("utf-8", value))
		}
	}
	line("From", draft.From)
	line("To", strings.Join(draft.To, ", "))
	line("Cc", strings.Join(draft.Cc, ", "))
	line("Bcc", strings.Join(draft.Bcc, ", "))
	line("Subject", draft.Subject)
	line("Date", time.UnixMilli(draft.UpdatedMillis).UTC().Format(time.RFC1123Z))
	if draft.InReplyTo != "" {
		line("In-Reply-To", "<"+draft.InReplyTo+">")
	}
	line("X-Unsent", "1")
	line("MIME-Version", "1.0")
	boundary := ""
	if 0 < len(files) {
		boundary = mailSendMixedBoundary(draft.Id.String())
		header.WriteString(mailSendMultipartHeader(boundary))
	}
	header.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	if _, err := io.WriteString(out, header.String()); err != nil {
		return "", err
	}
	text := quotedprintable.NewWriter(out)
	if _, err := io.WriteString(text, draft.Text); err != nil {
		return "", err
	}
	if err := text.Close(); err != nil {
		return "", err
	}
	if _, err := io.WriteString(out, "\r\n"); err != nil {
		return "", err
	}
	if boundary != "" {
		if err := mailSendWriteFiles(out, boundary, files, open); err != nil {
			return "", err
		}
	}
	if 0 < len(absent) {
		note = "files that aren't on this device: " + promptLine(strings.Join(absent, ", "))
	}
	return note, nil
}
