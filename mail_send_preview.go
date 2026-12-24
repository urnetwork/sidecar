//go:build !ios_extension

// What an approver sees of a message that waits for them: the preview its mail_send action holds (mail_send_gate.go's
// action row), which a terminal prints, and the same in parts, which an app's page draws as lines of its own in the
// person's language (approval_lines.go; owner decision 1161):
//
//	Subject: the subject
//	Reply in the conversation: the subject of the message it answers, or that message's id in angle brackets
//	Files: how many, how large together, how many of them have no room to be named, the others' names
//
//	the text
//
// The second and third line stand only where the message has them. Each holds what the action's hash covers beside the
// text (mailSendPartsDigest), so nothing goes out that no approver was shown. A subject holds no line break and none
// of these lines is long enough to be cut (MailSendSettings.PreviewMaxByteCount), so no subject, name or text can pass
// for one of them or push one out.
//
// Values nothing changes. Safe for concurrent use.

package sidecar

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The mark a preview cut at its bound ends with, so an approver knows more follows.
const mailSendPreviewCutMark = "…"

// The most bytes of the names an approver is shown, half of the preview, and of the conversation's subject.
const (
	mailSendPreviewFilesMaxByteCount = 1024
	mailSendPreviewReplyMaxByteCount = 256
)

const (
	mailSendPreviewSubjectPrefix = "Subject: "
	mailSendPreviewReplyPrefix   = "Reply in the conversation: "
	mailSendPreviewFilesPrefix   = "Files: "
)

// A preview in parts.
type mailSendPreviewParts struct {
	subject string
	// the subject of the message it answers, or that message's id in angle brackets; empty for no answer
	reply string
	// how many files go along, how large they are together, the names of the first ones, and how many more there are
	// than those
	fileCount        int64
	fileByteCount    int64
	fileNames        string
	fileUnnamedCount int64
	// a submitted message's, which could not be read to its end: it may have more
	filesUnread bool
	text        string
}

// The parts of a draft.
func mailSendPreviewOf(args *MailSendArgs) *mailSendPreviewParts {
	parts := &mailSendPreviewParts{subject: args.Subject, text: args.Text}
	if args.InReplyTo != "" {
		parts.reply = mailSendPreviewReplyOf(args.ReplySubject, args.InReplyTo)
	}
	for _, file := range args.Files {
		parts.addFile(file.Name, file.ByteCount)
	}
	return parts
}

// The parts of a submitted message, by what a walk read of it. Its files' sizes are as the message carries them.
func mailSendPreviewOfSubmitted(parsed *MailParsed) *mailSendPreviewParts {
	parts := &mailSendPreviewParts{subject: parsed.Subject, text: parsed.Text}
	if parsed.ThreadMessageId != "" && parsed.ThreadMessageId != parsed.MessageId {
		parts.reply = mailSendPreviewReplyOf("", parsed.ThreadMessageId)
	}
	for _, file := range parsed.Attachments {
		parts.addFile(file.GetName(), int64(file.GetSize()))
	}
	parts.filesUnread = parsed.Cut&^MailParseCutDecoded != 0
	return parts
}

func mailSendPreviewReplyOf(subject string, messageId string) string {
	if subject = mailCleanLine(subject, mailIndexSubjectMaxByteCount); subject != "" {
		return mailSendPreviewCut(subject, mailSendPreviewReplyMaxByteCount)
	}
	return mailSendPreviewCut("<"+mailCleanLine(messageId, mailIndexSubjectMaxByteCount)+">", mailSendPreviewReplyMaxByteCount)
}

// Counts one file more, and names it where the names have room. The first one always has.
func (self *mailSendPreviewParts) addFile(name string, byteCount int64) {
	self.fileCount += 1
	self.fileByteCount += byteCount
	name = mailCleanLine(name, mailSendPreviewFilesMaxByteCount/2)
	if self.fileCount != 1 {
		name = ", " + name
	}
	if self.fileUnnamedCount != 0 || mailSendPreviewFilesMaxByteCount < len(self.fileNames)+len(name) {
		self.fileUnnamedCount += 1
		return
	}
	self.fileNames += name
}

// The files' counts, in front of any name, so no name can say another one.
func (self *mailSendPreviewParts) fileCounts() string {
	counts := fmt.Sprintf("%d, %d bytes", self.fileCount, self.fileByteCount)
	if self.fileUnnamedCount != 0 {
		counts += fmt.Sprintf(", %d not named here", self.fileUnnamedCount)
	}
	return counts
}

// The preview, cut at a rune within maxByteCount bytes and then ending with mailSendPreviewCutMark where the mark fits.
func (self *mailSendPreviewParts) preview(maxByteCount int) string {
	lines := []string{mailSendPreviewSubjectPrefix + self.subject}
	if self.reply != "" {
		lines = append(lines, mailSendPreviewReplyPrefix+self.reply)
	}
	if self.fileCount != 0 || self.filesUnread {
		atLeast := ""
		if self.filesUnread {
			// parseMailSendPreview reads no such line, so a page shows these words
			atLeast = "at least "
		}
		lines = append(lines, mailSendPreviewFilesPrefix+atLeast+self.fileCounts()+": "+self.fileNames)
	}
	return mailSendPreviewCut(strings.Join(append(lines, "", self.text), "\n"), maxByteCount)
}

func mailSendPreviewCut(text string, maxByteCount int) string {
	if len(text) <= maxByteCount {
		return text
	}
	mark := mailSendPreviewCutMark
	if maxByteCount < len(mark) {
		mark = ""
	}
	cut := maxByteCount - len(mark)
	for 0 < cut && !utf8.RuneStart(text[cut]) {
		cut -= 1
	}
	return text[:cut] + mark
}

// The parts of a preview that one of these built, nil for any other text, which a page shows whole.
func parseMailSendPreview(preview string) *mailSendPreviewParts {
	head, text, ok := strings.Cut(preview, "\n\n")
	if !ok {
		return nil
	}
	lines := strings.Split(head, "\n")
	take := func(prefix string) (string, bool) {
		if len(lines) == 0 || !strings.HasPrefix(lines[0], prefix) {
			return "", false
		}
		value := lines[0][len(prefix):]
		lines = lines[1:]
		return value, true
	}
	parts := &mailSendPreviewParts{text: text}
	if parts.subject, ok = take(mailSendPreviewSubjectPrefix); !ok {
		return nil
	}
	if parts.reply, ok = take(mailSendPreviewReplyPrefix); ok && parts.reply == "" {
		return nil
	}
	if files, ok := take(mailSendPreviewFilesPrefix); ok {
		var counts string
		counts, parts.fileNames, _ = strings.Cut(files, ": ")
		for i, word := range strings.Split(counts, ", ") {
			number, _, _ := strings.Cut(word, " ")
			value, err := strconv.ParseInt(number, 10, 64)
			if err != nil || value < 0 || 2 < i {
				return nil
			}
			*[]*int64{&parts.fileCount, &parts.fileByteCount, &parts.fileUnnamedCount}[i] = value
		}
		// said in the very words that these counts are said in
		if counts != parts.fileCounts() || parts.fileCount <= parts.fileUnnamedCount {
			return nil
		}
	}
	if len(lines) != 0 {
		return nil
	}
	return parts
}
