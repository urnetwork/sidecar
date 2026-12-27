//go:build !ios_extension

// What an approver sees of a message that waits for them: the preview its mail_send action holds (mail_send_gate.go's
// action row), which a terminal prints, and the same in parts, which an app's page draws as lines of its own in the
// person's language (approval_lines.go; owner decision 1161):
//
//	Subject: the subject
//	Reply in the conversation: the subject of the message it answers, or that message's id in angle brackets
//	Answers go to: the addresses that answers go to, where one isn't the address the message is from
//	Files: how many, how large together, how many of them have no room to be named, the others' names
//	Not shown here: another version of the text, which can say something else
//
//	the text
//
// The lines between the subject and the text stand only where the message has them. Together they say what the action's
// hash covers beside the text (mailSendPartsDigest, and a submitted message whole), so nothing goes out that no approver
// was shown or told of. A subject holds no line break and none of these lines is long enough to be cut
// (MailSendSettings.PreviewMaxByteCount), so no subject, name or text can pass for one of them or push one out.
//
// Values nothing changes. Safe for concurrent use.

package sidecar

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The mark a preview cut at its bound ends with, so an approver knows more follows.
const mailSendPreviewCutMark = "…"

// The most bytes an approver is shown of the files' names together and of one, and of the conversation's subject and
// the addresses that answers go to. With the longest subject they leave the text some of the preview.
const (
	mailSendPreviewFilesMaxByteCount = 640
	mailSendPreviewNameMaxByteCount  = 320
	mailSendPreviewReplyMaxByteCount = 256
)

const (
	mailSendPreviewSubjectPrefix = "Subject: "
	mailSendPreviewReplyPrefix   = "Reply in the conversation: "
	mailSendPreviewAnswersPrefix = "Answers go to: "
	mailSendPreviewFilesPrefix   = "Files: "
	mailSendPreviewUnshown       = "Not shown here: another version of the text, which can say something else"
)

// A preview in parts.
type mailSendPreviewParts struct {
	subject string
	// the subject of the message it answers, or that message's id in angle brackets; empty for no answer
	reply string
	// where answers go, empty for the address it is from
	answersTo string
	// how many files go along, how large they are together, the names of the first ones, and how many more there are
	// than those
	fileCount        int64
	fileByteCount    int64
	fileNames        string
	fileUnnamedCount int64
	// a submitted message's, which could not be read to its end: it may have more
	filesUnread bool
	// a submitted message's, which has text beside what text shows (MailParsed.TextUnshown)
	textUnshown bool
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

// The parts of a submitted message from fromAddress, by what a walk read of it. Its files' sizes are as the message
// carries them, and one without a name is named by its type.
func mailSendPreviewOfSubmitted(parsed *MailParsed, fromAddress string) *mailSendPreviewParts {
	parts := &mailSendPreviewParts{subject: parsed.Subject, textUnshown: parsed.TextUnshown, text: parsed.Text}
	if slices.ContainsFunc(parsed.ReplyTo, func(address string) bool { return !strings.EqualFold(address, fromAddress) }) {
		parts.answersTo = mailSendPreviewCut(strings.Join(parsed.ReplyTo, ", "), mailSendPreviewReplyMaxByteCount)
	}
	if parsed.ThreadMessageId != "" && parsed.ThreadMessageId != parsed.MessageId {
		parts.reply = mailSendPreviewReplyOf("", parsed.ThreadMessageId)
	}
	for _, file := range parsed.Attachments {
		parts.addFile(cmp.Or(file.GetName(), file.GetType()), int64(file.GetSize()))
	}
	parts.filesUnread = parsed.Cut&^MailParseCutDecoded != 0
	return parts
}

// What a preview calls the message replied to: its subject, else its message ID.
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
	name = mailSendPreviewCut(mailCleanLine(name, math.MaxInt), mailSendPreviewNameMaxByteCount)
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
	if self.answersTo != "" {
		lines = append(lines, mailSendPreviewAnswersPrefix+self.answersTo)
	}
	if self.fileCount != 0 || self.filesUnread {
		atLeast := ""
		if self.filesUnread {
			// parseMailSendPreview reads no such line, so a page shows these words
			atLeast = "at least "
		}
		lines = append(lines, mailSendPreviewFilesPrefix+atLeast+self.fileCounts()+": "+self.fileNames)
	}
	if self.textUnshown {
		lines = append(lines, mailSendPreviewUnshown)
	}
	return mailSendPreviewCut(strings.Join(append(lines, "", self.text), "\n"), maxByteCount)
}

// Cuts text to a byte limit on a rune boundary, ending with the cut mark where it fits.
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
	if parts.answersTo, ok = take(mailSendPreviewAnswersPrefix); ok && parts.answersTo == "" {
		return nil
	}
	if files, ok := take(mailSendPreviewFilesPrefix); ok {
		counts, names, named := strings.Cut(files, ": ")
		if !named {
			return nil
		}
		parts.fileNames = names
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
	if 0 < len(lines) && lines[0] == mailSendPreviewUnshown {
		parts.textUnshown = true
		lines = lines[1:]
	}
	if len(lines) != 0 {
		return nil
	}
	return parts
}

// The lines a terminal prints of a preview, each printable: what it says of the message beside the text, one line each,
// then the text, each line after a bar, so no value can pass for a line of its own.
func (self *mailSendPreviewParts) texts() []string {
	lines := []string{}
	add := func(name string, value string) {
		if value != "" {
			lines = append(lines, name+": "+ApprovalUntrustedText(value))
		}
	}
	add("subject", self.subject)
	add("reply in the conversation", self.reply)
	add("answers go to", self.answersTo)
	if self.fileCount != 0 {
		add("files", self.fileCounts())
		add("file names", self.fileNames)
	}
	if self.textUnshown {
		lines = append(lines, "not shown here: another version of the text, which can say something else")
	}
	if self.text != "" {
		lines = append(lines, "text, each line after a bar:")
		for _, line := range ApprovalUntrustedLines(self.text) {
			lines = append(lines, "  | "+line)
		}
	}
	return lines
}
