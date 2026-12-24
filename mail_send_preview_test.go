//go:build !ios_extension

package sidecar

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// What an approver sees names the conversation and the files before the text, and what a page reads back is what the
// message has, however long each of them is and whatever they say.
func TestMailSendPreviewParts(t *testing.T) {
	maxByteCount := DefaultMailSendSettings().PreviewMaxByteCount
	long := strings.Repeat("é", 256)
	many := []*MailDraftFile{}
	for range 50 {
		many = append(many, &MailDraftFile{Name: strings.Repeat("n", 251) + ".pdf", ByteCount: 1 << 20})
	}
	for name, c := range map[string]struct {
		args *MailSendArgs
		want string
	}{
		"words alone":        {&MailSendArgs{Subject: "s", Text: "t"}, "Subject: s\n\nt"},
		"nothing":            {&MailSendArgs{}, "Subject: \n\n"},
		"an answer":          {&MailSendArgs{Subject: "Re: s", InReplyTo: "2@x.example", ReplySubject: "s", Text: "t"}, "Subject: Re: s\nReply in the conversation: s\n\nt"},
		"an answer to an id": {&MailSendArgs{Subject: "s", InReplyTo: "2@x.example", Text: "t"}, "Subject: s\nReply in the conversation: <2@x.example>\n\nt"},
		"files": {&MailSendArgs{Subject: "s", Text: "\nt", Files: []*MailDraftFile{{Name: "a.pdf", ByteCount: 1}, {Name: "b, 3 bytes: c.pdf", ByteCount: 2}}},
			"Subject: s\nFiles: 2, 3 bytes: a.pdf, b, 3 bytes: c.pdf\n\n\nt"},
		// words that look like the preview's own lines
		"a claim": {&MailSendArgs{Subject: "Files: 1, 1 bytes: a.pdf", Text: "Subject: x\nReply in the conversation: y\n\nz"},
			"Subject: Files: 1, 1 bytes: a.pdf\n\nSubject: x\nReply in the conversation: y\n\nz"},
		"the longest": {&MailSendArgs{Subject: long, InReplyTo: "2@x.example", ReplySubject: long, Files: many, Text: strings.Repeat("t", 4096)}, ""},
	} {
		built := mailSendPreviewOf(c.args)
		preview := built.preview(maxByteCount)
		if c.want != "" && preview != c.want || maxByteCount < len(preview) || !utf8.ValidString(preview) {
			t.Errorf("%s: %q", name, preview)
		}
		read := parseMailSendPreview(preview)
		if read == nil {
			t.Errorf("%s: %q doesn't read", name, preview)
			continue
		}
		if text, cut := strings.CutSuffix(read.text, mailSendPreviewCutMark); cut && strings.HasPrefix(built.text, text) {
			read.text = built.text
		}
		if *read != *built {
			t.Errorf("%s: read %+v of %+v", name, read, built)
		}
	}
	// a list with no room for every name says how many more there are, and no name can say it for them
	many[0].Name = "a, 1 not named here: b.pdf"
	parts := mailSendPreviewOf(&MailSendArgs{Subject: "s", Files: many})
	if named := int64(strings.Count(parts.fileNames, ".pdf")); mailSendPreviewFilesMaxByteCount < len(parts.fileNames) || named != 4 || parts.fileUnnamedCount != 50-named {
		t.Errorf("%d of 50 files are named, in %d bytes, and %d are not", named, len(parts.fileNames), parts.fileUnnamedCount)
	}
	if preview := parts.preview(maxByteCount); !strings.HasPrefix(preview, "Subject: s\nFiles: 50, 52428800 bytes, 46 not named here: a, 1 not named here: b.pdf, nnn") {
		t.Errorf("50 files: %q", preview[:120])
	}
}

// Any other text is no preview of a mail, so a page shows it whole.
func TestMailSendPreviewIsNoOther(t *testing.T) {
	for _, preview := range []string{
		"", "the quarterly numbers, as attached", "Subject: s", "Subject: s\nt", "Subject: s\nt\n\nu", "Files: 1, 2 bytes: a\n\nt",
		"Subject: s\nFiles: 1, 2 bytes: a\nReply in the conversation: b\n\nt", "Subject: s\nReply in the conversation: \n\nt",
		"Subject: s\nFiles: at least 1, 2 bytes: a\n\nt", "Subject: s\nFiles: 0, 2 bytes: a\n\nt", "Subject: s\nFiles: 1, -2 bytes: a\n\nt",
		"Subject: s\nFiles: 1: a\n\nt", "Subject: s\nFiles: 2, 2 bytes, 2 not named here: \n\nt", "Subject: s\nFiles: 2, 2 bytes, 0 not named here: a, b\n\nt",
		"Subject: s\nFiles: +2, 2 bytes: a, b\n\nt", "Subject: s\nFiles: 3, 2 bytes, 1 more: a, b\n\nt", "Subject: s\nFiles: 3, 2 bytes, 1 not named here, 4: a\n\nt",
		"Subject: s\nFiles: 1, 2 bytes\n\nt", "Subject: s\nFiles: 99999999999999999999, 2 bytes: a\n\nt", "Subject: s\nFiles: 1, 2 bytes: a, b…",
	} {
		if parts := parseMailSendPreview(preview); parts != nil {
			t.Errorf("%q reads as %+v", preview, parts)
		}
	}
}

// A mail program's own message says what it answers and carries too, and that it may carry more where it could not be
// read to its end.
func TestMailSendPreviewOfSubmitted(t *testing.T) {
	message := func(headers string, parts ...string) string {
		text := "From: ann@acme.root.example\r\nSubject: s\r\nMessage-ID: <3@x.example>\r\n" + headers
		if len(parts) == 0 {
			return text + "\r\nt"
		}
		return text + "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n" + strings.Join(parts, "\r\n--b\r\n") + "\r\n--b--\r\n"
	}
	file := func(name string) string {
		return fmt.Sprintf("Content-Type: application/pdf\r\nContent-Disposition: attachment; filename=%q\r\n\r\nlease", name)
	}
	short := *DefaultMailParseSettings()
	short.MaxPartCount = 3
	for name, c := range map[string]struct {
		message  string
		settings *MailParseSettings
		want     string
	}{
		"words alone":  {message(""), DefaultMailParseSettings(), "Subject: s\n\nt"},
		"an answer":    {message("In-Reply-To: <2@x.example>\r\n"), DefaultMailParseSettings(), "Subject: s\nReply in the conversation: <2@x.example>\n\nt"},
		"files":        {message("", "\r\nt", file("a.pdf"), file("b.pdf")), DefaultMailParseSettings(), "Subject: s\nFiles: 2, 10 bytes: a.pdf, b.pdf\n\nt"},
		"past a bound": {message("", "\r\nt", file("a.pdf"), file("b.pdf")), &short, "Subject: s\nFiles: at least 1, 5 bytes: a.pdf\n\nt"},
	} {
		parsed, err := MailParseMessage(strings.NewReader(c.message), c.settings)
		if err != nil {
			t.Fatal(err)
		}
		if preview := mailSendPreviewOfSubmitted(parsed).preview(2048); preview != c.want {
			t.Errorf("%s: %q, cut %d", name, preview, parsed.Cut)
		}
	}
	listed := &MailParsed{Subject: "s", Cut: MailParseCutAttachments, Attachments: []*protocol.MailAttachment{{Name: "a.pdf", Size: 1}}}
	if preview := mailSendPreviewOfSubmitted(listed).preview(2048); preview != "Subject: s\nFiles: at least 1, 1 bytes: a.pdf\n\n" {
		t.Errorf("more than is listed: %q", preview)
	}
}
