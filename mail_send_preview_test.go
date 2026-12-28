//go:build !ios_extension

package sidecar

import (
	"fmt"
	"slices"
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
		"words alone":        {args: &MailSendArgs{Subject: "s", Text: "t"}, want: "Subject: s\n\nt"},
		"nothing":            {args: &MailSendArgs{}, want: "Subject: \n\n"},
		"an answer":          {args: &MailSendArgs{Subject: "Re: s", InReplyTo: "2@x.example", ReplySubject: "s", Text: "t"}, want: "Subject: Re: s\nReply in the conversation: s\n\nt"},
		"an answer to an id": {args: &MailSendArgs{Subject: "s", InReplyTo: "2@x.example", Text: "t"}, want: "Subject: s\nReply in the conversation: <2@x.example>\n\nt"},
		"files": {args: &MailSendArgs{Subject: "s", Text: "\nt", Files: []*MailDraftFile{{Name: "a.pdf", ByteCount: 1}, {Name: "b, 3 bytes: c.pdf", ByteCount: 2}}},
			want: "Subject: s\nFiles: 2, 3 bytes: a.pdf, b, 3 bytes: c.pdf\n\n\nt"},
		// words that look like the preview's own lines
		"a claim": {args: &MailSendArgs{Subject: "Files: 1, 1 bytes: a.pdf", Text: "Subject: x\nReply in the conversation: y\n\nz"},
			want: "Subject: Files: 1, 1 bytes: a.pdf\n\nSubject: x\nReply in the conversation: y\n\nz"},
		"the longest": {args: &MailSendArgs{Subject: long, InReplyTo: "2@x.example", ReplySubject: long, Files: many, Text: strings.Repeat("t", 4096)}, want: ""},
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
	if named := int64(strings.Count(parts.fileNames, ".pdf")); mailSendPreviewFilesMaxByteCount < len(parts.fileNames) || named != 3 || parts.fileUnnamedCount != 50-named {
		t.Errorf("%d of 50 files are named, in %d bytes, and %d are not", named, len(parts.fileNames), parts.fileUnnamedCount)
	}
	if preview := parts.preview(maxByteCount); !strings.HasPrefix(preview, "Subject: s\nFiles: 50, 52428800 bytes, 47 not named here: a, 1 not named here: b.pdf, nnn") {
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
		"words alone": {message: message(""), settings: DefaultMailParseSettings(), want: "Subject: s\n\nt"},
		"an answer":   {message: message("In-Reply-To: <2@x.example>\r\n"), settings: DefaultMailParseSettings(), want: "Subject: s\nReply in the conversation: <2@x.example>\n\nt"},
		"files":       {message: message("", "\r\nt", file("a.pdf"), file("b.pdf")), settings: DefaultMailParseSettings(), want: "Subject: s\nFiles: 2, 10 bytes: a.pdf, b.pdf\n\nt"},
		"a second version of the text": {message: message("", "Content-Type: text/plain\r\n\r\nt", "Content-Type: text/html\r\n\r\n<p>pay here</p>"), settings: DefaultMailParseSettings(),
			want: "Subject: s\nNot shown here: another version of the text, which can say something else\n\nt"},
		"a second text": {message: message("", "\r\nt", "\r\nand more"), settings: DefaultMailParseSettings(),
			want: "Subject: s\nNot shown here: another version of the text, which can say something else\n\nt"},
		"HTML alone": {message: message("", "Content-Type: text/html\r\n\r\n<a href=https://y.example>x.example</a>"), settings: DefaultMailParseSettings(),
			want: "Subject: s\nNot shown here: another version of the text, which can say something else\n\nx.example"},
		"answers to its own address": {message: message("Reply-To: Ann <ANN@acme.root.example>\r\n"), settings: DefaultMailParseSettings(), want: "Subject: s\n\nt"},
		"answers to another address": {message: message("Reply-To: \"ann@acme.root.example\" <bo@y.example>\r\n"), settings: DefaultMailParseSettings(), want: "Subject: s\nAnswers go to: bo@y.example\n\nt"},
		"answers to more than one":   {message: message("Reply-To: ann@acme.root.example\r\nReply-To: bo@y.example\r\n"), settings: DefaultMailParseSettings(), want: "Subject: s\nAnswers go to: ann@acme.root.example, bo@y.example\n\nt"},
		"answers to nobody can tell": {message: message("Reply-To: <bo@\r\n"), settings: DefaultMailParseSettings(), want: "Subject: s\nAnswers go to: <bo@\n\nt"},
		"a file without a name":      {message: message("", "\r\nt", "Content-Type: text/calendar\r\n\r\nx"), settings: DefaultMailParseSettings(), want: "Subject: s\nFiles: 1, 1 bytes: text/calendar\n\nt"},
		"past a bound":               {message: message("", "\r\nt", file("a.pdf"), file("b.pdf")), settings: &short, want: "Subject: s\nFiles: at least 1, 5 bytes: a.pdf\n\nt"},
	} {
		parsed, err := MailParseMessage(strings.NewReader(c.message), c.settings)
		if err != nil {
			t.Fatal(err)
		}
		if preview := mailSendPreviewOfSubmitted(parsed, "ann@acme.root.example").preview(2048); preview != c.want {
			t.Errorf("%s: %q, cut %d", name, preview, parsed.Cut)
		}
	}
	listed := &MailParsed{Subject: "s", Cut: MailParseCutAttachments, Attachments: []*protocol.MailAttachment{{Name: "a.pdf", Size: 1}}}
	if preview := mailSendPreviewOfSubmitted(listed, "").preview(2048); preview != "Subject: s\nFiles: at least 1, 1 bytes: a.pdf\n\n" {
		t.Errorf("more than is listed: %q", preview)
	}
}

// The longest lines a message can have still leave the text some room, and none of them is cut.
func TestMailSendPreviewLongest(t *testing.T) {
	maxByteCount := DefaultMailSendSettings().PreviewMaxByteCount
	parsed := &MailParsed{Subject: strings.Repeat("s", DefaultMailSendSettings().SubjectMaxByteCount), ThreadMessageId: strings.Repeat("i", 1000), TextUnshown: true,
		ReplyTo: []string{strings.Repeat("a", 1000) + "@x.example"}, Text: strings.Repeat("t", 4096)}
	for range mailIndexAttachmentMaxCount {
		parsed.Attachments = append(parsed.Attachments, &protocol.MailAttachment{Name: strings.Repeat("n", 319), Size: 1 << 40})
	}
	built := mailSendPreviewOfSubmitted(parsed, "ann@acme.root.example")
	read := parseMailSendPreview(built.preview(maxByteCount))
	if read == nil {
		t.Fatalf("%q doesn't read", built.preview(maxByteCount))
	}
	if len(read.text) < 100 {
		t.Errorf("%d bytes of the text are left", len(read.text))
	}
	if read.text = built.text; *read != *built {
		t.Errorf("read %+v of %+v", read, built)
	}
}

// What a terminal prints has one line for each thing the message has, and no value makes a line of its own.
func TestMailSendPreviewTexts(t *testing.T) {
	args := &MailSendArgs{Subject: "Files: 9, 9 bytes: x\u202e", InReplyTo: "2@x.example", ReplySubject: "Lease", Text: "Hi\nfiles: 3",
		Files: []*MailDraftFile{{Name: "a.pdf", ByteCount: 1}, {Name: "b.pdf", ByteCount: 2}}}
	parts := parseMailSendPreview(mailSendPreviewOf(args).preview(2048))
	parts.answersTo, parts.textUnshown = "bo@y.example", true
	want := []string{"subject: Files: 9, 9 bytes: x\\u{202E}", "reply in the conversation: Lease", "answers go to: bo@y.example", "files: 2, 3 bytes",
		"file names: a.pdf, b.pdf", "not shown here: another version of the text, which can say something else", "text, each line after a bar:", "  | Hi", "  | files: 3"}
	if texts := parts.texts(); !slices.Equal(texts, want) {
		t.Errorf("%q", texts)
	}
	if texts := parseMailSendPreview("Subject: \n\n").texts(); len(texts) != 0 {
		t.Errorf("nothing at all: %q", texts)
	}
	render := &ApprovalRender{Preview: ApprovalPrintable(mailSendPreviewOf(args).preview(2048)), mailPreview: mailSendPreviewOf(args).preview(2048)}
	if text := render.Text(); !strings.Contains(text, "\n  subject: Files: 9") || !strings.Contains(text, "\n  files: 2, 3 bytes\n") || strings.Contains(text, "preview:") {
		t.Errorf("a terminal prints %q", text)
	}
}
