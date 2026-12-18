//go:build !ios_extension

package sidecar

import (
	"bytes"
	"strings"
	"testing"
)

// The MIME writer and the whole-value indexer agree even if every transport byte, MIME part, rolling block
// and output chunk cuts somewhere different. A code or token may straddle any of these boundaries.
func TestIndexMailMaskAcrossBoundaries(t *testing.T) {
	settings := DefaultIndexFormatSettings()
	settings.MailMaskWindowByteCount = 256
	settings.ChunkByteCount = 128
	settings.OverlapByteCount = 16
	path := []byte(MailMessagePath(202611, testMailId(1)))
	for _, row := range []struct {
		name    string
		subject string
		body    string
		secrets []string
	}{
		{name: "before-word", subject: "ordinary", body: strings.Repeat(" ", 253) + "761834 is your code. Lisbon", secrets: []string{"761", "834"}},
		{name: "after-word", subject: "ordinary", body: strings.Repeat(" ", 244) + "Your code is 941-572. Another code is A79K2Q. Lisbon", secrets: []string{"941", "572", "A79K2Q"}},
		{name: "subject", subject: "Your verification code", body: "864072. Lisbon", secrets: []string{"864072"}},
		{name: "repeat", subject: "Your code is 548293", body: strings.Repeat("other ", 100) + "548293. Lisbon", secrets: []string{"548293"}},
		{name: "link", subject: "Reset password", body: strings.Repeat(" ", 227) + "https://click.example/go?x=95TkRF24v3Pt Lisbon", secrets: []string{"95Tk", "RF24", "v3Pt"}},
		{name: "subject-link", subject: "https://vendor.example/verify?token=YZ92PqGgWf4", body: "Lisbon", secrets: []string{"YZ92PqGgWf4"}},
		{name: "long-link", subject: "ordinary", body: "https://vendor.example/reset?token=" + strings.Repeat("pQ751", 500) + "zXta42 Lisbon", secrets: []string{"pQ751", "zXta42"}},
		{name: "binary", subject: "ordinary", body: "\xff\xffYour code is 123456. Lisbon", secrets: []string{"123456"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			content := []byte("Subject: " + row.subject + "\r\nFrom: noreply@example.org\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + row.body + strings.Repeat(" ", 620))
			before := bytes.Clone(content)
			whole, _ := testIndexWholeDocuments(t, true, path, content, settings)
			stream := testIndexStreamMail(t, path, content, settings, func(int) int { return 1 })
			if differences := testIndexStreamDifferences(t, whole, stream); 0 < len(differences) {
				t.Fatalf("whole and streamed mail differ in %d places", len(differences))
			}
			ordinary := false
			for _, document := range indexExtractMail(path, content, settings) {
				for _, field := range document.Fields {
					for _, secret := range row.secrets {
						if bytes.Contains(field, []byte(secret)) {
							t.Fatal("a sign-in secret reached an index field")
						}
					}
					ordinary = ordinary || bytes.Contains(field, []byte("Lisbon"))
				}
			}
			if !ordinary || !bytes.Equal(content, before) {
				t.Fatal("lost ordinary text or changed the source message")
			}
		})
	}
}

// Ordinary links, non-code numbers and fields that merely look like codes remain searchable.
func TestIndexMailMaskPreservesOrdinaryText(t *testing.T) {
	content := []byte("Subject: July 2026\r\n\r\nThe postal code is 12345. See https://news.example/article/945321 for the list.")
	docs := indexExtractMail([]byte("m"), content, DefaultIndexFormatSettings())
	if len(docs) != 1 || string(docs[0].Fields[indexFieldBody]) != strings.SplitN(string(content), "\r\n\r\n", 2)[1] {
		t.Fatal("ordinary text changed")
	}
}
