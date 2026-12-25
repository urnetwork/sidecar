//go:build !ios_extension

// Exercise masking across MIME and index block boundaries while keeping the original message readable.
package sidecar

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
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
		{name: "body-repeats", subject: "548293", body: "548293. " + strings.Repeat("ordinary ", 120) + "Your code is 548293." + strings.Repeat(" goods", 150) + " 54.82.93. Lisbon", secrets: []string{"548", "293", "82.93"}},
		{name: "case-repeats", subject: "a79k2q", body: "a79k2q " + strings.Repeat("ordinary ", 120) + "Your code is A79K2Q. Lisbon", secrets: []string{"a79k2q", "A79K2Q"}},
		{name: "opening-repeat", subject: "Your verification code", body: "864072. " + strings.Repeat("ordinary ", 120) + "864072. Lisbon", secrets: []string{"864072"}},
		// only the subject names the code, and its own last words refuse no number of the text
		{name: "brought", subject: "Your Example sign-in code", body: strings.Repeat("ordinary ", 120) + "482 913. Lisbon" + strings.Repeat(" goods", 150) + " 482913", secrets: []string{"482", "913"}},
		{name: "brought-cut", subject: "Security code", body: strings.Repeat(" ", 254) + "Q7KX29TZ Lisbon", secrets: []string{"Q7KX", "29TZ"}},
		{name: "brought-order", subject: "The security code of your order", body: "482913. Lisbon", secrets: []string{"482913"}},
		{name: "long-link", subject: "ordinary", body: "https://vendor.example/reset?token=" + strings.Repeat("pQ751", 500) + "zXta42 Lisbon", secrets: []string{"pQ751", "zXta42"}},
		{name: "binary", subject: "ordinary", body: "\xff\xffYour code is 123456. Lisbon", secrets: []string{"123456"}},
	} {
		t.Log(row.name)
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

// A synthetic local blob fails or changes on reread. No different content may reuse the first classification.
type testIndexMailLocalSource struct {
	reads  int
	fail   int
	change bool
	body   []byte
}

// The size is fixed, including when the synthetic second read violates the immutable-version contract.
func (self *testIndexMailLocalSource) Size() int64 { return int64(len(self.body)) }

// This source fits inside a single read, so each call starts a new walk.
func (self *testIndexMailLocalSource) ReadAt(p []byte, off int64) (int, error) {
	self.reads++
	if self.reads == self.fail {
		return 0, io.ErrUnexpectedEOF
	}
	n := copy(p, self.body[off:])
	if self.change && self.reads == 2 {
		p[n-1]++
	}
	return n, nil
}

// No normalization or postings may precede successful classification. A second read error or changed bytes
// must fail the entire caller transaction. Valid input is read precisely twice.
func TestIndexMailMaskRequiresTheSameLocalVersion(t *testing.T) {
	content := []byte("Subject: 548293\r\n\r\nYour code is 548293.")
	for _, row := range []struct {
		fail   int
		change bool
		want   error
	}{
		{fail: 1, want: io.ErrUnexpectedEOF},
		{fail: 2, want: io.ErrUnexpectedEOF},
		{change: true, want: errIndexMailChanged},
		{},
	} {
		source := &testIndexMailLocalSource{body: content, fail: row.fail, change: row.change}
		docs := []*indexStreamDocument{}
		args := testIndexStreamArgs(t, true, []byte("m/x"), len(content), DefaultIndexFormatSettings(), &docs)
		err := indexExtractMailAt(args, source)
		if !errors.Is(err, row.want) || row.fail != 0 && len(docs) > 0 || err == nil && (source.reads != 2 || len(docs) != 1) {
			t.Fatalf("local walk %d, change %t, reads %d, rows %d: %v", row.fail, row.change, source.reads, len(docs), err)
		}
		source.reads = 0
		writer := &indexWriterDocuments{
			writer:     &IndexWriter{args: &indexWriterArgs{settings: args.settings}},
			plan:       &EvsWritePlan{repoKind: protocol.RepoKind_REPO_KIND_MAILBOX},
			normalizer: testIndexNormalizer(t),
		}
		extraction, err := writer.extract(MailMessagePath(202611, testMailId(1)), 1, source, false)
		if !errors.Is(err, row.want) || err != nil && extraction != nil || err == nil && (source.reads != 2 || extraction == nil || len(extraction.full) != 1) {
			t.Fatalf("uncommitted writer exposed an invalid walk, read failure %d, change %t: %v", row.fail, row.change, err)
		}
	}
}

// The extra pass has no normalizer or document collector. Measure it independently over every 50 MiB MIME shape.
func TestIndexMailMaskClassificationMemory(t *testing.T) {
	if testing.Short() || runtime.GOOS == "js" {
		t.Skip("50 MiB per shape, measured natively")
	}
	const size = 50 * 1024 * 1024
	const budget = 150 * 1024
	for _, shape := range testIndexStreamShapes() {
		counter := &testIndexCountingWriter{}
		shape.write(counter, size)
		args := &indexStreamArgs{settings: DefaultIndexFormatSettings(), byteCount: uint64(counter.byteCount)}
		pieces := &testIndexPieceWriter{piece: make([]byte, 0, 64*1024)}
		var start, end runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&start)
		pieces.stream = indexNewMailStream(args)
		pieces.stream.probing = true
		shape.write(pieces, size)
		pieces.flush()
		runtime.GC()
		runtime.ReadMemStats(&end)
		if end.HeapAlloc > start.HeapAlloc+budget {
			t.Errorf("%s exceeded the classification budget by %d bytes", shape.name, end.HeapAlloc-start.HeapAlloc-budget)
		}
		t.Logf("%s classifier retained %d bytes", shape.name, max(start.HeapAlloc, end.HeapAlloc)-start.HeapAlloc)
		if err := pieces.stream.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
