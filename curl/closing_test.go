package curl

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strings"
	"testing"
)

// Files of which one is kept only if it is closed while the context that it was opened with lasts, as a network's are.
type lastingFiles struct {
	*testFiles
	kept []string
}

type lastingFile struct {
	File
	ctx   context.Context
	files *lastingFiles
	name  string
}

func (self *lastingFiles) Open(ctx context.Context, name string, flag int) (File, error) {
	file, err := self.testFiles.Open(ctx, name, flag)
	if err != nil {
		return nil, err
	}
	return &lastingFile{File: file, ctx: ctx, files: self, name: name}, nil
}

func (self *lastingFile) Close() error {
	if err := self.File.Close(); err != nil {
		return err
	}
	if err := self.ctx.Err(); err != nil {
		return err
	}
	self.files.kept = append(self.files.kept, self.name)
	return nil
}

// What a call writes is closed while the context that it was opened with lasts: that of one try ends before the file does.
func TestFilesAreClosedInTime(t *testing.T) {
	const answer = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nEtag: \"a\"\r\nContent-Disposition: attachment; filename=named\r\nSet-Cookie: a=b\r\n\r\nhello\n"
	const empty = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	for _, each := range []struct {
		answer string
		words  []string
		kept   []string
	}{
		{answer: answer, words: []string{"-o", "x"}, kept: []string{"x"}},
		{answer: answer, words: []string{"-i", "-o", "x"}, kept: []string{"x"}},
		{answer: answer, words: []string{"-O"}, kept: []string{"tides.csv"}},
		{answer: answer, words: []string{"-OJ"}, kept: []string{"named"}},
		{answer: answer, words: []string{"-C", "2", "-o", "x"}, kept: []string{"x"}},
		{answer: answer, words: []string{"-Z", "-o", "x"}, kept: []string{"x"}},
		{answer: empty, words: []string{"-o", "x"}, kept: []string{"x"}},
		{answer: answer, words: []string{"-D", "x"}, kept: []string{"x"}},
		{answer: answer, words: []string{"-c", "x"}, kept: []string{"x"}},
		{answer: answer, words: []string{"--etag-save", "x"}, kept: []string{"x"}},
		{answer: answer, words: []string{"-w", "%output{x}done"}, kept: []string{"x"}},
	} {
		run := newTestRun(t, answerWith(each.answer))
		files := &lastingFiles{testFiles: run.files}
		said := &bytes.Buffer{}
		Run(t.Context(), &Args{Words: append(each.words, "-sS", "http://site.example/tides.csv"), Files: files, Stdout: io.Discard, Stderr: said, Sender: run.sender, Clock: run.clock})
		// --etag-save opens its file twice, to see that it can
		if kept := slices.Compact(files.kept); !slices.Equal(kept, each.kept) || strings.Contains(said.String(), "context") {
			t.Errorf("%q kept %q and said %q", each.words, files.kept, said)
		}
	}
}
