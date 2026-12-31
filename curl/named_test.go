package curl

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// -k is the sender's to take: one that checks certificates says so and connects to nobody. What was wrong with a
// certificate that it took is told.
func TestInsecureIsForTheSenderToTake(t *testing.T) {
	asked := atomic.Int64{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		_, _ = io.WriteString(writer, "hello\n")
	}))
	// a handshake that the client ends is no news
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	for _, each := range []struct {
		takes  bool
		words  []string
		status Status
		stdout string
		said   string
	}{
		{words: []string{"-sS"}, takes: true, status: StatusCertificate, said: "SSL certificate problem"},
		{words: []string{"-sSk"}, status: StatusDenied, said: "curl: (9) " + InsecureText + "\n"},
		{words: []string{"-sSk", "-w", "%{ssl_verify_result}"}, takes: true, stdout: "hello\n18"},
		{words: []string{"-sS", "--insecure", "-v"}, takes: true, stdout: "hello\n", said: "* SSL certificate verify result: self-signed certificate (18), continuing anyway.\n"},
		{words: []string{"-sSk", "--no-insecure"}, takes: true, status: StatusCertificate, said: "SSL certificate problem"},
	} {
		out, said := &bytes.Buffer{}, &bytes.Buffer{}
		before := asked.Load()
		status := Run(t.Context(), &Args{Words: append(each.words, server.URL), Files: &testFiles{dir: t.TempDir()}, Stdout: out, Stderr: said, Sender: &DialSender{TakesInsecure: each.takes}})
		if Status(status) != each.status || out.String() != each.stdout || !strings.Contains(said.String(), each.said) {
			t.Errorf("%q with a sender that takes it (%v): %d, %q, %q", each.words, each.takes, status, out, said)
		}
		if isAsked := before < asked.Load(); isAsked != (each.status == StatusOk) {
			t.Errorf("%q: the server was asked: %v", each.words, isAsked)
		}
	}
}

// Files that keep the names they are asked for.
type namedFiles struct {
	*testFiles
	missing string
	names   []string
}

func (self *namedFiles) Open(ctx context.Context, name string, flag int) (File, error) {
	self.names = append(self.names, "open "+name)
	if self.missing != "" {
		return nil, &fs.PathError{Op: "open", Path: name, Err: &FileError{Text: self.missing}}
	}
	return self.testFiles.Open(ctx, "file", flag)
}

func (self *namedFiles) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	if self.missing != "" {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: &FileError{Text: self.missing}}
	}
	if name == "ur://plum/notes" {
		return self.testFiles.Stat(ctx, ".")
	}
	return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
}

func (self *namedFiles) Mkdir(_ context.Context, name string) error {
	self.names = append(self.names, "make "+name)
	return nil
}

func (self *namedFiles) SetTime(context.Context, string, time.Time) error { return nil }

// A name goes to the files as it was written, the folders on its way too: an address keeps both its slashes.
func TestNamesReachTheFilesAsTheyAre(t *testing.T) {
	for _, each := range []struct {
		words []string
		names []string
	}{
		{[]string{"--create-dirs", "-o", "ur://plum/notes/a/b/x.csv"}, []string{"make ur://plum/notes/a", "make ur://plum/notes/a/b", "open ur://plum/notes/a/b/x.csv"}},
		{[]string{"-O", "--output-dir", "ur://plum/notes"}, []string{"open ur://plum/notes/tides.csv"}},
		{[]string{"-O", "--output-dir", "ur://plum/notes/new/", "--create-dirs"}, []string{"make ur://plum/notes/new", "open ur://plum/notes/new//tides.csv"}},
	} {
		run := newTestRun(t, answerWith(helloText))
		files := &namedFiles{testFiles: run.files}
		said := &bytes.Buffer{}
		status := Run(t.Context(), &Args{Words: append(each.words, "-sS", "http://site.example/tides.csv"), Files: files, Stdout: io.Discard, Stderr: said, Sender: run.sender, Clock: run.clock})
		if status != 0 || !slices.Equal(files.names, each.names) {
			t.Errorf("%q ended with %d, %q and asked for %q", each.words, status, said, files.names)
		}
	}
}

// Why a name means no file is told once, wherever a call names it.
func TestWhyANameMeansNoFileIsTold(t *testing.T) {
	const reason = "no repository nots is here"
	for _, words := range [][]string{
		{"-o", "x"}, {"-T", "x"}, {"-d", "@x"}, {"--data-urlencode", "@x"}, {"-F", "f=@x"}, {"-F", "f=<x"}, {"-H", "@x"}, {"-K", "x"}, {"-D", "x"}, {"-w", "@x"}, {"-C", "5", "-o", "x"}, {"--etag-save", "x"},
		// where no warning is shown, the error has it
		{"-sS", "-o", "x"},
	} {
		run := newTestRun(t, answerWith(helloText))
		said := &bytes.Buffer{}
		Run(t.Context(), &Args{Words: append(append([]string{"-sS", "--no-silent"}, words...), "http://site.example/"), Files: &namedFiles{testFiles: run.files, missing: reason}, Stdout: io.Discard, Stderr: said, Sender: run.sender, Clock: run.clock})
		if text := strings.Join(strings.Fields(strings.ReplaceAll(said.String(), "Warning:", "")), " "); strings.Count(text, reason) != 1 {
			t.Errorf("%q said %q", words, said)
		}
	}
}

// A terminal gets no binary data that nobody meant for it.
func TestATerminalGetsNoBinaryData(t *testing.T) {
	const binary = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na\x00b"
	for _, each := range []struct {
		answer     string
		words      []string
		isTerminal bool
		status     Status
		stdout     string
	}{
		{answer: binary, words: []string{"-s"}, isTerminal: true, status: StatusWrite},
		{answer: binary, words: []string{"-s", "-o", "-"}, isTerminal: true, stdout: "a\x00b"},
		{answer: binary, words: []string{"-s"}, stdout: "a\x00b"},
		{answer: helloText, words: []string{"-s"}, isTerminal: true, stdout: "hello\n"},
	} {
		run := newTestRun(t, answerWith(each.answer))
		out, said := &bytes.Buffer{}, &bytes.Buffer{}
		status := Run(t.Context(), &Args{Words: append(each.words, "http://site.example/"), Files: run.files, Stdout: out, Stderr: said, IsTerminal: each.isTerminal, Sender: run.sender, Clock: run.clock})
		if Status(status) != each.status || out.String() != each.stdout {
			t.Errorf("%q to a terminal (%v): %d, %q, %q", each.words, each.isTerminal, status, out, said)
		}
	}
	run := newTestRun(t, answerWith(binary))
	out, said := &bytes.Buffer{}, &bytes.Buffer{}
	Run(t.Context(), &Args{Words: []string{"http://site.example/"}, Files: run.files, Stdout: out, Stderr: said, IsTerminal: true, Sender: run.sender, Clock: run.clock})
	if out.Len() != 0 || !strings.HasPrefix(said.String(), "Warning: Binary output can mess up your terminal. Use \"--output -\" to tell") {
		t.Errorf("printed %q and said %q", out, said)
	}
}
