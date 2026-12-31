// Package curl is curl for ur bash (CO-291): the options, the bytes, the words and the exit statuses of curl 8 over HTTP and
// HTTPS. It stands by itself and knows nothing of networks: who runs it gives it files by their names (Files) and a Sender,
// which sends one request and answers the bytes that come back.
//
//	promise  a command line that curl takes does here what it does there, or says in one line why it isn't here and what to
//	         do instead. Nothing is taken in silence that would change an answer
//	requests HTTP/1.1, one connection for each. A Sender decides where a request may go, and it is asked again for each
//	         redirect
//	secrets  credentials and cookies stay with the host they are for, those of -b a=b too, which curl itself sends on
//	limits   Settings: how much is read and held, how many addresses a pattern may stand for, how many go at once
//
// options.go has what each option is and parse.go reads a command line; address.go, pattern.go, data.go, form.go and cookies.go
// are the parts of a request; run.go has the transfers of a call, transfer.go one of them, answer.go what is read of a server;
// output.go and report.go write what comes of it.
package curl

import (
	"context"
	"io"
	"io/fs"
	"time"
)

// The curl whose behaviour this is.
const Version = "8.14.1"

// The files that a call may name, by the words that name them.
type Files interface {
	// Opens with the flags of os.OpenFile.
	Open(ctx context.Context, name string, flag int) (File, error)
	Stat(ctx context.Context, name string) (fs.FileInfo, error)
	Mkdir(ctx context.Context, name string) error
	Remove(ctx context.Context, name string) error
	SetTime(ctx context.Context, name string, changed time.Time) error
}

// An open file. Close reports whether what was written is kept.
type File interface {
	io.Reader
	io.Writer
	io.Closer
}

// Why a name means no file here, with what works instead, which no error of a disk says. Curl says it after its own words.
type FileError struct{ Text string }

func (self *FileError) Error() string { return self.Text }

// The time, which a test holds in its hand.
type Clock interface {
	Now() time.Time
	// Calls call once, after a while, unless stop is called first.
	AfterFunc(wait time.Duration, call func()) (stop func())
	// Waits, or until ctx is over.
	Sleep(ctx context.Context, wait time.Duration)
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) AfterFunc(wait time.Duration, call func()) func() {
	timer := time.AfterFunc(wait, call)
	return func() { timer.Stop() }
}

func (systemClock) Sleep(ctx context.Context, wait time.Duration) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

type Args struct {
	Words []string
	Files Files
	// Nil where nothing is piped in, which reads as an empty input.
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// The standard output is a terminal, which gets no binary data unless the call names it with -o -.
	IsTerminal bool
	Sender     Sender
	// Nil for the device's own.
	Clock Clock
	// What a request that names no program of its own says it comes from, "" for curl's own.
	UserAgent string
	// Nil for the defaults.
	Settings *Settings
}

// Runs one call and answers curl's exit status.
func Run(ctx context.Context, args *Args) int {
	call := *args
	if call.Settings == nil {
		call.Settings = DefaultSettings()
	}
	if call.Clock == nil {
		call.Clock = systemClock{}
	}
	if call.UserAgent == "" {
		call.UserAgent = "curl/" + Version
	}
	if call.Stdin == nil {
		call.Stdin = emptyInput{}
	}
	stdout := &sharedWriter{writer: call.Stdout}
	call.Stdout = stdout
	if args.Stderr == args.Stdout {
		call.Stderr = stdout
	} else {
		call.Stderr = &sharedWriter{writer: call.Stderr}
	}
	run := newRun(&call)
	return int(run.run(ctx))
}
