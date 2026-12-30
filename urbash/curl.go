package urbash

import (
	"context"
	"io/fs"
	"os"
	"time"

	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/curl"
)

// curl in a script (package curl; CO-291), over the script's own files. The sender decides where a request may go. Nil for
// a script that has no way out, which curl says. The clock and the settings are nil for curl's own.
func CurlCommand(sender curl.Sender, userAgent string, clock curl.Clock, settings *curl.Settings) bash.Command {
	return func(ctx context.Context, call *bash.Call) int {
		args := &curl.Args{Words: call.Args, Files: &curlFiles{call: call}, Stdout: call.Stdout, Stderr: call.Stderr, Sender: sender, Clock: clock, UserAgent: userAgent, Settings: settings}
		if sender == nil {
			args.Sender = noSender{}
		}
		if call.HasInput() {
			args.Stdin = call.Stdin
		}
		return curl.Run(ctx, args)
	}
}

// Where a script has no way out.
type noSender struct{}

func (noSender) Send(context.Context, *curl.Request) (*curl.Reply, error) {
	return nil, &curl.Failure{Status: curl.StatusDenied, Text: "this script has no way to the network. `ur bash` in a terminal has one"}
}

// A script's files for curl, by the names that its words have.
type curlFiles struct {
	call *bash.Call
}

func (self *curlFiles) Open(ctx context.Context, name string, flag int) (curl.File, error) {
	return self.call.OpenStream(ctx, name, flag)
}

// Opens nothing that is only looked at: a stream has no size, and is there.
func (self *curlFiles) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	if name == "" {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	return self.call.Files.Stat(ctx, self.call.Path(name))
}

func (self *curlFiles) Mkdir(ctx context.Context, name string) error {
	return self.call.Files.Mkdir(ctx, self.call.Path(name))
}

func (self *curlFiles) Remove(ctx context.Context, name string) error {
	info, err := self.call.Files.Stat(ctx, self.call.Path(name))
	if err != nil || !info.Mode().IsRegular() {
		// curl takes away nothing but files, so no stream and no folder
		return &fs.PathError{Op: "remove", Path: name, Err: os.ErrInvalid}
	}
	return self.call.Files.Remove(ctx, self.call.Path(name))
}

func (self *curlFiles) SetTime(ctx context.Context, name string, changed time.Time) error {
	return self.call.Files.SetTime(ctx, self.call.Path(name), changed)
}
