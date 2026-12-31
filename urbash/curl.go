package urbash

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/curl"
)

// What curl runs with in a script.
type CurlArgs struct {
	// Decides where a request may go. Nil for a script that has no way out, which curl says.
	Sender curl.Sender
	// "", and nil, for curl's own.
	UserAgent string
	Clock     curl.Clock
	Settings  *curl.Settings
	// The name under /evs that a file's ur:// address stands for, nil for a script that takes none.
	Address func(ctx context.Context, address string) (string, error)
}

// curl in a script (package curl; CO-291), over the script's own files.
func CurlCommand(args *CurlArgs) bash.Command {
	return func(ctx context.Context, call *bash.Call) int {
		script := &bashFiles{files: call.Files, path: call.Path, open: call.OpenStream}
		files := &CurlFiles{Own: script, Evs: script, Full: call.Path, Address: func(ctx context.Context, address string) (curl.Files, string, error) {
			if args.Address == nil {
				return script, address, nil
			}
			name, err := args.Address(ctx, address)
			return script, name, err
		}}
		curlArgs := &curl.Args{Words: call.Args, Files: files, Stdout: call.Stdout, Stderr: call.Stderr, Sender: args.Sender, Clock: args.Clock, UserAgent: args.UserAgent, Settings: args.Settings}
		if args.Sender == nil {
			curlArgs.Sender = noSender{}
		}
		if call.HasInput() {
			curlArgs.Stdin = call.Stdin
		}
		return curl.Run(ctx, curlArgs)
	}
}

// ur, whose curl is the script's.
func withCurl(ur bash.Command, curl bash.Command) bash.Command {
	return func(ctx context.Context, call *bash.Call) int {
		if len(call.Args) == 0 || call.Args[0] != "curl" {
			return ur(ctx, call)
		}
		inner := *call
		inner.Args = call.Args[1:]
		if 0 < len(inner.Args) && strings.HasPrefix(inner.Args[0], "--network") {
			return call.Fail("curl: a script's requests go by the script's own network. Leave --network out")
		}
		return curl(ctx, &inner)
	}
}

// Where a script has no way out.
type noSender struct{}

func (noSender) Send(context.Context, *curl.Request) (*curl.Reply, error) {
	return nil, &curl.Failure{Status: curl.StatusDenied, Text: "this script has no way to the network. `ur bash` in a terminal has one"}
}

// CurlFiles are a call's files where a word names one of the network's in every form that our tools take (CO-261), or one
// of the caller's own:
//
//	/evs/<name>/...                        the network's
//	ur://<network>/<name>/...              the network's, by its address
//	evs/<name>/... ./evs/... /<name>/...   the caller's own if it is there, else the network's
//
// Where a change could be meant for either, it is made to neither, and both are named (CO-249).
type CurlFiles struct {
	// The caller's own, by the words themselves.
	Own curl.Files
	// The network's, by names under /evs.
	Evs curl.Files
	// The whole name of an own file.
	Full func(word string) string
	// The files that have what a ur:// address names, and its name there.
	Address func(ctx context.Context, address string) (curl.Files, string, error)
}

var _ curl.Files = (*CurlFiles)(nil)

// The files that a word is in, and its name there.
func (self *CurlFiles) find(ctx context.Context, word string, isChange bool) (curl.Files, string, error) {
	if strings.HasPrefix(word, "ur://") {
		files, name, err := self.Address(ctx, word)
		if err != nil {
			return nil, "", &fs.PathError{Op: "open", Path: word, Err: &curl.FileError{Text: err.Error()}}
		}
		return files, name, nil
	}
	name, isWhole := evsForm(word)
	if isWhole {
		return self.Evs, name, nil
	}
	if name == "" || self.Full(word) == name {
		return self.Own, word, nil
	}
	stands := func(files curl.Files, name string) bool {
		_, err := files.Stat(ctx, name)
		return err == nil
	}
	if !isChange {
		if !stands(self.Own, word) && stands(self.Evs, name) {
			return self.Evs, name, nil
		}
		return self.Own, word, nil
	}
	repo, _, _ := strings.Cut(strings.TrimPrefix(name, evsFolder), "/")
	isOwn := stands(self.Own, word) || stands(self.Own, path.Dir(word))
	switch {
	case !stands(self.Evs, evsFolder+repo):
		return self.Own, word, nil
	case !isOwn:
		return self.Evs, name, nil
	case stands(self.Evs, name) || stands(self.Evs, path.Dir(name)):
		return nil, "", &fs.PathError{Op: "open", Path: word, Err: &curl.FileError{Text: fmt.Sprintf("it can be %s here or %s in the network. Write that for the network's, or the name alone from its folder here", self.Full(word), name)}}
	}
	return self.Own, word, nil
}

const evsFolder = "/evs/"

// The name under /evs that a word has by its form, "" for none. isWhole says that it can mean nothing else.
func evsForm(word string) (name string, isWhole bool) {
	if word == "/evs" || strings.HasPrefix(word, evsFolder) {
		return word, true
	}
	rest, isRooted := strings.CutPrefix(word, "/")
	if !isRooted {
		below, ok := strings.CutPrefix(strings.TrimPrefix(word, "./"), "evs/")
		if !ok {
			return "", false
		}
		rest = below
	}
	first, inner, _ := strings.Cut(rest, "/")
	if inner == "" || first == "" || first == "." || first == ".." || isRooted && (first == "tmp" || first == "dev") {
		return "", false
	}
	return evsFolder + rest, false
}

func (self *CurlFiles) Open(ctx context.Context, word string, flag int) (curl.File, error) {
	files, name, err := self.find(ctx, word, flag&(os.O_WRONLY|os.O_RDWR) != 0)
	if err != nil {
		return nil, err
	}
	return files.Open(ctx, name, flag)
}

func (self *CurlFiles) Stat(ctx context.Context, word string) (fs.FileInfo, error) {
	files, name, err := self.find(ctx, word, false)
	if err != nil {
		return nil, err
	}
	return files.Stat(ctx, name)
}

func (self *CurlFiles) Mkdir(ctx context.Context, word string) error {
	files, name, err := self.find(ctx, word, true)
	if err != nil {
		return err
	}
	return files.Mkdir(ctx, name)
}

// What is removed, or gets a time, is a file that the call made.
func (self *CurlFiles) Remove(ctx context.Context, word string) error {
	files, name, err := self.find(ctx, word, false)
	if err != nil {
		return err
	}
	return files.Remove(ctx, name)
}

func (self *CurlFiles) SetTime(ctx context.Context, word string, changed time.Time) error {
	files, name, err := self.find(ctx, word, false)
	if err != nil {
		return err
	}
	return files.SetTime(ctx, name, changed)
}

// Files of package bash as curl takes them.
type bashFiles struct {
	files bash.Files
	// A name as files takes it.
	path func(name string) string
	open func(ctx context.Context, name string, flag int) (bash.File, error)
}

// Files for curl by their whole names.
func NewCurlFiles(files bash.Files) curl.Files {
	return &bashFiles{files: files, path: path.Clean, open: func(ctx context.Context, name string, flag int) (bash.File, error) {
		return files.Open(ctx, path.Clean(name), flag)
	}}
}

// An error whose reason curl is to tell, for one that says what works instead.
func curlFileError(err error) error {
	if refusal := (*bash.Refusal)(nil); errors.As(err, &refusal) {
		return &curl.FileError{Text: refusal.Text}
	}
	return err
}

func (self *bashFiles) Open(ctx context.Context, name string, flag int) (curl.File, error) {
	file, err := self.open(ctx, name, flag)
	if err != nil {
		return nil, curlFileError(err)
	}
	return file, nil
}

// Opens nothing that is only looked at: a stream has no size, and is there.
func (self *bashFiles) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	if name == "" {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	info, err := self.files.Stat(ctx, self.path(name))
	return info, curlFileError(err)
}

func (self *bashFiles) Mkdir(ctx context.Context, name string) error {
	return curlFileError(self.files.Mkdir(ctx, self.path(name)))
}

func (self *bashFiles) Remove(ctx context.Context, name string) error {
	info, err := self.files.Stat(ctx, self.path(name))
	if err != nil || !info.Mode().IsRegular() {
		// curl takes away nothing but files, so no stream and no folder
		return &fs.PathError{Op: "remove", Path: name, Err: os.ErrInvalid}
	}
	return curlFileError(self.files.Remove(ctx, self.path(name)))
}

func (self *bashFiles) SetTime(ctx context.Context, name string, changed time.Time) error {
	return self.files.SetTime(ctx, self.path(name), changed)
}
