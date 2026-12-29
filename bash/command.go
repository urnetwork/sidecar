package bash

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"mvdan.cc/sh/v3/expand"
)

// A command of a script. It answers its exit status, and says what went wrong on Stderr itself.
type Command func(ctx context.Context, call *Call) int

// One call of a command.
type Call struct {
	// The word it was called by, which GNU's messages begin with.
	Name string
	Args []string
	// The script's folder at the call.
	Dir      string
	Files    Files
	Settings *Settings
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer

	// Something was given on standard input: a pipe or a redirection.
	hasInput bool

	// A command that isn't there is said between quotes, as find says it.
	quotesName bool

	shell *shell
	// How many scripts are around the one that calls.
	depth int
	// The script and its line, as bash says them before a builtin's message.
	place   string
	environ expand.Environ
	// Where the words that begin with a ".." lead by a link's way, by that beginning.
	startFolders map[string]string
}

// A file's name as Files takes it.
func (self *Call) Path(name string) string {
	if self.startFolders != nil {
		start := dottedStart(name)
		if folder, ok := self.startFolders[start]; ok && start != "" {
			return path.Join(folder, name[len(start):])
		}
	}
	if path.IsAbs(name) {
		return path.Clean(name)
	}
	return path.Join(self.Dir, name)
}

// Says what went wrong, after the command's name, and answers 1.
func (self *Call) Fail(format string, values ...any) int {
	fmt.Fprintf(self.Stderr, "%s: %s\n", self.Name, fmt.Sprintf(format, values...))
	return 1
}

// Says that a file can't be used, in GNU's words, and answers 1.
func (self *Call) FailFile(name string, err error) int {
	return self.Fail("%s: %s", self.quoteName(name), errorText(err))
}

// Says each of the errors that errors.Join put together, under its file's name below a folder, and answers 1 where there
// is one.
func (self *Call) FailFiles(folder string, err error) int {
	errs := separateErrors(err)
	for _, err := range errs {
		if file := (*fs.PathError)(nil); errors.As(err, &file) {
			self.FailFile(path.Join(folder, file.Path), err)
		} else {
			self.Fail("%s", errorText(err))
		}
	}
	return min(1, len(errs))
}

// Reads the words' options. After a mistake it has said so, and the status is what the command ends with.
func (self *Call) options(spec optionSpec) (*options, int) {
	parsed, err := parseOptions(self.Args, spec)
	if err != nil {
		self.Fail("%s", err)
		return nil, spec.usageStatus()
	}
	return parsed, 0
}

// A variable of the script, "" for none.
func (self *Call) Env(name string) string {
	if self.environ == nil {
		return ""
	}
	return self.environ.Get(name).String()
}

// Runs another command, as xargs, find -exec, timeout and env do.
func (self *Call) run(ctx context.Context, args []string, change func(call *Call)) int {
	call := *self
	call.Name, call.Args = path.Base(args[0]), args[1:]
	if change != nil {
		change(&call)
	}
	call.findParents(ctx)
	command, err := self.shell.command(ctx, &call, args[0])
	if err != nil {
		name := quoteName(args[0])
		if self.Name == "env" || call.quotesName {
			name = quoteOperand(args[0])
		}
		if err == errNoCommand {
			fmt.Fprintf(self.Stderr, "%s: %s: No such file or directory\n", self.Name, name)
			return StatusNotFound
		}
		if err == ErrIsDirectory {
			// which no folder may be
			err = fs.ErrPermission
		}
		fmt.Fprintf(self.Stderr, "%s: %s: %s\n", self.Name, name, errorText(err))
		return StatusCannotRun
	}
	return command(ctx, &call)
}

// Opens a file to read. "-" is the standard input, which stays open.
func (self *Call) openInput(ctx context.Context, name string) (io.ReadCloser, error) {
	if name == "-" {
		return io.NopCloser(self.Stdin), nil
	}
	return self.openStream(ctx, name, readOnly)
}

// Opens a file, or one of the call's own streams by its device's name.
func (self *Call) openStream(ctx context.Context, name string, flag int) (File, error) {
	if name == "" {
		return nil, pathError("open", name, fs.ErrNotExist)
	}
	if err := self.checkFolders(ctx, name); err != nil {
		return nil, err
	}
	switch full := self.Path(name); full {
	case "/dev/stdin", "/dev/fd/0":
		return streamFile{Reader: self.Stdin, Writer: io.Discard}, nil
	case "/dev/stdout", "/dev/fd/1":
		return streamFile{Reader: nameDevices["null"](), Writer: self.Stdout}, nil
	case "/dev/stderr", "/dev/fd/2":
		return streamFile{Reader: nameDevices["null"](), Writer: self.Stderr}, nil
	default:
		if strings.HasSuffix(name, "/") {
			// a name that ends so means a folder
			if flag&os.O_CREATE != 0 {
				return nil, pathError("open", name, ErrIsDirectory)
			}
			if info, err := self.Files.Stat(ctx, full); err == nil && !info.IsDir() {
				return nil, pathError("open", name, ErrNotDirectory)
			}
		}
		return self.Files.Open(ctx, full, flag)
	}
}

// Calls visit with each file the words name, or with the standard input for none. It says what can't be opened or
// read, goes on with the rest, and answers the status.
func (self *Call) eachInput(ctx context.Context, names []string, visit func(name string, reader io.Reader) error) int {
	if len(names) == 0 {
		names = []string{"-"}
	}
	status := 0
	for _, name := range names {
		if ctx.Err() != nil {
			return 1
		}
		err := func() error {
			reader, err := self.openInput(ctx, name)
			if err != nil {
				return err
			}
			defer reader.Close()
			return visit(name, reader)
		}()
		if err != nil {
			if isPipeClosed(err) {
				return 0
			}
			status = self.FailFile(name, err)
		}
	}
	return status
}

// A name in a message as GNU quotes it: plain where the shell would take it so.
func quoteName(name string) string { return shellQuoted(name, false, false) }

// Whether the reader of a pipe has gone, as head's does: a command ends there without a word.
func isPipeClosed(err error) bool {
	return err == io.ErrClosedPipe || strings.Contains(err.Error(), "broken pipe") || strings.Contains(err.Error(), "closed pipe")
}

func isFolder(info fs.FileInfo) bool { return info != nil && info.IsDir() }

// Whether a pipe or a redirection gave the command a standard input, and not the script its own.
func (self *Call) HasInput() bool { return self.hasInput }
