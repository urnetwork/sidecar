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
	"time"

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
	// The script that calls, nil for a command that another one runs.
	script *script
	// How many scripts are around the one that calls.
	depth int
	// Its words are the caller's own, and no script file's.
	fromCaller bool
	// Bash's own command of the name: what stands before its messages, as "bash: line 1: echo: ". "" for the program.
	builtin string
	// The last command of a script's words, which takes the script's place.
	last bool
	// See note.
	reading *readingPlace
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

// Why nothing can be made at a name: the files' own reason where they have one, else err.
func (self *Call) reasonOf(ctx context.Context, name string, err error) error {
	if files, ok := self.Files.(ReasonFiles); ok {
		if reason := files.Reason(ctx, self.Path(name)); reason != nil {
			return reason
		}
	}
	return err
}

// Says what went wrong, after the command's name, and answers 1.
func (self *Call) Fail(format string, values ...any) int {
	text := fmt.Sprintf(format, values...)
	fmt.Fprintf(self.Stderr, "%s: %s\n", self.Name, text)
	self.watchFailed(text)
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
			self.watchUnsaved(path.Join(folder, file.Path), err)
		} else {
			self.Fail("%s", errorText(err))
		}
	}
	return min(1, len(errs))
}

// Reads the words' options. After a mistake it has said so, and the status is what the command ends with.
func (self *Call) options(spec optionSpec) (*options, int) {
	_, isCoreutils := coreutilsUsages[self.Name]
	if isCoreutils {
		spec = withAbout(spec)
	}
	parsed, err := parseOptions(self.Args, spec)
	if err != nil {
		self.Fail("%s", err)
		return nil, spec.usageStatus()
	}
	if kind := parsed.last("help", "version"); isCoreutils && kind != "" {
		self.aboutCoreutils(kind, spec)
		return nil, 0
	}
	return parsed, 0
}

// A variable of the script, "" for none. A program is told only of those that are exported.
func (self *Call) Env(name string) string {
	if self.environ == nil {
		return ""
	}
	variable := self.environ.Get(name)
	if self.builtin == "" && !variable.Exported {
		return ""
	}
	return variable.String()
}

// Runs another command, as xargs, find -exec, timeout and env do.
func (self *Call) run(ctx context.Context, args []string, change func(call *Call)) int {
	call := *self
	call.Name, call.Args, call.script, call.builtin, call.last, call.reading = path.Base(args[0]), args[1:], nil, "", false, nil
	if change != nil {
		change(&call)
	}
	call.findParents(ctx)
	command, err := self.shell.command(ctx, &call, args[0])
	if err != nil {
		name, text, status := quoteName(args[0]), errorText(err), StatusCannotRun
		switch err {
		case errNoCommand, errNoInterpreter:
			text, status = "No such file or directory", StatusNotFound
		case ErrIsDirectory:
			// a folder can't be run, which the system says so
			text = errorText(fs.ErrPermission)
		}
		if self.Name == "env" || self.Name == "timeout" || call.quotesName {
			name = quoteOperand(args[0])
		}
		if self.Name == "timeout" {
			name = "failed to run command " + name
		}
		fmt.Fprintf(self.Stderr, "%s: %s: %s\n", self.Name, name, text)
		if self.Name == "env" && status == StatusNotFound && strings.ContainsAny(args[0], " \t") {
			fmt.Fprintf(self.Stderr, "env: use -[v]S to pass options in shebang lines\n")
		}
		return status
	}
	call.watchChanging()
	status := command(ctx, &call)
	if call.sayClosed() {
		return max(status, 1)
	}
	return status
}

// Opens a file to read. "-" is the standard input, which stays open.
func (self *Call) openInput(ctx context.Context, name string) (io.ReadCloser, error) {
	if name == "-" {
		return standardInput{Reader: self.Stdin}, nil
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
		file, err := self.Files.Open(ctx, full, flag)
		if err != nil {
			return nil, self.shell.madeError(ctx, full, flag, err)
		}
		return file, nil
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

// The time now in the script's zone, as date has it.
func (self *Call) Now() time.Time { return self.now().In(self.zone()) }

// Runs another command with this one's streams, and answers its status.
func (self *Call) Run(ctx context.Context, args ...string) int { return self.run(ctx, args, nil) }
