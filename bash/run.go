package bash

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// One run: what its scripts share. The interpreter's every way to the system is taken by a hook of script.
//
//	programs       ExecHandlers     a command of ours, or "command not found"
//	files          OpenHandler, StatHandler, ReadDirHandler2, AccessHandler
//	<( ) and >( )  ProcSubstHandler, a pipe in memory where the default makes one on the disk
//	~name          environment, which answers for every name, so that no account of the system is looked up
//	pwd -P, cd, command -v     CallHandler, since the builtin would read the disk's links
type shell struct {
	settings *Settings
	files    *deviceFiles
	commands map[string]Command
	missing  func(name string) string
	user     string
	host     string
	now      func() time.Time
	zone     *time.Location

	stateLock sync.Mutex
	// Redirections whose file couldn't be closed, and so may not be saved, by their place in the script.
	unsavedPlaces map[uint]bool
	// The files that redirections gave as standard input, by the stream the interpreter reads each from.
	streamInputs map[io.Reader]*inputFile
}

// The interpreter closes what a redirection opened and takes no notice of an error, though a file here is saved as it
// is closed. So each such error is said and noted, and the statement's checkSaved, which prepare adds, fails for it.
type redirectedFile struct {
	File
	name    string
	appends bool
	written atomic.Bool
	closed  func(err error)
}

func (self *redirectedFile) Write(data []byte) (int, error) {
	if 0 < len(data) {
		self.written.Store(true)
	}
	return self.File.Write(data)
}

func (self *redirectedFile) Close() error {
	err := self.File.Close()
	if err != nil {
		self.closed(err)
	}
	return err
}

func (self *shell) noteUnsaved(place uint) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unsavedPlaces == nil {
		self.unsavedPlaces = map[uint]bool{}
	}
	self.unsavedPlaces[place] = true
}

// Whether one of the places has a file that wasn't saved, or any place where none is given. It forgets them.
func (self *shell) takeUnsaved(places ...uint) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(places) == 0 {
		unsaved := 0 < len(self.unsavedPlaces)
		clear(self.unsavedPlaces)
		return unsaved
	}
	unsaved := false
	for _, place := range places {
		unsaved = unsaved || self.unsavedPlaces[place]
		delete(self.unsavedPlaces, place)
	}
	return unsaved
}

// One script of a run: the one it was given, or a file or text that one runs.
type script struct {
	*shell
	// What its messages begin with, and its $0.
	name string
	// How many scripts are around it.
	depth int
	// Its own standard error, for what is said after a command's is gone.
	stderr io.Writer
	// Its own standard input as the interpreter has it, to tell a pipe's from it.
	ownInput io.Reader
}

// Whether a command has the script's own input: the same file, or the reader within what the interpreter put around it.
func (self *script) isOwnInput(stdin io.Reader) bool {
	if stdin == self.ownInput {
		return true
	}
	within := reflect.ValueOf(stdin)
	if within.Kind() != reflect.Struct {
		return false
	}
	reader := within.FieldByName("Reader")
	return reader.IsValid() && reader.CanInterface() && reader.Interface() == any(self.ownInput)
}

// What a script's interpreter begins with.
type scriptArgs struct {
	environ expand.Environ
	dir     string
	words   []string
	stdin   io.Reader
	stdout  io.Writer
	stderr  io.Writer
}

func (self *script) runner(args *scriptArgs) (*interp.Runner, error) {
	self.stderr = args.stderr
	stdin := args.stdin
	if stdin == nil {
		stdin = &deviceFile{Reader: nameDevices["null"]()}
	}
	if input, ok := stdin.(*inputFile); ok {
		// a script inside another goes on in the same file
		stdin = input.given
	}
	stdin, err := openOwnInput(stdin)
	if err != nil {
		return nil, err
	}
	self.ownInput = stdin
	runner, err := interp.New(
		interp.StdIO(stdin, args.stdout, args.stderr),
		interp.Env(args.environ),
		interp.Params(append([]string{"--"}, args.words...)...),
		interp.CallHandler(self.call),
		interp.ExecHandlers(func(interp.ExecHandlerFunc) interp.ExecHandlerFunc { return self.exec }),
		interp.OpenHandler(self.open),
		interp.StatHandler(self.stat),
		interp.ReadDirHandler2(func(ctx context.Context, name string) ([]fs.DirEntry, error) {
			entries, err := self.files.ReadDir(ctx, absolute(ctx, name))
			if errors.Is(err, fs.ErrPermission) {
				// a pattern finds nothing in a folder that can't be looked into
				err = pathError("open", name, fs.ErrNotExist)
			}
			return entries, err
		}),
		interp.AccessHandler(self.access),
		interp.ProcSubstHandler(self.substitute),
	)
	if err != nil {
		return nil, err
	}
	// set as a field, since interp.Dir would look for it on the disk
	runner.Dir = cleanDir(args.dir)
	return runner, nil
}

// What bash says before a script's own error: its name, and the line.
func (self *script) at(ctx context.Context) string {
	return fmt.Sprintf("%s: line %d", self.name, max(1, interp.HandlerCtx(ctx).Pos.Line()))
}

func cleanDir(dir string) string {
	if dir == "" {
		return "/"
	}
	return path.Clean("/" + dir)
}

// A script's name for a file as Files takes it.
func absolute(ctx context.Context, name string) string {
	if path.IsAbs(name) {
		return path.Clean(name)
	}
	return path.Join(interp.HandlerCtx(ctx).Dir, name)
}

// A builtin that would look at the disk is one of ours instead, and cd fails in bash's words.
func (self *script) call(ctx context.Context, args []string) ([]string, error) {
	self.startInput(interp.HandlerCtx(ctx).Stdin, args[0])
	switch {
	case args[0] == "pwd":
		return append([]string{shellFolderName}, args[1:]...), nil
	case args[0] == "cd":
		return self.changeFolder(ctx, args), nil
	case args[0] == "printf" && 3 < len(args) && args[1] == "-v" && syntax.ValidName(args[2]):
		out := &strings.Builder{}
		call := self.newCall(ctx, append([]string{"printf"}, args[3:]...))
		call.Stdout = out
		if formatWords(ctx, call) != 0 {
			return []string{"false"}, nil
		}
		return []string{"eval", args[2] + "=" + quoteOperand(out.String())}, nil
	case args[0] == "printf":
		// ours has every form of a conversion
		return append([]string{commandFolder + "/printf"}, args[1:]...), nil
	case args[0] == "command" && len(args) == 3 && args[1] == "-v" && self.commands[args[2]] != nil && !interp.IsBuiltin(args[2]):
		// the interpreter would look for a file
		return []string{"echo", commandFolder + "/" + args[2]}, nil
	case args[0] == "umask" && 1 < len(args) && !strings.HasPrefix(args[len(args)-1], "-"):
		// a command asks for it by the variable
		words := []string{}
		for _, word := range args[1:] {
			words = append(words, quoteForShell(word))
		}
		return []string{"eval", "builtin umask " + strings.Join(words, " ") + " && " + maskVariable + "=$(builtin umask)"}, nil
	case args[0] == "hash":
		return []string{"true"}, nil
	case args[0] == "echo":
		return echoAtOnce(args), nil
	}
	return args, nil
}

// An echo that writes its line in one piece, as bash's does: the interpreter's writes word by word, and a tee or a cat
// at the other end of a pipe then has them one by one.
func echoAtOnce(args []string) []string {
	// a longer one goes through a pipe in pieces anyway
	const longestByteCount = 4096
	words, ends, byteCount := args[1:], true, 0
	for 0 < len(words) {
		flags, ok := strings.CutPrefix(words[0], "-")
		if !ok || flags == "" || strings.Trim(flags, "neE") != "" {
			break
		}
		if strings.Contains(flags, "e") {
			// that one is written at once
			return args
		}
		ends = ends && !strings.Contains(flags, "n")
		words = words[1:]
	}
	for _, word := range words {
		byteCount += len(word) + 1
	}
	if len(words) == 0 || longestByteCount < byteCount {
		return args
	}
	flags := "-e"
	if !ends {
		flags = "-ne"
	}
	return []string{"echo", flags, strings.ReplaceAll(strings.Join(words, " "), `\`, `\\`)}
}

// The words cd goes on with, once its folder is one that can be gone to: with -P, by its real name.
func (self *script) changeFolder(ctx context.Context, args []string) []string {
	words, physical := args[1:], false
	for ; 0 < len(words) && (words[0] == "-L" || words[0] == "-P" || words[0] == "--"); words = words[1:] {
		if physical = words[0] == "-P" || words[0] == "--" && physical; words[0] == "--" {
			words = words[1:]
			break
		}
	}
	if len(words) != 1 || words[0] == "" || words[0][0] == '-' {
		return append(args[:1:1], words...)
	}
	call := self.newCall(ctx, args[:1])
	folder := absolute(ctx, words[0])
	if physical {
		resolved, err := call.resolve(ctx, words[0], 0)
		if err == nil {
			folder, words = resolved, []string{resolved}
		}
	}
	info, err := self.files.Stat(ctx, folder)
	if err == nil && !info.IsDir() {
		err = ErrNotDirectory
	}
	if err == nil {
		err = self.access(ctx, folder, interp.AccessExec)
	}
	if err != nil {
		fmt.Fprintf(interp.HandlerCtx(ctx).Stderr, "%s: cd: %s: %s\n", self.at(ctx), words[0], errorText(err))
		return []string{"false"}
	}
	return append(args[:1:1], words...)
}

func (self *script) exec(ctx context.Context, args []string) error {
	name := args[0]
	call := self.newCall(ctx, args)
	command, err := self.command(ctx, call, name)
	if err != nil {
		text := errorText(err)
		if err == errNoCommand && !strings.Contains(name, "/") {
			text = "command not found"
		}
		fmt.Fprintf(call.Stderr, "%s: %s: %s\n", call.place, name, text)
		if err != errNoCommand {
			return interp.ExitStatus(StatusCannotRun)
		}
		if self.missing != nil {
			if hint := self.missing(name); hint != "" {
				fmt.Fprintln(call.Stderr, hint)
			}
		}
		return interp.ExitStatus(StatusNotFound)
	}
	files, save := self.files.forCommand()
	call.Files = files
	status := command(ctx, call)
	if err := ctx.Err(); err != nil {
		// stopped, and what it didn't finish isn't saved
		return err
	}
	status = max(status, call.FailFiles("", save(ctx)))
	if output, ok := call.Stdout.(*pipeOutput); ok && output.isBroken() {
		status = StatusPipe
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if status != 0 {
		return interp.ExitStatus(uint8(status))
	}
	return nil
}

// A call with the streams, folder and variables that the script has at this command.
func (self *script) newCall(ctx context.Context, args []string) *Call {
	handler := interp.HandlerCtx(ctx)
	call := &Call{
		Name:     path.Base(args[0]),
		Args:     args[1:],
		Dir:      cleanDir(handler.Dir),
		Files:    self.files,
		Settings: self.settings,
		Stdin:    handler.Stdin,
		Stdout:   handler.Stdout,
		Stderr:   handler.Stderr,
		shell:    self.shell,
		depth:    self.depth,
		place:    self.at(ctx),
		environ:  handler.Env,
	}
	call.hasInput = call.Stdin != nil && !self.isOwnInput(call.Stdin)
	if call.Stdin == nil {
		call.Stdin = nameDevices["null"]()
	}
	if input := self.inputOf(call.Stdin); input != nil {
		call.Stdin = input
	} else {
		call.Stdin = yieldingInput(ctx, call.Stdin)
	}
	call.Stdout = watchedOutput(call.Stdout)
	call.findParents(ctx)
	return call
}

// A script may call a command by the folder it has on a Linux machine.
func commandName(name string) string {
	switch path.Dir(name) {
	case "/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin":
		return path.Base(name)
	}
	return name
}

func (self *script) open(ctx context.Context, name string, flag int, mode os.FileMode) (io.ReadWriteCloser, error) {
	handler := interp.HandlerCtx(ctx)
	marked := name
	given, place, line := placeOfRedirection(name)
	said := self.at(ctx)
	if line != 0 {
		said = fmt.Sprintf("%s: line %d", self.name, line)
	}
	name = absolute(ctx, given)
	// a script's own streams, which end with the script and not with a redirection
	switch name {
	case "/dev/stdin", "/dev/fd/0":
		return streamFile{Reader: handler.Stdin, Writer: io.Discard}, nil
	case "/dev/stdout", "/dev/fd/1":
		return streamFile{Reader: nameDevices["null"](), Writer: handler.Stdout}, nil
	case "/dev/stderr", "/dev/fd/2":
		return streamFile{Reader: nameDevices["null"](), Writer: handler.Stderr}, nil
	}
	// a mode other than the usual comes of the script's umask
	_, thereErr := self.files.Stat(ctx, name)
	file, err := self.files.Open(ctx, name, flag)
	if err == nil && thereErr != nil && mode != 0o644 && flag&os.O_CREATE != 0 {
		_ = self.files.SetMode(ctx, name, mode)
	}
	if err != nil {
		// the interpreter prints an fs.PathError and goes on, and ends the script at any other. This one reads as bash's
		return nil, &fs.PathError{Op: said + ":", Path: given, Err: errors.New(errorText(err))}
	}
	if flag&(os.O_WRONLY|os.O_RDWR) == 0 {
		stream, err := self.openInputFile(name, file, line != 0 && !strings.HasSuffix(marked, nowMark))
		if err != nil {
			_ = file.Close()
		}
		return stream, err
	}
	return &redirectedFile{File: file, name: name, appends: flag&os.O_APPEND != 0, closed: func(err error) {
		fmt.Fprintf(self.stderr, "%s: %s: %s\n", said, given, errorText(err))
		self.noteUnsaved(place)
	}}, nil
}

// A stream of the script under a file's name.
type streamFile struct {
	io.Reader
	io.Writer
}

func (streamFile) Close() error { return nil }

func (self *shell) stat(ctx context.Context, name string, follow bool) (fs.FileInfo, error) {
	name = absolute(ctx, name)
	if !follow {
		return self.files.Lstat(ctx, name)
	}
	return self.files.Stat(ctx, name)
}

func (self *shell) access(ctx context.Context, name string, mode interp.AccessMode) error {
	info, err := self.files.Stat(ctx, absolute(ctx, name))
	if err != nil {
		return err
	}
	for _, need := range []struct {
		mode interp.AccessMode
		bits fs.FileMode
	}{{mode: interp.AccessRead, bits: 0o444}, {mode: interp.AccessWrite, bits: 0o222}, {mode: interp.AccessExec, bits: 0o111}} {
		if mode&need.mode != 0 && info.Mode()&need.bits == 0 {
			return fs.ErrPermission
		}
	}
	return nil
}

// Makes the pipe of a `<(…)` or `>(…)`. Its name is there until the statement is over that it stands in, whether what is
// inside has ended or not: a command that opens it late reads all, which may be nothing.
func (self *shell) substitute(ctx context.Context, operator syntax.ProcOperator) (*interp.ProcSubstFile, error) {
	reader, writer := io.Pipe()
	pipe := &substitutionPipe{reader: reader, writer: writer, inward: operator == syntax.CmdIn}
	name := self.files.pipes.add(pipe, self.settings.SubstitutionNumber)
	// a command that never opens its end must not hold the other one up
	stop := context.AfterFunc(ctx, func() {
		_ = reader.Close()
		_ = writer.Close()
	})
	return &interp.ProcSubstFile{
		Path: name,
		OpenSubshell: func(statement context.Context) (io.ReadWriteCloser, error) {
			self.files.pipes.begin(pipe, statement)
			stop()
			return pipe.inner(), nil
		},
		OpenConsumer: func(context.Context, int) (io.ReadWriteCloser, error) { return pipe.consumer(), nil },
	}, nil
}

// The environment a script starts with. It answers `HOME <name>`, the interpreter's question for ~name, with the word
// itself, so that ~name stays as it was typed.
type environment struct {
	nameValues map[string]string
}

const homeQuestion = "HOME "

func (self environment) Get(name string) expand.Variable {
	if len(homeQuestion) < len(name) && name[:len(homeQuestion)] == homeQuestion {
		return expand.Variable{Set: true, Kind: expand.String, Str: "~" + name[len(homeQuestion):]}
	}
	value, ok := self.nameValues[name]
	if !ok {
		return expand.Variable{}
	}
	return expand.Variable{Set: true, Exported: true, Kind: expand.String, Str: value}
}

func (self environment) Each(visit func(name string, value expand.Variable) bool) {
	for name := range self.nameValues {
		if !visit(name, self.Get(name)) {
			return
		}
	}
}

// What a script may print, both streams together.
type outputBudget struct {
	stateLock     sync.Mutex
	leftByteCount int64
	// Run has returned: what a script left running can't write any more.
	ended bool

	// Held over a write, since both streams may be one buffer of the caller's.
	writeLock sync.Mutex
	over      func()
}

func newOutputBudget(byteCount int64, over func()) *outputBudget {
	return &outputBudget{leftByteCount: byteCount, over: over}
}

// Takes up to count bytes and answers how many there were.
func (self *outputBudget) take(count int) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ended {
		return 0
	}
	taken := min(int64(count), self.leftByteCount)
	self.leftByteCount -= taken
	return int(taken)
}

// Waits for a write that is on its way, and takes no other.
func (self *outputBudget) end() {
	self.stateLock.Lock()
	self.ended = true
	self.stateLock.Unlock()
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
}

func (self *outputBudget) writer(writer io.Writer) io.Writer {
	return &budgetWriter{budget: self, writer: writer}
}

// One stream held to the budget. Commands of a pipeline write to it from several goroutines.
type budgetWriter struct {
	budget *outputBudget
	writer io.Writer
}

func (self *budgetWriter) Write(data []byte) (int, error) {
	self.budget.writeLock.Lock()
	defer self.budget.writeLock.Unlock()
	taken := self.budget.take(len(data))
	count, err := self.writer.Write(data[:taken])
	if err == nil && taken < len(data) {
		self.budget.over()
		err = ErrOutputLimit
	}
	return count, err
}
