package bash

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"sync"
	"sync/atomic"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// One run: what its scripts share. The interpreter's every way to the system is taken by a hook of script.
//
//	programs       ExecHandlers     a command of ours, one of bash's own in builtins.go, or "command not found"
//	files          OpenHandler, StatHandler, ReadDirHandler2, AccessHandler
//	<( ) and >( )  ProcSubstHandler, a pipe in memory where the default makes one on the disk
//	~name          environment, which answers for every name, so that no account of the system is looked up
//	builtins       turned off with enable -n, so that ExecHandlers has them too
type shell struct {
	settings  *Settings
	files     *deviceFiles
	commands  map[string]Command
	missing   func(name string) string
	watch     Watch
	say       func(text string)
	left      func(left *LeftNumber)
	inNumbers func(lines *NumberLines)
	user      string
	host      string
	now       func() time.Time
	zone      func() *time.Location
	started   time.Time
	// What ifconfig shows, nil for nothing.
	interfaces func(ctx context.Context) ([]*Interface, error)
	// The number of the first script's process.
	pid int
	// See Args.Builtins, Args.Columns and Args.Crashed.
	builtins map[string]Command
	columns  func() int
	crashed  func()
	// The terminal's streams as the caller gave them, where columns is set.
	terminals []any
	// How many commands run.
	runningCount atomic.Int64
	// PATH names no folder that has the commands here, as another system's doesn't, so that it says nothing about them.
	pathIgnored bool

	// Functions that export -f gave to the scripts within, by name with the text of each.
	functionLock  sync.Mutex
	nameFunctions map[string]string

	stateLock sync.Mutex
	// Redirections whose file couldn't be closed, and so may not be saved, by their place in the script.
	unsavedPlaces map[uint]bool
}

// The interpreter closes what a redirection opened and takes no notice of an error, though a file here is saved as it
// is closed. So each such error is said and noted, and the statement's checkSaved, which prepare adds, fails for it.
type redirectedFile struct {
	File
	name string
	// As the script names it.
	shown   string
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

// Whether the file still has what stood in it, and is written once the command has ended.
func (self *redirectedFile) isHeld() bool {
	_, ok := self.File.(*secondFile)
	return ok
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

// What a script's interpreter begins with.
type scriptArgs struct {
	environ map[string]string
	// Commands that run first, for the options that bash was given.
	options [][]string
	dir     string
	words   []string
	stdin   io.Reader
	stdout  io.Writer
	stderr  io.Writer
	// Ends what a typed script runs in the background.
	background context.Context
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

// A call with the streams, folder and variables that the script has at this command.
func (self *script) newCall(ctx context.Context, args []string) *Call {
	handler := interp.HandlerCtx(ctx)
	call := &Call{
		Name:       path.Base(args[0]),
		Args:       args[1:],
		Dir:        cleanDir(handler.Dir),
		Files:      self.files,
		Settings:   self.settings,
		Stdin:      self.realInput(handler.Stdin),
		Stdout:     plainWriter(handler.Stdout),
		Stderr:     plainWriter(handler.Stderr),
		shell:      self.shell,
		script:     self,
		depth:      self.depth,
		fromCaller: self.fromCaller,
		environ:    handler.Env,
	}
	if isSubstitution(call.Stdout) {
		call.Stdout = &nullWatch{script: self, writer: call.Stdout, stderr: call.Stderr}
	}
	call.hasInput = handler.Stdin != nil && !self.isOwnInput(handler.Stdin)
	if sharedOf(call.Stdin) == nil {
		call.Stdin = yieldingInput(ctx, call.Stdin)
	}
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

func (self *shell) readDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	entries, err := self.files.ReadDir(ctx, absolute(ctx, name))
	if errors.Is(err, fs.ErrPermission) {
		// a pattern finds nothing in a folder that can't be looked into
		err = pathError("open", name, fs.ErrNotExist)
	}
	return entries, err
}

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
func (self *script) substitute(ctx context.Context, operator syntax.ProcOperator) (*interp.ProcSubstFile, error) {
	reader, writer := io.Pipe()
	pipe := &substitutionPipe{reader: reader, writer: writer, inward: operator == syntax.CmdIn}
	name := self.files.pipes.add(pipe, self.settings.SubstitutionNumber)
	isKept, ended := interp.HandlerCtx(ctx).Pos.Offset() == keptPipePosition, self.outwardPipes.add(pipe)
	// a command that never opens its end must not hold the other one up
	stop := context.AfterFunc(ctx, func() {
		_ = reader.Close()
		_ = writer.Close()
	})
	return &interp.ProcSubstFile{
		Path: name,
		OpenSubshell: func(statement context.Context) (io.ReadWriteCloser, error) {
			if isKept {
				// it is the shell's from here on, which closes it as it ends
				statement = ctx
			}
			self.files.pipes.begin(pipe, statement)
			stop()
			return pipe.inner(), nil
		},
		OpenConsumer: func(context.Context, int) (io.ReadWriteCloser, error) { return pipe.consumer(), nil },
		Cleanup: func() error {
			ended()
			return nil
		},
	}, nil
}

// The environment a script starts with. It answers `HOME <name>`, the interpreter's question for ~name, with the word
// itself, so that ~name stays as it was typed.
type environment struct {
	nameValues map[string]string
	// What a shell sets itself, which the scripts within don't inherit.
	own map[string]expand.Variable
}

const homeQuestion = "HOME "

func (self environment) Get(name string) expand.Variable {
	if len(homeQuestion) < len(name) && name[:len(homeQuestion)] == homeQuestion {
		return expand.Variable{Set: true, Kind: expand.String, Str: "~" + name[len(homeQuestion):]}
	}
	value, ok := self.nameValues[name]
	if !ok {
		return self.own[name]
	}
	return expand.Variable{Set: true, Exported: true, Kind: expand.String, Str: value}
}

func (self environment) Each(visit func(name string, value expand.Variable) bool) {
	for name := range self.nameValues {
		if !visit(name, self.Get(name)) {
			return
		}
	}
	for name, value := range self.own {
		if _, given := self.nameValues[name]; !given && !visit(name, value) {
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

func (self *outputBudget) left() int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.leftByteCount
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
