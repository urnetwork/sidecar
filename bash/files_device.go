package bash

import (
	"context"
	"crypto/rand"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The caller's files with the devices scripts name: /dev/null, /dev/zero, /dev/random and /dev/urandom, and a process
// substitution's /dev/fd/N. A script's /dev/stdin, /dev/stdout and /dev/stderr are its own streams, which run.go opens.
type deviceFiles struct {
	Files
	pipes *substitutionPipes
	uses  *fileUses
	// The command that has them, nil for the shell itself.
	call *Call
	// Hears what is asked of the files, nil for nobody.
	watch Watch
}

// The pipes of a run's process substitutions by their names, for all of its commands.
type substitutionPipes struct {
	stateLock sync.Mutex
	namePipes map[string]*substitutionPipe
}

// Names a pipe by the highest number that no other has, as bash takes them, and above those of a script's redirections.
func (self *substitutionPipes) add(pipe *substitutionPipe, highest int) string {
	const leastNumber = 10
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for number, step := highest, -1; ; number += step {
		if number < leastNumber {
			number, step = highest+1, 1
		}
		name := deviceFolder + "/fd/" + strconv.Itoa(number)
		if self.namePipes[name].isOver() {
			self.namePipes[name] = pipe
			return name
		}
	}
}

// Ends a pipe with its statement: what is inside writes to nobody then, or has read all.
func (self *substitutionPipes) begin(pipe *substitutionPipe, statement context.Context) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pipe.statement = statement
	context.AfterFunc(statement, func() { _ = pipe.consumer().Close() })
}

func newDeviceFiles(files Files, watch Watch, readsFirst func(text string)) *deviceFiles {
	return &deviceFiles{Files: files, watch: watch, pipes: &substitutionPipes{namePipes: map[string]*substitutionPipe{}}, uses: &fileUses{readsFirst: readsFirst, nameReadings: map[string]*reading{}}}
}

// The files as one command sees them, and what saves its changes once it has ended.
func (self *deviceFiles) forCommand(call *Call) (files *deviceFiles, save func(ctx context.Context) error) {
	files = &deviceFiles{Files: self.Files, pipes: self.pipes, uses: self.uses, watch: self.watch, call: call}
	if inner, ok := self.Files.(CommandFiles); ok {
		files.Files, save = inner.ForCommand()
		return files, save
	}
	return files, func(context.Context) error { return nil }
}

const deviceFolder = "/dev"

// The devices by name. Each reads as itself, and takes and drops what is written.
var nameDevices = map[string]func() io.Reader{
	"null":    func() io.Reader { return strings.NewReader("") },
	"zero":    func() io.Reader { return zeroReader{} },
	"random":  func() io.Reader { return rand.Reader },
	"urandom": func() io.Reader { return rand.Reader },
}

type zeroReader struct{}

func (zeroReader) Read(buffer []byte) (int, error) {
	clear(buffer)
	return len(buffer), nil
}

// A device has no end, so that it is the run's end which ends a command that reads one.
type deviceReader struct {
	ctx    context.Context
	reader io.Reader
}

func (self *deviceReader) Read(buffer []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	return self.reader.Read(buffer)
}

// An open device.
type deviceFile struct {
	io.Reader
}

func (deviceFile) Write(data []byte) (int, error) { return len(data), nil }
func (deviceFile) Close() error                   { return nil }

func (self *deviceFiles) Open(ctx context.Context, name string, flag int) (File, error) {
	device, ok := strings.CutPrefix(name, deviceFolder+"/")
	if !ok {
		if flag&changeFlags == 0 {
			file, err := self.Files.Open(ctx, name, flag)
			if err == nil {
				self.uses.note(name, false, self.call)
			}
			return file, err
		}
		var file File
		err := self.ask(ctx, &Change{Kind: ChangeWrite, Name: name}, func() (err error) {
			file, err = self.Files.Open(ctx, name, flag)
			return err
		})
		if err == nil {
			self.uses.note(name, flag&(os.O_WRONLY|os.O_RDWR) != 0, self.call)
		}
		return file, err
	}
	if read := nameDevices[device]; read != nil {
		return deviceFile{Reader: &deviceReader{ctx: ctx, reader: read()}}, nil
	}
	if pipe := self.pipe(name); pipe != nil {
		return pipe.consumer(), nil
	}
	return nil, pathError("open", name, fs.ErrNotExist)
}

func (self *deviceFiles) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	if info, ok, err := self.deviceInfo(name); ok {
		return info, err
	}
	return self.Files.Stat(ctx, name)
}

func (self *deviceFiles) Lstat(ctx context.Context, name string) (fs.FileInfo, error) {
	if info, ok, err := self.deviceInfo(name); ok {
		return info, err
	}
	return self.Files.Lstat(ctx, name)
}

func (self *deviceFiles) deviceInfo(name string) (info fs.FileInfo, ok bool, err error) {
	if name == deviceFolder {
		return &Info{EntryName: "dev", FileMode: fs.ModeDir | 0o555}, true, nil
	}
	device, ok := strings.CutPrefix(name, deviceFolder+"/")
	switch {
	case !ok:
		return nil, false, nil
	case nameDevices[device] != nil:
		return &Info{EntryName: device, FileMode: fs.ModeDevice | fs.ModeCharDevice | 0o666}, true, nil
	case device == "stdin" || device == "stdout" || device == "stderr" || device == "fd/0" || device == "fd/1" || device == "fd/2":
		// the script's own streams, which Call.openStream opens
		return &Info{EntryName: path.Base(name), FileMode: fs.ModeNamedPipe | 0o600}, true, nil
	case self.pipe(name) != nil:
		return &Info{EntryName: path.Base(name), FileMode: fs.ModeNamedPipe | 0o600}, true, nil
	}
	return nil, true, pathError("stat", name, fs.ErrNotExist)
}

func (self *deviceFiles) pipe(name string) *substitutionPipe {
	self.pipes.stateLock.Lock()
	defer self.pipes.stateLock.Unlock()
	if pipe := self.pipes.namePipes[name]; !pipe.isOver() {
		return pipe
	}
	return nil
}

// The devices are nobody's to change.
func (self *deviceFiles) Remove(ctx context.Context, name string) error {
	if name == deviceFolder || strings.HasPrefix(name, deviceFolder+"/") {
		return pathError("remove", name, fs.ErrPermission)
	}
	err := self.ask(ctx, &Change{Kind: ChangeRemove, Name: name}, func() error { return self.Files.Remove(ctx, name) })
	if err == nil {
		self.uses.note(name, true, self.call)
	}
	return err
}

func (self *deviceFiles) Mkdir(ctx context.Context, name string) error {
	return self.ask(ctx, &Change{Kind: ChangeFolder, Name: name}, func() error { return self.Files.Mkdir(ctx, name) })
}

func (self *deviceFiles) Rename(ctx context.Context, from string, to string) error {
	err := self.ask(ctx, &Change{Kind: ChangeMove, Name: from, To: to}, func() error { return self.Files.Rename(ctx, from, to) })
	if err == nil {
		self.uses.note(from, true, self.call)
		self.uses.note(to, true, self.call)
	}
	return err
}

func (self *deviceFiles) Symlink(ctx context.Context, target string, name string) error {
	return self.ask(ctx, &Change{Kind: ChangeLink, Name: name, To: target}, func() error { return self.Files.Symlink(ctx, target, name) })
}

// The files as a disk's, or nil for a device.
func (self *deviceFiles) disk(name string) DiskFiles {
	if name == deviceFolder || strings.HasPrefix(name, deviceFolder+"/") {
		return nil
	}
	files, _ := self.Files.(DiskFiles)
	return files
}

func (self *deviceFiles) SetMode(ctx context.Context, name string, mode fs.FileMode) error {
	if files := self.disk(name); files != nil {
		return self.ask(ctx, &Change{Kind: ChangeMode, Name: name, Mode: mode}, func() error { return files.SetMode(ctx, name, mode) })
	}
	return self.ask(ctx, &Change{Kind: ChangeMode, Name: name, Mode: mode}, func() error { return pathError("chmod", name, ErrUnsupported) })
}

func (self *deviceFiles) Link(ctx context.Context, from string, to string) error {
	if files := self.disk(from); files != nil {
		return self.ask(ctx, &Change{Kind: ChangeLink, Name: to, To: from}, func() error { return files.Link(ctx, from, to) })
	}
	return pathError("link", from, ErrUnsupported)
}

func (self *deviceFiles) SetLinkTime(ctx context.Context, name string, changed time.Time) error {
	if files := self.disk(name); files != nil {
		return self.ask(ctx, &Change{Kind: ChangeTime, Name: name}, func() error { return files.SetLinkTime(ctx, name, changed) })
	}
	return pathError("chtimes", name, ErrUnsupported)
}

func (self *deviceFiles) Space(ctx context.Context, name string) (total int64, free int64, err error) {
	if files := self.disk(name); files != nil {
		return files.Space(ctx, name)
	}
	return 0, 0, pathError("stat", name, ErrUnsupported)
}

func (self *deviceFiles) Reason(ctx context.Context, name string) error {
	if files, ok := self.Files.(ReasonFiles); ok {
		return files.Reason(ctx, name)
	}
	return nil
}

func (self *deviceFiles) SetTime(ctx context.Context, name string, changed time.Time) error {
	if _, ok, err := self.deviceInfo(name); ok {
		return err
	}
	return self.ask(ctx, &Change{Kind: ChangeTime, Name: name}, func() error { return self.Files.SetTime(ctx, name, changed) })
}

// One process substitution, `<(…)` or `>(…)`, in memory.
type substitutionPipe struct {
	reader *io.PipeReader
	writer *io.PipeWriter
	// Whether the script's inner commands write and the outer one reads.
	inward bool
	// Done once the statement is over that the pipe is for. None before the inner commands begin.
	statement context.Context
	// Nobody writes any more to one whose inner commands read.
	isClosed atomic.Bool
}

func (self *substitutionPipe) isOver() bool {
	return self == nil || self.statement != nil && self.statement.Err() != nil
}

func (self *substitutionPipe) consumer() File {
	if self.inward {
		return &pipeFile{reader: self.reader}
	}
	return &pipeFile{writer: self.writer, closed: func() { self.isClosed.Store(true) }}
}

func (self *substitutionPipe) inner() File {
	if self.inward {
		return &pipeFile{writer: self.writer}
	}
	return &pipeFile{reader: self.reader}
}

// One end of a pipe.
type pipeFile struct {
	reader *io.PipeReader
	writer *io.PipeWriter
	// Told that the writer was closed, nil for nobody.
	closed func()
}

func (self *pipeFile) Read(buffer []byte) (int, error) {
	if self.reader == nil {
		return 0, fs.ErrPermission
	}
	return self.reader.Read(buffer)
}

func (self *pipeFile) Write(data []byte) (int, error) {
	if self.writer == nil {
		return 0, fs.ErrPermission
	}
	return self.writer.Write(data)
}

func (self *pipeFile) Close() error {
	if self.reader != nil {
		return self.reader.Close()
	}
	if self.closed != nil {
		self.closed()
	}
	return self.writer.Close()
}
