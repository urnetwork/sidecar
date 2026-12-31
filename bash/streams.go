package bash

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"mvdan.cc/sh/v3/interp"
)

var errBadStream = errors.New("Bad file descriptor")

// A stream that was closed, as by >&-.
type closedStream struct {
	// Something was written to it or read from it.
	stateLock sync.Mutex
	tried     bool
}

func (self *closedStream) use() (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tried = true
	return 0, errBadStream
}

func (self *closedStream) wasTried() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.tried
}

func (self *closedStream) forget() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tried = false
}

func (self *closedStream) Read([]byte) (int, error) { return self.use() }

func (self *closedStream) Write([]byte) (int, error) { return self.use() }

func (*closedStream) Close() error { return nil }

// A folder given as standard input, which opens and can't be read.
type folderInput struct{}

func (folderInput) Read([]byte) (int, error) { return 0, ErrIsDirectory }

// One stream above 2, which the interpreter has none of. A double of it is the same with one more use.
type stream struct {
	reader io.Reader
	writer io.Writer
	shared *sharedFile
	// The whole name of the file that is read, "" for no file.
	name string
}

// What a stream reads, for commands that take turns to read it.
func (self *stream) taken() io.Reader {
	switch self.reader.(type) {
	case *os.File, folderInput, *closedStream, *sharedInput:
		return self.reader
	}
	return &sharedInput{reader: self.reader, shared: self.shared, name: self.name}
}

// A file that is closed, and so saved, once nothing has it open any more.
type sharedFile struct {
	stateLock sync.Mutex
	file      io.Closer
	useCount  int
}

func (self *sharedFile) use() *sharedFile {
	if self != nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.useCount += 1
	}
	return self
}

func (self *sharedFile) release() error {
	if self == nil {
		return nil
	}
	last := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.useCount -= 1
		return self.useCount == 0
	}()
	if last {
		return self.file.Close()
	}
	return nil
}

// The streams above 2 of a script, by their numbers.
type streamTable struct {
	stateLock     sync.Mutex
	numberStreams map[int]*stream
	// The next number that {name}> gives.
	next int
}

func (self *streamTable) get(number int) *stream {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.numberStreams[number]
}

// Puts a stream under a number, nil to close it, and answers what was there.
func (self *streamTable) put(number int, one *stream) *stream {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.numberStreams == nil {
		self.numberStreams = map[int]*stream{}
	}
	before := self.numberStreams[number]
	if one == nil {
		delete(self.numberStreams, number)
	} else {
		self.numberStreams[number] = one
	}
	return before
}

func (self *streamTable) numbers() []int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	numbers := []int{}
	for number := range self.numberStreams {
		numbers = append(numbers, number)
	}
	return numbers
}

func (self *script) nextStream() int {
	self.streams.stateLock.Lock()
	defer self.streams.stateLock.Unlock()
	self.streams.next = max(10, self.streams.next+1)
	return self.streams.next
}

// Closes what exec left open and what was read, once the script is over.
func (self *script) closeStreams() {
	inputs := []io.Reader{}
	func() {
		self.noteLock.Lock()
		defer self.noteLock.Unlock()
		for _, one := range self.realInputs {
			inputs = append(inputs, one)
		}
		self.realInputs = nil
	}()
	releaseInputs(inputs)
	for _, number := range self.streams.numbers() {
		one := self.streams.put(number, nil)
		if one == nil {
			// a coprocess that ended meanwhile closed it
			continue
		}
		if err := one.shared.release(); err != nil {
			fmt.Fprintf(self.stderr, "%s: %d: %s\n", self.name, number, errorText(err))
			self.noteUnsaved(0)
		}
	}
}

// Standard output as it was, for a redirection of a stream above 2: the interpreter has to be given something to put
// there. Its end is the end of the statement, where the stream is again what it was.
type passedOutput struct {
	io.Writer
	end func()
}

func (*passedOutput) Read([]byte) (int, error) { return 0, io.EOF }

func (self *passedOutput) Close() error {
	self.end()
	return nil
}

// Output to a stream under another number, which keeps its file open for as long.
type doubleOutput struct {
	io.Writer
	shared *sharedFile
}

func (*doubleOutput) Read([]byte) (int, error) { return 0, io.EOF }

func (self *doubleOutput) Close() error { return self.shared.release() }

// A stream of the script under a file's name.
type streamFile struct {
	io.Reader
	io.Writer
}

func (streamFile) Close() error { return nil }

var errRedirectionSaid = &fs.PathError{Op: "open", Path: saidMark, Err: errors.New("said")}

// Opens what a redirection names, or answers a device's value. What fails is said here and in bash's words.
func (self *script) open(ctx context.Context, word string, flag int, mode os.FileMode) (io.ReadWriteCloser, error) {
	if strings.HasPrefix(word, hiddenMark) && 1 < len(word) {
		if word[1] == 'S' {
			// a script that source runs, made ready
			return &deviceValue{text: word[2:]}, nil
		}
		if _, ok := parseStreamSpec(word); !ok {
			return self.device(ctx, word)
		}
	}
	if word == "" {
		// a device's own word failed, which was said
		return nil, errRedirectionSaid
	}
	handler := interp.HandlerCtx(ctx)
	spec, ok := parseStreamSpec(word)
	if !ok {
		file, err := self.files.Open(ctx, absolute(ctx, word), flag)
		if err != nil {
			return nil, &fs.PathError{Op: "open", Path: word, Err: errors.New(errorText(err))}
		}
		return file, nil
	}
	made := self.noteAt(spec.note)
	self.setPlace(made)
	fail := func(format string, values ...any) (io.ReadWriteCloser, error) {
		self.complain(handler.Stderr, made.before()+fmt.Sprintf(format, values...))
		return nil, errRedirectionSaid
	}
	number, err := strconv.Atoi(spec.stream)
	if name, ok := strings.CutPrefix(spec.stream, "$"); ok {
		if number, err = strconv.Atoi(handler.Env.Get(name).String()); err != nil {
			return fail("%s: ambiguous redirect", name)
		}
	}
	if strings.Contains(spec.mode, "t") {
		words, _, err := self.fields(ctx, handler.Env, cleanDir(handler.Dir), spec.name)
		if err != nil {
			return nil, err
		}
		if len(words) != 1 {
			return fail("%s: ambiguous redirect", made.text)
		}
		spec.name = words[0]
	}
	var opened *stream
	if spec.kind == 'd' {
		if opened, err = self.double(handler, spec.name); err != nil {
			return fail("%s: %s", spec.name, errorText(err))
		}
	} else {
		if opened, err = self.openStream(ctx, handler, spec, made, mode); err != nil {
			return fail("%s: %s", spec.name, errorText(err))
		}
	}
	switch {
	case number == 0:
		return self.inputOf(opened)
	case 2 < number:
		return self.keep(handler, number, opened, strings.Contains(spec.mode, "k")), nil
	}
	if opened == nil {
		opened = &stream{writer: &closedStream{}}
	}
	if opened.writer == nil {
		// open to read only
		opened.writer = &closedStream{}
	}
	var output io.ReadWriteCloser = &doubleOutput{Writer: opened.writer, shared: opened.shared}
	if file, ok := opened.writer.(*redirectedFile); ok && spec.kind == 'f' {
		output = file
	}
	if number == 2 {
		if file, ok := opened.writer.(*redirectedFile); ok {
			if held, ok := file.File.(*secondFile); ok {
				held.takeErrors()
			}
		}
		return &complaints{script: self, writer: opened.writer, closer: output}, nil
	}
	return output, nil
}

// Another stream by its number, nil for "-". The number with a "-" behind it is closed there.
func (self *script) double(handler interp.HandlerContext, target string) (*stream, error) {
	if target == "-" {
		return nil, nil
	}
	digits, moves := strings.CutSuffix(target, "-")
	number, err := strconv.Atoi(digits)
	if err != nil {
		return nil, errors.New("ambiguous redirect")
	}
	switch number {
	case 0:
		if handler.Stdin == nil {
			return nil, errBadStream
		}
		if shared, ok := self.realInput(handler.Stdin).(*sharedInput); ok {
			// both read on in the one file
			return &stream{reader: shared, shared: shared.shared.use(), name: shared.name}, nil
		}
		return &stream{reader: handler.Stdin}, nil
	case 1:
		return &stream{writer: plainWriter(handler.Stdout)}, nil
	case 2:
		return &stream{writer: plainWriter(handler.Stderr)}, nil
	}
	one := self.streams.get(number)
	if one == nil {
		return nil, errBadStream
	}
	made := &stream{reader: one.reader, writer: one.writer, shared: one.shared.use(), name: one.name}
	if moves {
		self.streams.put(number, nil)
	}
	return made, nil
}

func (self *script) openStream(ctx context.Context, handler interp.HandlerContext, spec *streamSpec, made *note, mode os.FileMode) (*stream, error) {
	if strings.Contains(spec.mode, "h") {
		return &stream{reader: strings.NewReader(spec.name)}, nil
	}
	name := absolute(ctx, spec.name)
	switch name {
	case "/dev/stdin", "/dev/fd/0":
		return self.double(handler, "0")
	case "/dev/stdout", "/dev/fd/1":
		return self.double(handler, "1")
	case "/dev/stderr", "/dev/fd/2":
		return self.double(handler, "2")
	}
	if digits, ok := strings.CutPrefix(name, deviceFolder+"/fd/"); ok && isDigits(digits) {
		if one, err := self.double(handler, digits); err == nil {
			return one, nil
		}
	}
	if spec.name == "" {
		return nil, fs.ErrNotExist
	}
	reads, writes := strings.ContainsAny(spec.mode, "rx"), strings.ContainsAny(spec.mode, "wax")
	flag := readOnly
	switch spec.mode[0] {
	case 'w':
		flag = writeNew
		if !strings.Contains(spec.mode, "c") && strings.Contains(handler.Env.Get(shellFlagsName).String(), "C") {
			if info, err := self.files.Stat(ctx, name); err == nil && info.Mode().IsRegular() {
				return nil, errors.New("cannot overwrite existing file")
			}
		}
	case 'a':
		flag = writeAppend
	case 'x':
		flag = os.O_RDWR | os.O_CREATE
	}
	if writes {
		if info, err := self.files.Stat(ctx, name); err == nil && info.IsDir() {
			return nil, ErrIsDirectory
		} else if err == nil && strings.HasSuffix(spec.name, "/") {
			return nil, ErrNotDirectory
		} else if err != nil && strings.HasSuffix(spec.name, "/") {
			return nil, ErrIsDirectory
		}
	} else if info, err := self.files.Stat(ctx, name); err == nil && info.IsDir() {
		if _, err := self.files.ReadDir(ctx, name); errors.Is(err, fs.ErrPermission) {
			return nil, err
		}
		return &stream{reader: folderInput{}}, nil
	}
	// a mode other than the usual comes of the script's umask
	_, thereErr := self.files.Stat(ctx, name)
	open := func() (File, error) {
		file, err := self.files.Open(ctx, name, flag)
		if err != nil {
			err = self.madeError(ctx, name, flag, err)
			if writes && self.watch != nil {
				self.watch.Failed("", []string{name}, errorText(err))
			}
		}
		return file, err
	}
	var read *reading
	if flag == writeNew && spec.stream == "1" && !strings.Contains(spec.mode, "k") {
		read = self.readingOf(ctx, made.reading, name)
	}
	file, err := self.openRead(ctx, read, made.reading, name, open)
	if err != nil {
		return nil, err
	}
	if writes && thereErr != nil && mode != 0o644 {
		_ = self.files.SetMode(ctx, name, mode)
	}
	if !writes {
		self.files.uses.noteInput(name)
		return &stream{reader: file, shared: (&sharedFile{file: file}).use(), name: name}, nil
	}
	unsaved := func(err error) {
		fmt.Fprintf(self.stderr, "%s%s: %s\n", made.before(), spec.name, errorText(err))
		self.noteUnsaved(uint(spec.note))
	}
	if read != nil {
		held, _ := file.(*secondFile)
		self.keepRedirection(uint(spec.note), &readRedirection{made: read, held: held, unsaved: unsaved})
	}
	kept := &redirectedFile{File: file, name: name, shown: spec.name, appends: flag&os.O_APPEND != 0, closed: unsaved}
	one := &stream{writer: kept, shared: (&sharedFile{file: kept}).use()}
	if reads {
		one.reader = kept
	}
	return one, nil
}

// Why a file can't be made: its folder is there and refuses it, though the files say only that there is no such name.
func (self *shell) madeError(ctx context.Context, name string, flag int, err error) error {
	if flag&os.O_CREATE == 0 || !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if info, statErr := self.files.Stat(ctx, path.Dir(name)); statErr == nil && info.IsDir() {
		if _, lstatErr := self.files.Lstat(ctx, name); lstatErr != nil {
			return fs.ErrPermission
		}
	}
	return err
}

// Keeps a stream above 2 until the statement ends, or for good after exec.
func (self *script) keep(handler interp.HandlerContext, number int, one *stream, stays bool) io.ReadWriteCloser {
	if one != nil && one.reader != nil {
		one = &stream{reader: one.taken(), writer: one.writer, shared: one.shared, name: one.name}
	}
	before := self.streams.put(number, one)
	if stays {
		if before != nil {
			_ = before.shared.release()
		}
		return &passedOutput{Writer: handler.Stdout, end: func() {}}
	}
	return &passedOutput{Writer: handler.Stdout, end: func() {
		now := self.streams.put(number, before)
		if now != nil && now != before {
			_ = now.shared.release()
		}
	}}
}

// The interpreter takes only a file of the system as its input, and would else copy a reader into a pipe before anything
// is asked for. So it gets an empty one that stands for the real input, which newCall and read find by it.
func (self *script) inputOf(one *stream) (io.ReadWriteCloser, error) {
	if one == nil || one.reader == nil {
		return self.standFor(&closedStream{})
	}
	switch reader := one.reader.(type) {
	case *os.File:
		return doubleInput(reader)
	}
	return self.standFor(one.taken())
}

// A file as standard input, which each command reads on where the last one ended.
type sharedInput struct {
	// The file's whole name, "" for a here-document's text.
	name      string
	stateLock sync.Mutex
	reader    io.Reader
	shared    *sharedFile
	// What a command read and gave back.
	left []byte
	// How far the commands have read.
	place int64
}

func (self *sharedInput) Read(data []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < len(self.left) {
		count := copy(data, self.left)
		self.left = self.left[count:]
		self.place += int64(count)
		return count, nil
	}
	count, err := self.reader.Read(data)
	self.place += int64(max(0, count))
	return count, err
}

// An input whose reads can be told to end.
type endingInput interface {
	SetReadDeadline(at time.Time) error
}

func (self *sharedInput) SetReadDeadline(at time.Time) error {
	if input, ok := self.reader.(endingInput); ok {
		return input.SetReadDeadline(at)
	}
	return os.ErrNoDeadline
}

// Ends the reads of an input once the context is over, until goOn is called: whoever reads it next goes on.
func endReads(ctx context.Context, input io.Reader) (goOn func()) {
	ending, ok := input.(endingInput)
	if !ok {
		return func() {}
	}
	ended := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = ending.SetReadDeadline(time.Unix(1, 0))
		close(ended)
	})
	return func() {
		if !stop() {
			<-ended
			_ = ending.SetReadDeadline(time.Time{})
		}
	}
}

// The place in the file of what a command reads next, where it has some bytes ahead.
func (self *sharedInput) offset(ahead int) int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.place - int64(ahead)
}

func (self *sharedInput) giveBack(data []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.left = append(bytes.Clone(data), self.left...)
	self.place -= int64(len(data))
}

// Standard input under a file's name, which stays open.
type standardInput struct {
	io.Reader
}

func (standardInput) Close() error { return nil }

// The script's own input from a file, or nil for another reader.
func sharedOf(reader io.Reader) *sharedInput {
	if input, ok := reader.(standardInput); ok {
		reader = input.Reader
	}
	shared, _ := reader.(*sharedInput)
	return shared
}

func (self *script) standFor(real io.Reader) (io.ReadWriteCloser, error) {
	input, err := openOwnInput(context.Background(), strings.NewReader(""))
	if err != nil {
		return nil, err
	}
	over := []io.Reader{}
	func() {
		self.noteLock.Lock()
		defer self.noteLock.Unlock()
		if self.realInputs == nil {
			self.realInputs = map[any]io.Reader{}
		}
		for file, before := range self.realInputs {
			if isClosedInput(file) {
				delete(self.realInputs, file)
				over = append(over, before)
			}
		}
		self.realInputs[input] = real
	}()
	releaseInputs(over)
	if file, ok := input.(io.ReadWriteCloser); ok {
		return file, nil
	}
	return &inputFile{Reader: input}, nil
}

func releaseInputs(inputs []io.Reader) {
	for _, one := range inputs {
		if shared, ok := one.(*sharedInput); ok {
			_ = shared.shared.release()
		}
	}
}

type inputFile struct {
	io.Reader
}

func (*inputFile) Write([]byte) (int, error) { return 0, errBadStream }

func (*inputFile) Close() error { return nil }

// What an input of the interpreter really is.
func (self *script) realInput(stdin io.Reader) io.Reader {
	if stdin == nil {
		return &closedStream{}
	}
	self.noteLock.Lock()
	defer self.noteLock.Unlock()
	if len(self.realInputs) == 0 {
		return stdin
	}
	if real := self.realInputs[innerReader(stdin)]; real != nil {
		return real
	}
	return stdin
}
