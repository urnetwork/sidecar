package curl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
)

// Where a transfer's answer goes: a file, which is made once there is something for it, or the standard output.
type output struct {
	run       *run
	operation *operation
	// Lasts until the file is closed, so longer than one try: files may keep nothing that is closed after its context.
	ctx context.Context
	// "" for the standard output.
	name string
	// The server named it.
	isHeaderNamed bool
	// The server may still name it, with -J.
	awaitsName bool
	// It goes to a terminal that nobody named with -o -.
	isTerminal bool
	file       File
	// Where in the file this transfer began, with -C.
	start     int64
	byteCount int64
	// Headers that wait for the file's name.
	waiting []string
}

// Makes the file, over one that is there but where an option keeps it. It says why it can't.
func (self *output) open() error {
	files := self.run.args.Files
	flag := os.O_WRONLY | os.O_CREATE
	switch self.operation.clobbers {
	case clobberNever:
		flag |= os.O_EXCL
	case clobberUsual:
		if flag |= os.O_TRUNC; self.isHeaderNamed {
			flag = os.O_WRONLY | os.O_CREATE | os.O_EXCL
		}
	default:
		flag |= os.O_TRUNC
	}
	name := self.name
	file, err := files.Open(self.ctx, name, flag)
	if self.operation.clobbers == clobberNever {
		for number := 1; number < self.run.args.Settings.NameCount && errors.Is(err, fs.ErrExist); number++ {
			self.name = fmt.Sprintf("%s.%d", name, number)
			file, err = files.Open(self.ctx, self.name, flag)
		}
	}
	if err != nil {
		self.run.warn("Failed to open the file %s: %s", name, reasonText(err))
		return err
	}
	self.file, self.byteCount, self.start = file, 0, 0
	return nil
}

// How far into an answer curl looks for binary data before it takes the terminal to be meant.
const terminalByteCount = 2000

func (self *output) write(data []byte) error {
	writer := io.Writer(self.run.args.Stdout)
	if self.name != "" {
		if self.file == nil {
			if err := self.open(); err != nil {
				reason := ""
				if self.run.isSilent {
					// the warning that has it isn't shown
					reason = addedReason(err)
				}
				return failed(StatusWrite, "client returned ERROR on write of %d bytes%s", len(data), reason)
			}
		}
		writer = self.file
	}
	if self.isTerminal && self.name == "" && self.byteCount < terminalByteCount && bytes.IndexByte(data, 0) != -1 {
		self.run.warn("Binary output can mess up your terminal. Use \"--output -\" to tell curl to output it to your terminal anyway, or consider \"--output <FILE>\" to save to a file.")
		return &Failure{Status: StatusWrite, isSaid: true}
	}
	if waiting := self.waiting; len(waiting) != 0 {
		self.waiting = nil
		if _, err := io.WriteString(writer, strings.Join(waiting, "")); err != nil {
			return writeFailure(self.name, len(data), 0, err)
		}
	}
	count, err := writer.Write(data)
	self.byteCount += int64(count)
	if err != nil {
		return writeFailure(self.name, len(data), count, err)
	}
	return nil
}

func writeFailure(name string, passed int, written int, err error) *Failure {
	text := fmt.Sprintf("Failure writing output to destination, passed %d returned %d", passed, written)
	if name != "" {
		text += ": " + reasonText(err)
	}
	return &Failure{Status: StatusWrite, Text: text}
}

func (self *output) close() error {
	if self.file == nil {
		return nil
	}
	err := self.file.Close()
	self.file = nil
	return err
}

// Begins again, for one more try: what was written goes. With -C the file goes on where it is, since only what is new of it
// could be taken back.
func (self *output) restart() error {
	if self.file == nil || self.byteCount == 0 {
		return nil
	}
	self.run.note("Throwing away %d bytes", self.byteCount)
	if err := self.close(); err != nil {
		return err
	}
	file, err := self.run.args.Files.Open(self.ctx, self.name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	self.file, self.byteCount = file, 0
	return nil
}

// Makes the folders that a file's name goes through.
func (self *run) makeFolders(ctx context.Context, name string) error {
	// not path.Dir, which would make one slash of an address's two
	folder := strings.TrimRight(name[:strings.LastIndexByte(name, '/')+1], "/")
	if folder == "" || folder == "." {
		return nil
	}
	if _, err := self.args.Files.Stat(ctx, folder); err == nil {
		return nil
	}
	if err := self.makeFolders(ctx, folder); err != nil {
		return err
	}
	if err := self.args.Files.Mkdir(ctx, folder); err != nil && !errors.Is(err, fs.ErrExist) {
		if errors.Is(err, fs.ErrPermission) {
			self.fail("You do not have permission to create %s", folder)
		} else {
			self.fail("Error creating directory %s: %s", folder, reasonText(err))
		}
		return &Failure{Status: StatusWrite, isSaid: true}
	}
	return nil
}

// The name that a server gives a file, without folders, "" for none.
func dispositionName(value string) string {
	for rest := value; rest != ""; {
		start := strings.IndexFunc(rest, func(r rune) bool { return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' })
		if start < 0 {
			return ""
		}
		rest = rest[start:]
		name, ok := strings.CutPrefix(rest, "filename=")
		if !ok {
			_, rest, _ = strings.Cut(rest, ";")
			continue
		}
		end := ";"
		if name != "" && (name[0] == '"' || name[0] == '\'') {
			name, end = name[1:], name[:1]
		}
		name, _, _ = strings.Cut(name, end)
		name = name[strings.LastIndexAny(name, "/\\")+1:]
		if name == "." || name == ".." || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			return ""
		}
		return name
	}
	return ""
}
