// A file of EVS that is opened by its path and read and written as any other (§58.5.2, CO-277).
//
//	in, err := ur.Open("/evs/family/visits.csv")
//	if err != nil {
//		log.Fatal(err)
//	}
//	rows, err := csv.NewReader(in).ReadAll()
//	// ...
//	out, err := ur.Open("/evs/family/count.txt", "w")
//	if err != nil {
//		log.Fatal(err)
//	}
//	fmt.Fprintln(out, len(rows))
//	if err := out.Close(); err != nil {
//		log.Fatal(err)
//	}
//
// Open reads the whole file, and what is written stays in the program until Close, which makes it one signed push on the
// version that Open read. So Close is where a write fails: with ErrConflict where somebody wrote the file in the meantime.
// Open it again then, and do the change again. Nothing stays open in between, and a file that is never closed, because the
// program gave up or ended, is never written. For the same reason a deferred Close writes what there is by then, half of it
// too where the program returns early.

package ur

import (
	"cmp"
	"context"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// What a file is opened for.
type fileMode struct {
	reads  bool
	writes bool
	// a file that isn't there is made
	makes bool
	// it begins empty, whatever it held
	empties bool
	// each write goes to the end
	appends bool
	// one that is there is an error
	isNew bool
}

var fileModes = map[string]*fileMode{
	"r":  {reads: true},
	"r+": {reads: true, writes: true},
	"w":  {writes: true, makes: true, empties: true},
	"w+": {reads: true, writes: true, makes: true, empties: true},
	"a":  {writes: true, makes: true, appends: true},
	"a+": {reads: true, writes: true, makes: true, appends: true},
	"x":  {writes: true, makes: true, empties: true, isNew: true},
	"x+": {reads: true, writes: true, makes: true, empties: true, isNew: true},
}

// What a mode that isn't one is answered with, after its own text.
const fileModeWords = ` is no mode: "r" reads, "w" writes a file anew, "a" adds to its end, "x" writes one that isn't there yet, ` +
	`and "r+", "w+", "a+" and "x+" do both`

// The mode that the texts name: none or an empty one reads, and a b or a t, for bytes or text elsewhere, changes nothing.
func parseFileMode(modes []string) *fileMode {
	if 1 < len(modes) {
		return nil
	}
	text := strings.NewReplacer("b", "", "t", "").Replace(strings.Join(modes, ""))
	return fileModes[cmp.Or(text, "r")]
}

// An open file. It is an io.ReadWriteSeeker and an fs.File.
type File struct {
	folder *Folder
	// what the next call names it by
	name string
	// as every tool of ur writes it
	writtenName string
	mode        *fileMode

	stateLock sync.Mutex
	content   []byte
	offset    int64
	version   Version
	// Close has something to write
	changed bool
	closed  bool
}

// Opens a file of the Go app's own source folder, as "notes/a.txt", or of any repository of the network by an evs path, as
// "/evs/family/visits.md" or "ur://family/visits.md".
//
//	"r"    reads, and so does no mode
//	"w"    writes it anew, whether it is there or not
//	"a"    adds to its end, and makes it where it isn't there
//	"x"    writes one that isn't there yet, else fs.ErrExist
//	"r+"   reads and writes what is there. "w+", "a+" and "x+" read as well
//
// It begins at the file's start, and "a" and "a+" write at its end wherever they stand.
//
// The person is asked for its folder as by ReadFile, and for writing where the mode writes.
func Open(name string, mode ...string) (*File, error) {
	return (&Folder{}).Open(context.Background(), name, mode...)
}

// See Open. ctx ends the wait for this call alone.
func (self *Folder) Open(ctx context.Context, name string, mode ...string) (*File, error) {
	chosen := parseFileMode(mode)
	if chosen == nil {
		return nil, fileError(wire.CallRead, name, strconv.Quote(strings.Join(mode, ", "))+fileModeWords, ErrInvalid)
	}
	request := self.request(name, "")
	request.ToWrite, request.NoContent = chosen.writes, chosen.empties
	result := &wire.EvsVersionResult{}
	content, err := callHost(ctx, wire.AreaEvs, openEvs, wire.CallRead, name, request, nil, result)
	if err != nil {
		return nil, err
	}
	isThere := result.Version != ""
	switch {
	case isThere && chosen.isNew:
		return nil, fileError(wire.CallRead, name, "", fs.ErrExist)
	case !isThere && !chosen.makes:
		return nil, fileError(wire.CallRead, name, "", fs.ErrNotExist)
	}
	file := &File{folder: self, name: name, writtenName: cmp.Or(result.Path, name), mode: chosen, version: Version(result.Version)}
	file.changed = chosen.empties || !isThere
	if !chosen.empties {
		file.content = content
	}
	if self.path == "" {
		// what the first text meant, whatever it would mean by the time of Close
		file.name = file.writtenName
	}
	return file, nil
}

// An error that this package finds by itself, as the app would say it.
func fileError(call string, name string, message string, cause error) error {
	return &Error{Call: strings.TrimPrefix(wire.AreaEvs, "ur.") + "." + call, Thing: name, Message: message, cause: cause}
}

func (self *File) failed(call string, message string, cause error) error {
	return fileError(call, self.writtenName, message, cause)
}

// Reads on from where the file stands.
func (self *File) Read(into []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case self.closed:
		return 0, self.failed(wire.CallRead, "", fs.ErrClosed)
	case !self.mode.reads:
		return 0, self.failed(wire.CallRead, `it is open for writing alone: "r+", "w+" and "a+" read as well`, ErrInvalid)
	case len(into) == 0:
		return 0, nil
	case int64(len(self.content)) <= self.offset:
		return 0, io.EOF
	}
	count := copy(into, self.content[self.offset:])
	self.offset += int64(count)
	return count, nil
}

// Writes where the file stands, or at its end where it was opened to add. Nothing leaves the program before Close.
func (self *File) Write(content []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case self.closed:
		return 0, self.failed(wire.CallWrite, "", fs.ErrClosed)
	case !self.mode.writes:
		return 0, self.failed(wire.CallWrite, `it is open for reading alone: open it with "w", "a" or "r+"`, ErrInvalid)
	case len(content) == 0:
		return 0, nil
	}
	if self.mode.appends {
		self.offset = int64(len(self.content))
	}
	if gap := self.offset - int64(len(self.content)); 0 < gap {
		self.content = append(self.content, make([]byte, gap)...)
	}
	overlap := copy(self.content[self.offset:], content)
	self.content = append(self.content, content[overlap:]...)
	self.offset += int64(len(content))
	self.changed = true
	return len(content), nil
}

// Sets where the next Read or Write begins.
func (self *File) Seek(offset int64, whence int) (int64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return 0, self.failed(wire.CallRead, "", fs.ErrClosed)
	}
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += self.offset
	case io.SeekEnd:
		offset += int64(len(self.content))
	default:
		return 0, self.failed(wire.CallRead, "a seek counts from the start, the end or where the file stands", ErrInvalid)
	}
	if offset < 0 {
		return 0, self.failed(wire.CallRead, "a seek to before the file's start", ErrInvalid)
	}
	self.offset = offset
	return offset, nil
}

// Writes the file where it was opened to be written, as one signed push on the version that Open read. ErrConflict where
// somebody wrote it since; nothing of this program's is kept then. Whatever it answers, the file is closed.
func (self *File) Close() error {
	self.stateLock.Lock()
	if self.closed {
		self.stateLock.Unlock()
		return self.failed(wire.CallWrite, "", fs.ErrClosed)
	}
	content, version, changed := self.content, self.version, self.changed
	self.content, self.closed = nil, true
	self.stateLock.Unlock()
	if !changed {
		return nil
	}
	written, err := self.folder.WriteFile(context.Background(), self.name, content, version)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.version = written
	return nil
}

// The file as every tool of ur writes it, /evs/<repository>/<path>; one that was opened by its path in the Go app's own
// source folder has that.
func (self *File) Name() string {
	return self.writtenName
}

// The version that Open read, and after Close the one that it wrote. "" for a file that isn't there yet.
func (self *File) Version() Version {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.version
}

// The file's name and its size as it stands in the program. EVS isn't asked, so there is no time of change.
func (self *File) Stat() (fs.FileInfo, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return nil, self.failed(wire.CallRead, "", fs.ErrClosed)
	}
	return &fileInfo{name: path.Base(self.writtenName), byteCount: int64(len(self.content))}, nil
}

type fileInfo struct {
	name      string
	byteCount int64
}

func (self *fileInfo) Name() string       { return self.name }
func (self *fileInfo) Size() int64        { return self.byteCount }
func (self *fileInfo) Mode() fs.FileMode  { return 0o600 }
func (self *fileInfo) ModTime() time.Time { return time.Time{} }
func (self *fileInfo) IsDir() bool        { return false }
func (self *fileInfo) Sys() any           { return nil }
