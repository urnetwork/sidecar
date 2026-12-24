//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// QD-2070. The only operations the local Git porcelain can send to
// an agents' container are worktree operations. No object service,
// caller-selected host paths or credentials travel over this pipe.
package sidecar

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Wire bounds. A file can span frames. Directory entries are streamed
// one at a time and counted against the existing Git file count.
const (
	gitPipeFrameSize = 128 * 1024
	gitPipeChunk     = 64 * 1024
	gitPipeNameSize  = 4096
)

// No message or errno from the guest becomes a daemon error string.
var errGitPipe = errors.New("git: the container worktree is unavailable")

// A lock another call holds.
var errGitPipeHeld = errors.New("git: a lock another command holds")

// One bounded operation or reply. Handles have meaning only for this
// call and are allocated by the worker, never used as descriptors.
type gitPipeFrame struct {
	Op        string      `json:"op,omitempty"`
	Code      string      `json:"code,omitempty"`
	Name      string      `json:"name,omitempty"`
	Other     string      `json:"other,omitempty"`
	Handle    uint64      `json:"handle,omitempty"`
	Data      []byte      `json:"data,omitempty"`
	Count     int         `json:"count,omitempty"`
	Perm      fs.FileMode `json:"perm,omitempty"`
	Exclusive bool        `json:"exclusive,omitempty"`
	// A place in a file, or a time in ns.
	Offset int64 `json:"offset,omitempty"`
	// Whether Name is in the store the call opened, not the worktree (git_container_store.go).
	Store bool         `json:"store,omitempty"`
	Info  *gitPipeInfo `json:"info,omitempty"`
}

// The directory entry and file info have no host-specific identity.
type gitPipeInfo struct {
	Base   string      `json:"name"`
	Bits   fs.FileMode `json:"mode"`
	Bytes  int64       `json:"size"`
	TimeNs int64       `json:"time"`
}

// A directory listing may supply only one child component at a time.
func (self *gitPipeInfo) valid() bool {
	return self != nil && self.Bytes >= 0 && self.Bytes <= math.MaxInt64-gitPipeChunk && gitPipePath(self.Base) && self.Base != "." && !strings.Contains(self.Base, "/")
}

// See fs.FileInfo.
func (self *gitPipeInfo) Name() string { return self.Base }

// See fs.FileInfo.
func (self *gitPipeInfo) Size() int64 { return self.Bytes }

// See fs.FileInfo.
func (self *gitPipeInfo) Mode() fs.FileMode { return self.Bits }

// See fs.FileInfo.
func (self *gitPipeInfo) ModTime() time.Time { return time.Unix(0, self.TimeNs) }

// See fs.FileInfo and fs.DirEntry.
func (self *gitPipeInfo) IsDir() bool { return self.Bits.IsDir() }

// No device or inode authority is carried.
func (self *gitPipeInfo) Sys() any { return nil }

// See fs.DirEntry.
func (self *gitPipeInfo) Type() fs.FileMode { return self.Bits.Type() }

// See fs.DirEntry.
func (self *gitPipeInfo) Info() (fs.FileInfo, error) { return self, nil }

// Reject ambiguous names before encoding, including byte sequences
// JSON would silently replace and separators another OS could read.
func gitPipePath(name string) bool {
	return len(name) <= gitPipeNameSize && fs.ValidPath(name) && !strings.ContainsAny(name, "\\\x00")
}

// Frame before decoding, never allocate from an unchecked length.
func readGitPipe(in io.Reader) (*gitPipeFrame, error) {
	var header [4]byte
	if _, err := io.ReadFull(in, header[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > gitPipeFrameSize {
		return nil, errGitPipe
	}
	data := make([]byte, size)
	frame := &gitPipeFrame{}
	if _, err := io.ReadFull(in, data); err != nil || !utf8.Valid(data) || json.Unmarshal(data, frame) != nil {
		return nil, errGitPipe
	}
	return frame, nil
}

// A partial frame ends the exchange.
func writeGitPipe(out io.Writer, frame *gitPipeFrame) error {
	data, err := json.Marshal(frame)
	if err != nil || len(data) > gitPipeFrameSize {
		return errGitPipe
	}
	wire := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	wire = append(wire, data...)
	if n, err := out.Write(wire); err != nil || n != len(wire) {
		return errGitPipe
	}
	return nil
}

// One request in flight. A malformed or interrupted exchange poisons
// the call. No later operation can reuse a reply out of order.
type gitPipeFS struct {
	lock      sync.Mutex
	ctx       context.Context
	in        io.Reader
	out       io.Writer
	fileCount int
	// The container's directory of its stores, as its worktrees' alternates name them.
	storeRoot string
	failed    bool
}

// Read an answer for this particular operation.
func (self *gitPipeFS) reply(op string) (*gitPipeFrame, error) {
	answer, err := readGitPipe(self.in)
	if err != nil || answer.Op != op || self.ctx.Err() != nil {
		self.failed = true
		return nil, errGitPipe
	}
	switch answer.Code {
	case "ok":
		return answer, nil
	case "absent":
		return nil, fs.ErrNotExist
	case "exists":
		return nil, fs.ErrExist
	case "full":
		return nil, ErrGitDiskFull
	case "failure":
		return nil, errGitPipe
	case "eof":
		if op == "read" || op == "readat" {
			return nil, io.EOF
		}
	case "held":
		if op == "lock" {
			return nil, errGitPipeHeld
		}
	}
	self.failed = true
	return nil, errGitPipe
}

// A listing ends only with an explicit end-of-list reply.
func (self *gitPipeFS) exchange(request *gitPipeFrame, entries *[]fs.DirEntry) (*gitPipeFrame, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.failed || self.ctx.Err() != nil || !request.valid() || writeGitPipe(self.out, request) != nil {
		self.failed = true
		return nil, errGitPipe
	}
	for {
		reply, err := self.reply(request.Op)
		if err != nil {
			return nil, err
		}
		valid := true
		switch request.Op {
		case "list":
			if reply.Info == nil {
				return reply, nil
			}
			valid = entries != nil && len(*entries) < self.fileCount && reply.Info.valid() && (len(*entries) == 0 || (*entries)[len(*entries)-1].Name() < reply.Info.Base)
			if valid {
				*entries = append(*entries, reply.Info)
				continue
			}
		case "stat", "statfile":
			valid = reply.Info != nil && reply.Info.Base == path.Base(request.Name) && (reply.Info.valid() || request.Name == "." && reply.Info.IsDir())
		case "open", "create":
			valid = reply.Handle != 0
		case "read", "readat":
			valid = len(reply.Data) > 0 && len(reply.Data) <= request.Count
		case "readlink":
			valid = gitPipeLink(reply.Other)
		}
		if !valid {
			self.failed = true
			return nil, errGitPipe
		}
		return reply, nil
	}
}

// A link value is data, never a path the daemon opens.
func gitPipeLink(name string) bool {
	return name != "" && len(name) <= gitPipeNameSize && utf8.ValidString(name) && !strings.ContainsRune(name, 0)
}

// Validate in both directions before selecting an operation.
func (self *gitPipeFrame) valid() bool {
	switch self.Op {
	case "open", "stat", "remove", "readlink", "list", "syncdir", "settime":
		return gitPipePath(self.Name)
	case "store":
		return gitPipePath(self.Name) && !strings.Contains(self.Name, "/")
	case "lock":
		return self.Handle != 0
	case "statfile":
		return self.Handle != 0 && gitPipePath(self.Name)
	case "truncate":
		return self.Handle != 0 && 0 <= self.Offset && self.Offset <= gitPipeOffsetLimit
	case "readat":
		return self.Handle != 0 && self.Count > 0 && self.Count <= gitPipeChunk && 0 <= self.Offset && self.Offset <= gitPipeOffsetLimit
	case "writeat":
		return self.Handle != 0 && len(self.Data) > 0 && len(self.Data) <= gitPipeChunk && 0 <= self.Offset && self.Offset <= gitPipeOffsetLimit
	case "create", "chmod", "mkdir":
		return gitPipePath(self.Name) && self.Perm == self.Perm.Perm()
	case "rename":
		return gitPipePath(self.Name) && gitPipePath(self.Other)
	case "symlink":
		return gitPipePath(self.Name) && gitPipeLink(self.Other)
	case "close", "sync":
		return self.Handle != 0
	case "read":
		return self.Handle != 0 && self.Count > 0 && self.Count <= gitPipeChunk
	case "write":
		return self.Handle != 0 && len(self.Data) > 0 && len(self.Data) <= gitPipeChunk
	case "finish":
		return true
	}
	return false
}

// Commands with no payload in the reply.
func (self *gitPipeFS) send(request *gitPipeFrame) error {
	_, err := self.exchange(request, nil)
	return err
}

// See GitFileSystem.
func (self *gitPipeFS) Lstat(name string) (fs.FileInfo, error) {
	return self.lstat(name, false)
}

// A name's information in the worktree or the store.
func (self *gitPipeFS) lstat(name string, store bool) (fs.FileInfo, error) {
	reply, err := self.exchange(&gitPipeFrame{Op: "stat", Name: name, Store: store}, nil)
	if err != nil {
		return nil, err
	}
	return reply.Info, nil
}

// See GitFileSystem.
func (self *gitPipeFS) Open(name string) (io.ReadCloser, error) {
	return self.open(&gitPipeFrame{Op: "open", Name: name})
}

// See GitFileSystem.
func (self *gitPipeFS) Create(name string, perm fs.FileMode, exclusive bool) (GitFile, error) {
	return self.open(&gitPipeFrame{Op: "create", Name: name, Perm: perm, Exclusive: exclusive})
}

// The file an open or a create answers.
func (self *gitPipeFS) open(request *gitPipeFrame) (*gitPipeFile, error) {
	reply, err := self.exchange(request, nil)
	if err != nil {
		return nil, err
	}
	return &gitPipeFile{fs: self, id: reply.Handle}, nil
}

// See GitFileSystem.
func (self *gitPipeFS) Rename(oldName, newName string) error {
	return self.send(&gitPipeFrame{Op: "rename", Name: oldName, Other: newName})
}

// See GitFileSystem.
func (self *gitPipeFS) Remove(name string) error {
	return self.send(&gitPipeFrame{Op: "remove", Name: name})
}

// See GitFileSystem.
func (self *gitPipeFS) MkdirAll(name string, perm fs.FileMode) error {
	return self.send(&gitPipeFrame{Op: "mkdir", Name: name, Perm: perm})
}

// See GitFileSystem.
func (self *gitPipeFS) ReadDir(name string) ([]fs.DirEntry, error) {
	return self.readDir(name, false)
}

// A directory's entries in the worktree or the store.
func (self *gitPipeFS) readDir(name string, store bool) ([]fs.DirEntry, error) {
	var entries []fs.DirEntry
	if _, err := self.exchange(&gitPipeFrame{Op: "list", Name: name, Store: store}, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// See GitFileSystem.
func (self *gitPipeFS) Symlink(target, name string) error {
	return self.send(&gitPipeFrame{Op: "symlink", Name: name, Other: target})
}

// See GitFileSystem.
func (self *gitPipeFS) Readlink(name string) (string, error) {
	reply, err := self.exchange(&gitPipeFrame{Op: "readlink", Name: name}, nil)
	if err != nil {
		return "", err
	}
	return reply.Other, nil
}

// See GitFileSystem.
func (self *gitPipeFS) Chmod(name string, mode fs.FileMode) error {
	return self.send(&gitPipeFrame{Op: "chmod", Name: name, Perm: mode.Perm()})
}

// A per-call handle, released even if the exchange is interrupted.
type gitPipeFile struct {
	fs *gitPipeFS
	id uint64
}

// See io.Reader.
func (self *gitPipeFile) Read(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	reply, err := self.fs.exchange(&gitPipeFrame{Op: "read", Handle: self.id, Count: min(len(buffer), gitPipeChunk)}, nil)
	if err != nil {
		return 0, err
	}
	return copy(buffer, reply.Data), nil
}

// See GitFile.
func (self *gitPipeFile) Write(data []byte) (int, error) {
	written := 0
	for written < len(data) {
		end := min(len(data), written+gitPipeChunk)
		if err := self.fs.send(&gitPipeFrame{Op: "write", Handle: self.id, Data: data[written:end]}); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

// See GitFile.
func (self *gitPipeFile) Sync() error {
	return self.fs.send(&gitPipeFrame{Op: "sync", Handle: self.id})
}

// See io.Closer.
func (self *gitPipeFile) Close() error {
	return self.fs.send(&gitPipeFrame{Op: "close", Handle: self.id})
}
