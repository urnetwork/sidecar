//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The local tier's object reader (DESIGN-DETAILS 8.2.5): the one place it reads an object, through one long-lived
// `git cat-file --batch` over a mount's bare repository. Each answer's kind and size are read and its bytes hashed
// against the oid asked, so a corrupt or substituted object is refused. It is the local tier's gitPublishSource's
// object half (evs_local_publish.go); the tree reader over it, a tree read as git reads it and the diff of two trees,
// is every publisher's (evs_git_publish_tree.go).
//
// Desktop legs only. Safe for concurrent use: one request at a time reaches the process.

package sidecar

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
)

// A mount's objects, read through one git cat-file --batch (EvsGitObjectSource).
type EvsLocalObjects struct {
	// the most of one object ReadGitObject holds in memory (EvsSettings.LocalObjectByteCount)
	maxByteCount int64

	stateLock sync.Mutex
	process   *EvsGitProcess
	reader    *bufio.Reader
	// a request whose answer was not read whole leaves the stream unusable
	broken error
}

// Starts the mount's object reader; the caller closes it.
func (self *EvsLocalRepo) Objects(ctx context.Context) (*EvsLocalObjects, error) {
	process, err := self.git.Start(ctx, self.BareDir, "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	return newEvsLocalObjects(process, self.git.settings), nil
}

// A reader over a started cat-file --batch, bounded by settings.
func newEvsLocalObjects(process *EvsGitProcess, settings *EvsSettings) *EvsLocalObjects {
	return &EvsLocalObjects{
		maxByteCount: settings.LocalObjectByteCount, process: process,
		reader: bufio.NewReaderSize(process.Stdout, settings.LocalObjectReadBufferByteCount),
	}
}

// Ends the reader's process.
func (self *EvsLocalObjects) Close() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.broken == nil {
		self.broken = fmt.Errorf("%w: the object reader is closed", ErrEvsGitFailed)
	}
	self.process.Close()
	return nil
}

// Asks for oid and reads the answer's header: its kind and size, or ErrEvsGitObjectMissing.
func (self *EvsLocalObjects) ask(oid EvsGitOid) (string, int64, error) {
	if self.broken != nil {
		return "", 0, self.broken
	}
	hexOid := hex.EncodeToString(oid[:])
	if _, err := io.WriteString(self.process.Stdin, hexOid+"\n"); err != nil {
		self.broken = fmt.Errorf("%w: cat-file took no request", ErrEvsGitFailed)
		return "", 0, self.broken
	}
	line, err := self.reader.ReadString('\n')
	if err != nil {
		self.broken = fmt.Errorf("%w: cat-file ended", ErrEvsGitFailed)
		return "", 0, self.broken
	}
	fields := strings.Fields(line)
	switch {
	case len(fields) == 2 && fields[0] == hexOid && fields[1] == "missing":
		return "", 0, ErrEvsGitObjectMissing
	case len(fields) != 3 || fields[0] != hexOid:
		self.broken = fmt.Errorf("%w: cat-file answered another object", ErrEvsGitFailed)
		return "", 0, self.broken
	}
	size, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || size < 0 {
		self.broken = fmt.Errorf("%w: cat-file answered no size", ErrEvsGitFailed)
		return "", 0, self.broken
	}
	return fields[1], size, nil
}

// Reads an answer's size bytes into out and its closing newline, its hash held to oid. A copy cut short leaves the
// stream mid-answer, broken; out's own error, a Blob's store failing, comes back joined to that (owner decision 815).
func (self *EvsLocalObjects) body(oid EvsGitOid, kind string, size int64, out io.Writer) error {
	digest := sha1.New()
	fmt.Fprintf(digest, "%s %d\x00", kind, size)
	written := &evsWriteErrorKeeper{writer: out}
	if _, err := io.CopyN(io.MultiWriter(written, digest), self.reader, size); err != nil {
		self.broken = fmt.Errorf("%w: cat-file's answer cut short", ErrEvsGitFailed)
		if written.err != nil {
			return errors.Join(written.err, self.broken)
		}
		return self.broken
	}
	if end, err := self.reader.ReadByte(); err != nil || end != '\n' {
		self.broken = fmt.Errorf("%w: cat-file's answer not ended", ErrEvsGitFailed)
		return self.broken
	}
	if EvsGitOid(digest.Sum(nil)) != oid {
		return fmt.Errorf("%w: object %x is not its oid", ErrEvsGitObjectInvalid, oid[:])
	}
	return nil
}

// The object's kind and bytes: ErrEvsGitObjectMissing for one the repository does not hold. A blob is read whole,
// so a caller reading content uses CopyBlob.
func (self *EvsLocalObjects) ReadGitObject(ctx context.Context, oid EvsGitOid) (string, []byte, error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kind, size, err := self.ask(oid)
	if err != nil {
		return "", nil, err
	}
	// a size past what memory takes for one object is refused rather than grown to
	if self.maxByteCount < size {
		if err := self.body(oid, kind, size, io.Discard); err != nil {
			return "", nil, err
		}
		return "", nil, fmt.Errorf("%w: object %x of %d bytes, read whole", ErrEvsGitObjectInvalid, oid[:], size)
	}
	writer := &evsByteAppender{bytes: make([]byte, 0, size)}
	if err := self.body(oid, kind, size, writer); err != nil {
		return "", nil, err
	}
	return kind, writer.bytes, nil
}

// Streams a blob to out, its oid checked once it is read, answering its size; out may hold the bytes of an object
// that then fails its check, which the caller drops.
func (self *EvsLocalObjects) CopyBlob(ctx context.Context, oid EvsGitOid, out io.Writer) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kind, size, err := self.ask(oid)
	if err != nil {
		return 0, err
	}
	if kind != evsGitBlobKind {
		if bodyErr := self.body(oid, kind, size, io.Discard); bodyErr != nil {
			return 0, bodyErr
		}
		return 0, fmt.Errorf("%w: object %x is a %s, not a blob", ErrEvsGitObjectInvalid, oid[:], kind)
	}
	return size, self.body(oid, kind, size, out)
}

// A writer appending to a slice.
type evsByteAppender struct {
	bytes []byte
}

// Appends p.
func (self *evsByteAppender) Write(p []byte) (int, error) {
	self.bytes = append(self.bytes, p...)
	return len(p), nil
}

// A writer passing on to writer that keeps the first error writer answered, so a copy's caller tells its writer's
// failure from its reader's.
type evsWriteErrorKeeper struct {
	writer io.Writer
	err    error
}

// Writes p on, keeping a first failure.
func (self *evsWriteErrorKeeper) Write(p []byte) (int, error) {
	n, err := self.writer.Write(p)
	if err != nil && self.err == nil {
		self.err = err
	}
	return n, err
}
