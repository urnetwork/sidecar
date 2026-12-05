//go:build linux && !android && !ios_extension && !sidecar_http

// A Linux local EVS object's durable publication, before the holder's blob
// header, catalog and authorization. The parent is already provisioned and held
// by the caller. Keys here are single final components, never network paths.
package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	localEvsObjectLockName   = ".evs-object-lock"
	localEvsObjectTempPrefix = ".evs-object-stage-"
)

var (
	errLocalEvsObjectIo          = errors.New("local EVS object I/O failed")
	errLocalEvsObjectSource      = errors.New("local EVS object source failed")
	errLocalEvsObjectUnavailable = errors.New("local EVS object directory is unavailable")
	errLocalEvsObjectSettling    = errors.New("local EVS object publication needs reconciliation")
)

// A single already-open private directory. The file lease excludes another
// publisher on that inode. The local gate serializes its own calls and close.
// An uncertain mutation withholds all later use of this handle. Replacing it
// is not an authorization to serve unknown objects.
type localEvsObjectDirectory struct {
	directory *os.File
	lease     *os.File
	ownerUid  uint32
	device    uint64
	gate      chan struct{}
	settling  bool
}

// Opens its own descriptor and lease without resolving another pathname. The
// caller only holds its descriptor through this call. It must have durably
// provisioned an exclusively owned local directory, with no out-of-band
// writers. No store role, identity or format is conferred.
func openLocalEvsObjectDirectory(parent *os.File) (*localEvsObjectDirectory, error) {
	if parent == nil {
		return nil, errLocalEvsObjectUnavailable
	}
	var fd int
	if err := withLocalEvsBorrowedDescriptor(parent, func(parentFd int) error {
		var err error
		fd, err = unix.Openat(parentFd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		return err
	}); err != nil {
		return nil, localEvsObjectIo(err)
	}
	directory := os.NewFile(uintptr(fd), "evs-object-directory")
	opened := false
	defer func() {
		if !opened {
			_ = directory.Close()
		}
	}()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, localEvsObjectIo(err)
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&0o077 != 0 {
		return nil, errLocalEvsObjectUnavailable
	}
	leaseFd, err := unix.Openat(fd, localEvsObjectLockName,
		unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, localEvsObjectIo(err)
	}
	lease := os.NewFile(uintptr(leaseFd), "evs-object-lease")
	defer func() {
		if !opened {
			_ = lease.Close()
		}
	}()
	var lock unix.Stat_t
	if err := unix.Fstat(leaseFd, &lock); err != nil {
		return nil, localEvsObjectIo(err)
	}
	if lock.Mode&unix.S_IFMT != unix.S_IFREG || lock.Nlink != 1 || lock.Size != 0 ||
		lock.Uid != st.Uid || lock.Dev != st.Dev || lock.Mode&0o077 != 0 {
		return nil, errLocalEvsObjectUnavailable
	}
	if err := unix.Flock(leaseFd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrBlobHeld
		}
		return nil, localEvsObjectIo(err)
	}
	opened = true
	return &localEvsObjectDirectory{
		directory: directory, lease: lease, ownerUid: st.Uid, device: uint64(st.Dev), gate: make(chan struct{}, 1),
	}, nil
}

// Borrows a possibly caller-owned descriptor only while Go pins its lifetime.
func withLocalEvsBorrowedDescriptor(file *os.File, use func(int) error) error {
	conn, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var useErr error
	if err := conn.Control(func(fd uintptr) { useErr = use(int(fd)) }); err != nil {
		return err
	}
	return useErr
}

// Releases the owned descriptors after all mutations have stopped. A reader
// keeps its own immutable inode, not a reference to this directory handle.
func (self *localEvsObjectDirectory) close() error {
	self.gate <- struct{}{}
	defer self.release()
	if self.directory == nil {
		return nil
	}
	err := errors.Join(self.directory.Close(), self.lease.Close())
	self.directory, self.lease = nil, nil
	if err != nil {
		return localEvsObjectIo(err)
	}
	return nil
}

// One call at a time, until close or an unsettled publication.
func (self *localEvsObjectDirectory) acquire(ctx context.Context) error {
	select {
	case self.gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		self.release()
		return err
	}
	if self.directory == nil {
		self.release()
		return errLocalEvsObjectUnavailable
	}
	if self.settling {
		self.release()
		return errLocalEvsObjectSettling
	}
	return nil
}

// Releases the local serialized operation, not the OS lease.
func (self *localEvsObjectDirectory) release() { <-self.gate }

// The caller has already decoded and checked the key. Accept only a basename
// and keep it outside the private lease and staging families.
func localEvsObjectName(name string) bool {
	return name != "" && name != "." && name != ".." && name != localEvsObjectLockName &&
		!strings.ContainsAny(name, "/\x00") && !strings.HasPrefix(name, localEvsObjectTempPrefix)
}

// Opens the exact current inode without following a symlink or opening a
// blocking special file. It stays readable across replacement and reopen.
func (self *localEvsObjectDirectory) open(ctx context.Context, name string) (*os.File, error) {
	if !localEvsObjectName(name) {
		return nil, ErrBlobPutOptions
	}
	if err := self.acquire(ctx); err != nil {
		return nil, err
	}
	defer self.release()
	// The gate owns this directory until release. Close cannot race this fd.
	fd, err := unix.Openat(int(self.directory.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, ErrBlobNotFound
	}
	if err != nil {
		return nil, localEvsObjectIo(err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = unix.Close(fd)
		return nil, localEvsObjectIo(err)
	}
	if !self.acceptsObject(&stat) {
		_ = unix.Close(fd)
		return nil, errLocalEvsObjectUnavailable
	}
	return os.NewFile(uintptr(fd), "evs-object"), nil
}

// No foreign-owned or shared-writable object, hard-link alias, or object on
// another device can enter the immutable-reader or predecessor paths.
func (self *localEvsObjectDirectory) acceptsObject(stat *unix.Stat_t) bool {
	return stat.Mode&unix.S_IFMT == unix.S_IFREG && stat.Mode&0o077 == 0 && stat.Nlink == 1 &&
		stat.Uid == self.ownerUid && uint64(stat.Dev) == self.device
}

// The four effects that may fail just before or after publication. Production
// uses the actual kernel calls. The tests fault precisely one effect at a time.
type localEvsObjectSyscalls struct {
	syncFile      func(*os.File) error
	syncDirectory func(*os.File) error
	link          func(int, string, int, string, int) error
	rename        func(int, string, int, string) error
}

// The native effects without any test substitution.
func localEvsObjectNativeSyscalls() localEvsObjectSyscalls {
	return localEvsObjectSyscalls{
		syncFile: (*os.File).Sync, syncDirectory: (*os.File).Sync, link: unix.Linkat, rename: unix.Renameat,
	}
}

// Only the expected predecessor can be replaced. A nil predecessor requests
// a create. Callers keep a non-nil predecessor open for the operation. A future
// BlobCluster will verify its stored ETag on that exact opened inode.
func (self *localEvsObjectDirectory) put(ctx context.Context, name string, predecessor *os.File,
	body io.Reader, size int64, checksum []byte) error {
	return self.putWithSyscalls(ctx, name, predecessor, body, size, checksum, localEvsObjectNativeSyscalls())
}

// Syncs the staged file before publication and the containing directory
// after it. Separate calls let tests model each actual syscall's failure.
func (self *localEvsObjectDirectory) putWithSyscalls(ctx context.Context, name string, predecessor *os.File,
	body io.Reader, size int64, checksum []byte, calls localEvsObjectSyscalls) error {
	if !localEvsObjectName(name) || body == nil || size < 0 || (len(checksum) != 0 && len(checksum) != sha256.Size) {
		return ErrBlobPutOptions
	}
	if err := self.acquire(ctx); err != nil {
		return err
	}
	defer self.release()
	// All relative mutations and cleanup use the still-owned directory fd.
	fd := int(self.directory.Fd())
	if err := self.match(fd, name, predecessor); err != nil {
		return err
	}
	temp := localEvsObjectTempPrefix + rand.Text()
	stageFd, err := unix.Openat(fd, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return localEvsObjectIo(err)
	}
	defer func() { _ = unix.Unlinkat(fd, temp, 0) }()
	stage := os.NewFile(uintptr(stageFd), "evs-object-stage")
	stageErr := writeLocalEvsObject(ctx, stage, body, size, checksum)
	if stageErr == nil {
		stageErr = localEvsObjectIo(calls.syncFile(stage))
	}
	closeErr := localEvsObjectIo(stage.Close())
	if err := errors.Join(stageErr, closeErr, ctx.Err()); err != nil {
		return err
	}
	if err := self.match(fd, name, predecessor); err != nil {
		return err
	}
	// This is the last cancellation boundary. Once the namespace operation
	// starts, resolve its actual outcome and finish the sync despite cancellation.
	if err := ctx.Err(); err != nil {
		return err
	}
	if predecessor == nil {
		if err := calls.link(fd, temp, fd, name, 0); err != nil {
			if err == unix.EEXIST {
				return ErrBlobPrecondition
			}
			return self.holdPublication(err)
		}
		if err := unix.Unlinkat(fd, temp, 0); err != nil {
			return self.holdPublication(err)
		}
	} else if err := calls.rename(fd, temp, fd, name); err != nil {
		return self.holdPublication(err)
	}
	if err := calls.syncDirectory(self.directory); err != nil {
		return self.holdPublication(err)
	}
	return nil
}

// Epoch comparisons use the real inode held open by the caller. Under this
// directory's lease and gate only this writer can change the object's entry.
func (self *localEvsObjectDirectory) match(directoryFd int, name string, predecessor *os.File) error {
	var current unix.Stat_t
	err := unix.Fstatat(directoryFd, name, &current, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		if predecessor == nil {
			return nil
		}
		return ErrBlobPrecondition
	}
	if err != nil {
		return localEvsObjectIo(err)
	}
	if predecessor == nil {
		return ErrBlobPrecondition
	}
	if !self.acceptsObject(&current) {
		return errLocalEvsObjectUnavailable
	}
	var want unix.Stat_t
	if err := withLocalEvsBorrowedDescriptor(predecessor, func(fd int) error {
		return unix.Fstat(fd, &want)
	}); err != nil {
		return localEvsObjectIo(err)
	}
	if want.Dev != current.Dev || want.Ino != current.Ino {
		return ErrBlobPrecondition
	}
	if !self.acceptsObject(&want) {
		return errLocalEvsObjectUnavailable
	}
	return nil
}

// Writes exactly size bytes and rejects an overlong or short stream before
// publication. The buffer stays bounded regardless of the payload size.
func writeLocalEvsObject(ctx context.Context, stage *os.File, source io.Reader, size int64, checksum []byte) error {
	var sink io.Writer = stage
	hash := sha256.New()
	if len(checksum) != 0 {
		sink = io.MultiWriter(sink, hash)
	}
	reader := localEvsObjectReader{ctx: ctx, source: source}
	// CopyN suppresses a non-EOF error returned with the final requested
	// bytes. Do not acknowledge a source or disk fault at that boundary.
	copied, err := io.Copy(sink, &io.LimitedReader{R: reader, N: size})
	if err != nil {
		return localEvsObjectIo(err)
	}
	if copied != size {
		return ErrBlobPutOptions
	}
	var extra [1]byte
	if _, err := io.ReadFull(reader, extra[:]); err == nil {
		return ErrBlobPutOptions
	} else if !errors.Is(err, io.EOF) {
		return localEvsObjectIo(err)
	}
	if len(checksum) != 0 && !bytes.Equal(hash.Sum(nil), checksum) {
		return ErrBlobChecksum
	}
	return nil
}

// Checks context before the next read. A streaming transport must also make
// its own blocked source reads cancellable.
type localEvsObjectReader struct {
	ctx    context.Context
	source io.Reader
}

// Respect cancellation while staging. After the namespace cutoff the owner
// settles the actual disk outcome instead.
func (self localEvsObjectReader) Read(data []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := self.source.Read(data)
	switch {
	case err == nil:
		return n, nil
	case err == io.EOF:
		return n, io.EOF
	case errors.Is(err, context.Canceled):
		return n, context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return n, context.DeadlineExceeded
	default:
		// A caller's source can fail for space on another volume. Its errno
		// is not evidence about the holder's disk or whether payload fits.
		return n, errLocalEvsObjectSource
	}
}

// A namespace or post-mutation sync error is not a known refusal. Hold the
// handle, and let a future owner reconcile before any new serving lifecycle.
// The errno is diagnostic only. It cannot look like known volume exhaustion
// or cooperative cancellation to errors.Is.
func (self *localEvsObjectDirectory) holdPublication(err error) error {
	self.settling = true
	return &BlobUnknownError{Err: fmt.Errorf("%w: %v", errLocalEvsObjectSettling, localEvsObjectIo(err))}
}

// Only safe typed causes survive. Raw OS paths and source-reader details do
// not enter engine errors or logs.
func localEvsObjectIo(err error) error {
	if err == nil {
		return nil
	}
	var errno unix.Errno
	switch {
	case errors.As(err, &errno):
		return errno
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, errLocalEvsObjectSource):
		return errLocalEvsObjectSource
	default:
		return errLocalEvsObjectIo
	}
}
