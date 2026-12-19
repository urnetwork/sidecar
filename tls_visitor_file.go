//go:build !sidecar_http && !ios_extension && ((linux && !android) || (darwin && !ios)) && !sdk_mobile_bind

// The desktop service's private generation (QD-2170). Pin the authenticated account's directory, walk
// descriptors without following links, require a local filesystem with ownership and use nonblocking
// locks. An old or copied file has no authority. Neither names nor errors contain credential material.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// The v1 file contains the raw endpoint digest, random kid and secret, in order.
const (
	tlsVisitorDirectory  = "visitor-v1"
	tlsVisitorFile       = "current"
	tlsVisitorFileLength = sha256.Size + tlsVisitorTokenIdLength + tlsVisitorTokenKeyLength
)

// Opens each directory by descriptor. Above daemon state permit protected ancestors and sticky root temp
// directories. The daemon creates only its own private TLS subtree under the existing state directory.
func (self *TlsVisitorService) directory(digest [sha256.Size]byte, create bool) (int, error) {
	parts := strings.Split(strings.TrimPrefix(self.Directory, "/"), "/")
	if len(parts) < 3 || parts[len(parts)-2] != "tls" {
		return -1, ErrTlsVisitorToken
	}
	network := parts[len(parts)-1]
	if !tlsVisitorTokenId(network) {
		return -1, ErrTlsVisitorToken
	}
	state := len(parts) - 3
	parts = append(parts, tlsVisitorDirectory, hex.EncodeToString(digest[:]))
	flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_DIRECTORY | unix.O_NOFOLLOW
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return -1, ErrTlsVisitorToken
	}
	uid := uint32(os.Geteuid())
	for index, part := range parts {
		if create && state < index {
			if err := unix.Mkdirat(fd, part, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
				unix.Close(fd)
				return -1, ErrTlsVisitorToken
			}
		}
		child, err := unix.Openat(fd, part, flags, 0)
		unix.Close(fd)
		if err != nil {
			return -1, ErrTlsVisitorToken
		}
		fd = child
		var info unix.Stat_t
		if unix.Fstat(fd, &info) != nil ||
			(index < state && ((info.Uid != uid && info.Uid != 0) ||
				(info.Mode&0022 != 0 && !(info.Uid == 0 && info.Mode&unix.S_ISVTX != 0)))) ||
			(state <= index && (info.Uid != uid || info.Mode&07777 != 0700 || !tlsVisitorPrivateVolume(fd))) {
			unix.Close(fd)
			return -1, ErrTlsVisitorToken
		}
	}
	return fd, nil
}

// The directory still names this exact descriptor, a single-link private regular file.
func tlsVisitorCurrent(directory int, file int, length int64) bool {
	var opened, named unix.Stat_t
	return unix.Fstat(file, &opened) == nil && unix.Fstatat(directory, tlsVisitorFile, &named, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		opened.Dev == named.Dev && opened.Ino == named.Ino && opened.Mode&unix.S_IFMT == unix.S_IFREG &&
		opened.Uid == uint32(os.Geteuid()) && opened.Mode&07777 == 0600 && opened.Nlink == 1 && opened.Size == length
}

// On a fresh descriptor only an exclusive lock can exclude this shared lock. A successful lock proves the
// generation has ended. Release it immediately and refuse ambiguous failures too.
func tlsVisitorLive(fd int) bool {
	err := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB)
	if err == nil {
		unix.Flock(fd, unix.LOCK_UN)
	}
	return errors.Is(err, unix.EWOULDBLOCK)
}

// The primary writer owns the directory exclusively. A dead writer may have left an unlocked file.
// Never give such a file a fresh exclusive lock, even temporarily.
func tlsVisitorRemoveStale(directory int) error {
	file, err := unix.Openat(directory, tlsVisitorFile, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return ErrTlsVisitorToken
	}
	defer unix.Close(file)
	if !tlsVisitorCurrent(directory, file, tlsVisitorFileLength) ||
		unix.Flock(file, unix.LOCK_SH|unix.LOCK_NB) != nil || unix.Unlinkat(directory, tlsVisitorFile, 0) != nil {
		return ErrTlsVisitorToken
	}
	return nil
}

// The file is created before the signed request reaches the target. A partial file never verifies.
// Retirement unlinks this writer's own inode only and releases both locks even if removal fails.
func (self *TlsVisitorService) publish(key *tlsVisitorTokenKey) (func(), error) {
	digest, ok := self.identity()
	if !ok {
		return nil, ErrTlsVisitorToken
	}
	directory, err := self.directory(digest, true)
	if err != nil {
		return nil, ErrTlsVisitorToken
	}
	if unix.Flock(directory, unix.LOCK_EX|unix.LOCK_NB) != nil || tlsVisitorRemoveStale(directory) != nil {
		unix.Close(directory)
		return nil, ErrTlsVisitorToken
	}
	file, err := unix.Openat(directory, tlsVisitorFile, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		unix.Close(directory)
		return nil, ErrTlsVisitorToken
	}
	release := func() {
		if tlsVisitorCurrent(directory, file, tlsVisitorFileLength) || tlsVisitorCurrent(directory, file, 0) {
			unix.Unlinkat(directory, tlsVisitorFile, 0)
		}
		unix.Close(file)
		unix.Close(directory)
	}
	if !tlsVisitorCurrent(directory, file, 0) || unix.Flock(file, unix.LOCK_EX|unix.LOCK_NB) != nil {
		release()
		return nil, ErrTlsVisitorToken
	}
	var data [tlsVisitorFileLength]byte
	defer clear(data[:])
	copy(data[:], digest[:])
	copy(data[sha256.Size:], key.id[:])
	copy(data[sha256.Size+tlsVisitorTokenIdLength:], key.secret[:])
	if n, err := unix.Write(file, data[:]); err != nil || n != len(data) || !tlsVisitorCurrent(directory, file, tlsVisitorFileLength) {
		release()
		return nil, ErrTlsVisitorToken
	}
	return release, nil
}

// A new read for every verification, bounded to the v1 size. Check identity and both live locks again after
// the read. Nothing authorizes a stale generation once a front closes or dies.
func (self *TlsVisitorService) read() (*tlsVisitorTokenKey, error) {
	digest, ok := self.identity()
	if !ok {
		return nil, ErrTlsVisitorToken
	}
	directory, err := self.directory(digest, false)
	if err != nil {
		return nil, ErrTlsVisitorToken
	}
	defer unix.Close(directory)
	if !tlsVisitorLive(directory) {
		return nil, ErrTlsVisitorToken
	}
	file, err := unix.Openat(directory, tlsVisitorFile, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrTlsVisitorToken
	}
	defer unix.Close(file)
	if !tlsVisitorCurrent(directory, file, tlsVisitorFileLength) || !tlsVisitorLive(file) {
		return nil, ErrTlsVisitorToken
	}
	var data [tlsVisitorFileLength]byte
	defer clear(data[:])
	if n, err := unix.Read(file, data[:]); err != nil || n != len(data) || !bytes.Equal(data[:sha256.Size], digest[:]) ||
		!tlsVisitorCurrent(directory, file, tlsVisitorFileLength) || !tlsVisitorLive(file) || !tlsVisitorLive(directory) {
		return nil, ErrTlsVisitorToken
	}
	key := &tlsVisitorTokenKey{}
	copy(key.id[:], data[sha256.Size:])
	copy(key.secret[:], data[sha256.Size+tlsVisitorTokenIdLength:])
	return key, nil
}
