//go:build !sidecar_http && !ios_extension

// File links in ur.io's page (§9.9, D-SOCK-16): its core gets a link's file, and serves its own links, as a phone does
// (socket_share_app.go), with no disk. A picked file is bytes in the page's memory, which hold it as long as the page is
// open, so its share has no record that outlives them: once the page closes, the link is one that nobody serves. A file
// that comes is bytes in memory as well, which the page saves. The same first match, uses, expiry and network rule hold,
// since the shares are the same. A link and its secret are in no error and no log. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"
)

// The file is larger than there is room for in memory.
var ErrShareTooLarge = errors.New("the file is too large to be held in memory")

// Where the shares have the files they serve.
type shareFiles interface {
	stat(path string) (os.FileInfo, error)
	open(path string) (shareFile, error)
	// takes token's file away, where it is the share's own
	drop(token string)
}

// One of them, open to be read.
type shareFile interface {
	io.ReadSeeker
	io.Closer
	Stat() (os.FileInfo, error)
}

// The host's disk.
type shareDisk struct{}

// See shareFiles.
func (self shareDisk) stat(path string) (os.FileInfo, error) { return os.Stat(path) }

// See shareFiles.
func (self shareDisk) open(path string) (shareFile, error) { return os.Open(path) }

// An app's own files are its folder's (dropOwnFile), and a daemon's are the person's.
func (self shareDisk) drop(token string) {}

// The share's records: a socketShareLedger, or none that outlive the page.
type socketShareRecords interface {
	log(token string) (SidecarStoreLog, error)
	tokens() ([]string, error)
	read(token string) (*socketShareState, error)
	remove(token string) error
}

// A page keeps no record: what a share decides by is its state in memory, which each row is applied to as well.
type sharePageRecords struct{}

// See socketShareRecords.
func (self sharePageRecords) log(token string) (SidecarStoreLog, error) { return self, nil }

// See socketShareRecords.
func (self sharePageRecords) tokens() ([]string, error) { return nil, nil }

// See socketShareRecords.
func (self sharePageRecords) read(token string) (*socketShareState, error) {
	return nil, ErrSidecarStoreAbsent
}

// See socketShareRecords.
func (self sharePageRecords) remove(token string) error { return nil }

// Keeps nothing. See SidecarStoreLog.
func (self sharePageRecords) Append(record []byte) error { return nil }

// Has nothing to read. See SidecarStoreLog.
func (self sharePageRecords) Read(visit func(index uint64, record []byte) error) error {
	return ErrSidecarStoreAbsent
}

// The picked files of a page's shares, each at /<token>/<name>.
type sharePageFiles struct {
	// of all of them together
	maxByteCount int64

	stateLock    sync.Mutex
	tokenPicked  map[string]*sharePagePicked
	heldByteSize int64
}

// One picked file, which is its own fs.FileInfo.
type sharePagePicked struct {
	name    string
	content []byte
}

// Holds content for token's share, and answers its path.
func (self *sharePageFiles) hold(token string, name string, content []byte) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.maxByteCount < self.heldByteSize+int64(len(content)) {
		return "", ErrShareTooLarge
	}
	self.heldByteSize += int64(len(content))
	self.tokenPicked[token] = &sharePagePicked{name: name, content: content}
	return "/" + token + "/" + name, nil
}

// The picked file of the share that path names, fs.ErrNotExist once it ended.
func (self *sharePageFiles) at(path string) (*sharePagePicked, error) {
	token, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if picked := self.tokenPicked[token]; picked != nil {
		return picked, nil
	}
	return nil, fs.ErrNotExist
}

// See shareFiles.
func (self *sharePageFiles) stat(path string) (os.FileInfo, error) {
	return self.at(path)
}

// See shareFiles.
func (self *sharePageFiles) open(path string) (shareFile, error) {
	picked, err := self.at(path)
	if err != nil {
		return nil, err
	}
	return &sharePageReader{Reader: bytes.NewReader(picked.content), picked: picked}, nil
}

// See shareFiles.
func (self *sharePageFiles) drop(token string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if picked := self.tokenPicked[token]; picked != nil {
		self.heldByteSize -= int64(len(picked.content))
		delete(self.tokenPicked, token)
	}
}

// Lets go of every file.
func (self *sharePageFiles) clear() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.tokenPicked)
	self.heldByteSize = 0
}

// A picked file, open to be read from its begin.
type sharePageReader struct {
	*bytes.Reader
	picked *sharePagePicked
}

// Has nothing to close. See io.Closer.
func (self *sharePageReader) Close() error { return nil }

// See shareFile.
func (self *sharePageReader) Stat() (os.FileInfo, error) { return self.picked, nil }

// A picked file's info: its bytes never change, so neither does its time.
func (self *sharePagePicked) Name() string { return self.name }

// See fs.FileInfo.
func (self *sharePagePicked) Size() int64 { return int64(len(self.content)) }

// See fs.FileInfo.
func (self *sharePagePicked) Mode() fs.FileMode { return 0o600 }

// See fs.FileInfo.
func (self *sharePagePicked) ModTime() time.Time { return time.Unix(0, sharePageFileMtimeNanos) }

// See fs.FileInfo.
func (self *sharePagePicked) IsDir() bool { return false }

// See fs.FileInfo.
func (self *sharePagePicked) Sys() any { return nil }

const sharePageFileMtimeNanos = 1

// The file links of ur.io's page, for the network its browser is in.
type SidecarPageFileShares struct {
	shares *SidecarFileShares
	files  *sharePageFiles
}

// Serves the links that are made here until ctx ends, the page's. maxByteCount is of all their files together, and of
// one that is got.
func NewSidecarPageFileShares(ctx context.Context, running *Sidecar, maxByteCount int64) (*SidecarPageFileShares, error) {
	if running == nil {
		return nil, errInvalidSettings
	}
	networkId := running.NetworkId()
	if networkId == nil {
		return nil, ErrSidecarNoIdentity
	}
	shares := newSidecarPageFileShares(ctx, *networkId, &sidecarSocketBackend{sidecar: running}, maxByteCount, running.clock, running.log)
	// a sign-out or a deleted account ends them, and the page lets go of the files
	running.onNetworkEnd(shares.Close)
	go shares.shares.shares.run()
	return shares, nil
}

// The links, not served until their run.
func newSidecarPageFileShares(ctx context.Context, networkId Id, backend socketShareBackend, maxByteCount int64, clock Clock, log Logger) *SidecarPageFileShares {
	files := &sharePageFiles{maxByteCount: maxByteCount, tokenPicked: map[string]*sharePagePicked{}}
	shares := newSidecarFileShares(ctx, networkId, backend, "", clock, log)
	shares.shares.ownFiles = files
	shares.shares.ledger = sharePageRecords{}
	return &SidecarPageFileShares{shares: shares, files: files}
}

// Shares content, a file the person picked, by a new link, on their own yes in the page (owner decision 1171). It is
// held as it is and must not change.
func (self *SidecarPageFileShares) Add(ctx context.Context, name string, content []byte, uses uint32, expires time.Duration) (*SidecarFileShare, error) {
	ctx, end, err := self.shares.beginAdd(ctx)
	if err != nil {
		return nil, err
	}
	defer end()
	token, secret := NewShareCredentials()
	defer clear(secret)
	path, err := self.files.hold(token, shareFileName(name), content)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(content)
	share, err := self.shares.addAt(ctx, &DaemonShareAddParams{
		Path: path, Size: int64(len(content)), MtimeNanos: sharePageFileMtimeNanos, Sha256: sum[:], Uses: uses,
		ExpiresMillis: expires.Milliseconds(), Token: token, Secret: secret,
	})
	if err != nil {
		self.files.drop(token)
		return nil, err
	}
	return share, nil
}

// Stops serving, for good: the files go, and no add holds another.
func (self *SidecarPageFileShares) Close() {
	self.shares.Close()
	self.files.clear()
}

// See SidecarFileShares.List. No record is unread here.
func (self *SidecarPageFileShares) List() ([]*DaemonShareStatus, error) {
	statuses, _, err := self.shares.List()
	return statuses, err
}

// Ends a share at once and lets go of its file. ErrShareNone for one that has ended.
func (self *SidecarPageFileShares) Remove(token string) error {
	return self.shares.Remove(token)
}

// What has come of a link's file: a get that ended before it was whole goes on from here, under the same use. One get
// at a time.
type SharePagePart struct {
	token   string
	getId   Id
	content []byte
}

// An empty part for a get of link.
func NewSharePagePart(link *ShareLink) *SharePagePart {
	return &SharePagePart{token: link.Token, getId: NewId()}
}

// Whether the part is of link's share.
func (self *SharePagePart) IsOf(link *ShareLink) bool {
	return self.token == link.Token
}

// The file, once Get answered nil.
func (self *SharePagePart) Content() []byte {
	return self.content
}

// Redeems link into part, as SidecarFileShares.Get does into a file. ErrShareTooLarge for one that has no room, whose
// use is spent then: a link doesn't say a size before.
func (self *SidecarPageFileShares) Get(ctx context.Context, link *ShareLink, part *SharePagePart, progress func(byteCount int64, size int64)) error {
	if link == nil || part == nil || !part.IsOf(link) {
		return ErrShareLink
	}
	hash := sha256.New()
	hash.Write(part.content)
	return self.shares.getPart(ctx, link, &SharePart{
		token: part.token, getId: part.getId, file: (*sharePagePartFile)(part), offset: int64(len(part.content)), hash: hash,
		chunkByteCount: self.shares.shares.settings.ChunkByteCount, progress: progress, maxByteCount: self.files.maxByteCount,
		place: func() error { return nil },
	})
}

// A part as SharePart writes it, always at its end.
type sharePagePartFile SharePagePart

// Adds p at the end. See io.Writer.
func (self *sharePagePartFile) Write(p []byte) (int, error) {
	self.content = append(self.content, p...)
	return len(p), nil
}

// Moves nothing: a get only ever goes on at the end. See io.Seeker.
func (self *sharePagePartFile) Seek(offset int64, whence int) (int64, error) { return offset, nil }

// See sharePartFile.
func (self *sharePagePartFile) Truncate(size int64) error {
	self.content = self.content[:size]
	return nil
}

// See sharePartFile.
func (self *sharePagePartFile) Sync() error { return nil }

// See sharePartFile.
func (self *sharePagePartFile) Close() error { return nil }
