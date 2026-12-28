//go:build !sidecar_http && !ios_extension

// File links in an app that is its own core (§9.9, D-SOCK-16; lead decision 1433): a phone has no daemon, so it hosts
// socket_share.go's shares itself, by the same record, the same first match and the same ends. What differs:
//
//	served       while the app is open, since a phone's sidecar runs only then (§18.4). The records stand, so the links
//	             serve again when it opens, until they end
//	the file     is a copy, the share's own: a file picked on a phone, or saved out of a repository, has no lasting
//	             place. Add copies it into the shares' folder, <state>/shared/<network_id>, at <token>/<name>, and the
//	             copy is deleted as its share ends, and with the network's state (state_backend_os_erase.go). The file
//	             that Add is given is only read: nothing here moves it, changes it or deletes it. The copy lies there as
//	             it is, in the app's private storage, not sealed. One that no record names, left by a kill, goes at the
//	             next look. The record's path is read against the folder as it is now, which moves when an iPhone
//	             updates the app
//	waiting      with no share there is nothing to look after, so nothing wakes the phone
//
// As from `ur share`, a link reaches the devices and people of the sharer's own network, and nobody else (§6.4): Get
// refuses another network's before it dials. A link and its secret are in no error and no log. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// The longest name a copy keeps, in bytes: under every file system's 255, with room for ".part.id".
const shareFileNameMaxByteCount = 200

var (
	// The link is of another network than this device's, which no application name reaches (§6.4).
	ErrShareOtherNetwork = errors.New("the link is of another network")
	// What is shared is no regular file.
	ErrShareNotFile = errors.New("a regular file is what can be shared")
)

// Opens the regular file at path to read it, and answers what it is. It is looked at first, since the open of a named pipe
// waits for the pipe's other end: ErrShareNotFile for a pipe, a folder or a device, and ErrShareFileChanged where the
// file that opened is no longer the one that was looked at.
func openShareFile(path string) (*os.File, os.FileInfo, error) {
	looked, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if !looked.Mode().IsRegular() {
		return nil, nil, ErrShareNotFile
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	opened, err := file.Stat()
	if err == nil && !os.SameFile(looked, opened) {
		err = ErrShareFileChanged
	}
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	return file, opened, nil
}

// A file's size, modification time in nanoseconds and SHA-256, refused with ErrShareFileChanged when it changed while
// it was read.
func HashShareFile(ctx context.Context, path string, chunkByteCount int) (int64, int64, []byte, error) {
	file, before, err := openShareFile(path)
	if err != nil {
		return 0, 0, nil, err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.CopyBuffer(hash, &shareCtxReader{ctx: ctx, reader: file}, make([]byte, chunkByteCount)); err != nil {
		return 0, 0, nil, err
	}
	after, err := os.Stat(path)
	if err != nil {
		return 0, 0, nil, err
	}
	if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return 0, 0, nil, ErrShareFileChanged
	}
	return before.Size(), before.ModTime().UnixNano(), hash.Sum(nil), nil
}

// A read that ends with ctx.
type shareCtxReader struct {
	ctx    context.Context
	reader io.Reader
}

// Reads on until ctx ends. See io.Reader.
func (self *shareCtxReader) Read(p []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	return self.reader.Read(p)
}

// Redeems link into outPath over the stream dial opens, whose abort ends it: `ur share get`'s work for an app, which
// can show how far it is and give it up. progress hears the bytes held and the file's size; nil for nobody. What came
// stays beside outPath, and a get again goes on from there under the same use, until DropSharePart.
func GetShare(ctx context.Context, link *ShareLink, outPath string, chunkByteCount int, progress func(byteCount int64, size int64),
	dial func(ctx context.Context) (stream io.ReadWriter, abort func(), err error)) error {
	if link == nil {
		return ErrShareLink
	}
	part, err := OpenSharePart(outPath, link.Token, chunkByteCount)
	if err != nil {
		return err
	}
	part.progress = progress
	return getSharePart(ctx, link, part, dial)
}

// Redeems link into part over what dial answers, and closes the part. See GetShare.
func getSharePart(ctx context.Context, link *ShareLink, part *SharePart, dial func(ctx context.Context) (stream io.ReadWriter, abort func(), err error)) error {
	stream, abort, err := dial(ctx)
	if err != nil {
		part.Close()
		return err
	}
	defer abort()
	stop := context.AfterFunc(ctx, abort)
	defer stop()
	if err := part.Get(stream, link); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return nil
}

// Takes away what a get that was given up left beside outPath. A use it reserved stays spent.
func DropSharePart(outPath string) {
	os.Remove(outPath + ".part")
	os.Remove(outPath + sharePartIdSuffix)
}

// The file links of an app that is its own core, for the network it is in.
type SidecarFileShares struct {
	backend socketShareBackend
	shares  *socketShares

	// held by each Add, and by Close, which waits for them so that none writes after it
	addLock sync.RWMutex
}

// Serves running's file links until ctx ends, those of an earlier run among them. stateDirectory is the instance's
// (<state>), absolute.
func NewSidecarFileShares(ctx context.Context, running *Sidecar, stateDirectory string) (*SidecarFileShares, error) {
	if running == nil || !filepath.IsAbs(stateDirectory) {
		return nil, fmt.Errorf("%w: file links need a sidecar and an absolute folder", errInvalidSettings)
	}
	networkId := running.NetworkId()
	if networkId == nil {
		return nil, ErrSidecarNoIdentity
	}
	directory := filepath.Join(stateDirectory, sharedFilesTreeName, networkId.String())
	shares := newSidecarFileShares(ctx, *networkId, &sidecarSocketBackend{sidecar: running}, directory, running.clock, running.log)
	// a sign-out or a deleted account erases the folder, after the last copy that is being made has gone
	running.onNetworkEnd(shares.Close)
	go shares.shares.run()
	return shares, nil
}

// The links, not served until their run.
func newSidecarFileShares(ctx context.Context, networkId Id, backend socketShareBackend, directory string, clock Clock, log Logger) *SidecarFileShares {
	if clock == nil {
		clock = RealClock{}
	}
	if directory != "" {
		directory = filepath.Clean(directory)
	}
	ctx, cancel := context.WithCancel(ctx)
	shares := &socketShares{
		networkId:       networkId,
		backend:         backend,
		settings:        backend.settings().Share,
		clock:           clock,
		log:             loggerOrDefault(log),
		ctx:             ctx,
		cancel:          cancel,
		dialerSidecarId: socketConnDialerSidecarId,
		tokenShares:     map[string]*socketShare{},
		failedTokens:    map[string]bool{},
		pendingTokens:   map[string]bool{},
		ownDirectory:    directory,
		takingTokens:    map[string]bool{},
		added:           make(chan struct{}, 1),
	}
	return &SidecarFileShares{backend: backend, shares: shares}
}

// A file to share.
type SidecarFileShareArgs struct {
	// The file to copy, which may be the person's own: it is read, and never moved, changed or deleted.
	Path string
	// The name the person knows it by; "" for the path's.
	Name string
	// 0 is any number until it ends.
	Uses uint32
	// 0 is SidecarShareSettings.ExpiresDefault, 24 h.
	Expires time.Duration
}

// A share as it is made. Link is for the person alone, once: nothing keeps it.
type SidecarFileShare struct {
	Token        string
	Link         string
	Uses         uint32
	ExpireMillis int64
}

// The secret never prints with a share (I-7).
func (self SidecarFileShare) String() string {
	return "SidecarFileShare(" + self.Token + ")"
}

// As String, so %#v prints no link either.
func (self SidecarFileShare) GoString() string {
	return self.String()
}

// Begins an add, whose ctx ends with the shares, and which Close waits for until end. Refused once they closed.
func (self *SidecarFileShares) beginAdd(ctx context.Context) (context.Context, func(), error) {
	self.addLock.RLock()
	if self.shares.ctx.Err() != nil {
		self.addLock.RUnlock()
		return nil, nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(self.shares.ctx, cancel)
	return ctx, func() {
		stop()
		cancel()
		self.addLock.RUnlock()
	}, nil
}

// Shares a file by a new link, on the person's own yes in the app (owner decision 1171).
func (self *SidecarFileShares) Add(ctx context.Context, args *SidecarFileShareArgs) (*SidecarFileShare, error) {
	if args == nil || !filepath.IsAbs(args.Path) {
		return nil, ErrShareInvalid
	}
	ctx, end, err := self.beginAdd(ctx)
	if err != nil {
		return nil, err
	}
	defer end()
	token, secret := NewShareCredentials()
	defer clear(secret)
	path, sum, done, err := self.shares.copyOwnFile(ctx, token, args.Path, args.Name)
	if err != nil {
		return nil, err
	}
	share, err := func() (*SidecarFileShare, error) {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		return self.addAt(ctx, &DaemonShareAddParams{
			Path: path, Size: info.Size(), MtimeNanos: info.ModTime().UnixNano(), Sha256: sum, Uses: args.Uses, ExpiresMillis: args.Expires.Milliseconds(),
			Token: token, Secret: secret,
		})
	}()
	done(err != nil)
	return share, err
}

// Shares the file at params' path, and has the run look after it.
func (self *SidecarFileShares) addAt(ctx context.Context, params *DaemonShareAddParams) (*SidecarFileShare, error) {
	reply, err := self.shares.add(ctx, params)
	if err != nil {
		return nil, err
	}
	select {
	case self.shares.added <- struct{}{}:
	default:
	}
	return &SidecarFileShare{
		Token: reply.Token, Link: FormatShareLink(reply.NetworkLabel, reply.Token, reply.SidecarId, params.Secret), Uses: reply.Uses, ExpireMillis: reply.ExpireMillis,
	}, nil
}

// The live shares, and the tokens of records that don't read. Never a link. The records are read now, so an error is
// a store that is locked.
func (self *SidecarFileShares) List() ([]*DaemonShareStatus, []string, error) {
	if err := self.shares.read(); err != nil {
		return nil, nil, err
	}
	statuses, failedTokens := self.shares.list()
	return statuses, failedTokens, nil
}

// Ends a share at once and deletes its file. ErrShareNone for one that has ended.
func (self *SidecarFileShares) Remove(token string) error {
	self.shares.read()
	_, err := self.shares.remove(token)
	return err
}

// Stops serving, keeping every record for the next run, as a daemon's stop does. Once it returns nothing is written to
// the shares' folder: an add that is under way has ended, and its copy is gone.
func (self *SidecarFileShares) Close() {
	self.shares.stop()
	self.addLock.Lock()
	defer self.addLock.Unlock()
}

// Reads the wall clock again, as DaemonSockets.CheckClock does: what the phone slept past ends at once.
func (self *SidecarFileShares) CheckClock() {
	self.shares.checkClock()
}

// Redeems link into outPath (GetShare).
func (self *SidecarFileShares) Get(ctx context.Context, link *ShareLink, outPath string, progress func(byteCount int64, size int64)) error {
	if err := self.reaches(ctx, link); err != nil {
		return err
	}
	return GetShare(ctx, link, outPath, self.shares.settings.ChunkByteCount, progress, self.dialOf(link))
}

// Get into a part that is elsewhere than on the disk.
func (self *SidecarFileShares) getPart(ctx context.Context, link *ShareLink, part *SharePart) error {
	if err := self.reaches(ctx, link); err != nil {
		return err
	}
	return getSharePart(ctx, link, part, self.dialOf(link))
}

// Refuses a link of another network, which no application name reaches (§6.4), before anything is dialed or written. A new
// device's first socket call may be this one, so the network's label is read from api where the device holds none yet.
func (self *SidecarFileShares) reaches(ctx context.Context, link *ShareLink) error {
	if link == nil {
		return ErrShareLink
	}
	label, err := self.backend.readLabel(ctx)
	if err != nil {
		return err
	}
	if label != link.NetworkLabel {
		return ErrShareOtherNetwork
	}
	return nil
}

// Dials the link's share, holding the listener to the link's sidecar.
func (self *SidecarFileShares) dialOf(link *ShareLink) func(ctx context.Context) (io.ReadWriter, func(), error) {
	return func(ctx context.Context) (io.ReadWriter, func(), error) {
		conn, err := self.backend.dial(ctx, &SocketAddress{NetworkLabel: link.NetworkLabel, Name: socketShareNamePrefix + link.Token}, &link.SidecarId)
		if err != nil {
			return nil, nil, err
		}
		return conn, func() { conn.Abort() }, nil
	}
}

// A name for a copy out of what the person knows it by: its last part, with nothing a file system or a line of
// text can't have, cut in front of its extension where it is too long.
func shareFileName(name string) string {
	name = name[strings.LastIndexAny(name, `/\`)+1:]
	name = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) || strings.ContainsRune(`<>:"|?*`, r) {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if extension := filepath.Ext(name); shareFileNameMaxByteCount < len(name) {
		if shareFileNameMaxByteCount/2 < len(extension) {
			extension = ""
		}
		stem := name[:shareFileNameMaxByteCount-len(extension)]
		for !utf8.ValidString(stem) {
			stem = stem[:len(stem)-1]
		}
		name = stem + extension
	}
	if strings.Trim(name, ".") == "" {
		return "file"
	}
	return name
}

// Copies the file at path to <token>/<name> in the shares' folder, and answers where the copy is and its SHA-256. done
// ends the taking: with failed the copy goes. The file at path is only read, by a handle that can do nothing else.
func (self *socketShares) copyOwnFile(ctx context.Context, token string, path string, name string) (string, []byte, func(failed bool), error) {
	if name == "" {
		name = filepath.Base(path)
	}
	source, before, err := openShareFile(path)
	if err != nil {
		return "", nil, nil, err
	}
	defer source.Close()
	// a look leaves it alone from here on
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.takingTokens[token] = true
	}()
	done := func(failed bool) {
		if failed {
			self.dropOwnFile(token)
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.takingTokens, token)
	}
	copied := filepath.Join(self.ownDirectory, token, shareFileName(name))
	hash := sha256.New()
	err = func() error {
		if err := os.MkdirAll(filepath.Dir(copied), 0o700); err != nil {
			return err
		}
		file, err := os.OpenFile(copied, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if self.copying != nil {
			self.copying()
		}
		_, err = io.CopyBuffer(io.MultiWriter(file, hash), &shareCtxReader{ctx: ctx, reader: source}, make([]byte, self.settings.ChunkByteCount))
		if err := errors.Join(err, file.Sync(), file.Close()); err != nil {
			return err
		}
		after, err := source.Stat()
		if err != nil {
			return err
		}
		if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
			return ErrShareFileChanged
		}
		return nil
	}()
	if err != nil {
		done(true)
		return "", nil, nil, err
	}
	return copied, hash.Sum(nil), done, nil
}

// Deletes the copy that token's share has. A daemon's shares have none.
func (self *socketShares) dropOwnFile(token string) {
	self.files().drop(token)
	if self.ownDirectory != "" && validShareToken(token) {
		os.RemoveAll(filepath.Join(self.ownDirectory, token))
	}
}

// Points a copy's record at the shares' folder as it is now.
func (self *socketShares) findOwnFile(share *socketShareRecord) {
	if self.ownDirectory != "" {
		share.Path = filepath.Join(self.ownDirectory, share.Token, filepath.Base(share.Path))
	}
}

// Deletes each copy that no record of tokens names and no add is making.
func (self *socketShares) dropOwnFiles(tokens []string) {
	if self.ownDirectory == "" {
		return
	}
	entries, err := os.ReadDir(self.ownDirectory)
	if err != nil {
		return
	}
	recorded := map[string]bool{}
	for _, token := range tokens {
		recorded[token] = true
	}
	for _, entry := range entries {
		token := entry.Name()
		if recorded[token] {
			continue
		}
		held := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.takingTokens[token] || self.pendingTokens[token] || self.tokenShares[token] != nil
		}()
		if !held {
			self.dropOwnFile(token)
		}
	}
}
