// mail.read_file: a file in a message, for the person's own app, in parts of a size the socket's JSON carries well
// (MailClient.OpenFile). The app writes them where the person chose. A file that takes longer to come than one request
// may, such as a large one from the paired receiver, is answered with waiting, and the app asks for the part again. No
// name and no byte is logged.

package main

import (
	"context"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	// The most bytes of a file one mail.read_file answers: 1 MiB, a third more as its JSON.
	urMailFilePartByteCount = 1024 * 1024
	// How long one call waits for the file to be read: under the 30 s a request may take.
	urMailFileWaitTimeout = 10 * time.Second
	// How long a file is kept from its last part: an app asks for the next as soon as it has one.
	urMailFileKeepTimeout = time.Minute
	// The longest reading one takes: MailRemoteSettings.FileTimeout, and time to decode it.
	urMailFileOpenTimeout = 11 * time.Minute
)

// mail.read_file's params: a file by its number in mail.read_sent's reply, and where the part starts.
type urMailReadFileParams struct {
	Network string `json:"network,omitempty"`
	Id      string `json:"id"`
	File    int    `json:"file"`
	Offset  int64  `json:"offset,omitempty"`
}

// mail.read_file's reply: what the file is, and its bytes from Offset. The part that reaches File.ByteCount is the last.
type urMailReadFileReply struct {
	// The file is still being read, and nothing else is set: ask again.
	Waiting bool                  `json:"waiting,omitempty"`
	File    *sidecar.MailSentFile `json:"file,omitempty"`
	Trust   sidecar.MailTrust     `json:"trust,omitempty"`
	Offset  int64                 `json:"offset"`
	Data    []byte                `json:"data"`
}

// The most files of messages read at once: an app's, a command's and another window's do not end each other's.
const urMailFileMaxCount = 4

// The files of messages being read in parts, each decoded once and kept sealed (sidecar.Blob) until its last part is
// read, a minute has passed, or one more than urMailFileMaxCount is asked for: then the one asked for longest ago goes.
// Safe for concurrent use.
type urMailFiles struct {
	clock sidecar.Clock

	stateLock sync.Mutex
	// the one asked for longest ago first
	files []*urMailFile
}

type urMailFileKey struct {
	network string
	ref     sidecar.MailMessageRef
	number  int
}

type urMailFile struct {
	key urMailFileKey
	// ends the reading of it
	cancel context.CancelFunc
	// closed once opened or err is set, neither of which changes after
	done chan struct{}
	err  error
	// stops the wait for its next part; of the urMailFiles' lock
	stop func() bool

	readLock sync.Mutex
	opened   *sidecar.MailOpenedFile
	ended    bool
}

func newUrMailFiles(clock sidecar.Clock) *urMailFiles {
	return &urMailFiles{clock: clock}
}

// The file's part from offset, at most urMailFilePartByteCount of it. here says whether the message is still in the
// mailbox: asked at every part, so an erased message's file ends where it stands. open reads the file, for this call and
// the ones after it.
func (self *urMailFiles) part(ctx context.Context, key urMailFileKey, offset int64, here func() error,
	open func(ctx context.Context) (*sidecar.MailOpenedFile, error)) (*urMailReadFileReply, error) {
	file, started := self.enter(ctx, key, open)
	select {
	case <-file.done:
	case <-ctx.Done():
		self.wait(file)
		return nil, ctx.Err()
	case <-self.clock.After(urMailFileWaitTimeout):
		self.wait(file)
		return &urMailReadFileReply{Waiting: true}, nil
	}
	if err := file.err; err != nil {
		self.drop(file)
		return nil, err
	}
	if !started {
		if err := here(); err != nil {
			self.drop(file)
			return nil, err
		}
	}
	reply, err := file.part(offset)
	if err != nil || reply.File.ByteCount <= offset+int64(len(reply.Data)) {
		self.drop(file)
		return reply, err
	}
	self.wait(file)
	return reply, nil
}

// key's file, and whether this call began the reading of it.
func (self *urMailFiles) enter(ctx context.Context, key urMailFileKey, open func(ctx context.Context) (*sidecar.MailOpenedFile, error)) (*urMailFile, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for index, file := range self.files {
		if file.key == key {
			file.stop()
			self.files = append(slices.Delete(self.files, index, index+1), file)
			return file, false
		}
	}
	if urMailFileMaxCount <= len(self.files) {
		oldest := self.files[0]
		self.files = slices.Delete(self.files, 0, 1)
		oldest.stop()
		oldest.end()
	}
	// the calls after this one read on
	openCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), urMailFileOpenTimeout)
	file := &urMailFile{key: key, cancel: cancel, done: make(chan struct{}), stop: func() bool { return true }}
	self.files = append(self.files, file)
	go file.open(openCtx, open)
	return file, true
}

// Keeps the file for its next part, a minute at most.
func (self *urMailFiles) wait(file *urMailFile) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if slices.Contains(self.files, file) {
		file.stop()
		file.stop = self.clock.AfterFunc(urMailFileKeepTimeout, func() { self.drop(file) })
	}
}

func (self *urMailFiles) drop(file *urMailFile) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if index := slices.Index(self.files, file); 0 <= index {
		file.stop()
		self.files = slices.Delete(self.files, index, index+1)
	}
	file.end()
}

func (self *urMailFile) open(ctx context.Context, open func(ctx context.Context) (*sidecar.MailOpenedFile, error)) {
	defer close(self.done)
	opened, err := open(ctx)
	self.readLock.Lock()
	defer self.readLock.Unlock()
	switch {
	case err != nil:
		self.err = err
	case self.ended:
		opened.Close()
		self.err = context.Canceled
	default:
		self.opened = opened
	}
}

// Ends the reading, and gives the bytes back. Safe to call again.
func (self *urMailFile) end() {
	self.cancel()
	self.readLock.Lock()
	defer self.readLock.Unlock()
	self.ended = true
	if self.opened != nil {
		self.opened.Close()
	}
}

func (self *urMailFile) part(offset int64) (*urMailReadFileReply, error) {
	self.readLock.Lock()
	defer self.readLock.Unlock()
	if self.ended {
		return nil, context.Canceled
	}
	if offset < 0 || self.opened.ByteCount < offset {
		return nil, sidecar.ErrMailClientInvalid
	}
	description := self.opened.MailSentFile
	reply := &urMailReadFileReply{File: &description, Trust: self.opened.Trust, Offset: offset}
	reply.Data = make([]byte, min(description.ByteCount-offset, urMailFilePartByteCount))
	if _, err := io.ReadFull(io.NewSectionReader(self.opened.Bytes, offset, int64(len(reply.Data))), reply.Data); err != nil {
		return nil, err
	}
	return reply, nil
}
