// mail.attach_file and mail.detach_file: a file of the person's on its way into a draft (MailClient.AttachDraftFile),
// from their own app and in parts of a size the socket's JSON carries well. The daemon reads no path an app names: the
// app reads the file the person chose and sends its bytes. No name and no byte is logged.

package main

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	urMethodMailAttachFile = "mail.attach_file"
	urMethodMailDetachFile = "mail.detach_file"

	// The most bytes one mail.attach_file carries: 1 MiB, a third more as its JSON.
	urMailAttachPartByteCount = 1024 * 1024
	// How long a file waits for its next part: an app sends the next as soon as one is taken.
	urMailAttachKeepTimeout = time.Minute
	// The most files on their way at once.
	urMailAttachMaxCount = 4
)

// Why a file was not attached (urMailAttachFileReply.Reason).
const urMailAttachTooLarge = "too_large"

var errUrMailAttachOrder = errors.New("a file's parts come once each and in order")

// mail.attach_file's params: the file's part from Offset. Upload is the app's own id for the file on its way.
type urMailAttachFileParams struct {
	Network string      `json:"network,omitempty"`
	DraftId *sidecar.Id `json:"draft_id"`
	Upload  *sidecar.Id `json:"upload"`
	Name    string      `json:"name"`
	Offset  int64       `json:"offset,omitempty"`
	Data    []byte      `json:"data,omitempty"`
	Last    bool        `json:"last,omitempty"`
}

// mail.attach_file's reply: the file once its last part is in, and Reason where it is not taken.
type urMailAttachFileReply struct {
	File   *sidecar.MailDraftFile `json:"file,omitempty"`
	Reason string                 `json:"reason,omitempty"`
}

// mail.detach_file's params.
type urMailDetachFileParams struct {
	Network string      `json:"network,omitempty"`
	DraftId *sidecar.Id `json:"draft_id"`
	File    *sidecar.Id `json:"file"`
}

// The files on their way in. Safe for concurrent use.
type urMailUploads struct {
	clock sidecar.Clock

	stateLock sync.Mutex
	uploads   map[sidecar.Id]*urMailUpload
}

type urMailUpload struct {
	writer *io.PipeWriter
	cancel context.CancelFunc
	// closed once file or err is set, neither of which changes after
	done chan struct{}
	file *sidecar.MailDraftFile
	err  error

	partLock sync.Mutex
	received int64
	// stops the wait for the next part; of the part's lock
	stop func() bool
}

func newUrMailUploads(clock sidecar.Clock) *urMailUploads {
	return &urMailUploads{clock: clock, uploads: map[sidecar.Id]*urMailUpload{}}
}

// Takes the file's next part, which attach reads as it comes; its first part begins it, and its last one answers with
// the file.
func (self *urMailUploads) part(ctx context.Context, params *urMailAttachFileParams, attach func(ctx context.Context, source io.Reader) (*sidecar.MailDraftFile, error)) (*urMailAttachFileReply, error) {
	if params.DraftId == nil || params.Upload == nil || params.Offset < 0 || urMailAttachPartByteCount < len(params.Data) || len(params.Data) == 0 && !params.Last {
		return nil, sidecar.ErrMailClientInvalid
	}
	upload, err := self.enter(ctx, *params.Upload, params.Offset == 0, attach)
	if err != nil {
		return nil, err
	}
	upload.partLock.Lock()
	defer upload.partLock.Unlock()
	upload.stop()
	if upload.received != params.Offset {
		self.drop(*params.Upload, upload)
		return nil, errUrMailAttachOrder
	}
	_, err = upload.writer.Write(params.Data)
	upload.received += int64(len(params.Data))
	if err == nil && !params.Last {
		upload.stop = self.clock.AfterFunc(urMailAttachKeepTimeout, func() { self.drop(*params.Upload, upload) })
		return &urMailAttachFileReply{}, nil
	}
	if err == nil {
		upload.writer.Close()
	}
	select {
	case <-upload.done:
	case <-ctx.Done():
		self.drop(*params.Upload, upload)
		return nil, ctx.Err()
	}
	self.drop(*params.Upload, upload)
	switch {
	case errors.Is(upload.err, sidecar.ErrMailDraftFilesTooLarge):
		return &urMailAttachFileReply{Reason: urMailAttachTooLarge}, nil
	case upload.err != nil:
		return nil, upload.err
	}
	return &urMailAttachFileReply{File: upload.file}, nil
}

// id's file, begun here where first says that this is its first part.
func (self *urMailUploads) enter(ctx context.Context, id sidecar.Id, first bool, attach func(ctx context.Context, source io.Reader) (*sidecar.MailDraftFile, error)) (*urMailUpload, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	upload := self.uploads[id]
	if first != (upload == nil) || first && urMailAttachMaxCount <= len(self.uploads) {
		return nil, errUrMailAttachOrder
	}
	if !first {
		return upload, nil
	}
	// the calls after this one send the rest
	attachCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	reader, writer := io.Pipe()
	upload = &urMailUpload{writer: writer, cancel: cancel, done: make(chan struct{}), stop: func() bool { return true }}
	self.uploads[id] = upload
	go func() {
		defer close(upload.done)
		upload.file, upload.err = attach(attachCtx, reader)
		// what is still written meets why
		reader.CloseWithError(errors.Join(io.ErrClosedPipe, upload.err))
	}()
	return upload, nil
}

func (self *urMailUploads) drop(id sidecar.Id, upload *urMailUpload) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.uploads[id] == upload {
		delete(self.uploads, id)
	}
	upload.cancel()
	// a file cut short is not one: where its last part closed it, this changes nothing
	upload.writer.CloseWithError(context.Canceled)
}

// The methods, the mailbox by screen: the person's own app's alone.
func urMailAttachMethods(screen func(ctx context.Context, call *sidecar.DaemonCall, network string) (urMailInboxClient, error)) []*sidecar.DaemonMethod {
	uploads := newUrMailUploads(sidecar.RealClock{})
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodMailAttachFile,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailAttachFileParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				inbox, err := screen(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				return uploads.part(ctx, params, func(ctx context.Context, source io.Reader) (*sidecar.MailDraftFile, error) {
					return inbox.AttachDraftFile(ctx, *params.DraftId, params.Name, source)
				})
			},
		},
		{
			Name: urMethodMailDetachFile,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailDetachFileParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				if params.DraftId == nil || params.File == nil {
					return nil, sidecar.ErrMailClientInvalid
				}
				inbox, err := screen(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				if err := inbox.DetachDraftFile(ctx, *params.DraftId, *params.File); err != nil {
					return nil, err
				}
				return &urMailDoneReply{}, nil
			},
		},
	}
}
