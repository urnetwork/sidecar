//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// An attachment over a slow line from the paired receiver (mail_attachment.go, mail_remote_client.go's sendLong): it may take
// longer than a call, and a receiver that falls silent, before its answer or within it, ends the save at a call's bound and
// is offline.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

// A receiver that answers an attachment after answerAfter, a byte of body each partAfter, and stays silent once sent bytes of
// it are out. A wait ends with the call's context.
type testMailSlowReceiver struct {
	ctx         context.Context
	answerAfter time.Duration
	partAfter   time.Duration
	body        []byte
	sent        int
	closed      bool
	// refuses the call where it is set
	refusal error
}

func (self *testMailSlowReceiver) Place(ctx context.Context, holdsMail bool) (*MailPlace, error) {
	return nil, errors.New("not asked here")
}

func (self *testMailSlowReceiver) Forget(receiverId Id) {}

func (self *testMailSlowReceiver) Caller(place *MailPlace) (MailRemoteCaller, error) {
	return self, nil
}

func (self *testMailSlowReceiver) wait(timeout time.Duration) error {
	select {
	case <-RealClock{}.After(timeout):
		return nil
	case <-self.ctx.Done():
		return self.ctx.Err()
	}
}

func (self *testMailSlowReceiver) Call(ctx context.Context, call string, request []byte) (*MailRemoteReply, error) {
	self.ctx = ctx
	if self.refusal != nil {
		return nil, self.refusal
	}
	if err := self.wait(self.answerAfter); err != nil {
		return nil, &EvsHolderOfflineError{Err: err}
	}
	payload, err := mailRemoteJson(&MailAttachmentPart{Name: "film.mov", Type: "video/quicktime", ByteCount: int64(len(self.body))})
	if err != nil {
		return nil, err
	}
	return &MailRemoteReply{Json: payload, Body: self}, nil
}

func (self *testMailSlowReceiver) Read(p []byte) (int, error) {
	if self.sent == 0 {
		return 0, io.EOF
	}
	partAfter := self.partAfter
	if len(self.body) == 0 {
		// silent for good
		partAfter = 1000 * time.Hour
	}
	if err := self.wait(partAfter); err != nil {
		return 0, err
	}
	p[0] = self.body[0]
	self.body = self.body[1:]
	self.sent -= 1
	return 1, nil
}

func (self *testMailSlowReceiver) Close() error {
	self.closed = true
	return nil
}

// A receiver on a build from before attachments refuses the call as one out of shape. The person's save is not available yet
// then, and what they asked for is not at fault. Its other refusals stand.
func TestMailAttachmentFromAReceiverBeforeAttachments(t *testing.T) {
	for code, want := range map[string]error{
		mailRemoteCodeInvalid:     ErrMailUnbound,
		mailRemoteCodeAbsent:      ErrMailViewEntryAbsent,
		mailRemoteCodeNotReceiver: ErrMailOnReceiver,
	} {
		client := &MailClient{settings: DefaultMailSettings(), clock: DefaultSidecarSettings().ClockOrReal()}
		call := &mailRemoteCall{client: client, remote: &testMailSlowReceiver{refusal: mailRemoteCodeError(code)}, listed: true, place: &MailPlace{
			Kind: MailPlaceRemote, Online: true, Receiver: &MailPlaceReceiver{SidecarId: NewId(), Name: "desk"},
		}}
		part, err := call.writeAttachment(t.Context(), &MailAttachmentArgs{Id: NewId()}, io.Discard)
		if part != nil || !errors.Is(err, want) || errors.Is(err, ErrMailClientInvalid) {
			t.Errorf("%s: %+v, %v, want %v", code, part, err, want)
		}
	}
}

func TestMailAttachmentOutlastsACallAndNotASilence(t *testing.T) {
	contents := []byte("synthetic")
	callTimeout := DefaultMailRemoteSettings().CallTimeout
	near := callTimeout - time.Second
	for _, c := range []struct {
		name        string
		answerAfter time.Duration
		partAfter   time.Duration
		// the bytes the receiver counts on, more than it has where it falls silent
		sent int
		// how long the save takes, and whether it saved
		lasts time.Duration
		saves bool
	}{
		{name: "a slow line", answerAfter: near, partAfter: near, sent: len(contents), lasts: time.Duration(1+len(contents)) * near, saves: true},
		{name: "no answer", answerAfter: 1000 * time.Hour, sent: len(contents), lasts: callTimeout},
		{name: "silent midway", partAfter: near, sent: len(contents) + 1, lasts: time.Duration(len(contents))*near + callTimeout},
	} {
		synctest.Test(t, func(t *testing.T) {
			settings := DefaultMailSettings()
			client := &MailClient{settings: settings, clock: DefaultSidecarSettings().ClockOrReal()}
			receiver := &testMailSlowReceiver{answerAfter: c.answerAfter, partAfter: c.partAfter, body: contents, sent: c.sent}
			call := &mailRemoteCall{client: client, remote: receiver, listed: true, place: &MailPlace{
				Kind: MailPlaceRemote, Online: true, Receiver: &MailPlaceReceiver{SidecarId: NewId(), Name: "desk"},
			}}
			out := &bytes.Buffer{}
			began := time.Now()
			part, err := call.writeAttachment(t.Context(), &MailAttachmentArgs{Id: NewId()}, out)
			if lasted := time.Since(began); lasted != c.lasts {
				t.Errorf("%s: the save took %s, want %s", c.name, lasted, c.lasts)
			}
			if c.saves {
				if err != nil || part == nil || !bytes.Equal(out.Bytes(), contents) || !receiver.closed {
					t.Errorf("%s: %+v, %q, %v", c.name, part, out.Bytes(), err)
				}
				return
			}
			offline, ok := EvsHolderOfflineOf(err)
			if !ok || offline.Holder != "desk" || offline.Since.IsZero() {
				t.Errorf("%s: %v, want the receiver offline", c.name, err)
			}
		})
	}
}
