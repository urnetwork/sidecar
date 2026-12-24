package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A file comes in parts, once each and in order, and is the draft's only when its last one is in.
func TestUrMailFileIsAttachedInParts(t *testing.T) {
	client := &testUrMailInboxClient{}
	target := &testUrMailInboxTarget{client: client, flagCalls: make(chan testUrMailFlagCall, 32)}
	control := dialTestUrMailDaemon(t, startTestControlDaemon(t, target, nil), sidecar.DaemonModeControl)
	ctx := t.Context()
	draftId := sidecar.NewId()
	send := func(upload sidecar.Id, offset int, data string, last bool) (*urMailAttachFileReply, error) {
		reply := &urMailAttachFileReply{}
		err := control.Call(ctx, urMethodMailAttachFile, map[string]any{
			"network": "acme", "draft_id": draftId, "upload": upload, "name": "note.txt", "offset": offset, "data": []byte(data), "last": last,
		}, false, reply)
		return reply, err
	}
	whole := strings.Repeat("a", urMailAttachPartByteCount) + "end"
	upload := sidecar.NewId()
	if reply, err := send(upload, 0, whole[:urMailAttachPartByteCount], false); err != nil || reply.File != nil || len(client.files) != 0 {
		t.Fatalf("the first part answered %+v: %v", reply, err)
	}
	reply, err := send(upload, urMailAttachPartByteCount, "end", true)
	if err != nil || reply.File == nil || reply.File.ByteCount != int64(len(whole)) || client.files[reply.File.Id] != draftId.String()+" note.txt "+whole {
		t.Fatalf("the last part answered %+v: %v", reply, err)
	}
	if err := control.Call(ctx, urMethodMailDetachFile, map[string]any{"network": "acme", "draft_id": draftId, "file": reply.File.Id}, false, &urMailDoneReply{}); err != nil || len(client.files) != 0 {
		t.Errorf("%d files stay: %v", len(client.files), err)
	}
	// an empty file is one part
	if reply, err := send(sidecar.NewId(), 0, "", true); err != nil || reply.File == nil || reply.File.ByteCount != 0 {
		t.Errorf("an empty file answered %+v: %v", reply, err)
	}
	client.files = nil

	// a part out of order ends the file, and none of it is attached
	skipped := sidecar.NewId()
	if _, err := send(skipped, 0, "ab", false); err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{3, 2} {
		if _, err := send(skipped, offset, "c", true); err == nil {
			t.Errorf("a part from %d was taken", offset)
		}
	}
	for name, params := range map[string]map[string]any{
		"no part before it": {"draft_id": draftId, "upload": sidecar.NewId(), "offset": 5, "data": []byte("a")}, "nothing": {"draft_id": draftId, "upload": sidecar.NewId()},
		"no draft": {"upload": sidecar.NewId(), "last": true}, "a longer part": {"draft_id": draftId, "upload": sidecar.NewId(), "data": make([]byte, urMailAttachPartByteCount+1)},
	} {
		if err := control.Call(ctx, urMethodMailAttachFile, params, false, &json.RawMessage{}); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if len(client.files) != 0 {
		t.Errorf("%d files were attached", len(client.files))
	}
}

// Files that are more than a message takes say so, whichever part meets it, and one that no part follows ends.
func TestUrMailFileThatIsNotAttached(t *testing.T) {
	clock := &testUrMailFileClock{}
	uploads := newUrMailUploads(clock)
	draftId := sidecar.NewId()
	params := func(offset int64, data string, last bool, upload sidecar.Id) *urMailAttachFileParams {
		return &urMailAttachFileParams{DraftId: &draftId, Upload: &upload, Name: "a", Offset: offset, Data: []byte(data), Last: last}
	}
	tooLarge := func(ctx context.Context, source io.Reader) (*sidecar.MailDraftFile, error) {
		io.CopyN(io.Discard, source, 2)
		return nil, sidecar.ErrMailDraftFilesTooLarge
	}
	if reply, err := uploads.part(t.Context(), params(0, "abc", false, sidecar.NewId()), tooLarge); err != nil || reply.Reason != urMailAttachTooLarge {
		t.Errorf("it answered %+v: %v", reply, err)
	}
	ended := make(chan error, 1)
	left := sidecar.NewId()
	if _, err := uploads.part(t.Context(), params(0, "abc", false, left), func(ctx context.Context, source io.Reader) (*sidecar.MailDraftFile, error) {
		_, err := io.ReadAll(source)
		ended <- err
		return nil, err
	}); err != nil {
		t.Fatal(err)
	}
	if clock.end() != 1 {
		t.Error("no end was set for a file that no part follows")
	}
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Errorf("a file cut short ended with %v", err)
	}
	if _, err := uploads.part(t.Context(), params(3, "d", true, left), tooLarge); !errors.Is(err, errUrMailAttachOrder) || len(uploads.uploads) != 0 {
		t.Errorf("a part after the end: %v, %d files on their way", err, len(uploads.uploads))
	}
}
