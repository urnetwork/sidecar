//go:build !sidecar_http && !js && !ios_extension

// A paired device's message with files (mail_remote_files.go): they are at the receiver before the paired device's gate
// is asked, go out as they were attached, and stay at neither end's receiver once the message went.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// The files the receiver holds, of paired devices or its own.
func testMailRemoteFilesHeld(t *testing.T, pair *mailRemoteProverTestPair) int {
	t.Helper()
	held, err := pair.receiver.client.draftFiles.List(mailDraftFilePrefix)
	if err != nil {
		t.Fatal(err)
	}
	return len(held)
}

// Small parts at both ends, so that a file takes several.
func testMailRemoteFileParts(pair *mailRemoteProverTestPair) {
	for _, client := range []*MailClient{pair.receiver.client, pair.paired.client} {
		settings := *client.settings
		settings.Remote = DefaultMailRemoteSettings()
		settings.Remote.Files = DefaultMailRemoteFileSettings()
		settings.Remote.Files.FilePartByteCount = 8
		client.settings = &settings
	}
}

func TestMailRemoteSendTakesItsFiles(t *testing.T) {
	pair := newMailRemoteProverTestPair(t, true, false)
	testMailRemoteFileParts(pair)
	device, receiver, ctx := pair.paired.client, pair.receiver.client, t.Context()
	draftId := NewId()
	contents := map[string]string{"lease.txt": strings.Repeat("a line of the lease\n", 5), "empty.bin": ""}
	files := []*MailDraftFile{}
	for _, name := range []string{"lease.txt", "empty.bin"} {
		file, err := device.AttachDraftFile(ctx, draftId, name, strings.NewReader(contents[name]))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	args := testMailRemoteProverSend()
	args.DraftId, args.Files = draftId, files
	if _, err := device.CheckSend(ctx, args); err != nil || testMailRemoteFilesHeld(t, pair) != 0 {
		t.Fatalf("a check brought %d files: %v", testMailRemoteFilesHeld(t, pair), err)
	}
	result, err := device.Send(ctx, args)
	if err != nil || testMailRemoteProverOutcomes(result)[testMailRemoteProverInternet] != MailSendQueued {
		t.Fatalf("%+v: %v", result, err)
	}
	if pair.paired.gate.runCount != 1 || testMailRemoteFilesHeld(t, pair) != 0 {
		t.Errorf("the gate ran %d sends, and the receiver keeps %d files", pair.paired.gate.runCount, testMailRemoteFilesHeld(t, pair))
	}
	pair.receiver.ingestAll(pair.mailboxId)
	received := testMailSendRead(t, pair.receiver, MailFolderInbox, "Plans")
	if received == nil {
		t.Fatal("the member's copy did not arrive")
	}
	ref := MailMessageRef{Month: MailYearMonthOf(received.Entry.GetTime()), Id: mailEntryId(received.Entry)}
	message, err := receiver.ReadSent(ctx, ref)
	if err != nil || len(message.Files) != 2 {
		t.Fatalf("it arrived as %+v: %v", message, err)
	}
	for _, file := range message.Files {
		opened, err := receiver.OpenFile(ctx, ref, file.Number)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(opened.Bytes.Reader())
		opened.Close()
		if err != nil || string(data) != contents[file.Name] {
			t.Errorf("%s arrived with %d bytes: %v", file.Name, len(data), err)
		}
	}
	// this device keeps its own until the draft goes, and a retry sends nothing again
	if again, err := device.Send(ctx, args); err != nil || again.SendId != result.SendId || pair.paired.gate.runCount != 1 {
		t.Errorf("a retry is %+v: %v", again, err)
	}
	if err := device.DropDraft(ctx, draftId); err != nil {
		t.Fatal(err)
	}
	asked := len(pair.paired.gate.actions)
	args.Text = "The same files once more."
	if _, err := device.Send(ctx, args); !errors.Is(err, ErrMailDraftFileAbsent) || len(pair.paired.gate.actions) != asked {
		t.Errorf("a message whose files are gone asked the gate %d times: %v", len(pair.paired.gate.actions)-asked, err)
	}
}

// What the receiver takes: a file's parts in order, whole and as its hash says, of a paired device alone, each device's
// under a draft of its own; and it lets go of what was never sent.
func TestMailRemoteFilesAtTheReceiver(t *testing.T) {
	pair := newMailRemoteProverTestPair(t, true, false)
	testMailRemoteFileParts(pair)
	receiver := pair.receiver.client
	clock := &mailTestClock{now: receiver.clock.Now()}
	receiver.clock = clock
	ctx := WithStoragePeer(t.Context(), pair.peer)
	other := *pair.peer
	other.SidecarId = NewId()
	draftId, content := NewId(), []byte("twenty bytes of file")
	fileOf := func(content []byte) *MailDraftFile {
		sum := sha256.Sum256(content)
		return &MailDraftFile{Id: NewId(), Name: "a.txt", Type: "text/plain", ByteCount: int64(len(content)), Sha256: sum[:]}
	}
	file := fileOf(content)
	part := func(file *MailDraftFile, offset int, data []byte) *mailRemoteSendFileRequest {
		return &mailRemoteSendFileRequest{DraftId: draftId, File: file, Offset: int64(offset), Data: data}
	}
	if _, err := receiver.serveRemoteSendFile(t.Context(), part(file, 0, content)); !errors.Is(err, ErrMailRemoteRefused) {
		t.Errorf("nobody's file: %v", err)
	}
	for _, step := range []struct {
		offset int
		data   []byte
		held   int64
		whole  bool
	}{
		{held: 0}, {data: content[:8], held: 8}, {held: 8},
		// a part again, and one that leaves a hole
		{data: content[:8], held: 8}, {offset: 16, data: content[16:], held: 8},
		{offset: 8, data: content[8:], held: 20, whole: true}, {held: 20, whole: true},
	} {
		held, err := receiver.serveRemoteSendFile(ctx, part(file, step.offset, step.data))
		if err != nil || held.HeldByteCount != step.held || held.Whole != step.whole {
			t.Fatalf("%d bytes at %d: %+v, %v", len(step.data), step.offset, held, err)
		}
	}
	// another device's draft of the same id has none of it
	if held, err := receiver.serveRemoteSendFile(WithStoragePeer(t.Context(), &other), part(file, 0, nil)); err != nil || held.Whole || held.HeldByteCount != 0 {
		t.Errorf("another device finds %+v: %v", held, err)
	}
	// both together reach the bound, by what the store keeps
	stored, err := receiver.draftFiles.List(mailDraftFilePrefix)
	if err != nil || len(stored) != 1 {
		t.Fatalf("%d files are stored: %v", len(stored), err)
	}
	receiver.settings.Remote.Files.FilesMaxByteCount = stored[0].ByteCount + 2*file.ByteCount - 1
	if _, err := receiver.serveRemoteSendFile(ctx, part(fileOf(content), 0, content)); !errors.Is(err, ErrMailDraftFilesTooLarge) {
		t.Errorf("more than the receiver holds: %v", err)
	}
	clock.now = clock.now.Add(receiver.remoteSettings().FileTimeout)
	if err := receiver.sweepRemoteFiles(); err != nil || len(receiver.remoteFiles.uploads) != 0 || testMailRemoteFilesHeld(t, pair) != 1 {
		t.Errorf("%d uploads and %d files stay: %v", len(receiver.remoteFiles.uploads), testMailRemoteFilesHeld(t, pair), err)
	}
	receiver.settings.Remote.Files.FilesMaxByteCount += 1
	changed := fileOf(content)
	if _, err := receiver.serveRemoteSendFile(ctx, part(changed, 0, bytes.ToUpper(content))); !errors.Is(err, ErrMailDraftFileAbsent) || testMailRemoteFilesHeld(t, pair) != 1 {
		t.Errorf("another file than was attached: %v", err)
	}
	clock.now = clock.now.Add(receiver.remoteFileSettings().FilesLifetime - time.Second)
	if err := receiver.sweepRemoteFiles(); err != nil || testMailRemoteFilesHeld(t, pair) != 1 {
		t.Errorf("before their time %d files stay: %v", testMailRemoteFilesHeld(t, pair), err)
	}
	clock.now = clock.now.Add(time.Second)
	if err := receiver.sweepRemoteFiles(); err != nil || testMailRemoteFilesHeld(t, pair) != 0 {
		t.Errorf("after it %d files stay: %v", testMailRemoteFilesHeld(t, pair), err)
	}
}

// One approval for several mails, asked and spent on a paired device: each of them goes through the receiver under a
// use of its own, the receiver's gate is asked nothing, and one past the count waits for a yes of its own.
func TestMailRemoteSendSpendsATemplate(t *testing.T) {
	pair := newMailRemoteProverTestPair(t, true, false)
	device, ctx := pair.paired.client, t.Context()
	approvals := newTestApprovalWorld(t)
	binding, _, err := device.bound()
	if err != nil {
		t.Fatal(err)
	}
	copied := *binding
	copied.Gate = &testMailTemplateGate{world: approvals}
	copied.SpendState = func() (SpendState, error) { return approvals.states, nil }
	device.Bind(&copied)
	receiverActions := len(pair.receiver.gate.actions)

	first := testMailTemplateDraft(approvals, 2, "First", "one@outside.example", "two@outside.example")
	_, err = device.Send(ctx, first)
	request := approvals.pendingRequest(err)
	if template := request.Action.Action; !template.GetScope() || template.GetAlias() != testMailSendFrom || request.Request.GetUses() != 2 ||
		len(testMailSendOutbox(t, pair.receiver)) != 0 {
		t.Fatalf("the template filed: %+v", template)
	}
	approvals.approveUses(request, 2)
	for count, draft := range []*MailSendArgs{first, testMailTemplateDraft(approvals, 0, "Second", "two@outside.example")} {
		sent, err := device.Send(ctx, draft)
		if err != nil || sent.SendId == (Id{}) || len(testMailSendOutbox(t, pair.receiver)) != count+1 {
			t.Fatalf("%s: %+v, %v", draft.Subject, sent, err)
		}
	}
	_, err = device.Send(ctx, testMailTemplateDraft(approvals, 0, "Third", "one@outside.example"))
	if own := approvals.pendingRequest(err); own.ApprovalId() == request.ApprovalId() || len(testMailSendOutbox(t, pair.receiver)) != 2 {
		t.Errorf("one past the count: %s", own.ApprovalId())
	}
	if len(pair.receiver.gate.actions) != receiverActions {
		t.Errorf("the receiver's gate was asked %d times", len(pair.receiver.gate.actions)-receiverActions)
	}
}
