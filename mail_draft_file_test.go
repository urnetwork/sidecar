//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// A message goes out with the files a person attached, byte for byte and under their names, and an app reads them out of
// it as it reads any message's.
func TestMailSendCarriesItsFiles(t *testing.T) {
	world, _, mailboxId := newMailSendTestWorld(t)
	client, ctx := world.client, t.Context()
	draftId := NewId()
	contents := map[string][]byte{
		"lease.pdf": testMailFileLease(), "r\u00e9sum\u00e9 \"a\".txt": []byte("line one\r\nline two"), "empty.bin": {}, "photo.jpg": []byte("\x89PNG\r\n\x1a\n"),
	}
	files := []*MailDraftFile{}
	names := []string{"lease.pdf", "r\u00e9sum\u00e9 \"a\".txt", "empty.bin", "photo.jpg"}
	for _, name := range names {
		file, err := client.AttachDraftFile(ctx, draftId, "/home/ann/"+name, bytes.NewReader(contents[name]))
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(contents[name]); file.ByteCount != int64(len(contents[name])) || !bytes.Equal(file.Sha256, sum[:]) {
			t.Errorf("%s is attached as %+v", name, file)
		}
		files = append(files, file)
	}
	if types := []string{files[0].Type, files[3].Type}; !slices.Equal(types, []string{"application/pdf", "image/png"}) {
		t.Errorf("the types are %q", types)
	}
	draft := &MailDraft{Id: draftId, From: testMailSendFrom, To: []string{testMailIngestRecipient}, Subject: "Files", Text: "The files.", Files: files}
	if err := client.KeepDraft(ctx, draft); err != nil {
		t.Fatal(err)
	}
	args := &MailSendArgs{From: draft.From, To: draft.To, Subject: draft.Subject, Text: draft.Text, DraftId: draftId, Files: files}
	if _, err := client.Send(ctx, args); err != nil {
		t.Fatal(err)
	}
	world.ingestAll(mailboxId)
	received := testMailSendRead(t, world, MailFolderInbox, "Files")
	if received == nil || !strings.Contains(received.Text, "The files.") {
		t.Fatalf("the received copy is %+v", received)
	}
	ref := MailMessageRef{Month: MailYearMonthOf(received.Entry.GetTime()), Id: mailEntryId(received.Entry)}
	message, err := client.ReadSent(ctx, ref)
	if err != nil || len(message.Files) != len(files) {
		t.Fatalf("the message as it was sent is %+v: %v", message, err)
	}
	for index, file := range message.Files {
		opened, err := client.OpenFile(ctx, ref, file.Number)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(opened.Bytes.Reader())
		opened.Close()
		if err != nil || file.Name != files[index].Name || file.Type != files[index].Type || file.ByteCount != files[index].ByteCount ||
			!bytes.Equal(data, contents[names[index]]) {
			t.Errorf("%s arrived as %+v with %d bytes: %v", files[index].Name, file, len(data), err)
		}
	}
	// what went is not kept twice
	if err := client.DropDraft(ctx, draftId); err != nil {
		t.Fatal(err)
	}
	if held, err := client.store.List(mailDraftFilePrefix); err != nil || len(held) != 0 {
		t.Errorf("%d files stay after the draft: %v", len(held), err)
	}
	if _, err := client.Send(ctx, args); !errors.Is(err, ErrMailDraftFileAbsent) {
		t.Errorf("a message whose files are gone: %v", err)
	}
}

// The size a check counts without reading a file is the size the message has.
func TestMailSendFilesByteCount(t *testing.T) {
	row := NetworkLabelRow{}
	for _, size := range []int{0, 1, 56, 57, 58, 3000} {
		data := bytes.Repeat([]byte("a"), size)
		sum := sha256.Sum256(data)
		args := &MailSendArgs{Subject: "s", Text: "t"}
		length := func() int {
			out := &bytes.Buffer{}
			if err := mailSendWriteMessage(out, args, row, testMailSendFrom, "m@acme.root.example", time.Unix(0, 0), func(file *MailDraftFile) (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(data)), nil
			}); err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(out.String(), "\r\n") {
				if 998 < len(line) {
					t.Errorf("a line of %d bytes", len(line))
				}
			}
			return out.Len()
		}
		plain := length()
		args.Files = []*MailDraftFile{
			{Id: NewId(), Name: "a.txt", Type: "text/plain", ByteCount: int64(size), Sha256: sum[:]},
			{Id: NewId(), Name: strings.Repeat("\u00e9", 90) + ".txt", Type: "text/plain", ByteCount: int64(size), Sha256: sum[:]},
		}
		if got, want := mailSendFilesByteCount(args.Files), uint64(length()-plain); got != want {
			t.Errorf("files of %d bytes count %d, and take %d", size, got, want)
		}
	}
	if count := mailSendFilesByteCount(nil); count != 0 {
		t.Errorf("no files count %d", count)
	}
}

// An approver is shown the files before the text, and approves those very files: another name, type or byte is another
// action, and so is the same text without them.
func TestMailSendActionCoversItsFiles(t *testing.T) {
	plan := &mailSendPlan{fromAddress: testMailSendFrom, recipients: []string{"a@outside.example"}}
	sum := sha256.Sum256([]byte("a"))
	other := sha256.Sum256([]byte("b"))
	actionOf := func(change func(args *MailSendArgs)) ([]byte, string) {
		t.Helper()
		args := &MailSendArgs{Subject: "s", Text: strings.Repeat("t", 4096), Files: []*MailDraftFile{{Id: NewId(), Name: "lease.pdf", Type: "application/pdf", ByteCount: 1, Sha256: sum[:]}}}
		change(args)
		stored, err := mailSendAction(args, plan, DefaultMailSendSettings())
		if err != nil {
			t.Fatal(err)
		}
		return stored.Action.GetBodySha256(), stored.Action.GetPreview()
	}
	digest, preview := actionOf(func(args *MailSendArgs) {})
	if !strings.HasPrefix(preview, "Subject: s\nFiles: 1, 1 bytes: lease.pdf\n\ntttt") {
		t.Errorf("the preview starts %q", preview[:60])
	}
	if again, _ := actionOf(func(args *MailSendArgs) {}); !bytes.Equal(digest, again) {
		t.Error("the same message is another action")
	}
	for name, change := range map[string]func(args *MailSendArgs){
		"no files":     func(args *MailSendArgs) { args.Files = nil },
		"another name": func(args *MailSendArgs) { args.Files[0].Name = "lease2.pdf" },
		"another type": func(args *MailSendArgs) { args.Files[0].Type = "text/plain" },
		"another byte": func(args *MailSendArgs) { args.Files[0].Sha256 = other[:] },
		"one more":     func(args *MailSendArgs) { args.Files = append(args.Files, args.Files[0]) },
		"another text": func(args *MailSendArgs) { args.Text = "t" },
	} {
		if changed, _ := actionOf(change); bytes.Equal(digest, changed) {
			t.Errorf("%s is the same action", name)
		}
	}
}

// What an approver approves goes to that place in that thread: another id is another action, and no message without a
// thread or files is one with.
func TestMailSendActionCoversItsThread(t *testing.T) {
	plan := &mailSendPlan{fromAddress: testMailSendFrom, recipients: []string{"a@outside.example"}}
	sum := sha256.Sum256([]byte("a"))
	seen := map[string]string{}
	for name, args := range map[string]*MailSendArgs{
		"no thread":           {},
		"an answer":           {InReplyTo: "3@x.example"},
		"another answer":      {InReplyTo: "4@x.example"},
		"a thread":            {InReplyTo: "3@x.example", References: []string{"1@x.example", "2@x.example"}},
		"one other reference": {InReplyTo: "3@x.example", References: []string{"1@x.example", "2@y.example"}},
		"in another order":    {InReplyTo: "3@x.example", References: []string{"2@x.example", "1@x.example"}},
		"one of them longer":  {InReplyTo: "3@x.example", References: []string{"1@x.example2@x.example"}},
		"files":               {Files: []*MailDraftFile{{Name: "a", Type: "b/c", ByteCount: 1, Sha256: sum[:]}}},
		"a thread and files":  {InReplyTo: "3@x.example", Files: []*MailDraftFile{{Name: "a", Type: "b/c", ByteCount: 1, Sha256: sum[:]}}},
	} {
		args.Subject, args.Text = "s", "t"
		stored, err := mailSendAction(args, plan, DefaultMailSendSettings())
		if err != nil {
			t.Fatal(err)
		}
		digest := string(stored.Action.GetBodySha256())
		if other, twice := seen[digest]; twice {
			t.Errorf("%s is the action of %s", name, other)
		}
		seen[digest] = name
	}
}

// What a send keeps of its draft is its own, whatever its caller does with its lists after.
func TestMailSendCopyIsItsOwn(t *testing.T) {
	args := &MailSendArgs{
		To: []string{"a@x.example"}, References: []string{"1@x.example"}, InReplyTo: "2@x.example",
		Files: []*MailDraftFile{{Name: "a.txt", Type: "text/plain", ByteCount: 1, Sha256: []byte{1}}},
	}
	copied := mailSendCopyArgs(args)
	args.To[0], args.References[0], args.Files[0].Name, args.Files[0].Sha256[0] = "b@x.example", "3@x.example", "b.txt", 2
	if copied.To[0] != "a@x.example" || copied.References[0] != "1@x.example" || copied.Files[0].Name != "a.txt" || copied.Files[0].Sha256[0] != 1 {
		t.Errorf("the copy is now %+v with %+v", copied, copied.Files[0])
	}
}

// A header names an id in ASCII alone: a message goes out without SMTPUTF8.
func TestMailMessageIdValid(t *testing.T) {
	settings := DefaultMailSendSettings()
	for messageId, valid := range map[string]bool{
		"a.b+c=d@x.example": true, "\"a\"@[192.0.2.1]": true, "a@\u00e9.example": false, "\u05d0@x.example": false, "a b@x.example": false,
		"a@x.example\r\nBcc: b": false, "a\x7f@x.example": false, "none": false, "<a@x.example": false, strings.Repeat("a", 256) + "@": false,
	} {
		if settings.messageIdValid(messageId) != valid {
			t.Errorf("%q is taken: %t", messageId, !valid)
		}
	}
}

// Past the bounds nothing is attached and nothing stays, and what goes out is what was attached or nothing.
func TestMailDraftFileBounds(t *testing.T) {
	world, parts, _ := newMailSendTestWorld(t)
	client, ctx := world.client, t.Context()
	settings := *DefaultMailDraftSettings()
	settings.FileMaxCount, settings.FilesMaxByteCount = 2, 4096
	client.settings.Draft = &settings
	draftId := NewId()
	if _, err := client.AttachDraftFile(ctx, draftId, "large", bytes.NewReader(make([]byte, 4097))); !errors.Is(err, ErrMailDraftFilesTooLarge) {
		t.Errorf("a large file: %v", err)
	}
	if held, err := client.store.List(mailDraftFilePrefix); err != nil || len(held) != 0 {
		t.Errorf("%d files stay: %v", len(held), err)
	}
	files := []*MailDraftFile{}
	for _, name := range []string{"../../a\u202e.txt", "b"} {
		file, err := client.AttachDraftFile(ctx, draftId, name, strings.NewReader("text of "+name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(file.Name, "/\\\u202e") || file.Name == "" {
			t.Errorf("a name is %q", file.Name)
		}
		files = append(files, file)
	}
	if _, err := client.AttachDraftFile(ctx, draftId, "c", strings.NewReader("c")); !errors.Is(err, ErrMailDraftFilesTooLarge) {
		t.Errorf("one more file: %v", err)
	}
	if _, err := client.AttachDraftFile(ctx, Id{}, "c", strings.NewReader("c")); !errors.Is(err, ErrMailClientInvalid) {
		t.Errorf("a file of no draft: %v", err)
	}
	args := &MailSendArgs{From: testMailSendFrom, To: []string{testMailIngestRecipient}, Subject: "s", DraftId: draftId, Files: files}
	for name, change := range map[string]func(file *MailDraftFile){
		"another's bytes": func(file *MailDraftFile) { file.Sha256 = files[1].Sha256 },
		"another size":    func(file *MailDraftFile) { file.ByteCount -= 1 },
		"none there":      func(file *MailDraftFile) { file.Id = NewId() },
		"a header's end":  func(file *MailDraftFile) { file.Type = "text/plain\r\nBcc: x@outside.example" },
		"a path":          func(file *MailDraftFile) { file.Name = "../a.txt" },
		"no hash":         func(file *MailDraftFile) { file.Sha256 = nil },
	} {
		changed := *args
		file := *files[0]
		change(&file)
		changed.Files = []*MailDraftFile{&file}
		if _, err := client.Send(ctx, &changed); !errors.Is(err, ErrMailSendInvalid) && !errors.Is(err, ErrMailDraftFileAbsent) {
			t.Errorf("%s was sent: %v", name, err)
		}
	}
	if deposits := parts.snapshot(); len(deposits) != 0 {
		t.Errorf("%d messages went", len(deposits))
	}
	// the files of a draft that was never kept go with the run that attached them, and those of one that was stay
	kept := &MailDraft{Id: NewId(), Subject: "kept"}
	file, err := client.AttachDraftFile(ctx, kept.Id, "k.txt", strings.NewReader("k"))
	if err != nil {
		t.Fatal(err)
	}
	kept.Files = []*MailDraftFile{file}
	if err := client.KeepDraft(ctx, kept); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		t.Helper()
		drafts, err := client.Drafts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.sweepDraftFiles(drafts); err != nil {
			t.Fatal(err)
		}
		held, err := client.store.List(mailDraftFilePrefix)
		if err != nil {
			t.Fatal(err)
		}
		return len(held)
	}
	if held := count(); held != 3 {
		t.Errorf("while a person writes %d files are here", held)
	}
	client.stateLock.Lock()
	client.draftAttached = nil
	client.stateLock.Unlock()
	if held := count(); held != 1 {
		t.Errorf("the next run has %d files", held)
	}
	if err := client.DetachDraftFile(ctx, kept.Id, file.Id); err != nil {
		t.Fatal(err)
	}
	if held := count(); held != 0 {
		t.Errorf("a file taken off stays: %d", held)
	}
}

// A page's message goes out with its files, and its store never had a byte of them.
func TestMailDraftFilesInMemoryReachNoStore(t *testing.T) {
	world, _, mailboxId := newMailSendTestWorld(t)
	client, ctx := world.client, t.Context()
	settings := DefaultMailSettings()
	settings.Draft = DefaultMailDraftSettings()
	if settings.Draft.FilesInMemory {
		t.Error("a device with a disk keeps its files in memory")
	}
	settings.Draft.FilesInMemory = true
	page, err := NewMailClient(&MailClientArgs{NetworkId: testNetworkId, SidecarId: NewId(), Store: newTestMemoryStore(), Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	client.settings.Draft, client.draftFiles = settings.Draft, page.draftFiles
	draftId := NewId()
	file, err := client.AttachDraftFile(ctx, draftId, "a.txt", strings.NewReader("a file of a page"))
	if err != nil {
		t.Fatal(err)
	}
	if held, err := client.store.List(mailDraftFilePrefix); err != nil || len(held) != 0 {
		t.Errorf("the store has %d files: %v", len(held), err)
	}
	args := &MailSendArgs{From: testMailSendFrom, To: []string{testMailIngestRecipient}, Subject: "Page", Text: "One file.", DraftId: draftId, Files: []*MailDraftFile{file}}
	if _, err := client.Send(ctx, args); err != nil {
		t.Fatal(err)
	}
	world.ingestAll(mailboxId)
	if received := testMailSendRead(t, world, MailFolderInbox, "Page"); received == nil || len(received.Entry.GetAttachments()) != 1 {
		t.Errorf("the received copy is %+v", received)
	}
	if err := client.DropDraft(ctx, draftId); err != nil {
		t.Fatal(err)
	}
	if held, err := client.draftFiles.List(""); err != nil || len(held) != 0 {
		t.Errorf("%d files stay after the draft: %v", len(held), err)
	}
}
