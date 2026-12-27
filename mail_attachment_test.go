//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// SaveAttachment over the in-memory mailbox of mail_client_test.go, on the device that holds the mail and on one paired
// with it: each attachment Read lists saved byte for byte under a name of its own, a broken one said to be, and nothing
// left in the folder by a save that did not finish. Every name is synthetic.

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// A message with a text, and its attachments' bytes in the order Read lists them: one of base64, one of quoted-printable,
// one in a multipart of its own, a forwarded message without a name and one whose base64 breaks midway.
func testMailAttachmentMessage() ([]byte, [][]byte) {
	report := bytes.Repeat([]byte{0, 1, 2, 0xff, '\r', '\n'}, 20_000)
	encoded := base64.StdEncoding.EncodeToString(report)
	lines := []string{}
	for 76 < len(encoded) {
		lines, encoded = append(lines, encoded[:76]), encoded[76:]
	}
	lines = append(lines, encoded)
	forwarded := "From: Grace <grace@sender.example>\r\nSubject: Earlier\r\n\r\nAn earlier note.\r\n"
	message := "From: Ada <ada@sender.example>\r\nTo: " + testMailIngestRecipient + "\r\nSubject: Files\r\nMessage-ID: <files@sender.example>\r\n" +
		"Content-Type: multipart/mixed; boundary=outer\r\n\r\n" +
		"--outer\r\nContent-Type: text/plain\r\n\r\nThe files.\r\n" +
		"--outer\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"../../report.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		strings.Join(lines, "\r\n") + "\r\n" +
		"--outer\r\nContent-Type: multipart/mixed; boundary=inner\r\n\r\n" +
		"--inner\r\nContent-Type: text/csv; name=\"r=C3=A9sum.csv\"\r\nContent-Disposition: attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.csv\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n\r\nname,=C3=A9t=C3=A9\r\nrow,=3D1\r\n--inner--\r\n" +
		"--outer\r\nContent-Type: message/rfc822\r\n\r\n" + forwarded + "\r\n" +
		"--outer\r\nContent-Type: application/octet-stream; name=broken.bin\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJD!!!!REVG\r\n" +
		"--outer--\r\n"
	return []byte(message), [][]byte{report, []byte("name,été\r\nrow,=1"), []byte(forwarded), []byte("ABC")}
}

// The walk for one attachment writes the bytes of the part MailParseMessage lists at that place, whole or as far as they
// go, and no other's; one the message lacks is nil, and the writer's own error comes back as it is.
func TestMailParseAttachmentWritesTheOneNamed(t *testing.T) {
	message, want := testMailAttachmentMessage()
	parsed := testMailParse(t, string(message))
	if len(parsed.Attachments) != len(want) {
		t.Fatalf("the walk lists %d attachments: %v", len(parsed.Attachments), parsed.Attachments)
	}
	for index, listed := range parsed.Attachments {
		out := &bytes.Buffer{}
		part, err := MailParseAttachment(bytes.NewReader(message), index, out, nil)
		if err != nil || part == nil {
			t.Fatalf("attachment %d: %+v, %v", index, part, err)
		}
		if !bytes.Equal(out.Bytes(), want[index]) || part.ByteCount != int64(len(want[index])) {
			t.Errorf("attachment %d has %d bytes, want %d", index, out.Len(), len(want[index]))
		}
		if part.Name != listed.GetName() || part.Type != listed.GetType() || part.Damaged != (listed.GetName() == "broken.bin") {
			t.Errorf("attachment %d is %+v, listed as %v", index, part, listed)
		}
	}
	for _, index := range []int{len(want), -1} {
		out := &bytes.Buffer{}
		if part, err := MailParseAttachment(bytes.NewReader(message), index, out, nil); err != nil || part != nil || out.Len() != 0 {
			t.Errorf("attachment %d of %d: %+v, %d bytes, %v", index, len(want), part, out.Len(), err)
		}
	}
	// a message cut short inside the attachment
	out := &bytes.Buffer{}
	part, err := MailParseAttachment(bytes.NewReader(message[:len(message)/2]), 0, out, nil)
	if err != nil || part == nil || !part.Damaged || out.Len() == 0 || !bytes.HasPrefix(want[0], out.Bytes()) {
		t.Errorf("a cut attachment: %+v, %d bytes, %v", part, out.Len(), err)
	}
	full := errors.New("synthetic: the disk is full")
	if part, err := MailParseAttachment(bytes.NewReader(message), 0, testMailFailingWriter{err: full}, nil); part != nil || !errors.Is(err, full) {
		t.Errorf("a writer that fails: %+v, %v", part, err)
	}
}

// A writer that takes nothing.
type testMailFailingWriter struct {
	err error
}

// See io.Writer.
func (self testMailFailingWriter) Write(data []byte) (int, error) {
	return 0, self.err
}

// A person saves each attachment Read lists, on the device that holds the mail and on the one paired with it: the same
// files, each under a name the folder did not hold, private to the person, and named by its whole path. What the message
// lacks, a folder that is not there and a receiver that is away leave the folder as it was.
func TestMailClientSavesTheAttachmentsItLists(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	message, want := testMailAttachmentMessage()
	pair.receiver.ingest.depositMessage(message)
	pair.receiver.ingestAll(pair.mailboxId)
	page, err := pair.receiver.client.List(ctx, &MailListArgs{})
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(page.Entries, func(entry *MailViewEntry) bool { return entry.Entry.GetSubject() == "Files" })
	if at < 0 {
		t.Fatalf("the message is not listed among %d", len(page.Entries))
	}
	args := MailAttachmentArgs{Month: MailYearMonthOf(page.Entries[at].Entry.GetTime()), Id: mailEntryId(page.Entries[at].Entry)}
	names := []string{"report.pdf", "résumé.csv", "attachment-3.eml", "broken.bin"}
	for host, client := range map[string]*MailClient{"receiver": pair.receiver.client, "paired": pair.paired.client} {
		folder := t.TempDir()
		read, err := client.Read(ctx, &MailReadArgs{Month: args.Month, Id: args.Id})
		if err != nil || len(read.Attachments) != len(want) {
			t.Fatalf("%s: the read %+v: %v", host, read, err)
		}
		kept := []string{}
		for round := 1; round <= 2; round++ {
			for index, bytesWanted := range want {
				args.Index = index
				saved, err := client.SaveAttachment(ctx, &args, folder)
				if err != nil {
					t.Fatalf("%s: attachment %d: %v", host, index, err)
				}
				name := names[index]
				if 1 < round {
					extension := filepath.Ext(name)
					name = fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(name, extension), round, extension)
				}
				if saved.Name != name || saved.Path != filepath.Join(folder, name) || saved.Type != read.Attachments[index].Type ||
					saved.ByteCount != int64(len(bytesWanted)) || saved.Damaged != (index == 3) {
					t.Errorf("%s: attachment %d saved as %+v, want %s", host, index, saved, name)
				}
				contents, err := os.ReadFile(saved.Path)
				if err != nil || !bytes.Equal(contents, bytesWanted) {
					t.Errorf("%s: %s holds %d bytes, want %d: %v", host, name, len(contents), len(bytesWanted), err)
				}
				if info, err := os.Stat(saved.Path); err != nil || (runtime.GOOS != "windows" && info.Mode() != 0o600) {
					t.Errorf("%s: %s: %v, %v", host, name, info, err)
				}
				kept = append(kept, name)
			}
		}
		slices.Sort(kept)
		args.Index = len(want)
		if _, err := client.SaveAttachment(ctx, &args, folder); !errors.Is(err, ErrMailViewEntryAbsent) {
			t.Errorf("%s: an attachment the message lacks: %v", host, err)
		}
		absent := args
		absent.Id = NewId()
		if _, err := client.SaveAttachment(ctx, &absent, folder); !errors.Is(err, ErrMailViewEntryAbsent) {
			t.Errorf("%s: a message nobody sent: %v", host, err)
		}
		args.Index = -1
		if _, err := client.SaveAttachment(ctx, &args, folder); !errors.Is(err, ErrMailClientInvalid) {
			t.Errorf("%s: an attachment before the first: %v", host, err)
		}
		args.Index = 0
		if _, err := client.SaveAttachment(ctx, &args, "a folder"); !errors.Is(err, ErrMailClientInvalid) {
			t.Errorf("%s: a folder without its whole path: %v", host, err)
		}
		missing := filepath.Join(folder, "missing")
		if _, err := client.SaveAttachment(ctx, &args, missing); !errors.Is(err, ErrMailAttachmentFolder) || strings.Contains(err.Error(), folder) {
			t.Errorf("%s: a folder that is not there: %v", host, err)
		}
		if client == pair.paired.client {
			pair.link.set(false, true)
			_, err := client.SaveAttachment(ctx, &args, folder)
			if _, offline := EvsHolderOfflineOf(err); !offline {
				t.Errorf("the receiver is away: %v", err)
			}
			pair.link.set(true, true)
		}
		if stands := testMailFolderNames(t, folder); !slices.Equal(stands, kept) {
			t.Errorf("%s: the folder holds %q, want %q", host, stands, kept)
		}
	}
}

// A receiver whose answer ends before the bytes it counted, as when its link drops midway, leaves no file at the paired
// device, whose person would take a cut one for whole.
func TestMailClientSavesNoCutAttachment(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	message, _ := testMailAttachmentMessage()
	pair.receiver.ingest.depositMessage(message)
	pair.receiver.ingestAll(pair.mailboxId)
	page, err := pair.receiver.client.List(ctx, &MailListArgs{})
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(page.Entries, func(entry *MailViewEntry) bool { return entry.Entry.GetSubject() == "Files" })
	if at < 0 {
		t.Fatalf("the message is not listed among %d", len(page.Entries))
	}
	args := &MailAttachmentArgs{Month: MailYearMonthOf(page.Entries[at].Entry.GetTime()), Id: mailEntryId(page.Entries[at].Entry)}
	binding, _, err := pair.paired.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	caller := binding.Remote.(*mailRemoteTestBinding).caller
	whole, folder := caller.handler, t.TempDir()
	caller.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder := httptest.NewRecorder()
		whole.ServeHTTP(recorder, r)
		for name, values := range recorder.Header() {
			w.Header()[name] = values
		}
		w.WriteHeader(recorder.Code)
		w.Write(recorder.Body.Bytes()[:max(recorder.Body.Len()-10, 0)])
	})
	if saved, err := pair.paired.client.SaveAttachment(ctx, args, folder); err == nil {
		t.Errorf("a cut attachment is saved as %+v", saved)
	}
	if stands := testMailFolderNames(t, folder); len(stands) != 0 {
		t.Errorf("a save that failed leaves %q", stands)
	}
	caller.handler = whole
	if saved, err := pair.paired.client.SaveAttachment(ctx, args, folder); err != nil || saved.Name != "report.pdf" {
		t.Errorf("the next try saves %+v: %v", saved, err)
	}
}

// The names in folder, sorted.
func testMailFolderNames(t *testing.T, folder string) []string {
	t.Helper()
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	slices.Sort(names)
	return names
}

// A folder that holds every name a save may try refuses it and keeps what it holds.
func TestMailClientSavesNoAttachmentOverAFile(t *testing.T) {
	world := newMailClientTestWorld(t)
	folder := t.TempDir()
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	world.client.settings.AttachmentNameTryMaxCount = 2
	for _, name := range []string{"partial", "a.txt", "a (2).txt"} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if name, err := world.client.nameAttachment(root, "partial", "a.txt"); !errors.Is(err, ErrMailAttachmentFolder) || !errors.Is(err, fs.ErrExist) {
		t.Fatalf("named %q: %v", name, err)
	}
	for _, name := range []string{"partial", "a.txt", "a (2).txt"} {
		if contents, err := os.ReadFile(filepath.Join(folder, name)); err != nil || string(contents) != name {
			t.Errorf("%s holds %q: %v", name, contents, err)
		}
	}
}

// A sender's name becomes a file's: its last segment, with nothing a file system or Windows reads as more than a name.
func TestMailAttachmentFileNameIsAPlainName(t *testing.T) {
	long := strings.Repeat("é", 150)
	for _, named := range []struct {
		name string
		kind string
		want string
	}{
		{name: "report.pdf", want: "report.pdf"},
		{name: "/etc/passwd", want: "passwd"},
		{name: `..\..\Startup\run.bat`, want: "run.bat"},
		{name: "..", want: "attachment-5"},
		{name: "", want: "attachment-5"},
		{name: "", kind: "message/rfc822", want: "attachment-5.eml"},
		{name: "folder/", kind: "text/calendar", want: "attachment-5.ics"},
		{name: ".zshrc", want: "zshrc"},
		{name: "invoice.pdf. . ", want: "invoice.pdf"},
		{name: "a:b?.txt", want: "a_b_.txt"},
		{name: "con", want: "_con"},
		{name: "Com1.tar.gz", want: "_Com1.tar.gz"},
		{name: "console.txt", want: "console.txt"},
		{name: long + ".pdf", want: strings.Repeat("é", 98) + ".pdf"},
		{name: "a." + long, want: "a." + strings.Repeat("é", 99)},
	} {
		got := mailAttachmentFileName(&MailAttachmentPart{Name: named.name, Type: named.kind}, 4)
		if got != named.want || mailAttachmentNameMaxByteCount < len(got) {
			t.Errorf("%q becomes %q, want %q", named.name, got, named.want)
		}
	}
}
