//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

package sidecar

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
)

// A lease of several chunks of a blob, so it isn't in one piece anywhere.
func testMailFileLease() []byte {
	data := []byte("%PDF-1.7\n")
	for len(data) < 300*1024 {
		data = append(data, byte(len(data)), byte(len(data)>>8))
	}
	return data
}

// A message with files: a lease, a program under a document's name, a note in quoted-printable, one with no name, and
// a list's words after a file's own end.
func testMailFileMessage() []byte {
	encoded := func(data []byte) string {
		lines := &strings.Builder{}
		for text := base64.StdEncoding.EncodeToString(data); text != ""; {
			n := min(76, len(text))
			lines.WriteString(text[:n] + "\r\n")
			text = text[n:]
		}
		return lines.String()
	}
	return []byte("From: Lee <lee@post.example>\r\nTo: bo@acme.root.example\r\nSubject: Lease\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=m\r\n\r\n" +
		"--m\r\nContent-Type: text/plain\r\n\r\nThe files.\r\n" +
		"--m\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"../lease.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		encoded(testMailFileLease()) + "\r\n" +
		"--m\r\nContent-Type: application/pdf; name=\"invoice.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + encoded([]byte("MZ\x90\x00 a program")) + "\r\n" +
		"--m\r\nContent-Type: text/plain; name=note.txt\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\ncaf=C3=A9\r\n" +
		"--m\r\nContent-Type: image/png\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		encoded([]byte("\x89PNG\r\n\x1a\n")) + "\r\n___\r\nthe list\r\n" +
		"--m--\r\n")
}

func testMailFileLines(files []*MailSentFile) []string {
	lines := []string{}
	for _, file := range files {
		lines = append(lines, fmt.Sprintf("%d %s %s %d %s disagrees=%t runs=%t", file.Number, file.Name, file.Type, file.ByteCount, file.Content, file.Disagrees, file.Runs))
	}
	return lines
}

var testMailFileWant = []string{
	"1 lease.pdf application/pdf 307201 application/pdf disagrees=false runs=false",
	"2 invoice.pdf application/pdf 14 application/vnd.microsoft.portable-executable disagrees=true runs=true",
	"3 note.txt text/plain 5 text/plain disagrees=false runs=false",
	"4 file.png image/png 8 image/png disagrees=false runs=false",
}

// A message's files are listed with the size each is saved at and what its bytes are, each is opened whole, and none
// once the message is erased.
func TestMailFileOpens(t *testing.T) {
	world := newMailReadTestWorldOf(t, testMailFileMessage())
	ref := MailMessageRef{Month: world.month, Id: world.id}
	ctx := t.Context()
	message, err := world.client.ReadSent(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if lines := testMailFileLines(message.Files); message.Html || message.FileCount != 4 || !slices.Equal(lines, testMailFileWant) {
		t.Fatalf("%d files %q", message.FileCount, lines)
	}
	for number, want := range map[int][]byte{1: testMailFileLease(), 2: []byte("MZ\x90\x00 a program"), 3: []byte("café"), 4: []byte("\x89PNG\r\n\x1a\n")} {
		opened, err := world.client.OpenFile(ctx, ref, number)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(opened.Bytes.Reader())
		if err != nil || !bytes.Equal(got, want) || opened.MailSentFile != *message.Files[number-1] || opened.Trust != MailTrustUntrusted {
			t.Errorf("file %d: %d bytes of %+v: %v", number, len(got), opened.MailSentFile, err)
		}
		if err := opened.Close(); err != nil || opened.Close() != nil {
			t.Errorf("file %d was not given back: %v", number, err)
		}
	}
	for _, number := range []int{-1, 0, 5} {
		if _, err := world.client.OpenFile(ctx, ref, number); !errors.Is(err, ErrMailClientInvalid) {
			t.Errorf("file %d: %v", number, err)
		}
	}
	if err := world.client.CheckMessage(ctx, ref); err != nil {
		t.Error(err)
	}

	settings := DefaultMailSentSettings()
	settings.FileMaxCount = 2
	world.client.settings.Sent = settings
	if message, err := world.client.ReadSent(ctx, ref); err != nil || len(message.Files) != 2 || message.FileCount != 4 {
		t.Errorf("a list held to 2: %d of %d: %v", len(message.Files), message.FileCount, err)
	}

	world.store.erase(ref.Month, ref.Id)
	bodyReads := world.store.readCount()
	if _, err := world.client.OpenFile(ctx, ref, 1); !errors.Is(err, ErrMailViewEntryAbsent) || !errors.Is(world.client.CheckMessage(ctx, ref), ErrMailViewEntryAbsent) {
		t.Errorf("an erased message's file: %v", err)
	}
	if world.store.readCount() != bodyReads {
		t.Error("an erased message was read from the store")
	}
}

// Files come over the pairing as they are at the receiver, stay here for when it is away, and are judged again: what a
// receiver says makes no name less safe and no program less one.
func TestMailFileThroughThePairing(t *testing.T) {
	pair := newMailRemoteTestPairOf(t, testMailFileMessage())
	device := pair.paired.client
	ref := MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}
	ctx := t.Context()
	for _, online := range []bool{true, false} {
		pair.link.set(online, true)
		message, err := device.ReadSent(ctx, ref)
		if err != nil || !slices.Equal(testMailFileLines(message.Files), testMailFileWant) || message.FileCount != 4 {
			t.Fatalf("online %t: %v", online, err)
		}
		opened, err := device.OpenFile(ctx, ref, 1)
		if err != nil {
			t.Fatalf("online %t: %v", online, err)
		}
		got, err := io.ReadAll(opened.Bytes.Reader())
		if err != nil || !bytes.Equal(got, testMailFileLease()) || opened.MailSentFile != *message.Files[0] || opened.Trust != MailTrustUntrusted {
			t.Errorf("online %t: %d bytes of %+v: %v", online, len(got), opened.MailSentFile, err)
		}
		opened.Close()
	}
	pair.link.set(true, true)
	if _, err := device.OpenFile(ctx, ref, 9); !errors.Is(err, ErrMailClientInvalid) {
		t.Errorf("a file the message has not: %v", err)
	}

	files := []*MailSentFile{{Number: 1, Name: "..\\photo\u202egpj.exe", Type: "image/jpeg\r\n", ByteCount: 3}}
	if !mailFilesValid(files, 2) || files[0].Name != "photogpj.exe" || !files[0].Runs || files[0].Type != "image/jpeg" {
		t.Errorf("a file from the receiver: %+v", files[0])
	}
	for name, files := range map[string][]*MailSentFile{
		"no file": {nil}, "another's number": {{Number: 2, Name: "a"}}, "a size below none": {{Number: 1, Name: "a", ByteCount: -1}},
		"more than fit": {{Number: 1}, {Number: 2}, {Number: 3}},
	} {
		if mailFilesValid(files, 2) {
			t.Errorf("%s was taken", name)
		}
	}
	// a file's own bytes are no part of what crosses as its description
	encoded, err := json.Marshal(&MailOpenedFile{Bytes: BlobOf([]byte("the bytes"))})
	if err != nil || strings.Contains(string(encoded), "Bytes") {
		t.Errorf("a description holds %s: %v", encoded, err)
	}
}
