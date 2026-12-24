package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A mailbox whose message carries files.
type testUrMailSaveClient struct {
	urMailInboxClient
	files []*testUrMailSaveFile

	stateLock sync.Mutex
	// CheckMessage's answer, asked from a file's second part on
	goneErr error
}

type testUrMailSaveFile struct {
	sidecar.MailSentFile
	data []byte
}

func (self *testUrMailSaveClient) ReadSent(ctx context.Context, ref sidecar.MailMessageRef) (*sidecar.MailSentMessage, error) {
	message := &sidecar.MailSentMessage{Trust: sidecar.MailTrustUntrusted, FileCount: len(self.files)}
	for i, file := range self.files {
		file.Number, file.ByteCount = i+1, int64(len(file.data))
		message.Files = append(message.Files, &file.MailSentFile)
	}
	return message, nil
}

func (self *testUrMailSaveClient) OpenFile(ctx context.Context, ref sidecar.MailMessageRef, number int) (*sidecar.MailOpenedFile, error) {
	if len(self.files) < number {
		return nil, sidecar.ErrMailClientInvalid
	}
	file := self.files[number-1]
	return &sidecar.MailOpenedFile{MailSentFile: file.MailSentFile, Trust: sidecar.MailTrustUntrusted, Bytes: sidecar.BlobOf(file.data)}, nil
}

func (self *testUrMailSaveClient) CheckMessage(ctx context.Context, ref sidecar.MailMessageRef) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.goneErr
}

// A ur on a mailbox whose message carries files, and the message's id.
func startTestUrMailSave(t *testing.T, files ...*testUrMailSaveFile) (*urCli, *testUrMailTerminal, *testUrMailSaveClient, string) {
	t.Helper()
	client := newTestUrMailTerminalClient()
	mailbox := &testUrMailSaveClient{urMailInboxClient: &client.inbox, files: files}
	client.urMailInboxClient = mailbox
	cli, terminal := startTestUrMailTerminal(t, client, nil)
	return cli, terminal, mailbox, client.inbox.read.Id
}

func testUrMailSaveNames(t *testing.T, folder string) []string {
	t.Helper()
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// Every file comes whole, for the person alone to read, and over no other: a name that is taken gets a number, a link
// that stands there leads nowhere, and ur says which file can run code or isn't what its name says.
func TestUrMailSaveWritesEveryFile(t *testing.T) {
	folder, elsewhere := t.TempDir(), filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(filepath.Join(folder, "lease.pdf"), []byte("mine"), 0600); err != nil {
		t.Fatal(err)
	}
	linked := os.Symlink(elsewhere, filepath.Join(folder, "photo.png")) == nil
	files := []*testUrMailSaveFile{
		{MailSentFile: sidecar.MailSentFile{Name: "lease.pdf"}, data: testUrMailFile()},
		{MailSentFile: sidecar.MailSentFile{Name: "lease.pdf", Content: "text/html", Disagrees: true}, data: []byte("second")},
		{MailSentFile: sidecar.MailSentFile{Name: "setup.exe", Runs: true}, data: []byte("third")},
		{MailSentFile: sidecar.MailSentFile{Name: "photo.png"}, data: []byte("fourth")},
		{MailSentFile: sidecar.MailSentFile{Name: "empty"}},
	}
	cli, terminal, _, id := startTestUrMailSave(t, files...)
	if code := cli.main(t.Context(), []string{"ur", "mail", "save", id, "--into=" + folder}); code != urExitOk {
		_, stderr := terminal.output()
		t.Fatalf("exit %d: %s", code, stderr)
	}
	names := []string{"lease (2).pdf", "lease (3).pdf", "setup.exe", "photo (2).png", "empty"}
	if !linked {
		names[3] = "photo.png"
	}
	stdout, stderr := terminal.output()
	paths := []string{}
	for i, name := range names {
		path := filepath.Join(folder, name)
		paths = append(paths, path)
		if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, files[i].data) {
			t.Errorf("%s holds %d bytes, not %d (%v)", name, len(data), len(files[i].data), err)
		}
		if info, err := os.Stat(path); runtime.GOOS != "windows" && (err != nil || info.Mode().Perm() != 0600) {
			t.Errorf("%s has the mode %v (%v)", name, info.Mode(), err)
		}
	}
	if stdout != strings.Join(paths, "\n")+"\n" {
		t.Errorf("printed %q", stdout)
	}
	if !strings.Contains(stderr, "setup.exe can run code") || !strings.Contains(stderr, "lease (3).pdf is another kind of file than its name says: text/html") {
		t.Errorf("said %q", stderr)
	}
	if data, err := os.ReadFile(filepath.Join(folder, "lease.pdf")); err != nil || string(data) != "mine" {
		t.Errorf("the file that was there holds %q (%v)", data, err)
	}
	if _, err := os.Lstat(elsewhere); err == nil {
		t.Error("a file was written through a link")
	}
}

// Every saved file is marked as one from the internet, once it is whole. Where the disk keeps no mark the file stays, and
// ur says so in one line for each.
func TestUrMailSaveMarksEveryFile(t *testing.T) {
	folder := t.TempDir()
	cli, terminal, _, id := startTestUrMailSave(t,
		&testUrMailSaveFile{MailSentFile: sidecar.MailSentFile{Name: "lease.pdf"}, data: testUrMailFile()},
		&testUrMailSaveFile{MailSentFile: sidecar.MailSentFile{Name: "photo.png"}, data: []byte("second")},
	)
	marked := []string{}
	cli.markFileFromInternet = func(path string) error {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Error(err)
		}
		marked = append(marked, filepath.Base(path))
		if filepath.Base(path) == "photo.png" {
			return errors.New("no marks here")
		}
		if !bytes.Equal(data, testUrMailFile()) {
			t.Errorf("%s was marked at %d bytes", path, len(data))
		}
		return nil
	}
	if code := cli.main(t.Context(), []string{"ur", "mail", "save", id, "--into=" + folder}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	_, stderr := terminal.output()
	if names := testUrMailSaveNames(t, folder); !slices.Equal(marked, names) || len(names) != 2 {
		t.Errorf("marked %v of %v", marked, names)
	}
	if strings.Count(stderr, "\n") != 1 || !strings.HasPrefix(stderr, "photo.png is saved, but this disk can't mark it") {
		t.Errorf("said %q", stderr)
	}
}

// One file is saved by its name or its number. A name several have, and one the message hasn't, save nothing and say
// what to type.
func TestUrMailSaveTakesTheFilesNamed(t *testing.T) {
	cli, terminal, _, id := startTestUrMailSave(t,
		&testUrMailSaveFile{MailSentFile: sidecar.MailSentFile{Name: "lease.pdf"}, data: []byte("first")},
		&testUrMailSaveFile{MailSentFile: sidecar.MailSentFile{Name: "photo.png"}, data: []byte("second")},
		&testUrMailSaveFile{MailSentFile: sidecar.MailSentFile{Name: "photo.png"}, data: []byte("third")},
	)
	for _, testCase := range []struct {
		files []string
		saved []string
		says  string
	}{
		{files: []string{"lease.pdf"}, saved: []string{"lease.pdf"}},
		{files: []string{"3", "lease.pdf", "3"}, saved: []string{"lease.pdf", "photo.png"}},
		{files: []string{"photo.png"}, says: "by its number: 2, 3"},
		{files: []string{"lease.pdf", "letter.pdf"}, says: "It has: 1 lease.pdf, 2 photo.png, 3 photo.png"},
		{files: []string{"4"}, says: "4: "},
	} {
		folder := t.TempDir()
		code := cli.main(t.Context(), append([]string{"ur", "mail", "save", id, "--into=" + folder}, testCase.files...))
		_, stderr := terminal.output()
		if names := testUrMailSaveNames(t, folder); !slices.Equal(names, testCase.saved) || (code == urExitOk) != (testCase.says == "") || !strings.Contains(stderr, testCase.says) {
			t.Errorf("%v: exit %d saved %v: %q", testCase.files, code, names, stderr)
		}
	}
}

// A file whose message is erased while it is read, one with a name that leads out of the folder or hides, and a message
// without files leave nothing behind.
func TestUrMailSaveLeavesNothingHalfDone(t *testing.T) {
	parent := t.TempDir()
	folder := filepath.Join(parent, "into")
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	cli, terminal, mailbox, id := startTestUrMailSave(t, &testUrMailSaveFile{MailSentFile: sidecar.MailSentFile{Name: "lease.pdf"}, data: testUrMailFile()})
	save := func(name string) {
		t.Helper()
		code := cli.main(t.Context(), []string{"ur", "mail", "save", id, "--into=" + folder})
		stdout, stderr := terminal.output()
		if names := append(testUrMailSaveNames(t, folder), testUrMailSaveNames(t, parent)...); code != urExitFailed || stdout != "" || !slices.Equal(names, []string{"into"}) {
			t.Errorf("%s: exit %d printed %q and left %v: %q", name, code, stdout, names, stderr)
		}
	}
	mailbox.goneErr = sidecar.ErrMailViewEntryAbsent
	save("an erased message")
	mailbox.goneErr = nil
	for _, name := range []string{"../lease.pdf", "/lease.pdf", `..\lease.pdf`, ".profile", "..", "c:lease.pdf", ""} {
		mailbox.files[0].Name = name
		save("the name " + name)
	}
	mailbox.files = nil
	save("no files")
	if code := cli.main(t.Context(), []string{"ur", "mail", "save", id, "--into=" + filepath.Join(parent, "none")}); code != urExitFailed {
		t.Errorf("a folder that isn't there: exit %d", code)
	}
}

// A file that takes the daemon long to read is asked for again.
func TestUrMailSaveAsksAgainForAFileStillBeingRead(t *testing.T) {
	file := &sidecar.MailSentFile{Number: 1, Name: "lease.pdf", ByteCount: 5}
	asked := atomic.Int64{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: urMethodMailReadSent, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &urMailReadSentReply{Message: &sidecar.MailSentMessage{Files: []*sidecar.MailSentFile{file}, FileCount: 1}}, nil
			}},
			{Name: urMethodMailReadFile, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if asked.Add(1) == 1 {
					return &urMailReadFileReply{Waiting: true}, nil
				}
				return &urMailReadFileReply{File: file, Data: []byte("first")}, nil
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	folder := t.TempDir()
	if code := cli.main(t.Context(), []string{"ur", "mail", "save", sidecar.MailMessageRef{Month: 202611, Id: sidecar.Id{0x4d, 1}}.String(), "--into=" + folder}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if data, err := os.ReadFile(filepath.Join(folder, "lease.pdf")); err != nil || string(data) != "first" || asked.Load() != 2 {
		t.Errorf("asked %d times, holds %q (%v)", asked.Load(), data, err)
	}
}
