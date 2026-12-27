// Files that go out with a message (cmd_mail_attach.go), and a message sent on (cmd_mail_write.go).

package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A mailbox that keeps what it was told to let go of.
type testUrMailDropClient struct {
	*testUrMailInboxClient
	dropped []sidecar.Id
}

func (self *testUrMailDropClient) DropDraft(ctx context.Context, id sidecar.Id) error {
	self.dropped = append(self.dropped, id)
	return nil
}

// A yes attaches exactly the files the question named and sends them, a no attaches none, and what was attached is let
// go of after. A message with a file needs no text.
func TestUrMailSendTakesFiles(t *testing.T) {
	sends := &testUrMailSends{outcomes: []string{"queued"}}
	client := newTestUrMailTerminalClient()
	drops := &testUrMailDropClient{testUrMailInboxClient: &client.inbox}
	client.urMailInboxClient = drops
	cli, terminal := startTestUrMailTerminal(t, client, sends.methods(), "n", "y")
	folder := t.TempDir()
	long, note := filepath.Join(folder, "long.bin"), filepath.Join(folder, "note.txt")
	whole := strings.Repeat("b", urMailAttachPartByteCount) + "end"
	for path, data := range map[string]string{long: whole, note: "a note"} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	send := func(args ...string) (int, string) {
		cli.stdin = strings.NewReader("")
		code := testUrRun(cli, append([]string{"mail", "send", "--to=ada@sender.example", "--from=bo@acme.root.example"}, args...)...)
		_, stderr := terminal.output()
		return code, stderr
	}
	files := []string{"--attach=" + long, "--attach=" + note}
	if code, stderr := send(files...); code != urExitOk || len(client.inbox.files) != 0 || len(sends.sent()) != 0 {
		t.Fatalf("a no: exit %d, %d files, %d sends: %s", code, len(client.inbox.files), len(sends.sent()), stderr)
	}
	if code, stderr := send(files...); code != urExitOk || len(sends.sent()) != 1 {
		t.Fatalf("a yes: exit %d, %d sends: %s", code, len(sends.sent()), stderr)
	}
	if !strings.Contains(terminal.tty.written.String(), ", with 2 files: long.bin, note.txt?") {
		t.Errorf("the question %q", terminal.tty.written.String())
	}
	sent := sends.sent()[0]
	if sent.DraftId == nil || len(sent.Files) != 2 || sent.Text != "" || !slices.Equal(drops.dropped, []sidecar.Id{*sent.DraftId}) {
		t.Fatalf("sent %+v, let go of %v", sent, drops.dropped)
	}
	for i, expected := range []string{" long.bin " + whole, " note.txt a note"} {
		if client.inbox.files[sent.Files[i].Id] != sent.DraftId.String()+expected {
			t.Errorf("file %d is another", i)
		}
	}
	// no text and no file, a folder, a file that isn't there: nobody is asked
	asked := terminal.tty.written.Len()
	for _, args := range [][]string{{}, {"--attach=" + folder}, {"--attach=" + filepath.Join(folder, "gone")}} {
		if code, _ := send(args...); code != urExitFailed {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if len(sends.sent()) != 1 || terminal.tty.written.Len() != asked {
		t.Errorf("%d sends, asked %q", len(sends.sent()), terminal.tty.written.String()[asked:])
	}
}

// More than a message takes is refused before anybody is asked.
func TestUrMailAttachmentsAreBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "note.txt")
	if err := os.WriteFile(path, []byte("a"), 0600); err != nil {
		t.Fatal(err)
	}
	most := sidecar.DefaultMailDraftSettings().FileMaxCount
	if files, err := urMailAttachmentsOf(slices.Repeat([]string{path}, most)); err != nil || len(files) != most {
		t.Fatalf("%d files: %v", len(files), err)
	}
	if _, err := urMailAttachmentsOf(slices.Repeat([]string{path}, most+1)); err == nil {
		t.Fatal("one more was taken")
	}
	if err := os.Truncate(path, sidecar.DefaultMailDraftSettings().FilesMaxByteCount+1); err != nil {
		t.Fatal(err)
	}
	if _, err := urMailAttachmentsOf([]string{path}); err == nil {
		t.Fatal("a file past the bound was taken")
	}
}

// A message sent on goes from the address it arrived at, with who sent it and its text below what the person wrote, and
// no control in it. From a category it goes from the person's own address.
func TestUrMailForward(t *testing.T) {
	sends := &testUrMailSends{outcomes: []string{"queued"}}
	client := newTestUrMailTerminalClient()
	cli, terminal := startTestUrMailTerminal(t, client, sends.methods(), "y", "y")
	forward := func(text string, args ...string) (int, string) {
		cli.stdin = strings.NewReader(text)
		code := testUrRun(cli, append([]string{"mail", "forward", client.inbox.read.Id}, args...)...)
		_, stderr := terminal.output()
		return code, stderr
	}
	if code, _ := forward("Look\n"); code != urExitFailed || terminal.tty.written.Len() != 0 {
		t.Fatalf("with nobody named: exit %d", code)
	}
	code, stderr := forward("Look\n", "--to=eve@third.example", "--no-files")
	if code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	sent := sends.sent()[0]
	if sent.From != "bo@acme.root.example" || !slices.Equal(sent.To, []string{"eve@third.example"}) || sent.Subject != "Fwd: "+testUrMailHostileShown || sent.InReplyTo != "" || len(sent.Files) != 0 {
		t.Errorf("sent %+v", sent)
	}
	if !strings.HasPrefix(sent.Text, "Look\n\n---------- Forwarded message ----------\nFrom: ") || !strings.Contains(sent.Text, "\nTo: bo@acme.root.example\n\nHello Bo\n") ||
		strings.Contains(sent.Text, "not for a person") || strings.ContainsFunc(sent.Text, func(r rune) bool { return r != '\n' && urSearchUnsafeRune(r) }) {
		t.Errorf("sent the text %q", sent.Text)
	}
	client.inbox.read.Attachments, client.inbox.read.AttachmentCount = nil, 0
	client.inbox.read.BurnerLabel, client.inbox.read.ReplyFrom, client.inbox.read.Subject = "otter-4821", "shop@otter-4821.acme.root.example", "FWD: Ferry times"
	if code, stderr := forward("", "--to=eve@third.example", "--from=desk@acme.root.example"); code != urExitOk || strings.Contains(stderr, "files") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if sent := sends.sent()[1]; sent.From != "desk@acme.root.example" || sent.Subject != "FWD: Ferry times" || !strings.HasPrefix(sent.Text, "---------- Forwarded message") {
		t.Errorf("sent %+v", sent)
	}
}

// The files of a message sent on go along with those that --attach adds, whole and named in the question. More than one
// message takes is refused before anybody is asked, and a file that changed meanwhile sends nothing.
func TestUrMailForwardTakesFiles(t *testing.T) {
	sends := &testUrMailSends{outcomes: []string{"queued"}}
	client := newTestUrMailTerminalClient()
	long := strings.Repeat("c", urMailFilePartByteCount) + "end"
	mailbox := &testUrMailSaveClient{urMailInboxClient: &client.inbox, files: []*testUrMailSaveFile{
		{MailSentFile: sidecar.MailSentFile{Name: "plan.pdf"}, data: []byte(long)}, {MailSentFile: sidecar.MailSentFile{Name: "empty.txt"}},
	}}
	client.urMailInboxClient = mailbox
	client.inbox.read.AttachmentCount = 2
	cli, terminal := startTestUrMailTerminal(t, client, sends.methods(), "y")
	path := filepath.Join(t.TempDir(), "note.txt")
	if err := os.WriteFile(path, []byte("a note"), 0600); err != nil {
		t.Fatal(err)
	}
	forward := func(args ...string) (int, string) {
		cli.stdin = strings.NewReader("")
		code := testUrRun(cli, append([]string{"mail", "forward", client.inbox.read.Id, "--to=eve@third.example"}, args...)...)
		_, stderr := terminal.output()
		return code, stderr
	}
	if code, stderr := forward("--attach=" + path); code != urExitOk || len(sends.sent()) != 1 {
		t.Fatalf("exit %d, %d sends: %s", code, len(sends.sent()), stderr)
	}
	if !strings.Contains(terminal.tty.written.String(), ", with 3 files: note.txt, plan.pdf, empty.txt?") {
		t.Errorf("the question %q", terminal.tty.written.String())
	}
	sent := sends.sent()[0]
	if sent.DraftId == nil || len(sent.Files) != 3 {
		t.Fatalf("sent %+v", sent)
	}
	for i, expected := range []string{" note.txt a note", " plan.pdf " + long, " empty.txt "} {
		if client.inbox.files[sent.Files[i].Id] != sent.DraftId.String()+expected {
			t.Errorf("file %d is another", i)
		}
	}
	asked := terminal.tty.written.Len()
	mailbox.files = slices.Repeat(mailbox.files, sidecar.DefaultMailDraftSettings().FileMaxCount)
	if code, stderr := forward(); code != urExitFailed || !strings.Contains(stderr, "--no-files") || terminal.tty.written.Len() != asked || len(sends.sent()) != 1 {
		t.Errorf("too many: exit %d, asked %q: %s", code, terminal.tty.written.String()[asked:], stderr)
	}
}
