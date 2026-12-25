//go:build !js

package storageengines

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The bytes of a size, the same ones each time.
func testWholeContent(byteCount int) []byte {
	content := make([]byte, 0, byteCount+sha256.Size)
	for i := 0; len(content) < byteCount; i += 1 {
		block := sha256.Sum256(fmt.Appendf(nil, "%d of %d", i, byteCount))
		content = append(content, block[:]...)
	}
	return content[:byteCount]
}

func testWholeSum(content []byte) string {
	return fmt.Sprintf("%d bytes %x", len(content), sha256.Sum256(content))
}

// Every version of every file under directory.
func (self *testIsland) readDirectory(held map[string]string, repo *sidecar.EvsRepo, directory string) {
	self.t.Helper()
	listing, err := repo.List(self.ctx, &sidecar.EvsReadArgs{Path: directory, Fresh: true})
	if errors.Is(err, sidecar.ErrEvsPathAbsent) {
		// nothing was ever written there
		return
	}
	if err != nil {
		self.t.Fatalf("the files of %s/%s: %v", repo.RepoId(), directory, err)
	}
	for _, entry := range listing.Entries {
		name := path.Join(directory, string(entry.Name))
		if entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			self.readDirectory(held, repo, name)
			continue
		}
		history, err := repo.History(self.ctx, &sidecar.EvsReadArgs{Path: name, Fresh: true})
		if err != nil {
			self.t.Fatalf("the versions of %s: %v", name, err)
		}
		for _, version := range history.Versions {
			key := fmt.Sprintf("%s/%s@%d", repo.RepoId(), name, version.Version)
			if version.Removed {
				held[key] = "removed"
				continue
			}
			var content bytes.Buffer
			if _, err := repo.ReadVersion(self.ctx, &sidecar.EvsReadArgs{Path: name, Version: version.Version, Fresh: true}, &content); err != nil {
				self.t.Fatalf("%s: %v", key, err)
			}
			held[key] = testWholeSum(content.Bytes())
		}
	}
}

// Every message, in Trash or not, with its text and its files.
func (self *testIsland) readMail(held map[string]string, mail *sidecar.MailClient) {
	self.t.Helper()
	for name, folder := range map[string]sidecar.MailFolder{"mail": sidecar.MailFolderAll, "trash": sidecar.MailFolderTrash} {
		page, err := mail.ListSelected(self.ctx, nil, &sidecar.MailListArgs{Folder: folder, Limit: 100})
		if err != nil {
			self.t.Fatalf("the list of %s: %v", name, err)
		}
		for _, message := range page.Messages {
			ref, err := sidecar.ParseMailMessageRef(message.Id)
			if err != nil {
				self.t.Fatal(err)
			}
			read, err := mail.ReadMessage(self.ctx, ref)
			if err != nil {
				self.t.Fatalf("%q: %v", message.Subject, err)
			}
			key := name + " " + message.Id
			held[key] = fmt.Sprintf("%s, %s, %d, trash %t: %s", read.From, read.Subject, read.TimeMillis, read.Trash, read.Text)
			for i, attachment := range read.Attachments {
				opened, err := mail.OpenFile(self.ctx, ref, i+1)
				if err != nil {
					self.t.Fatalf("%q's file %s: %v", message.Subject, attachment.Name, err)
				}
				content, err := io.ReadAll(opened.Bytes.Reader())
				if err := errors.Join(err, opened.Close()); err != nil {
					self.t.Fatal(err)
				}
				held[fmt.Sprintf("%s file %d", key, i+1)] = attachment.Name + ", " + testWholeSum(content)
			}
		}
	}
}

// All that the person has here: every version of every file of theirs, every message's own file, and the mail as they read
// it. What the devices keep about themselves is left out, since another device writes its own.
func (self *testIsland) everything(mail *sidecar.MailClient) map[string]string {
	self.t.Helper()
	client, err := self.running.ConfigFollower().WaitStanding(self.ctx)
	if err != nil {
		self.t.Fatal(err)
	}
	acl, err := client.State().Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	held := map[string]string{}
	for _, repoId := range acl.RepoIds() {
		switch acl.Repo(repoId).GetKind() {
		case protocol.RepoKind_REPO_KIND_GENERAL:
			self.readDirectory(held, self.evs().Repo(repoId), "")
		case protocol.RepoKind_REPO_KIND_MAILBOX:
			self.readDirectory(held, self.evs().Repo(repoId), "m")
		}
	}
	self.readMail(held, mail)
	return held
}

// The person's yes to their own address, which a host's gate would ask for.
type testYesGate struct{}

func (testYesGate) Authorize(ctx context.Context, action *sidecar.SidecarAction, decision *bridge.Signed) error {
	key := action.PayloadSha256()
	effectRef, err := action.Effect.Run(ctx, key[:])
	if err != nil {
		return err
	}
	action.Outcome = &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeDone, EffectRef: effectRef}
	return nil
}

// The mail of this device, once it is on.
func (self *testIsland) mail() *sidecar.MailClient {
	self.t.Helper()
	mail, err := self.running.Mail()
	if err != nil {
		self.t.Fatal(err)
	}
	// it runs as one of the device's components, which the app adds
	if _, err := self.running.AddComponent(mail); err != nil {
		self.t.Fatalf("the mail's start: %v", err)
	}
	for {
		if _, err = mail.Enable(self.ctx); err == nil {
			return mail
		}
		select {
		case <-self.ctx.Done():
			self.t.Fatalf("the mail didn't come on: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Three messages, which came in: one with a file, and one that the person put in Trash.
func (self *testIsland) receiveMail(mail *sidecar.MailClient) {
	self.t.Helper()
	defer self.running.InstallGate(testYesGate{})()
	var address *sidecar.MailAddressLookup
	var err error
	self.until("the network has its name", func() bool {
		address, err = mail.CreateAlias(self.ctx, &sidecar.MailAliasCreateArgs{LocalPart: "ann"})
		self.lastErr = err
		return !errors.Is(err, sidecar.ErrMailConfigNoZone)
	})
	if err != nil {
		self.t.Fatalf("the address: %v", err)
	}
	attachment := base64.StdEncoding.EncodeToString(testWholeContent(200_001))
	lines := strings.Builder{}
	for line := range slices.Chunk([]byte(attachment), 76) {
		lines.Write(line)
		lines.WriteString("\r\n")
	}
	head := "From: " + address.Address + "\r\nTo: " + address.Address + "\r\nMIME-Version: 1.0\r\n"
	for _, message := range []string{
		head + "Subject: Kept\r\nContent-Type: text/plain\r\n\r\nThe message that stays.\r\n",
		head + "Subject: With a file\r\nContent-Type: multipart/mixed; boundary=m\r\n\r\n--m\r\nContent-Type: text/plain\r\n\r\nThe plan.\r\n" +
			"--m\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"plan.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
			lines.String() + "--m--\r\n",
		head + "Subject: Put in Trash\r\nContent-Type: text/plain\r\n\r\nThe message in Trash.\r\n",
	} {
		plaintext, err := sidecar.MailSameNetworkDeposit([]byte(message), address.Address, []string{address.Address})
		if err != nil {
			self.t.Fatal(err)
		}
		if _, err := self.evs().Repo(address.MailboxRepoId).Deposit(self.ctx, &sidecar.EvsDepositArgs{Body: bytes.NewReader(plaintext), Size: int64(len(plaintext))}); err != nil {
			self.t.Fatalf("a message's delivery: %v", err)
		}
	}
	var page *sidecar.MailInboxPage
	self.until("the three messages are in", func() bool {
		page, err = mail.ListSelected(self.ctx, nil, &sidecar.MailListArgs{Folder: sidecar.MailFolderAll, Limit: 100})
		self.lastErr = err
		return err == nil && len(page.Messages) == 3
	})
	for _, message := range page.Messages {
		if message.Subject != "Put in Trash" {
			continue
		}
		ref, err := sidecar.ParseMailMessageRef(message.Id)
		if err != nil {
			self.t.Fatal(err)
		}
		inTrash := true
		if _, err := mail.SetMessageFlags(self.ctx, []sidecar.MailMessageRef{ref}, &sidecar.MailInboxFlags{Trash: &inTrash}); err != nil {
			self.t.Fatal(err)
		}
	}
	self.until("one message is in Trash", func() bool {
		page, err = mail.ListSelected(self.ctx, nil, &sidecar.MailListArgs{Folder: sidecar.MailFolderTrash, Limit: 100})
		return err == nil && len(page.Messages) == 1
	})
}

// The export in root as a browser saves one: two .tar files, each with whole files of it, beside a file that is none of it.
func packTestExport(t *testing.T, root string) string {
	t.Helper()
	names := []string{}
	if err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			names = append(names, name)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(names) < 4 {
		t.Fatalf("an export of %d files", len(names))
	}
	parts := t.TempDir()
	if err := os.WriteFile(filepath.Join(parts, "photo.jpg"), []byte("none of the export's"), 0o600); err != nil {
		t.Fatal(err)
	}
	half := len(names) / 2
	for i, held := range [][]string{names[:half], names[half:]} {
		file, err := os.Create(filepath.Join(parts, fmt.Sprintf("export-%d.tar", i+1)))
		if err != nil {
			t.Fatal(err)
		}
		archive := tar.NewWriter(file)
		for _, name := range held {
			content, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			inside, err := filepath.Rel(root, name)
			if err != nil {
				t.Fatal(err)
			}
			if err := archive.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: filepath.ToSlash(inside), Mode: 0o600, Size: int64(len(content))}); err != nil {
				t.Fatal(err)
			}
			if _, err := archive.Write(content); err != nil {
				t.Fatal(err)
			}
		}
		if err := errors.Join(archive.Close(), file.Close()); err != nil {
			t.Fatal(err)
		}
	}
	return parts
}

// A copy of parts with a span changed in the middle of its largest part. No padding in a .tar is as long as the span.
func damageTestExport(t *testing.T, parts string) string {
	t.Helper()
	damaged := t.TempDir()
	largest, largestByteCount := "", 0
	for _, name := range []string{"export-1.tar", "export-2.tar"} {
		content, err := os.ReadFile(filepath.Join(parts, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(damaged, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
		if largestByteCount < len(content) {
			largest, largestByteCount = filepath.Join(damaged, name), len(content)
		}
	}
	content, err := os.ReadFile(largest)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 1024 {
		content[len(content)/2+i] ^= 1
	}
	if err := os.WriteFile(largest, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return damaged
}

// A person's only device is gone. From its export and the 12 words a new one gets back every version of every file and every
// message, also the one in Trash and the one with a file, though the restore was cut, given up and cut again on the way, and
// the app was closed in the middle.
func TestAnExportBringsBackEveryFileAndMessage(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 9*time.Minute)
	defer cancel()
	// it outlives ctx, so that a wait that ran out can say where the device stands
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.NewId()
	api.SetPersonalOwner(networkId, sidecar.NewId())
	// the network's name, under which its mail addresses are
	api.ServeService("dns", http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.Path != sidecar.DnsZonePath {
			http.NotFound(writer, request)
			return
		}
		json.NewEncoder(writer).Encode(&sidecar.DnsZone{NetworkId: networkId, Label: "abcdefghij", Root: "users.example"})
	}))
	stopTime := passTestTimeAt(ctx, net, restoreTestSecond)
	defer func() { stopTime() }()
	began := time.Now()
	step := func(name string) {
		t.Logf("%s after %s", name, time.Since(began).Round(time.Second))
	}

	lost := newTestIsland(t, ctx, net, networkId, "lost")
	lost.until("nobody started the network", func() bool {
		_, open := lost.running.NetworkStartStore()
		return open && lost.running.NetworkStart() == sidecar.SidecarNetworkStartAbsent
	})
	if err := lost.running.StartNetwork(ctx, sidecar.SidecarActConfirmed, func(context.Context) (*sidecar.SidecarAuthClientResult, error) {
		return nil, errors.New("a store's holder starts the network on the client it has")
	}); err != nil {
		t.Fatalf("the network's start: %v", err)
	}
	if _, err := lost.running.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatalf("the network's start: %v (%+v)", err, lost.running.ConfigFollower().Status())
	}
	newWords := func() string {
		t.Helper()
		code, err := sidecar.NewRecoveryCode(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		defer code.Erase()
		words, err := code.Words()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(words, " ")
	}
	enter := func(words string) *sidecar.RecoveryCode {
		t.Helper()
		code, err := sidecar.ParseRecoveryCode(words)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	words := newWords()
	if _, err := lost.running.BindRecoveryCode(ctx, enter(words), false, sidecar.SidecarActConfirmed, nil); err != nil {
		t.Fatalf("the words' binding: %v", err)
	}

	for _, files := range []map[string][]int{
		{"empty.txt": {0}, "note.txt": {11, 40, 7}, "a folder/below it/größer.bin": {65_537}, "large.bin": {3<<20 + 5, 1<<20 + 1}},
		{"note.txt": {1}},
	} {
		created, err := lost.evs().CreateRepo(ctx, &sidecar.EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL})
		if err != nil {
			t.Fatal(err)
		}
		for name, byteCounts := range files {
			for _, byteCount := range byteCounts {
				if _, err := lost.evs().Repo(created.RepoId()).Write(ctx, &sidecar.EvsWriteArgs{
					Path: name, Content: bytes.NewReader(testWholeContent(byteCount)), Size: int64(byteCount),
				}); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			}
		}
	}
	mail := lost.mail()
	lost.receiveMail(mail)
	before := lost.everything(mail)
	// 8 versions of 5 files, 3 messages, and the file of one
	if len(before) < 8+3+1 {
		t.Fatalf("the device had only %d: %q", len(before), before)
	}
	step("the storage is full")

	root := filepath.Join(t.TempDir(), "export")
	folder, err := sidecar.NewStorageDirFolder(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lost.running.StorageExport(ctx, folder, nil); err != nil {
		t.Fatalf("the export: %v", err)
	}
	lost.instance.Close()
	parts := packTestExport(t, root)
	step("the export is made")

	alone := newTestIsland(t, ctx, net, networkId, "alone")
	alone.untilPhase(sidecar.StorageRestoreAloneReady)
	run := alone.running.StorageRestoreAloneRun()
	check := func(directory string) error {
		t.Helper()
		folder, err := sidecar.NewStorageDirFolder(directory)
		if err != nil {
			t.Fatal(err)
		}
		if err := run.Check(folder, sidecar.SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		return run.Wait(ctx)
	}
	restore := func(words string) error {
		t.Helper()
		if err := run.Restore(ctx, enter(words), sidecar.SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		return run.Wait(ctx)
	}
	if err := check(damageTestExport(t, parts)); sidecar.StorageRestoreAloneReasonOf(err) != "files" || run.State().Export != nil {
		t.Fatalf("a damaged export: %v, %+v", err, run.State())
	}
	if err := check(parts); err != nil {
		t.Fatalf("the export's check: %v", err)
	}
	checked := run.State().Export
	if checked == nil || !checked.Room.Fits() || checked.ByteCount < 4<<20 || !checked.Summary.HasCode {
		t.Fatalf("what the check found: %+v", checked)
	}
	if err := restore(newWords()); sidecar.StorageRestoreAloneReasonOf(err) != "words_other" || run.State().Export == nil {
		t.Fatalf("another person's words: %v, %+v", err, run.State())
	}
	alone.untilPhase(sidecar.StorageRestoreAloneReady)

	// the restore ends as soon as something of it is written
	cut := func() {
		t.Helper()
		defer run.AddCallback(func() {
			if state := run.State(); state.Act == sidecar.StorageRestoreAloneActRestore && 0 < state.Progress.DoneByteCount {
				run.Cancel()
			}
		})()
		if err := restore(words); !errors.Is(err, context.Canceled) || run.State().Err != nil {
			t.Fatalf("a restore that was cancelled: %v, %+v", err, run.State())
		}
		alone.untilPhase(sidecar.StorageRestoreAloneStopped)
		standing, err := run.Standing(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if left := standing.Unfinished; left == nil || left.WrittenByteCount <= 0 || checked.ByteCount <= left.WrittenByteCount || !left.ExportTime.Equal(checked.Summary.Time) {
			t.Fatalf("what the cut restore left: %+v of %d", left, checked.ByteCount)
		}
	}
	cut()
	step("the restore is cut")
	// the app is closed there, and opens again: its store stays closed until the restore goes on or is given up
	if err := alone.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	alone.running = alone.instance.Sidecar(networkId)
	run = alone.running.StorageRestoreAloneRun()
	alone.untilPhase(sidecar.StorageRestoreAloneStopped)
	if err := run.GiveUp(ctx, sidecar.SidecarActConfirmed); err != nil {
		t.Fatalf("the give-up: %v", err)
	}
	// ready once the page's clients read that the network has no log
	alone.open()
	alone.untilPhase(sidecar.StorageRestoreAloneReady)
	if err := run.GiveUp(ctx, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageRecoveryAbsent) {
		t.Fatalf("a give-up of nothing: %v", err)
	}
	step("it is given up after a restart")

	if err := check(parts); err != nil {
		t.Fatal(err)
	}
	cut()
	// the page still has the export, and the same words go on
	if err := restore(words); err != nil || run.State().Export != nil {
		t.Fatalf("the restore that went on: %v, %+v", err, run.State())
	}
	step("it is restored")
	waiting := alone.untilPhase(sidecar.StorageRestoreAloneLocked)
	if waiting.AdmitsAt == nil {
		t.Fatalf("while it waits: %+v", waiting)
	}
	if err := run.GiveUp(ctx, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageRecoveryAbsent) {
		t.Fatalf("a give-up of the restored store: %v", err)
	}
	stopTime()
	net.Clock().AdvanceTo(*waiting.AdmitsAt)
	stopTime = passTestTimeAt(ctx, net, restoreTestSecond)
	alone.until("the device is let in", func() bool {
		_, status, err := alone.running.StorageRestoreAloneStatus(ctx)
		return err == nil && status != nil && status.Admitted
	})
	if done, err := alone.running.StorageRestoreAloneGoOn(ctx, enter(words), sidecar.SidecarActConfirmed, nil); err != nil || done.Phase != sidecar.SidecarRecoveryAnchored {
		t.Fatalf("the words after the wait: %+v %v", done, err)
	}
	alone.untilPhase(sidecar.StorageRestoreAloneNone)
	step("the device is in")

	restoredMail := alone.mail()
	alone.until("the mail is listed", func() bool {
		page, err := restoredMail.ListSelected(ctx, nil, &sidecar.MailListArgs{Folder: sidecar.MailFolderAll, Limit: 100})
		return err == nil && len(page.Messages) == 2
	})
	after := alone.everything(restoredMail)
	for name, want := range before {
		if got, ok := after[name]; !ok || got != want {
			t.Errorf("%s: %q, and before %q", name, got, want)
		}
	}
	for name := range after {
		if _, ok := before[name]; !ok {
			t.Errorf("%s wasn't there before", name)
		}
	}
}
