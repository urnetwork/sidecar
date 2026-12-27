//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The gate on a mailbox's vault/ files (mail_vault_gate.go), each way to a login's content that is no vault reader's:
// a read of a file by its path, an older version's, a waiting change's, an export, over the daemon's socket too, and
// git. Every planted secret is synthetic.

package sidecar

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What no reader but the vault's own may be handed, each a run of bytes a scan finds as it is.
var testMailVaultPlanted = []string{
	"planted-password-old-51c7", "planted-password-new-93e2", "planted-note-b80d", "planted-totp-secret-6f14", "planted-passkey-key-2a9b",
	"planted-reverse-key-e471",
}

// A login's file, password one of the planted ones.
func testMailVaultEntryBytes(t *testing.T, entryId Id, password string) []byte {
	t.Helper()
	content, err := proto.Marshal(&protocol.VaultEntry{
		EntryId: entryId.Bytes(), Title: "shop.example", Username: "pat", Password: password, Notes: testMailVaultPlanted[2],
		PasswordHistory: []string{testMailVaultPlanted[0]}, Totp: &protocol.VaultTotp{Secret: []byte(testMailVaultPlanted[3])},
		Passkey: &protocol.VaultPasskey{RpId: "shop.example", PrivateKey: []byte(testMailVaultPlanted[4])},
		State:   protocol.VaultEntryState_VAULT_ENTRY_LIVE,
	})
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// A mailbox with mail beside logins: one login written, changed, renamed within vault/ and then moved out of it, one
// that stands, and the vault's reverse alias key.
type testMailVaultMailbox struct {
	world *evsTestWorld
	// the login that moved: where it was written, renamed to, and moved out to
	firstPath, secondPath, outPath string
	// the login that stands
	standingPath string
	// a file of the mail that stays, and its contents by version
	mailPath string
	mail     []string
}

func newTestMailVaultMailbox(t *testing.T) *testMailVaultMailbox {
	t.Helper()
	world := newEvsTestWorld(t)
	world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	moving, standing := evsTestId("a login that moves"), evsTestId("a login that stands")
	mailbox := &testMailVaultMailbox{
		world: world, firstPath: MailVaultPath(moving), secondPath: "vault/zz/renamed", outPath: "kept/copy", standingPath: MailVaultPath(standing),
		mailPath: "forward", mail: []string{"the mail's first file", "the mail's second file"},
	}
	// each push names the directories that take a new child, from the root
	made := map[string]bool{}
	push := func(changes ...*evsTestChange) {
		t.Helper()
		added := map[string][]string{}
		for _, change := range changes {
			for path := change.path; path != "" && change.content != nil && !made[path]; {
				made[path] = true
				parent, name := "", path
				if cut := strings.LastIndex(path, "/"); 0 <= cut {
					parent, name = path[:cut], path[cut+1:]
				}
				added[parent] = append(added[parent], name)
				path = parent
			}
		}
		directories := []*evsTestChange{}
		for _, path := range slices.Sorted(maps.Keys(added)) {
			slices.Sort(added[path])
			directories = append(directories, &evsTestChange{path: path, children: added[path]})
		}
		world.push(append(directories, changes...)...)
	}
	slot := func() *Id { slotId := NewEvsSlotId(); return &slotId }
	first, second := testMailVaultEntryBytes(t, moving, testMailVaultPlanted[0]), testMailVaultEntryBytes(t, moving, testMailVaultPlanted[1])
	push(&evsTestChange{path: mailbox.mailPath, content: []byte(mailbox.mail[0])}, &evsTestChange{path: mailbox.firstPath, content: first, slotId: slot()})
	push(&evsTestChange{path: mailbox.firstPath, content: second, slotId: slot()})
	push(&evsTestChange{path: mailbox.firstPath}, &evsTestChange{path: mailbox.secondPath, content: second, slotId: slot()})
	push(&evsTestChange{path: mailbox.secondPath}, &evsTestChange{path: mailbox.outPath, content: second, slotId: slot()})
	// a push whose metadata opens, for a read that asks where the version came from
	sealed, err := EvsSealMetadata(evsTestKeys(t, world.repoId, world.generation).manifest, &protocol.EvsSealedMetadata{})
	if err != nil {
		t.Fatal(err)
	}
	world.nextMetadata = sealed
	push(&evsTestChange{path: mailbox.standingPath, content: testMailVaultEntryBytes(t, standing, testMailVaultPlanted[1]), slotId: slot()},
		&evsTestChange{path: MailReverseAliasKeyPath(), content: []byte(testMailVaultPlanted[5]), slotId: slot()})
	push(&evsTestChange{path: mailbox.mailPath, content: []byte(mailbox.mail[1])})
	return mailbox
}

// A device that writes the mailbox, as the member's own does: no read receipt stands in its way.
func (self *testMailVaultMailbox) device(t *testing.T) *evsTestClient {
	t.Helper()
	return self.world.reader(t, self.world.signer.sidecarId)
}

// Fails for each file under dir that holds a planted secret, as it is or deflated, as git keeps an object.
func testMailVaultScan(t *testing.T, dir string) {
	t.Helper()
	count := 0
	if err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		count += 1
		if inflated, err := zlib.NewReader(bytes.NewReader(content)); err == nil {
			whole, _ := io.ReadAll(inflated)
			content = append(content, whole...)
		}
		for _, planted := range testMailVaultPlanted {
			if bytes.Contains(content, []byte(planted)) {
				t.Errorf("%s holds %s", path, planted)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatalf("nothing under %s to scan", dir)
	}
}

// Checks an export's repository: no login in any tree or object, the mail whole in every version it had.
func (self *testMailVaultMailbox) checkExport(t *testing.T, dir string) {
	t.Helper()
	testMailVaultScan(t, dir)
	for _, line := range strings.Split(strings.TrimSpace(evsTestGit(t, dir, "log", "--format=", "--name-only", "main")), "\n") {
		if line = strings.TrimSpace(line); line != "" && line != self.mailPath {
			t.Errorf("a commit names %s", line)
		}
	}
	if content := evsTestGit(t, dir, "show", "main:"+self.mailPath); content != self.mail[1] {
		t.Errorf("the mail %q", content)
	}
	if content := evsTestGit(t, dir, "show", "main~5:"+self.mailPath); content != self.mail[0] {
		t.Errorf("the mail's first version %q", content)
	}
	evsTestGit(t, dir, "fsck", "--strict")
}

// A read by path of a login's file is refused at its newest and at an older version, whoever's device it is, and
// reads as before to the vault's own code, in a repo of another kind, and for the mail beside it.
func TestMailVaultFilesOpenToTheVaultAlone(t *testing.T) {
	mailbox := newTestMailVaultMailbox(t)
	repo := mailbox.device(t).client.Repo(mailbox.world.repoId)
	ctx := t.Context()
	reads := []*EvsReadArgs{
		{Path: mailbox.standingPath}, {Path: mailbox.standingPath, Provenance: true}, {Path: mailbox.standingPath, Fresh: true, NoWait: true},
		{Path: mailbox.firstPath, Version: 1}, {Path: mailbox.firstPath, Version: 2}, {Path: mailbox.secondPath, Version: 3},
		{Path: MailReverseAliasKeyPath()},
	}
	for _, args := range reads {
		out := &bytes.Buffer{}
		if _, err := repo.ReadHead(ctx, args, out); !errors.Is(err, ErrMailVaultClosed) || out.Len() != 0 {
			t.Errorf("%s version %d: %d bytes, %v", args.Path, args.Version, out.Len(), err)
		}
		if _, err := repo.ReadQueued(ctx, args, out); !errors.Is(err, ErrMailVaultClosed) || out.Len() != 0 {
			t.Errorf("%s version %d by the queue's read: %d bytes, %v", args.Path, args.Version, out.Len(), err)
		}
		if _, err := repo.ReadHead(withMailVaultReader(ctx, mailVaultReaderVault), args, out); err != nil || !bytes.Contains(out.Bytes(), []byte("planted-")) {
			t.Errorf("%s version %d by the vault: %d bytes, %v", args.Path, args.Version, out.Len(), err)
		}
	}
	standing := testMailVaultEntryBytes(t, evsTestId("a login that stands"), testMailVaultPlanted[1])
	oid, err := EvsGitBlobOid(bytes.NewReader(standing), int64(len(standing)))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := repo.Lookup(ctx, &EvsLookupArgs{Path: mailbox.standingPath, GitOid: &oid}); !errors.Is(err, ErrMailVaultClosed) {
		t.Errorf("a look-up told of a login's content: %+v, %v", result, err)
	}
	out := &bytes.Buffer{}
	if _, err := repo.ReadHead(ctx, &EvsReadArgs{Path: mailbox.mailPath}, out); err != nil || out.String() != mailbox.mail[1] {
		t.Errorf("the mail %q, %v", out, err)
	}
	// the vault family is the mailbox's: another repo's folder of the name is a folder
	mailbox.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_GENERAL
	out.Reset()
	if _, err := repo.ReadHead(ctx, &EvsReadArgs{Path: mailbox.secondPath, Version: 3}, out); err != nil || out.Len() == 0 {
		t.Errorf("a general repo's vault/ folder: %d bytes, %v", out.Len(), err)
	}
}

// The vault reads its own logins past the gate: the read of an entry alone, since the world serves no log, from which
// VaultEntry learns the erased ones first.
func TestMailVaultReadsItsLogins(t *testing.T) {
	mailbox := newTestMailVaultMailbox(t)
	vault, err := NewMailVault(&MailVaultArgs{
		Repo: mailbox.device(t).client.Repo(mailbox.world.repoId), OwnerMemberId: evsTestId("the owner"), SidecarId: mailbox.world.signer.sidecarId,
		Authority: testMailVaultConsent{}, Clock: clockOrReal(nil), Log: NewNoopLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	entry, _, err := vault.readEntry(t.Context(), evsTestId("a login that stands"))
	if err != nil || entry.GetPassword() != testMailVaultPlanted[1] {
		t.Fatalf("the vault's own read: %v, %v", entry, err)
	}
}

type testMailVaultConsent struct{}

func (self testMailVaultConsent) Consented(sidecarId Id, memberId Id) bool { return true }

// A change of a login that waits for the store's holder is as closed as the version it will be.
func TestMailVaultQueuedLoginIsClosed(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	writer.holder.goAway()
	path := MailVaultPath(evsTestId("a waiting login"))
	writer.queue(t, path, testMailVaultEntryBytes(t, evsTestId("a waiting login"), testMailVaultPlanted[1]), 1, nil)
	out := &bytes.Buffer{}
	args := &EvsReadArgs{Path: path, NoWait: true}
	if _, err := writer.repo.ReadQueued(t.Context(), args, out); !errors.Is(err, ErrMailVaultClosed) || out.Len() != 0 {
		t.Errorf("a waiting login: %d bytes, %v", out.Len(), err)
	}
	if _, err := writer.repo.ReadQueued(withMailVaultReader(t.Context(), mailVaultReaderVault), args, out); err != nil || out.Len() == 0 {
		t.Errorf("a waiting login by the vault: %d bytes, %v", out.Len(), err)
	}
}

// An export of a mailbox gives its mail in every version and no login: none that stands, was changed, was renamed or
// was moved out of vault/, in no tree, no commit and no object. It says that it left them out, and how many stand.
func TestEvsExportLeavesAMailboxsLoginsOut(t *testing.T) {
	mailbox := newTestMailVaultMailbox(t)
	dir := filepath.Join(t.TempDir(), "mailbox.git")
	result, err := mailbox.device(t).client.Repo(mailbox.world.repoId).Export(t.Context(), &EvsExportArgs{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	// the login at its place, the one moved out and the reverse alias key
	if len(result.Refs) != 1 || !result.Refs[0].LoginsLeftOut || result.Refs[0].Logins != 3 || result.Refs[0].Versions != 6 {
		t.Errorf("the export %+v", result.Refs)
	}
	mailbox.checkExport(t, dir)
	// another repo's folder of the name goes with its export
	mailbox.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_GENERAL
	general := filepath.Join(t.TempDir(), "general.git")
	if result, err = mailbox.device(t).client.Repo(mailbox.world.repoId).Export(t.Context(), &EvsExportArgs{Dir: general}); err != nil || result.Refs[0].LoginsLeftOut {
		t.Fatalf("a general repo's export: %+v, %v", result, err)
	}
	evsTestGit(t, general, "show", "main~5:"+mailbox.firstPath)
}

// One export of a mailbox, as whoever may use ur starts it: what it said, logged and raised, and the directory it was
// given, which a stopped one leaves as it found it.
type testMailVaultExport struct {
	dir    string
	result *EvsExportResult
	err    error
	log    *testLineLogger
	alarms []SidecarEvent
}

func newTestMailVaultExport(t *testing.T, writer *evsTestWriter, label string) *testMailVaultExport {
	t.Helper()
	reader := writer.provenanceReader(t, label)
	// the device that writes the mailbox, whose own reads need no receipt
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: writer.world.signer.sidecarId, ClientId: evsTestId(label)}
	reader.client.args.Identity = func() *SidecarIdentity { return identity }
	reader.client.EnableFormat2Reader()
	export := &testMailVaultExport{dir: filepath.Join(t.TempDir(), "mailbox.git"), log: &testLineLogger{}}
	reader.client.log = export.log
	export.result, export.err = reader.client.Repo(writer.world.repoId).Export(t.Context(), &EvsExportArgs{Dir: export.dir})
	export.alarms = reader.eventsOf(SidecarEventEvsAlarm)
	return export
}

// Checks an export that ended with loginCount logins left out: no planted secret in any object of any version, and none
// in what it logged.
func (self *testMailVaultExport) checkWhole(t *testing.T, loginCount int) *EvsExportedRef {
	t.Helper()
	if self.err != nil || len(self.result.Refs) != 1 || !self.result.Refs[0].LoginsLeftOut || self.result.Refs[0].Logins != loginCount {
		t.Fatalf("the export: %+v, %v", self.result, self.err)
	}
	testMailVaultScan(t, self.dir)
	evsTestGit(t, self.dir, "fsck", "--strict", "--no-dangling")
	self.checkQuiet(t)
	return self.result.Refs[0]
}

// Checks an export that stopped for a login it could not tell: it wrote nothing at all, raised no alarm, and names no
// secret and no path.
func (self *testMailVaultExport) checkStopped(t *testing.T) {
	t.Helper()
	if !errors.Is(self.err, ErrEvsExportLogin) || self.result != nil || len(self.alarms) != 0 {
		t.Errorf("the export: %+v, %v, %d alarms", self.result, self.err, len(self.alarms))
	}
	if _, err := os.Lstat(self.dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a stopped export left its directory: %v", err)
	}
	self.checkQuiet(t)
}

// Checks what the export said and logged: no planted secret, and no path under vault/ or kept/.
func (self *testMailVaultExport) checkQuiet(t *testing.T) {
	t.Helper()
	self.log.stateLock.Lock()
	defer self.log.stateLock.Unlock()
	for _, line := range append(slices.Clone(self.log.lines), fmt.Sprint(self.err)) {
		for _, word := range append(slices.Clone(testMailVaultPlanted), "vault/", "kept/") {
			if strings.Contains(line, word) {
				t.Errorf("the export says %q in %q", word, line)
			}
		}
	}
}

// Makes writer's repo the mailbox of its own member, whose devices alone may drop what is in it.
func testMailVaultOwnMailbox(writer *evsTestWriter) {
	config, deviceId, memberId := writer.world.config, writer.world.signer.sidecarId, evsTestId("the mailbox's owner")
	config.stateLock.Lock()
	defer config.stateLock.Unlock()
	config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	config.repo.OwnerMemberId = memberId.Bytes()
	config.repo.ConsentedSidecarIds = [][]byte{deviceId.Bytes()}
	config.rows = map[Id]*bridge.SidecarRow{deviceId: {SidecarId: deviceId.Bytes(), MemberId: memberId.Bytes()}}
}

// An export of a mailbox past files whose dropped versions evs withholds, small enough to stand in their entries. One
// that came before any login leaves its stub. A login's own, and any other's from the first login on, stops the export
// before it writes anything, with no alarm, and it goes on once evs serves them.
func TestEvsExportStopsAtAWithheldLogin(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	login := MailVaultPath(evsTestId("a login whose history goes"))
	writer.writeBeside(t, 0, map[string]string{"forward": "mail 1"})
	writer.writeBeside(t, 0, map[string]string{"forward": "mail 2", login: testMailVaultPlanted[0]})
	writer.writeBeside(t, 0, map[string]string{"late": "mail 1"})
	writer.writeBeside(t, 0, map[string]string{login: testMailVaultPlanted[1], "late": "mail 2"})
	for _, path := range []string{"forward", login, "late"} {
		writer.drop(t, server, path, true)
	}
	testMailVaultOwnMailbox(writer)

	before := newTestMailVaultExport(t, writer, "evs serves every entry").checkWhole(t, 1)
	writer.world.elides(t, "forward", 2)
	export := newTestMailVaultExport(t, writer, "evs withholds a file older than any login")
	if after := export.checkWhole(t, 1); after.Tip != before.Tip {
		t.Errorf("exported %x before evs withheld a file and %x after", before.Tip, after.Tip)
	}
	if stub := evsTestGit(t, export.dir, "show", "main~6:forward"); !strings.HasPrefix(stub, "ur-dropped ") {
		t.Errorf("a withheld file's stub %q", stub)
	}
	for _, path := range []string{login, "late"} {
		writer.world.elides(t, path, writer.newest(path))
		newTestMailVaultExport(t, writer, "evs withholds "+path).checkStopped(t)
		writer.world.elides(t, path, 0)
	}
	newTestMailVaultExport(t, writer, "evs serves the logins again").checkWhole(t, 1)
}

// A login's file that was empty once takes no other empty file out of a mailbox's export, and none of that file's later
// versions: every empty file has the same oid.
func TestEvsExportKeepsEmptyFilesPastAnEmptyLogin(t *testing.T) {
	writer, _, _ := newEvsTestDropPusher(t)
	login := MailVaultPath(evsTestId("a login that was empty once"))
	writer.writeBeside(t, 0, map[string]string{"forward": "mail 1"})
	writer.writeBeside(t, 0, map[string]string{login: "", "beside": ""})
	writer.writeBeside(t, 0, map[string]string{"later": ""})
	writer.writeBeside(t, 0, map[string]string{login: testMailVaultPlanted[0], "beside": "mail 2", "later": "mail 3"})
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX

	export := newTestMailVaultExport(t, writer, "an empty login")
	export.checkWhole(t, 1)
	for _, test := range []struct{ version, content string }{
		{version: "main~2:beside", content: ""},
		{version: "main~1:later", content: ""},
		{version: "main:beside", content: "mail 2"},
		{version: "main:later", content: "mail 3"},
	} {
		if content := evsTestGit(t, export.dir, "show", test.version); content != test.content {
			t.Errorf("%s holds %q, not %q", test.version, content, test.content)
		}
	}
}

// A program that may write files but not read a login tries to have an export write its password. It moves the login out
// of vault/, copies it, changes the moved file so that its newest version holds the password still, and drops the history
// of both places, after which evs withholds every version whose ids said that these files were a login. While evs serves
// them the export leaves all of it out. Once it withholds any, no export writes a file.
func TestEvsExportHoldsNoLoginMovedOutAndDropped(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	login, moved, copied := MailVaultPath(evsTestId("a login that is moved out")), "kept/moved", "kept/copy"
	password := testMailVaultPlanted[0]
	writer.writeBeside(t, 0, map[string]string{"forward": "mail 1"})
	writer.writeBeside(t, 0, map[string]string{login: password})
	writer.server.know(moved)
	if _, err := writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{
		{Path: login, Remove: true}, {Path: moved, Content: strings.NewReader(password)},
	}}); err != nil {
		t.Fatal(err)
	}
	writer.writeBeside(t, 0, map[string]string{copied: password})
	writer.writeBeside(t, 0, map[string]string{moved: "moved: " + password})
	for _, path := range []string{login, moved} {
		writer.drop(t, server, path, true)
	}
	testMailVaultOwnMailbox(writer)

	newTestMailVaultExport(t, writer, "evs serves every entry").checkWhole(t, 2)
	writer.world.elides(t, login, writer.newest(login))
	newTestMailVaultExport(t, writer, "evs withholds the login").checkStopped(t)
	writer.world.elides(t, moved, writer.newest(moved))
	newTestMailVaultExport(t, writer, "evs withholds the login and the moved file").checkStopped(t)
	writer.world.elides(t, login, 0)
	newTestMailVaultExport(t, writer, "evs withholds the moved file").checkStopped(t)
	writer.world.elides(t, moved, 0)
	newTestMailVaultExport(t, writer, "evs serves every entry again").checkWhole(t, 2)
}

// Copies of a login made in the push that writes it, and in the one that changes it, are left out wherever each stands
// in the push's order.
func TestEvsExportLeavesOutCopiesOfTheLoginsOwnPush(t *testing.T) {
	writer, _, _ := newEvsTestDropPusher(t)
	login := MailVaultPath(evsTestId("a login with copies"))
	writer.writeBeside(t, 0, map[string]string{"forward": "mail 1"})
	names := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	for push, secret := range testMailVaultPlanted[:2] {
		contents := map[string]string{login: secret}
		for _, name := range names {
			contents[fmt.Sprintf("%s%d", name, push)] = secret
		}
		writer.writeBeside(t, 0, contents)
	}
	// some sort before the login and some after, or the order proves nothing
	vault, firstCount := writer.world.tokens(mailVaultFamily), 0
	for _, name := range names {
		if writer.world.tokens(name+"0").Compare(vault) < 0 {
			firstCount += 1
		}
	}
	if firstCount == 0 || firstCount == len(names) {
		t.Fatalf("%d of %d copies stand before vault/ in the push", firstCount, len(names))
	}
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	newTestMailVaultExport(t, writer, "copies beside their login").checkWhole(t, 1+2*len(names))
}

// evs.export over the daemon's socket, as ur daemon serves it (cli/cmd_evs_repo.go) to any program of the person: one
// that names no agent, and one that says it is an agent. Neither gets a login, and neither does a program that asks
// for the file itself.
func TestMailVaultClosedToProgramsOverTheSocket(t *testing.T) {
	mailbox := newTestMailVaultMailbox(t)
	repo := mailbox.device(t).client.Repo(mailbox.world.repoId)
	started := startTestDaemon(t, nil)
	type params struct {
		Dir  string `json:"dir,omitempty"`
		Path string `json:"path,omitempty"`
	}
	for _, method := range []*DaemonMethod{
		{Name: "evs.export", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			args := &params{}
			if err := json.Unmarshal(call.Params, args); err != nil {
				return nil, err
			}
			return repo.Export(ctx, &EvsExportArgs{Dir: args.Dir})
		}},
		{Name: "evs.import", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			args := &params{}
			if err := json.Unmarshal(call.Params, args); err != nil {
				return nil, err
			}
			return repo.Import(ctx, &EvsImportArgs{Dir: args.Dir})
		}},
		{Name: "synthetic.read", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			args, out := &params{}, &bytes.Buffer{}
			if err := json.Unmarshal(call.Params, args); err != nil {
				return nil, err
			}
			_, err := repo.ReadHead(ctx, &EvsReadArgs{Path: args.Path}, out)
			return out.Bytes(), err
		}},
	} {
		if err := started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	for _, agent := range []string{"", "codex"} {
		client, err := DialDaemon(t.Context(), started.socketPath, &DaemonHello{Mode: DaemonModeControl, Version: testDaemonVersion, Agent: agent})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		dir := filepath.Join(t.TempDir(), "mailbox.git")
		if err := client.Call(t.Context(), "evs.export", &params{Dir: dir}, false, nil); err != nil {
			t.Fatalf("agent %q: %v", agent, err)
		}
		mailbox.checkExport(t, dir)
		var content []byte
		var refused *DaemonRpcError
		// what an export wrote does not come back in, where a login could stand outside vault/
		if err := client.Call(t.Context(), "evs.import", &params{Dir: dir}, false, nil); !errors.As(err, &refused) || !strings.Contains(refused.Message, ErrEvsMailboxImport.Error()) {
			t.Errorf("agent %q imported into a mailbox: %v", agent, err)
		}
		if err := client.Call(t.Context(), "synthetic.read", &params{Path: mailbox.standingPath}, false, &content); !errors.As(err, &refused) ||
			!strings.Contains(refused.Message, ErrMailVaultClosed.Error()) || len(content) != 0 {
			t.Errorf("agent %q read a login: %d bytes, %v", agent, len(content), err)
		}
	}
}

// Git takes nothing of a mailbox: no mount is made, a clone through git-remote-ur gets one sentence, as does one of a
// mount that stands from before, and ur git's own fetch refuses the remote.
func TestMailboxIsNoGitRemote(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	commit := publisher.commit(map[string]string{"README": "hello\n"})
	if _, err := publisher.publish("main", &commit); err != nil {
		t.Fatal(err)
	}
	world, client := publisher.writer.world, publisher.writer.test.client
	mounts, env := newEvsTestRemote(t, publisher)
	url := "ur://team.test/id:" + world.repoId.String()
	clone := func() (string, bool) {
		t.Helper()
		return evsTestGitWith(t, env, "clone", "-q", url, filepath.Join(t.TempDir(), "clone"))
	}
	refused := func(at string) {
		t.Helper()
		if out, ok := clone(); ok || !strings.Contains(out, ErrEvsMailboxGit.Error()) {
			t.Errorf("%s: %v %s", at, ok, out)
		}
	}
	world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	if _, err := mounts.Add(t.Context(), world.repoId, &EvsMountArgs{Dir: t.TempDir()}); !errors.Is(err, ErrEvsMailboxGit) {
		t.Errorf("a mount: %v", err)
	}
	if _, ok := mounts.Get(world.repoId); ok || len(mounts.List()) != 0 {
		t.Error("a refused mount stands")
	}
	refused("a clone")
	repository := &GitRepository{state: &gitRepositoryState{Remote: url}, evs: &GitEvsArgs{Evs: client}}
	if _, err := repository.Fetch(t.Context(), []string{"main"}); !errors.Is(err, ErrEvsMailboxGit) {
		t.Errorf("ur git's fetch: %v", err)
	}
	// a mount from before the refusal: the same repo read as a general one, then as the mailbox it is
	world.config.repo.Kind = protocol.RepoKind_REPO_KIND_GENERAL
	if out, ok := clone(); !ok {
		t.Fatalf("a general repo's clone: %s", out)
	}
	world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	refused("a clone of a mount that stands")
}

// A repo is mounted before its kind is known, and gives no byte until it is: neither to git, whose bare repository
// stays empty, nor to a read by path. A kind that turns out to be a mailbox closes the mount for good, and one that is
// not opens it.
func TestMountBeforeTheKindIsKnownGivesNothing(t *testing.T) {
	const planted = "planted-before-the-kind-4d1b"
	publisher := newEvsTestPublisher(t)
	commit := publisher.commit(map[string]string{"README": planted + "\n"})
	if _, err := publisher.publish("main", &commit); err != nil {
		t.Fatal(err)
	}
	world := publisher.writer.world
	row := world.config.repo
	mounts, env := newEvsTestRemote(t, publisher)
	url := "ur://team.test/id:" + world.repoId.String()
	clone := func() (string, bool) {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "clone")
		out, ok := evsTestGitWith(t, env, "clone", "-q", url, dir)
		if content, err := os.ReadFile(filepath.Join(dir, "README")); ok != (err == nil && string(content) == planted+"\n") {
			t.Errorf("a clone said %t and has %q, %v", ok, content, err)
		}
		return out, ok
	}
	world.config.repo = nil
	mount, err := mounts.Add(t.Context(), world.repoId, &EvsMountArgs{})
	if err != nil {
		t.Fatalf("a mount of a repo whose kind is not known yet: %v", err)
	}
	// nothing under the mount but git's own empty repository
	empty := func(when string) {
		t.Helper()
		if objects, ok := evsTestGitWith(t, env, "-C", mount.BareDir, "count-objects", "-v"); !ok || !strings.Contains(objects, "count: 0\n") || !strings.Contains(objects, "in-pack: 0\n") {
			t.Errorf("%s the mount holds objects: %s", when, objects)
		}
		if refs, ok := evsTestGitWith(t, env, "-C", mount.BareDir, "for-each-ref"); !ok || strings.TrimSpace(refs) != "" {
			t.Errorf("%s the mount holds refs: %s", when, refs)
		}
	}
	for _, path := range []string{"README", MailVaultPath(evsTestId("a login"))} {
		out := &bytes.Buffer{}
		if _, err := publisher.writer.repo.ReadHead(t.Context(), &EvsReadArgs{Path: path}, out); err == nil || out.Len() != 0 {
			t.Errorf("%s before the kind is known: %d bytes, %v", path, out.Len(), err)
		}
	}
	if err := mount.Sync().ReplayFollowed(t.Context()); err == nil {
		t.Error("a repo of unknown kind was replayed")
	}
	imported := &EvsImportArgs{Dir: mount.BareDir}
	if _, err := publisher.writer.repo.Import(t.Context(), imported); !errors.Is(err, ErrEvsNoConfig) {
		t.Errorf("an import before the kind is known: %v", err)
	}
	if out, ok := clone(); ok || !strings.Contains(out, "cannot be read from evs now") {
		t.Errorf("a clone before the kind is known: %t %s", ok, out)
	}
	empty("before the kind is known")

	mailbox := proto.Clone(row).(*protocol.AclRepo)
	mailbox.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	world.config.repo = mailbox
	if err := mount.Sync().ReplayFollowed(t.Context()); !errors.Is(err, ErrEvsMailboxGit) {
		t.Errorf("a mounted mailbox's replay: %v", err)
	}
	if _, err := publisher.writer.repo.Import(t.Context(), imported); !errors.Is(err, ErrEvsMailboxImport) {
		t.Errorf("an import into a mounted mailbox: %v", err)
	}
	if out, ok := clone(); ok || !strings.Contains(out, ErrEvsMailboxGit.Error()) {
		t.Errorf("a clone once it is a mailbox: %t %s", ok, out)
	}
	empty("once it is a mailbox")

	// the same mount of a repo that is no mailbox: what was refused above was refused for its kind alone
	world.config.repo = row
	if out, ok := clone(); !ok {
		t.Errorf("a clone once it is a general repo: %s", out)
	}
}

// A git push's history blobs name no path, so a mailbox's are refused whole.
func TestMailboxGivesNoUnnamedContent(t *testing.T) {
	mailbox := newTestMailVaultMailbox(t)
	repo := mailbox.device(t).client.Repo(mailbox.world.repoId)
	replayer := newEvsGitReplayer(repo, nil)
	update := &protocol.EvsGitUpdate{Blobs: []*protocol.EvsSealedBlob{{}}}
	if err := replayer.historyBlobs(t.Context(), nil, nil, update); !errors.Is(err, ErrMailVaultClosed) {
		t.Errorf("a mailbox's history blobs: %v", err)
	}
	if err := repo.checkMailVaultRead(t.Context(), &evsReadResult{}, &EvsVerifiedPath{}); !errors.Is(err, ErrMailVaultClosed) {
		t.Errorf("a file whose path nobody knows: %v", err)
	}
	deposit := &EvsVerifiedPath{}
	read := &evsReadResult{paths: []*evsReadPath{{token: EvsTokenPath{EvsToken{1}}}}, replies: []*EvsVerifiedPath{deposit}}
	if err := repo.checkMailVaultRead(t.Context(), read, deposit); err != nil {
		t.Errorf("a deposit: %v", err)
	}
}

// Only the functions named here say that they are a reader the gate lets through: a new one is added on purpose, with
// its reason in mail_vault_gate.go. A store that is one is made here alone too.
func TestMailVaultReadersAreTheseAlone(t *testing.T) {
	want := []string{
		"evs_drop_kept.go dropKeptWrites mailVaultReaderRewrite",
		"evs_plan.go readBaseKeys mailVaultReaderRewrite",
		"evs_prefix_repair.go repairPath mailVaultReaderRewrite",
		"evs_write_versionless.go SetVersioning mailVaultReaderRewrite",
		"mail_merge.go storageMergeMail mailVaultReaderMerge",
		"mail_store.go readContext withMailVaultReader",
		"mail_vault.go NewMailVault mailVaultReaderVault",
		"storage_back_mail.go newStorageBackMailSource mailVaultReaderMerge",
	}
	got := []string{}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		content, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, "_test.go") || name == "mail_vault_gate.go" || !bytes.Contains(content, []byte("ailVaultReader")) {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), name, content, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range parsed.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			names := map[string]bool{}
			ast.Inspect(function, func(node ast.Node) bool {
				if used, ok := node.(*ast.Ident); ok && (strings.HasPrefix(used.Name, "mailVaultReader") || used.Name == "withMailVaultReader") {
					names[used.Name] = true
				}
				return true
			})
			if 1 < len(names) {
				// the constant says which
				delete(names, "withMailVaultReader")
			}
			for used := range names {
				got = append(got, name+" "+function.Name.Name+" "+used)
			}
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("the readers of a mailbox's vault files are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
