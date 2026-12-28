//go:build !js && !sidecar_http && !ios_extension

// What the parts of a takeout write, by their plain functions and over a store's folder of files.

package sidecar

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A walk that keeps what it is given.
type testTakeoutWalk struct {
	takeoutWalking
	items []*takeoutItem
}

func newTestTakeoutWalk() *testTakeoutWalk {
	self := &testTakeoutWalk{}
	self.left = map[TakeoutLeftKind]int64{}
	self.onVisit = func(item *takeoutItem) error {
		self.items = append(self.items, item)
		return nil
	}
	return self
}

// The files of a folder as they stand, in one order, a directory's before what follows it by name: none that was removed,
// each with its version and its time, and what a file is called where its name can't be a file's.
func TestTakeoutFilesOfAFolder(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "", children: []string{"notes/", "notes.txt"}}, &evsTestChange{path: "notes", children: []string{"a.txt"}},
		&evsTestChange{path: "notes/a.txt", content: []byte("one")}, &evsTestChange{path: "notes.txt", content: []byte("beside")})
	world.push(&evsTestChange{path: "", children: []string{"gone.txt"}},
		&evsTestChange{path: "notes/a.txt", content: []byte("two")}, &evsTestChange{path: "gone.txt", content: []byte("gone")})
	world.push(&evsTestChange{path: "notes", children: []string{"what: when?"}},
		&evsTestChange{path: "gone.txt"}, &evsTestChange{path: "notes/what: when?", content: []byte("three")})
	repo := world.reader(t, evsTestId("takeout")).client.Repo(world.repoId)
	walk := newTestTakeoutWalk()
	files := &takeoutRefFiles{
		repo: repo, refName: EvsMainRefName, erased: "0", walk: walk, names: newTakeoutNames(), folder: "Files/Home", key: takeoutKey(TakeoutPartFiles, "home/"),
	}
	if err := files.directory(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if len(walk.unreads) != 0 {
		t.Errorf("unread: %+v", walk.unreads[0])
	}
	got := []string{}
	for _, item := range walk.items {
		out := &bytes.Buffer{}
		if err := item.write(t.Context(), out); err != nil {
			t.Fatal(err)
		}
		got = append(got, item.stamp+" "+cmp.Or(item.original, item.name)+" "+out.String())
		if item.time.IsZero() || item.byteCount != int64(out.Len()) {
			t.Errorf("%s: its time is %v, its size %d of %d", item.name, item.time, item.byteCount, out.Len())
		}
		if strings.ContainsAny(item.name, ":?") {
			t.Errorf("the name %q", item.name)
		}
	}
	want := []string{"2 Files/Home/notes/a.txt two", "3 Files/Home/notes/what: when? three", "1 Files/Home/notes.txt beside"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q, want %q", got, want)
	}
	// one that is removed after the walk is no file, and no error of the copy
	world.push(&evsTestChange{path: "notes.txt"})
	if err := walk.items[2].write(t.Context(), io.Discard); !takeoutGone(err) {
		t.Errorf("a removed file: %v", err)
	}
}

func TestTakeoutLogins(t *testing.T) {
	entries := []*protocol.VaultEntry{
		{Title: "Shop & Co", Username: "ada@x", Password: "=1+1,\"x\"", Notes: "two\nlines", Urls: []string{"https://shop.example", "https://m.shop.example"}, Address: "shop@me.example",
			PasswordHistory: []string{"old", "older"}, Totp: &protocol.VaultTotp{Secret: []byte("12345678901234567890"), Algorithm: protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA1, Digits: 6, Period: 30}},
		{Title: "only a passkey", Passkey: &protocol.VaultPasskey{RpId: "key.example"}},
		{Title: "both", Username: "ada", Passkey: &protocol.VaultPasskey{RpId: "key.example"}},
		{Title: "in the trash", Password: "p", Trashed: 1},
		{Title: "an address alone", Address: "a@me.example"},
	}
	logins, trashed, passkeys := takeoutLoginRows(entries)
	if len(logins) != 2 || logins[0] != entries[0] || logins[1] != entries[2] || len(trashed) != 1 || trashed[0] != entries[3] || passkeys != 2 {
		t.Fatalf("%d logins, %d in the trash, %d passkeys", len(logins), len(trashed), passkeys)
	}
	out := &bytes.Buffer{}
	if err := takeoutLoginTable(out, logins); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(out).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("%d lines: %v", len(rows), err)
	}
	want := []string{"Shop & Co", "https://shop.example", "ada@x", "=1+1,\"x\"", "two\nlines",
		"otpauth://totp/Shop%20&%20Co:ada@x?algorithm=SHA1&digits=6&issuer=Shop%20%26%20Co&period=30&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "https://m.shop.example", "shop@me.example", "old\nolder"}
	if !slices.Equal(rows[1], want) {
		t.Errorf("%q\nwant %q", rows[1], want)
	}
	if err := takeoutLoginTable(io.Discard, []*protocol.VaultEntry{{Totp: &protocol.VaultTotp{Algorithm: 77}}}); err == nil {
		t.Error("a code of an unknown kind is written as one that is known")
	}
}

// A name that somebody else chose doesn't run in a spreadsheet.
func TestTakeoutTableText(t *testing.T) {
	for text, want := range map[string]string{"": "", "hello": "hello", "=cmd|' /c calc'!A1": "'=cmd|' /c calc'!A1", "+1": "'+1", "-1": "'-1", "@x": "'@x", "a=b": "a=b"} {
		if got := takeoutTableText(text); got != want {
			t.Errorf("%q is %q", text, got)
		}
	}
}

func TestTakeoutSessionSays(t *testing.T) {
	for raw, want := range map[string][]takeoutSaid{
		`{"type":"message","message":{"role":"user","content":"hi"}}`: {{who: "You", text: "hi"}},
		`{"role":"assistant","content":[{"type":"thinking","thinking":"hm"},{"type":"text","text":"I look"},{"type":"toolCall","name":"bash","arguments":"ls"}]}`: {
			{who: "Agent, thinking", text: "hm"}, {who: "Agent", text: "I look"}, {who: "Asked bash", text: "ls", fenced: true}},
		`{"role":"toolResult","toolName":"bash","content":[{"type":"text","text":"a.txt"}]}`: {{who: "Answer of bash", text: "a.txt", fenced: true}},
		`{"type":"function_call","name":"read\nfile","arguments":"{\"path\":\"a\"}"}`:        {{who: "Asked read file", text: `{"path":"a"}`, fenced: true}},
		`{"type":"function_call_output","output":"done"}`:                                    {{who: "Answer of a tool", text: "done", fenced: true}},
		`{"role":"user","content":[{"type":"tool_result","content":"out"},{"type":"image"}]}`: {
			{who: "Answer of a tool", text: "out", fenced: true}, {who: "You", text: "*a picture: in the .jsonl file*"}},
		`{"type":"model_change","modelId":"claude"}`: {{who: "Model", text: "claude"}},
		`{"type":"a kind of another year"}`:          nil,
		`"text alone"`:                               nil,
	} {
		got := []takeoutSaid{}
		for _, said := range takeoutSessionSaid(json.RawMessage(raw)) {
			got = append(got, *said)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s\nsays %+v\nwant %+v", raw, got, want)
		}
	}
}

func TestTakeoutMailNames(t *testing.T) {
	at := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	id := testNetworkId
	for _, c := range []struct{ subject, address, want string }{
		{subject: "Your order", address: "shop@me.example", want: "Mail/shop@me.example/Inbox/2026-05-06 07.08 Your order "},
		{subject: "Re: a/b?\r\nBcc: x", address: "shop@me.example", want: "Mail/shop@me.example/Inbox/2026-05-06 07.08 Re_ a_b_ Bcc_ x "},
		{subject: "../../etc/passwd", want: "Mail/no address/Inbox/2026-05-06 07.08 _.._etc_passwd "},
	} {
		name := takeoutMailName(MailFolderInbox, &protocol.IndexEntry{Id: id[:], Time: uint64(at.UnixMilli()), Subject: c.subject, Address: c.address})
		if !strings.HasPrefix(name, c.want) || !strings.HasSuffix(name, ".eml") || strings.Count(name, "/") != 3 {
			t.Errorf("%q from %q is %q", c.subject, c.address, name)
		}
	}
	long := &protocol.IndexEntry{Id: id[:], Time: uint64(at.UnixMilli()), Subject: strings.Repeat("ü", 400), Address: strings.Repeat("a", 400) + "@me.example"}
	for part := range strings.SplitSeq(takeoutMailName(MailFolderTrash, long), "/") {
		if takeoutNamePartByteCount < len(part) {
			t.Errorf("the part %q", part)
		}
	}
}

// A run that was cut covers what it came to, and the one before it stands behind that.
func TestTakeoutJournalReadsTwoRunsAsOne(t *testing.T) {
	journal, err := newTakeoutJournal(newTestTakeoutStore(t))
	if err != nil {
		t.Fatal(err)
	}
	write := func(after int, stamp string, keys ...string) *takeoutJournalWriter {
		writer, err := journal.begin(after)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range keys {
			if err := writer.keep(&takeoutEntry{Key: key, Stamp: stamp}); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.flush(); err != nil {
			t.Fatal(err)
		}
		return writer
	}
	first := write(0, "1", "a", "b", "c", "d", "e")
	second := write(first.run, "2", "a", "c")
	read := func(only int) string {
		reader, err := journal.read(only)
		if err != nil {
			t.Fatal(err)
		}
		all := ""
		for {
			entry, err := reader.next()
			if err != nil {
				t.Fatal(err)
			}
			if entry == nil {
				return all
			}
			all += entry.Key + entry.Stamp + " "
		}
	}
	if all := read(0); all != "a2 c2 d1 e1 " {
		t.Errorf("both runs read %q", all)
	}
	if all := read(second.run); all != "a2 c2 " {
		t.Errorf("the second alone reads %q", all)
	}
	if err := journal.remove(func(run int) bool { return run < second.run }); err != nil {
		t.Fatal(err)
	}
	if all := read(0); all != "a2 c2 " {
		t.Errorf("without the first it reads %q", all)
	}
	// a run's number doesn't come again, also where the state knows a later one
	if third := write(second.run+5, "3", "a"); third.run != second.run+6 {
		t.Errorf("the third run is %d after %d", third.run, second.run)
	}
	reader, err := journal.read(0)
	if err != nil {
		t.Fatal(err)
	}
	if entry, err := reader.nextUpTo("Z"); err != nil || entry != nil {
		t.Errorf("before the first: %+v, %v", entry, err)
	}
	if entry, err := reader.nextUpTo("a"); err != nil || entry == nil || entry.Stamp != "3" {
		t.Errorf("the first: %+v, %v", entry, err)
	}
}

// Whose the folders of a Team are, over the Team's own log: an Owner's copy has what is the Team's and what that Owner can
// open, and names the rest; a member's has what they made for themselves, on a device that was removed since too, and what
// they made for the Team and no Owner can open. Nobody's has what others keep to themselves.
func TestTakeoutOfATeam(t *testing.T) {
	net := newTestConfigNet(t)
	ann, bob := net.admitMemberDevice("ann"), net.admitMemberDevice("bob")
	annOld := net.device("ann's old laptop", ann.memberId)
	net.admitDevice(net.owner, annOld, 0)
	made := map[string]Id{}
	make := func(device testConfigDevice, name string, readers ...Id) {
		repoId := testConfigId(name)
		made[name] = repoId
		net.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
		for _, reader := range readers {
			net.mustPost(device, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
				Header: net.header(), RepoId: repoId.Bytes(), Subject: reader.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
			})
		}
	}
	make(net.owner, "the Owner's own")
	make(net.owner, "the Owner's for the Team", ann.memberId)
	make(ann, "ann's own")
	make(annOld, "ann's from the old laptop", ann.memberId)
	make(ann, "ann's for the Team", net.ownerMemberId)
	make(ann, "ann's that no Owner opens")
	make(bob, "bob's own, which ann may read", ann.memberId, net.ownerMemberId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(annOld, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))

	state, now := net.log.State(), time.UnixMilli(net.timeMs)
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	shown := map[Id]string{}
	for _, name := range []string{"the Owner's for the Team", "ann's for the Team", "ann's that no Owner opens"} {
		shown[made[name]] = name
	}
	source := func(device testConfigDevice, shown map[Id]string, shownErr error) *takeoutRepoSource {
		names := map[Id]string{}
		for name, repoId := range made {
			names[repoId] = name
		}
		return &takeoutRepoSource{
			state: state, repoIds: acl.RepoIds(), memberId: device.memberId, team: true, owner: device.memberId == net.ownerMemberId, names: names, shown: shown, shownErr: shownErr,
			readable: func(repoId Id) bool { return slices.Contains(acl.RepoReaders(repoId, now), device.sidecarId) },
			ownerMay: func(repoId Id) bool { return takeoutOwnerMay(state, acl, repoId, now) },
			repoOf:   func(Id) *EvsRepo { return nil },
		}
	}
	titles := func(list *takeoutRepoList) []string {
		titles := []string{}
		for _, repo := range list.repos {
			titles = append(titles, repo.title)
		}
		slices.Sort(titles)
		return titles
	}
	for _, c := range []struct {
		device              testConfigDevice
		repos, team, closed []string
		members             int64
	}{
		{device: net.owner, repos: []string{"ann's for the Team", "the Owner's for the Team", "the Owner's own"}, closed: []string{"ann's that no Owner opens"}, members: 1},
		{device: ann, repos: []string{"ann's from the old laptop", "ann's own", "ann's that no Owner opens"}, team: []string{"ann's for the Team", "the Owner's for the Team"}, members: 1},
		{device: bob, repos: []string{"bob's own, which ann may read"}},
	} {
		list := source(c.device, shown, nil).list()
		if got := titles(list); !slices.Equal(got, c.repos) || !slices.Equal(list.team, c.team) || !slices.Equal(list.teamClosed, c.closed) || list.members != c.members || len(list.closed) != 0 {
			t.Errorf("the copy of %v has %q, says of the Team %q, of what no Owner opens %q and of %d others", c.device.memberId, got, list.team, list.teamClosed, list.members)
		}
	}
	// while the directory doesn't answer, what others made is no more taken for theirs alone than for the Team's
	list := source(net.owner, nil, errors.New("the directory doesn't open")).list()
	if got := titles(list); !slices.Equal(got, []string{"the Owner's for the Team", "the Owner's own"}) || len(list.unsure) != 5 || list.members != 0 || list.unsureErr == nil {
		t.Errorf("without the directory the copy has %q, is unsure of %d and says that %d are others'", got, len(list.unsure), list.members)
	}
}

// A mailbox's messages and this device's drafts, and nothing of what is erased, also where that comes between the list and
// the read.
func TestTakeoutMailHasNothingErased(t *testing.T) {
	world := newMailReadTestWorldOf(t, testMailFileMessage())
	client, ctx := world.client, t.Context()
	answer, fresh := testMailDraft("answer"), testMailDraft("Notes for Lee")
	answer.About = MailMessageRef{Month: world.month, Id: world.id}.String()
	for _, draft := range []*MailDraft{answer, fresh} {
		if err := client.KeepDraft(ctx, draft); err != nil {
			t.Fatal(err)
		}
	}
	file, err := client.AttachDraftFile(ctx, fresh.Id, "list.txt", strings.NewReader("one\ntwo\n"))
	if err != nil {
		t.Fatal(err)
	}
	fresh.Files = []*MailDraftFile{file, {Id: NewId(), Name: "gone.txt", Type: "text/plain", ByteCount: 1, Sha256: bytes.Repeat([]byte{1}, 32)}}
	if err := client.KeepDraft(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	walked := func() []*takeoutItem {
		view, err := client.view()
		if err != nil {
			t.Fatal(err)
		}
		walk, unreadable := newTestTakeoutWalk(), 0
		if err := takeoutMailEach(ctx, view, &unreadable, func(folder MailFolder, entry *MailViewEntry) error {
			return walk.visit(takeoutMailItem(view, folder, entry))
		}); err != nil || unreadable != 0 {
			t.Fatalf("%d records don't read: %v", unreadable, err)
		}
		if err := takeoutDrafts(ctx, client, walk); err != nil {
			t.Fatal(err)
		}
		return walk.items
	}
	items := walked()
	if len(items) != 3 {
		t.Fatalf("%d things", len(items))
	}
	out := &bytes.Buffer{}
	if err := items[0].write(ctx, out); err != nil {
		t.Fatal(err)
	}
	// every byte of it, below the lines that the intake puts above a message, as any mail server does
	above, whole := bytes.CutSuffix(out.Bytes(), testMailFileMessage())
	if !whole || !bytes.HasPrefix(above, []byte("Authentication-Results: ")) || !bytes.HasSuffix(above, []byte("\r\n")) || bytes.Contains(above, []byte("\r\n\r\n")) {
		t.Errorf("the message isn't as it was received: %q", out.Bytes())
	}
	for _, item := range items[1:] {
		if !strings.Contains(item.name, "/bo@acme.root.example/Drafts/") {
			t.Errorf("a draft is at %q", item.name)
		}
		if !strings.Contains(item.name, "Notes for Lee") {
			continue
		}
		out := &bytes.Buffer{}
		if err := item.write(ctx, out); err != nil {
			t.Fatal(err)
		}
		if note := item.note(); !strings.Contains(note, "gone.txt") || !strings.Contains(note, "Lease.pdf") || strings.Contains(note, "list.txt") {
			t.Errorf("its files that aren't there: %q", note)
		}
		message, err := mail.ReadMessage(out)
		if err != nil {
			t.Fatal(err)
		}
		if to := message.Header.Get("To"); message.Header.Get("Subject") != "Notes for Lee" || to != "lee@post.example, not one yet" || message.Header.Get("Bcc") != "c@x.example" || message.Header.Get("X-Unsent") != "1" {
			t.Errorf("its header is %v", message.Header)
		}
		_, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
		if err != nil {
			t.Fatal(err)
		}
		parts, contents := multipart.NewReader(message.Body, params["boundary"]), []string{}
		for {
			part, err := parts.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			content, err := io.ReadAll(part)
			if err != nil {
				t.Fatal(err)
			}
			contents = append(contents, string(content))
		}
		if len(contents) != 2 || strings.TrimSpace(strings.ReplaceAll(contents[0], "\r\n", "\n")) != fresh.Text {
			t.Errorf("it has %q", contents)
		}
	}
	world.store.erase(world.month, world.id)
	for _, item := range items {
		if erased := !strings.Contains(item.name, "Notes for Lee"); erased {
			// a draft goes at the next read of them, which the walk is
			client.Drafts(ctx)
			if err := item.write(ctx, io.Discard); !takeoutGone(err) {
				t.Errorf("%q is still read: %v", item.name, err)
			}
		}
	}
	if items := walked(); len(items) != 1 || !strings.Contains(items[0].name, "Notes for Lee") {
		t.Errorf("%d things after the erasure", len(items))
	}
}

// What the file of a program lacks is said by rule and number, and never by what was taken out.
func TestTakeoutProgramNote(t *testing.T) {
	review := &ProgramExportReview{Removed: []ProgramExportRemoved{{Rule: "credential", Count: 2}, {Rule: "email", Count: 1}}, RemovedCount: 3}
	if note := takeoutProgramNote(review, nil); !strings.Contains(note, "3 keys") || !strings.Contains(note, "credential: 2") || strings.Contains(note, "history") {
		t.Errorf("it says %q", note)
	}
	if note := takeoutProgramNote(&ProgramExportReview{}, errors.New("a session\nthat doesn't open")); note != "its history isn't in it: a session that doesn't open" {
		t.Errorf("it says %q", note)
	}
	if note := takeoutProgramNote(&ProgramExportReview{}, nil); note != "" {
		t.Errorf("a whole one says %q", note)
	}
}

// The page says that a plan has ended where it has, and not on a free network that keeps its own storage.
func TestTakeoutPlanEnded(t *testing.T) {
	end, with, own := time.Now().Add(time.Hour), true, false
	for _, c := range []struct {
		limits *QuotaLimits
		ended  bool
	}{
		{},
		{limits: &QuotaLimits{Tier: storageTierCommunity, StorageHosted: &own}},
		{limits: &QuotaLimits{Tier: storageTierCommunity, StorageHosted: &with, StorageIncluded: 100, StoredByteCount: 100}},
		{limits: &QuotaLimits{Tier: storageTierCommunity, StorageHosted: &with, StorageIncluded: 100, StoredByteCount: 101}, ended: true},
		{limits: &QuotaLimits{Tier: storageTierCommunity, StorageHosted: &with, StoredByteCount: 1}, ended: true},
		{limits: &QuotaLimits{Tier: storageTierPro, StorageHosted: &with, StorageIncluded: 100, StoredByteCount: 101}},
		{limits: &QuotaLimits{Tier: storageTierCommunity, GraceEndTime: &end}, ended: true},
	} {
		if ended := takeoutPlanEnded(c.limits); ended != c.ended {
			t.Errorf("%+v: %t", c.limits, ended)
		}
	}
}

// A program's file is made anew once a session that its history has lost text, and not for a session that began or for one of
// another program.
func TestTakeoutProgramErased(t *testing.T) {
	program, other := testConfigId("program"), testConfigId("other program")
	agent, stranger := testConfigId("agent"), testConfigId("stranger")
	cards := []*ProgramListAgent{{Program: program, AgentId: agent}, {Program: other, AgentId: stranger}}
	first, second := testConfigId("first run"), testConfigId("second run")
	runs := func(erased int, dropped int, strangers int) []*SessionRunSize {
		return []*SessionRunSize{
			{RunId: second, AgentId: &agent, FirstMillis: 2, ErasedCount: erased, DroppedCount: dropped}, {RunId: first, AgentId: &agent, FirstMillis: 1},
			{RunId: testConfigId("stranger's run"), AgentId: &stranger, ErasedCount: strangers}, {RunId: testConfigId("no program's"), ErasedCount: 1},
		}
	}
	whole := takeoutProgramErased(program, cards, runs(0, 0, 0))
	for _, c := range []struct {
		says string
		runs []*SessionRunSize
		same bool
	}{
		{says: "another program's session", runs: runs(0, 0, 3), same: true},
		{says: "one that began", runs: append(runs(0, 0, 0), &SessionRunSize{RunId: testConfigId("third run"), AgentId: &agent, FirstMillis: 3}), same: true},
		{says: "an erased text", runs: runs(1, 0, 0)},
		{says: "a dropped text", runs: runs(0, 1, 0)},
		{says: "a first session that is gone", runs: runs(0, 0, 0)[:1]},
	} {
		if now := takeoutProgramErased(program, cards, c.runs); (now == whole) != c.same {
			t.Errorf("%s: %q, before it %q", c.says, now, whole)
		}
	}
	// one part of a session first, which leaves the rest in the history, and the whole of it later
	for _, more := range [][]*SessionRunSize{runs(2, 0, 0), runs(1, 1, 0)} {
		if before, now := takeoutProgramErased(program, cards, runs(1, 0, 0)), takeoutProgramErased(program, cards, more); before == now {
			t.Errorf("a session that lost more is still %q", now)
		}
	}
}
