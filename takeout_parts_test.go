//go:build !js && !sidecar_http && !ios_extension

// What the parts of a takeout write, by their plain functions and over a store's folder of files.

package sidecar

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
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
	world.push(&evsTestChange{path: "notes/a.txt", content: []byte("one")}, &evsTestChange{path: "notes.txt", content: []byte("beside")})
	world.push(&evsTestChange{path: "notes/a.txt", content: []byte("two")}, &evsTestChange{path: "gone.txt", content: []byte("gone")})
	world.push(&evsTestChange{path: "gone.txt"}, &evsTestChange{path: "notes/what: when?", content: []byte("three")})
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
	journal, err := newTakeoutJournal(newTestPagePresenceStore(t))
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
