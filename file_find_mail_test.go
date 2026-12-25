//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

package sidecar

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A member's device whose mailbox names files, with an engine that answers with every message it was given, whatever
// is asked.
type fileMailTestWorld struct {
	t          *testing.T
	core       *Sidecar
	mail       *mailClientTestWorld
	mailboxId  Id
	month      MailYearMonth
	engine     *mailSearchTestEngine
	candidates []*fileCandidate
}

func newFileMailTestWorld(t *testing.T, names ...string) *fileMailTestWorld {
	t.Helper()
	core, _, _ := testFileEditorHost(t)
	mail := newMailClientTestWorld(t)
	world := &fileMailTestWorld{t: t, core: core, mail: mail, mailboxId: mail.enable(), month: MailYearMonth(202612), engine: &mailSearchTestEngine{pages: [][]SearchHit{{}}}}
	binding, _, err := mail.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	bound := *binding
	bound.Search = world.engine.search
	mail.client.Bind(&bound)
	core.mail.Store(mail.client)
	for index, name := range names {
		world.candidates = append(world.candidates, testFileMailCandidate(name, int64(1000+index)))
	}
	return world
}

func testFileMailCandidate(name string, changedSeconds int64) *fileCandidate {
	return &fileCandidate{file: &FileName{Path: name, Kind: "file", FileId: NewId(), ChangedSeconds: changedSeconds}, folded: fileFoldName(name)}
}

// An email of from's on the month's day n, which came from outside with its sender proved.
func testFileMailEntry(n uint64, from string) *protocol.IndexEntry {
	entry := testMailIndexEntry(n, testMailDayMillis(202612, int(n)))
	entry.From, entry.TlsLabel, entry.AuthResults = from, protocol.MailTlsLabel_MAIL_TLS_VALIDATED, &protocol.MailAuthResults{Dmarc: protocol.DmarcVerdict_DMARC_PASS}
	return entry
}

// The mailbox gets entry, and the engine finds it with snippet.
func (self *fileMailTestWorld) receive(entry *protocol.IndexEntry, snippet string) {
	self.t.Helper()
	testMailAppend(self.t, self.mail.ingest.store, entry)
	self.finds(Id(entry.GetId()), entry, snippet)
	self.mail.client.invalidateMonth(self.mailboxId, self.month)
}

func (self *fileMailTestWorld) finds(id Id, entry *protocol.IndexEntry, snippet string) {
	self.engine.pages[0] = append(self.engine.pages[0], SearchHit{
		Repo: self.mailboxId, Path: MailMessagePath(self.month, id), DocKind: int(IndexDocMail), State: SearchConfirmed, Time: time.UnixMilli(int64(entry.GetTime())), Snippet: snippet,
		Fields: []SearchField{{Field: indexFieldSubject, Text: entry.GetSubject()}, {Field: indexFieldFrom, Text: entry.GetFrom()}},
	})
}

func (self *fileMailTestWorld) flag(n uint64, change *MailFlagChange) {
	self.t.Helper()
	change.Month, change.MessageId, change.Set = self.month, testMailId(n), true
	testMailFlag(self.t, self.mail.ingest.store, 9, change)
	self.mail.client.invalidateMonth(self.mailboxId, self.month)
}

func (self *fileMailTestWorld) find(args FileFindArgs) *FileFindResult {
	self.t.Helper()
	candidates := []*fileCandidate{}
	for _, candidate := range self.candidates {
		copied := *candidate
		candidates = append(candidates, &copied)
	}
	settings, now := DefaultFileFindSettings(), time.UnixMilli(int64(testMailDayMillis(self.month, 28))).UTC()
	coverage := self.core.matchFileMail(self.t.Context(), args, settings, now, candidates)
	found, err := findFileNames(self.t.Context(), args, settings, now, candidates, nil, args.Untrusted == "include")
	if err != nil {
		self.t.Fatal(err)
	}
	found.Coverage = coverage
	return found
}

func testFileMailPaths(files []*FileFindMatch) []string {
	paths := []string{}
	for _, file := range files {
		paths = append(paths, file.Path)
	}
	return paths
}

// FILE-MAIL-1: words of an email find the file attached to it, linked in it or named in it, with the line that says
// who wrote them and when. The same words in spam find nothing. A run finds it only where it may read mail, and its
// answer is then private. The search asks this device alone.
func TestFileFindByMail(t *testing.T) {
	link := "ur://acme/shared/plans/roof.md"
	world := newFileMailTestWorld(t, "home/Lease 2027.pdf", link, "house/budget.xlsx", "old/budget.xlsx", "letter.md", "spam.md", "other.md")
	sent := testMailIndexEntry(4, testMailDayMillis(world.month, 4))
	sent.FileNames, sent.SentTo = []string{"letter.md"}, []uint64{mailSentToKey("dana@shop.example")}
	world.receive(sent, "About the rent deposit, Dana")
	world.flag(4, &MailFlagChange{Kind: protocol.MailFlagKind_MAIL_FLAG_LABEL, Label: MailLabelSent})
	dana := "Dana Miles <Dana@shop.example>"
	attached := testFileMailEntry(1, dana)
	attached.Attachments, attached.FileNames = []*protocol.MailAttachment{{Name: "Lease 2027.pdf"}}, []string{"other-lease.pdf"}
	world.receive(attached, "Here is the rent deposit form you asked for")
	linked := testFileMailEntry(2, dana)
	linked.FileNames = []string{link}
	world.receive(linked, "The rent deposit pays the roof, see "+link)
	named := testFileMailEntry(3, dana)
	named.Subject, named.FileNames = "Rent deposit", []string{"house/budget.xlsx"}
	world.receive(named, "It is further down in the text")
	spam := testFileMailEntry(5, dana)
	spam.FileNames = []string{"spam.md"}
	world.receive(spam, "rent deposit")
	world.flag(5, &MailFlagChange{Kind: protocol.MailFlagKind_MAIL_FLAG_LABEL, Label: MailLabelSpam})

	args := FileFindArgs{Query: "rent deposit", Mail: FileFindMailPerson}
	found := world.find(args)
	whys := map[string]string{}
	for _, file := range found.Files {
		whys[file.Path] = file.Why
		if file.Mail == nil || file.Mail.RepoId != world.mailboxId || file.Mail.TimeMillis == 0 || !strings.Contains(strings.ToLower(file.Mail.Words), "rent deposit") {
			t.Errorf("%s: %+v", file.Path, file.Mail)
		}
	}
	if len(found.Files) != 4 || len(found.Deleted) != 0 || found.Withheld != 0 || len(found.Coverage) != 0 {
		t.Fatalf("found %v, %+v", testFileMailPaths(found.Files), found)
	}
	for path, want := range map[string]string{
		"home/Lease 2027.pdf": `Dana Miles wrote "Here is the rent deposit form you asked for" on Dec 1`,
		"house/budget.xlsx":   `Dana Miles wrote "Rent deposit" on Dec 3`,
		"letter.md":           `you wrote "About the rent deposit, Dana" on Dec 4`,
	} {
		if whys[path] != want {
			t.Errorf("%s: %q", path, whys[path])
		}
	}
	if !strings.HasPrefix(whys[link], `Dana Miles wrote "The rent deposit pays the roof`) {
		t.Errorf("the linked file: %q", whys[link])
	}
	if own := found.Files[slices.Index(testFileMailPaths(found.Files), "letter.md")].Mail; !own.Own || own.From != "" || own.Id != MailMessageRefText(world.month, testMailId(4)) {
		t.Errorf("the person's own mail: %+v", own)
	}
	request := world.engine.last()
	if request.Scope != SearchCached || request.Remote != SearchRemoteOff || request.IncludeSpam || !request.IncludeTrash || request.Text != "rent deposit" || !slices.Equal(request.Repos, []Id{world.mailboxId}) {
		t.Errorf("the engine was asked %+v", request)
	}

	// a run that may not read mail searches none
	asked := len(world.engine.requests)
	args.Mail = FileFindMailNone
	if found := world.find(args); len(found.Files) != 0 || found.Private || found.Withheld != 0 || len(world.engine.requests) != asked {
		t.Errorf("without the right: %+v", found)
	}
	// one that may has the person's own words, and those from outside only when it asks for them
	args.Mail = FileFindMailRun
	if found := world.find(args); !slices.Equal(testFileMailPaths(found.Files), []string{"letter.md"}) || !found.Private || found.Withheld != 3 {
		t.Errorf("a run's: %v, %+v", testFileMailPaths(found.Files), found)
	}
	args.Untrusted = "include"
	if found := world.find(args); len(found.Files) != 4 || !found.Private {
		t.Errorf("a run's with outside words: %v, %+v", testFileMailPaths(found.Files), found)
	}
	// a time in the query is asked of the engine, and its words aren't
	args = FileFindArgs{Query: "rent deposit last week", Mail: FileFindMailPerson}
	world.find(args)
	if request := world.engine.last(); request.Text != "rent deposit" || request.Since.IsZero() || !request.Since.Before(request.Until) {
		t.Errorf("last week: %+v", request)
	}
}

// FILE-MAIL-2: a file that deleted mail alone finds is apart from the rest, and gone with the message. One that matches
// another way stays where it was. A stranger's email never lifts a file above another match, whatever the order.
func TestFileFindByDeletedMailAndStrangers(t *testing.T) {
	world := newFileMailTestWorld(t, "rent.md", "known.md", "forged.md", "stranger.md", "deleted.md", "erased.md")
	// what strangers name changed last
	for index, candidate := range world.candidates {
		candidate.file.ChangedSeconds = int64(1000 * (index + 1))
	}
	receive := func(n uint64, from string, name string, change func(entry *protocol.IndexEntry)) {
		entry := testFileMailEntry(n, from)
		entry.FileNames = []string{name}
		if change != nil {
			change(entry)
		}
		world.receive(entry, "the rent, the rent")
	}
	sent := testMailIndexEntry(1, testMailDayMillis(world.month, 1))
	sent.SentTo = []uint64{mailSentToKey("dana@shop.example")}
	world.receive(sent, "")
	receive(2, "Dana <dana@shop.example>", "known.md", nil)
	receive(3, "Dana <dana@shop.example>", "forged.md", func(entry *protocol.IndexEntry) {
		entry.AuthResults.Dmarc = protocol.DmarcVerdict_DMARC_FAIL
	})
	receive(4, "Dana <mallory@elsewhere.example>", "stranger.md", nil)
	receive(5, "Dana <dana@shop.example>", "deleted.md", nil)
	receive(6, "Dana <dana@shop.example>", "rent.md", nil)
	for _, n := range []uint64{5, 6} {
		world.flag(n, &MailFlagChange{Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH})
	}
	// the index still has a message that is erased: nothing says any more what it named
	erased := testFileMailEntry(7, "Dana <dana@shop.example>")
	world.finds(testMailId(7), erased, "the rent and erased.md")

	for _, sort := range []string{"rank", "time"} {
		found := world.find(FileFindArgs{Query: "rent", Sort: sort, Mail: FileFindMailPerson})
		paths := testFileMailPaths(found.Files)
		if len(paths) != 4 || !slices.Contains(paths[2:], "forged.md") || !slices.Contains(paths[2:], "stranger.md") {
			t.Fatalf("by %s: %v", sort, paths)
		}
		if sort == "rank" && (paths[0] != "rent.md" || found.Files[0].Mail != nil || found.Files[0].Why != "name: rent.md" || paths[1] != "known.md") {
			t.Errorf("a name is first, and then who the person knows: %v, %q", paths, found.Files[0].Why)
		}
		for _, file := range found.Files[2:] {
			// a name that anybody can take isn't shown for it
			if !strings.Contains(file.Mail.From, "@") || !strings.HasPrefix(file.Why, file.Mail.From+" wrote ") {
				t.Errorf("a stranger is called %q: %q", file.Mail.From, file.Why)
			}
		}
		if !slices.Equal(testFileMailPaths(found.Deleted), []string{"deleted.md"}) || found.DeletedCount != 1 || found.Remaining != 0 {
			t.Errorf("deleted mail's: %+v", found)
		}
	}
	// a short list counts what it leaves out, and leaves deleted mail's apart
	if found := world.find(FileFindArgs{Query: "rent", Limit: 1, Mail: FileFindMailPerson}); len(found.Files) != 1 || found.Remaining != 3 || found.DeletedCount != 1 {
		t.Errorf("a short list: %+v", found)
	}
	// a run hears nothing of deleted mail
	if found := world.find(FileFindArgs{Query: "rent", Untrusted: "include", Mail: FileFindMailRun}); len(found.Deleted) != 0 || found.DeletedCount != 0 || len(found.Files) != 4 {
		t.Errorf("a run's: %+v", found)
	}
}

// Mail that signs somebody in finds no file for a run, whoever sent it.
func TestFileFindByMailGivesARunNoSignInMail(t *testing.T) {
	world := newFileMailTestWorld(t, "code.md", "plain.md")
	code := testFileMailEntry(1, "Shop <no-reply@shop.example>")
	code.TlsLabel, code.OneTimeCode, code.FileNames = protocol.MailTlsLabel_MAIL_TLS_MEMBER_SIGNED, "482913", []string{"code.md"}
	world.receive(code, "the rent code")
	plain := testFileMailEntry(2, "Sam <sam@acme.example>")
	plain.TlsLabel, plain.FileNames = protocol.MailTlsLabel_MAIL_TLS_MEMBER_SIGNED, []string{"plain.md"}
	world.receive(plain, "the rent is due")
	if found := world.find(FileFindArgs{Query: "rent", Mail: FileFindMailPerson}); len(found.Files) != 2 {
		t.Errorf("the person's: %v", testFileMailPaths(found.Files))
	}
	if found := world.find(FileFindArgs{Query: "rent", Mail: FileFindMailRun}); !slices.Equal(testFileMailPaths(found.Files), []string{"plain.md"}) || found.Withheld != 0 {
		t.Errorf("a run's: %+v", found)
	}
}

// Only a file that an email's own name fits is found by it. A name that many files have is none's.
func TestFileMailNamesFitTheirFiles(t *testing.T) {
	settings := DefaultFileFindSettings()
	names := []string{"a/README.md", "b/README.md", "c/README.md", "d/README.md", "a/plan.md", "b/plan.md", "ur://acme/shared/x/plan.md", "Q3 report.md", "folder.d"}
	attach := func(from *fileMailMatch, called ...*fileMailName) map[string]*fileMailMatch {
		candidates := []*fileCandidate{}
		for _, name := range names {
			candidate := testFileMailCandidate(name, 1)
			if name == "folder.d" {
				candidate.file.Kind = "folder"
			}
			candidates = append(candidates, candidate)
		}
		for _, name := range called {
			if name.match == nil {
				name.match = from
			}
		}
		attachFileMail(called, settings, candidates)
		found := map[string]*fileMailMatch{}
		for _, candidate := range candidates {
			if candidate.mail != nil {
				found[candidate.file.Path] = candidate.mail
			}
		}
		return found
	}
	mail := func(rank int, timeMillis int64) *fileMailMatch {
		return &fileMailMatch{rank: rank, match: &FileFindMailMatch{TimeMillis: timeMillis}}
	}
	for called, want := range map[string][]string{
		"README.md": {}, "a/README.md": {"a/README.md"}, "./a/plan.md": {"a/plan.md"}, "plan.md": {"a/plan.md", "b/plan.md", "ur://acme/shared/x/plan.md"},
		"PLAN.MD": {"a/plan.md", "b/plan.md", "ur://acme/shared/x/plan.md"}, "ur://acme/shared/x/plan.md": {"ur://acme/shared/x/plan.md"},
		"ur://other/shared/x/plan.md": {}, "z/plan.md": {}, "folder.d": {}, "lan.md": {}, "": {},
	} {
		found := attach(mail(fileMailKnown, 1), &fileMailName{name: called, strength: 1})
		got := []string{}
		for path := range found {
			got = append(got, path)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%q finds %v", called, got)
		}
	}
	// the best email of a file: whom the person knows, then what carries it, then the newest
	known, stranger, newer := mail(fileMailKnown, 1), mail(fileMailStranger, 9), mail(fileMailKnown, 2)
	found := attach(nil, &fileMailName{name: "a/plan.md", strength: 3, match: stranger}, &fileMailName{name: "a/plan.md", strength: 1, match: known}, &fileMailName{name: "a/plan.md", strength: 1, match: newer},
		&fileMailName{name: "b/plan.md", strength: 3, match: known}, &fileMailName{name: "b/plan.md", strength: 1, match: newer})
	if found["a/plan.md"].match != newer.match || found["b/plan.md"].match != known.match || found["b/plan.md"].strength != 3 {
		t.Errorf("the best: %+v, %+v", found["a/plan.md"], found["b/plan.md"])
	}
}

// What an entry keeps of the files that a text names, and of whom a sent copy went to.
func TestMailFileNames(t *testing.T) {
	for text, want := range map[string][]string{
		"see notes/plan.md, and budget.xlsx.":              {"notes/plan.md", "budget.xlsx"},
		"plan.md plan.md":                                  {"plan.md"},
		"at ur://acme/shared/notes/plan.md today":          {"ur://acme/shared/notes/plan.md"},
		"ur://acme/shared alone is a folder of nobody's":   {},
		"mail dana@shop.example or https://shop.example/a": {},
		"version 1.2.3, and 3.50 to pay":                   {},
		"nothing.":                                         {},
		"":                                                 {},
	} {
		if got := mailFileNames(text); !slices.Equal(got, want) {
			t.Errorf("%q names %q", text, got)
		}
	}
	many := []string{}
	for index := range 40 {
		many = append(many, fmt.Sprintf("file%d.md", index))
	}
	if got := mailFileNames(strings.Join(many, " ")); !slices.Equal(got, many[:mailIndexFileNameMaxCount]) {
		t.Errorf("%d names are kept: %v", len(got), got)
	}
	// a cut name would name nothing
	long := mailFileNames(strings.Repeat("z", 600)+".md", strings.Repeat("a", 400)+".md", strings.Repeat("b", 400)+".md", strings.Repeat("c", 400)+".md", "d.md")
	byteCount := 0
	for _, name := range long {
		byteCount += len(name)
	}
	if len(long) != 3 || long[2] != "d.md" || mailIndexFileNamesMaxByteCount < byteCount {
		t.Errorf("%d names of %d B are kept", len(long), byteCount)
	}

	message := "From: Sam <sam@acme.example>\r\nTo: Dana <Dana@Shop.example>, eve@x.example\r\nCc: dana@shop.example\r\nSubject: about plan.md\r\n\r\nsee budget.xlsx\r\n"
	parsed, err := MailParseMessage(strings.NewReader(message), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, sent := range []bool{false, true} {
		entry, err := MailBuildIndexEntry(&MailIndexEntryInput{Id: Id{7}, Deposit: testMailSameNetworkDeposit(), PushTimeMillis: 1793923300000, Parsed: parsed, Sent: sent})
		if err != nil {
			t.Fatal(err)
		}
		want := []uint64{}
		if sent {
			want = []uint64{mailSentToKey("dana@shop.example"), mailSentToKey("eve@x.example")}
		}
		if !slices.Equal(entry.GetFileNames(), []string{"plan.md", "budget.xlsx"}) || !slices.Equal(entry.GetSentTo(), want) {
			t.Errorf("sent %t: %v, %v", sent, entry.GetFileNames(), entry.GetSentTo())
		}
	}
	if mailSentToKey("") != 0 || mailSentToKey("DANA@shop.example") != mailSentToKey("dana@shop.example") || mailSentToKey("dana@shop.example") == mailSentToKey("eve@shop.example") {
		t.Error("the keys of addresses")
	}
}

// A received message that says whom it was sent to teaches nothing about whom the person knows.
func TestMailFileRowTrustsOnlySentCopies(t *testing.T) {
	received := testFileMailEntry(1, "Mallory <m@elsewhere.example>")
	received.SentTo, received.FileNames = []uint64{mailSentToKey("m@elsewhere.example")}, []string{"a.md"}
	row, sentTo := mailFileRowOf(testMailRecord(t, received))
	if row == nil || !row.outside || !row.proved || row.hasCode || len(sentTo) != 0 {
		t.Errorf("a received one: %+v, %v", row, sentTo)
	}
	plain, sentTo := mailFileRowOf(testMailRecord(t, testMailIndexEntry(2, 5)))
	if plain != nil || sentTo != nil {
		t.Errorf("one without files: %+v, %v", plain, sentTo)
	}
}
