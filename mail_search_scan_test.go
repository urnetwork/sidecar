//go:build !sidecar_http && !js && !ios_extension

// A search of mail that has no index (search_member_mail_scan.go): it finds what the person's own inbox lists and
// nothing else, reads the same whatever is searched for, and says what it left out.

package sidecar

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A mailbox of the months 202610 and 202611 beside two groups: one that this device reads, with one message that the
// mailbox names and one that it doesn't, and one that it may not read, whose message the mailbox names too.
type testMailScanWorld struct {
	*testEngineWorld
	mailbox *mailSearchTestCapture
	group   *mailSearchTestCapture
	join    *MailSearchJoin
	key     *EvsRefKey
	// the repos that the engine had scanned
	scanned []Id
}

var testMailScanMonth = MailYearMonth(202611)

func newTestMailScanWorld(t *testing.T, settings *MailSearchSettings) *testMailScanWorld {
	t.Helper()
	engine := newTestEngineWorld(t, nil, testEngineDocument(t, "other", 1, 1, "indexed.md", "harbor"))
	mailboxId, refId := engine.sync.repoId, engine.sync.refId
	key, err := NewEvsRefKey(evsTestRepoKey(mailboxId, 1))
	if err != nil {
		t.Fatal(err)
	}
	self := &testMailScanWorld{
		testEngineWorld: engine, key: key,
		mailbox: &mailSearchTestCapture{mailStore: newMailTestStore()}, group: &mailSearchTestCapture{mailStore: newMailTestStore()},
	}
	entry := func(n uint64, month MailYearMonth, day int, subject string, snippet string) *protocol.IndexEntry {
		entry := testMailSearchEntry(n, testMailDayMillis(month, day), 0, snippet)
		entry.Subject, entry.TlsLabel = subject, protocol.MailTlsLabel_MAIL_TLS_VALIDATED
		return entry
	}
	month, older := testMailScanMonth, MailYearMonth(202610)
	spam := entry(2, month, 2, "invoice from a stranger", "")
	spam.SpamScore = DefaultMailStoreSettings().SpamScoreThreshold
	code := entry(4, month, 4, "Welcome", "Open the harbor app to go on")
	code.OneTimeCode = "482913"
	testMailAppend(t, self.mailbox,
		entry(1, month, 1, "the invoice for the harbor", "Attached is"), spam, entry(3, month, 3, "invoice, already paid", ""), code,
		entry(5, older, 5, "an older invoice", ""),
	)
	testMailAppend(t, self.group, entry(10, month, 10, "the group's invoice", ""), entry(11, month, 11, "an invoice of others", ""))
	testMailFlag(t, self.mailbox, 1, &MailFlagChange{Month: month, MessageId: testMailId(3), Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true})
	for n, groupId := range map[uint64]Id{10: testMailGroupId, 20: testMailScanClosedGroupId} {
		reference, err := proto.Marshal(&protocol.MailGroupRef{RepoId: groupId.Bytes(), MessageId: testMailId(n).Bytes()})
		if err != nil {
			t.Fatal(err)
		}
		self.mailbox.mailStore.(*mailTestStore).put(MailGroupRefPath(month, testMailId(n)), reference)
	}
	clock := &mailTestClock{now: time.UnixMilli(int64(testMailDayMillis(month, 20)))}
	self.join = testMailSearchJoin(t, mailboxId, self.mailbox, map[Id]mailStore{testMailGroupId: self.group}, settings, clock)
	if err := self.join.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	engine.scope.repos = []*SearchScopeRepo{
		{RepoId: mailboxId, Kind: protocol.RepoKind_REPO_KIND_MAILBOX, Readable: true, Refs: []*SearchScopeRef{{RefId: refId, Default: true, Unbuilt: true}}},
		// this device puts mail into it and reads none
		{RepoId: testMailScanClosedGroupId, Kind: protocol.RepoKind_REPO_KIND_GENERAL, GroupInbox: true, DepositOnly: true,
			Refs: []*SearchScopeRef{{RefId: refId, Default: true, Unbuilt: true}}},
	}
	engine.engine.args.Join = self.join
	engine.engine.args.Scan = func(ctx context.Context, repo Id, ref Id) (*SearchScanView, error) {
		self.scanned = append(self.scanned, repo)
		scan, err := self.join.scan(ctx, repo, ref)
		if err != nil {
			return nil, err
		}
		return &SearchScanView{Source: &memberFileSearchScan{repoId: repo, documents: scan.documents}, RefKey: self.key, leftOut: scan.leftOut}, nil
	}
	return self
}

var testMailScanClosedGroupId = testMailId(0xc1)

// The numbers of the messages that a scan of repo reads, in its order.
func (self *testMailScanWorld) numbers(t *testing.T, repo Id) ([]uint64, *SearchLeftOut) {
	t.Helper()
	scan, err := self.join.scan(t.Context(), repo, self.sync.refId)
	if err != nil {
		t.Fatal(err)
	}
	numbers := []uint64{}
	for _, document := range scan.documents {
		_, messageId, ok := ParseMailMessagePath(string(document.Name))
		if !ok || document.Kind != IndexDocMail || document.RefId != self.sync.refId || !document.Outside || document.Tainted {
			t.Fatalf("a document: %+v", document)
		}
		for n := uint64(1); n < 32; n += 1 {
			if testMailId(n) == messageId {
				numbers = append(numbers, n)
			}
		}
	}
	return numbers, scan.leftOut
}

// The scan reads the mailbox's own messages and those of a group that the mailbox names. A group that this person may
// not read gives nothing, is among no repos of theirs, and is never scanned, also where a search names it.
func TestMailScanReadsWhatTheInboxListsAlone(t *testing.T) {
	world := newTestMailScanWorld(t, nil)
	mailboxId := world.sync.repoId
	if numbers, leftOut := world.numbers(t, mailboxId); !slices.Equal(numbers, []uint64{4, 3, 2, 1, 5}) || *leftOut != (SearchLeftOut{Text: true}) {
		t.Errorf("the mailbox: %v, %+v", numbers, leftOut)
	}
	if numbers, _ := world.numbers(t, testMailGroupId); !slices.Equal(numbers, []uint64{10}) {
		t.Errorf("the group: %v", numbers)
	}
	if numbers, _ := world.numbers(t, testMailScanClosedGroupId); len(numbers) != 0 {
		t.Errorf("a group that this person may not read: %v", numbers)
	}
	if repoIds := world.join.Repos(); !slices.Equal(repoIds, []Id{mailboxId, testMailGroupId}) || !slices.Equal(world.join.unreadGroupIds, []Id{testMailScanClosedGroupId}) {
		t.Errorf("the repos %v, and those not read %v", repoIds, world.join.unreadGroupIds)
	}

	hits, progress := world.all(t, &SearchRequest{Text: "invoice", Repos: []Id{mailboxId, testMailScanClosedGroupId}})
	path := func(month MailYearMonth, n uint64) string { return MailMessagePath(month, testMailId(n)) }
	want := []string{path(testMailScanMonth, 1), path(MailYearMonth(202610), 5)}
	slices.Sort(want)
	// neither spam nor trash, as in an indexed search
	if paths := testHitPaths(hits); !slices.Equal(paths, want) {
		t.Errorf("the hits: %v", paths)
	}
	if !slices.Equal(world.scanned, []Id{mailboxId}) {
		t.Errorf("the engine scanned %v", world.scanned)
	}
	if progress.LeftOut == nil || *progress.LeftOut != (SearchLeftOut{Text: true, Unread: true}) || len(progress.Coverage) != 1 || progress.Coverage[0].LeftOut == nil {
		t.Errorf("the progress: %+v", progress)
	}
	// a search that names no repo doesn't scan, and says that mail is what it left out
	world.scanned = nil
	hits, progress = world.all(t, &SearchRequest{Text: "invoice"})
	if len(hits) != 0 || len(world.scanned) != 0 || len(progress.Excluded) != 2 || !progress.Excluded[0].Mail || !progress.Excluded[1].Mail {
		t.Errorf("a search of everything: %v, %+v", testHitPaths(hits), progress)
	}
}

// A code that the message's entry holds is found by no search, and a hit of that message is known for sign-in mail
// although nothing that it shows holds the code.
func TestMailScanKnowsSignInMail(t *testing.T) {
	world := newTestMailScanWorld(t, nil)
	repos := []Id{world.sync.repoId}
	if hits, _ := world.all(t, &SearchRequest{Text: "482913", Repos: repos}); len(hits) != 0 {
		t.Errorf("a code: %v", testHitPaths(hits))
	}
	hits, _ := world.all(t, &SearchRequest{Text: "welcome", Repos: repos})
	if len(hits) != 1 || hits[0].mailEntry == nil || strings.Contains(hits[0].Snippet, "482913") {
		t.Fatalf("the hits: %+v", hits)
	}
	tools := &SearchTools{settings: DefaultSearchToolSettings()}
	tools.withholdSignIn(hits, func() bool { return false })
	if snippet := hits[0].Snippet; !strings.HasPrefix(snippet, "a sign-in code from ") || strings.Contains(snippet, "harbor") {
		t.Errorf("sign-in mail is shown: %+v", hits[0])
	}
}

// Past its bounds the scan stops and says how far back it got. What it reads of the stores is the same for every
// search, and one table's is read once.
func TestMailScanSaysHowFarItGot(t *testing.T) {
	world := newTestMailScanWorld(t, nil)
	mailboxId := world.sync.repoId
	month := testMailScanMonth
	for _, c := range []struct {
		label    string
		settings MailSearchSettings
		numbers  []uint64
		before   int64
	}{
		{label: "2 messages", settings: MailSearchSettings{ScanMessageMaxCount: 2, ScanTimeout: time.Minute}, numbers: []uint64{4, 3}, before: int64(testMailDayMillis(month, 3))},
		{label: "a month", settings: MailSearchSettings{ScanMessageMaxCount: 4, ScanTimeout: time.Minute}, numbers: []uint64{4, 3, 2, 1},
			before: time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC).UnixMilli()},
		{label: "no time", settings: MailSearchSettings{ScanMessageMaxCount: 100}, numbers: []uint64{}, before: time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC).UnixMilli()},
	} {
		c.settings.RefreshInterval, c.settings.MessageMaxCount = time.Hour, 100
		bounded := newTestMailScanWorld(t, &c.settings)
		if numbers, leftOut := bounded.numbers(t, bounded.sync.repoId); !slices.Equal(numbers, c.numbers) || *leftOut != (SearchLeftOut{Text: true, BeforeMillis: c.before}) {
			t.Errorf("%s: %v, %+v", c.label, numbers, leftOut)
		}
		// a search of what came since then left nothing out for its age
		_, progress := bounded.all(t, &SearchRequest{Text: "invoice", Repos: []Id{bounded.sync.repoId}, Since: time.UnixMilli(c.before)})
		if *progress.LeftOut != (SearchLeftOut{Text: true}) {
			t.Errorf("%s, since then: %+v", c.label, progress.LeftOut)
		}
	}

	world.mailbox.taken()
	world.all(t, &SearchRequest{Text: "invoice", Repos: []Id{mailboxId}})
	first := world.mailbox.taken()
	slices.Sort(first)
	world.all(t, &SearchRequest{Text: "nothing has this", Repos: []Id{mailboxId}})
	if again := world.mailbox.taken(); len(first) == 0 || len(again) != 0 {
		t.Errorf("the first search read %d times and the second %d", len(first), len(again))
	}
	world.join.Invalidate()
	if err := world.join.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.mailbox.taken()
	world.all(t, &SearchRequest{Text: "nothing has this", Repos: []Id{mailboxId}})
	after := world.mailbox.taken()
	slices.Sort(after)
	if !slices.Equal(after, first) {
		t.Errorf("another search read %v, and the first %v", after, first)
	}
	// a page before the end says how far it got: here to the message in trash, which is no hit
	stream, err := world.engine.Search(t.Context(), &SearchRequest{Text: "invoice", Repos: []Id{mailboxId}, PageSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	page, progress, done, err := stream.Next()
	if err != nil || done || len(page) != 0 || progress.LeftOut == nil || progress.LeftOut.BeforeMillis != int64(testMailDayMillis(month, 3)) {
		t.Errorf("the first page: %v, %+v, done %t, %v", testHitPaths(page), progress.LeftOut, done, err)
	}
}
