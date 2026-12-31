//go:build !ios_extension && !sidecar_http && !js

// QD-1617's tests of the search tools' sign-in withholding (search_tools.go's sign-in row, harness_mail_signin.go's
// search row; R-MAILCAL-9 as S-REACH-1 narrows it, QD-1630): a hit that shows sign-in mail, a code or a sign-in link, is
// withheld as mail_list withholds a listing, its snippet the stand-in and its code and links masked, unless the switch
// reads allow, and then it is whole; other mail is unchanged; counts, cursors and hit ids are the same either way; a
// search for the code itself never returns it; a stub stays a stub and reads no switch; an included outside hit is
// withheld inside its markers; a group's hits are withheld; and the withholding's own rules: a field's end that starts
// a code or a link, a near hit's correction, a long domain and a field's bound, a served hit as a local one.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A month of a person's mail as a search world holds it, every message naming Lisbon in its text: a sign-in code, its
// subject holding the code too; a password reset link; and a note from a member. The tools search it on an engine that
// confirms a mail hit by its i/ snippet, as a phone does.
type testSignInSearch struct {
	tools *SearchTools
	// the mailbox the world's ref is in
	repoId Id
	// the doc keys in hex: the code message's, the link message's and the note's
	codeKey string
	linkKey string
	noteKey string
	code    string
	token   string
}

// The world, its rows marked outside where outside.
func newTestSignInSearch(t *testing.T, outside bool) *testSignInSearch {
	t.Helper()
	search := &testSignInSearch{code: "482913", token: "9fk2Lq81zXw3"}
	month := MailYearMonth(202611)
	messages := []struct {
		from    string
		subject string
		body    string
	}{
		{from: "Example Accounts <no-reply@accounts.example>", subject: search.code + " is your Example verification code",
			body: "Your verification code is " + search.code + ". We sent it for a sign-in from Lisbon, and it expires in 10 minutes."},
		{from: "Example Shop <hello@shop.example>", subject: "Reset your password",
			body: "We had a request from Lisbon to reset your password: https://shop.example/reset?token=" + search.token + " works for an hour."},
		{from: "Dana <dana@team.example>", subject: "Ferry times", body: "The ferry from Lisbon leaves at noon on Friday."},
	}
	documents := []*indexPendingDocument{}
	entries := []*protocol.IndexEntry{}
	keys := []string{}
	for index, message := range messages {
		n := uint64(index + 1)
		document := testMailSearchDocument(t, index, month, n, message.subject, message.body)
		document.row.fields[indexFieldFrom] = message.from
		if outside {
			document.row.flags |= indexRowOutside
		}
		documents = append(documents, document)
		keys = append(keys, hex.EncodeToString(document.key[:]))
		entry := testMailSearchEntry(n, testMailDayMillis(month, index+1), 0, message.body)
		entry.From, entry.Subject = message.from, message.subject
		entries = append(entries, entry)
	}
	search.codeKey, search.linkKey, search.noteKey = keys[0], keys[1], keys[2]
	world := newTestEngineWorld(t, nil, documents...)
	search.repoId = world.sync.repoId
	mailbox := newMailTestStore()
	testMailAppend(t, mailbox, entries...)
	view := NewMailView(&MailViewArgs{MailboxId: world.sync.repoId, Mailbox: mailbox, Settings: DefaultMailStoreSettings()})
	// The person opened the message list before searching. A search itself cannot load its entries.
	if _, err := view.Entry(t.Context(), month, testMailId(1)); err != nil {
		t.Fatal(err)
	}
	display := &SearchMailDisplay{View: func(repoId Id) *MailView {
		if repoId != world.sync.repoId {
			return nil
		}
		return view
	}}
	phone := testMailSearchEngine(t, world, nil, display)
	tools, err := NewSearchTools(phone.engine, evsTestId("network"), testTrustReader, nil)
	if err != nil {
		t.Fatal(err)
	}
	search.tools = tools
	return search
}

// A switch answering mode, counting its reads.
func testSignInSwitch(mode HarnessSignInMail, reads *int) func(ctx context.Context) HarnessSignInMail {
	return func(ctx context.Context) HarnessSignInMail {
		*reads += 1
		return mode
	}
}

// The hits of result and its groups' tops, by doc key.
func testSignInHits(result *SearchToolResult) map[string]*SearchToolHit {
	hits := map[string]*SearchToolHit{}
	for _, hit := range result.Hits {
		hits[ToolIdDigits(hit.Doc.Key)] = hit
	}
	for _, group := range result.Groups {
		for _, hit := range group.Top {
			hits[ToolIdDigits(hit.Doc.Key)] = hit
		}
	}
	return hits
}

// Whether value's JSON holds any of the code's or the token's forms.
func (self *testSignInSearch) shows(t *testing.T, value any) bool {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(string(encoded))
	return strings.Contains(text, self.code) || strings.Contains(text, strings.ToLower(self.token))
}

// A hit of a sign-in message is withheld by default: the code message's snippet is the stand-in and the code in its
// subject masked, its sender kept; the link message's snippet the link's stand-in; the switch read once. Allowed, both
// are whole. The note is the same either way, and so are the counts and the hit ids; no switch, and an answer that is
// neither, withhold.
func TestSearchToolsWithholdSignInMailHits(t *testing.T) {
	search := newTestSignInSearch(t, false)
	session := NewId()
	reads := 0
	withheld, err := search.tools.Search(t.Context(), &SearchToolEnv{Session: session, SignInMail: testSignInSwitch(HarnessSignInMailWithhold, &reads)},
		&SearchToolArgs{Query: "lisbon"})
	if err != nil {
		t.Fatal(err)
	}
	hits := testSignInHits(withheld)
	code, link, note := hits[search.codeKey], hits[search.linkKey], hits[search.noteKey]
	if len(withheld.Hits) != 3 || code == nil || link == nil || note == nil || reads != 1 {
		t.Fatalf("%d hits, %d reads of the switch", len(withheld.Hits), reads)
	}
	if code.Snippet != "a sign-in code from accounts.example (withheld)" || code.Fields["subject"] != "[withheld] is your Example verification code" ||
		code.Fields["from"] != "Example Accounts <no-reply@accounts.example>" || code.Stub || code.Doc.Type != "message" || code.Open.Tool != "mail_read" {
		t.Fatalf("the code message's hit: %+v", code)
	}
	if link.Snippet != "a sign-in link from shop.example (withheld)" || link.Fields["subject"] != "Reset your password" {
		t.Fatalf("the link message's hit: %+v", link)
	}
	if search.shows(t, withheld) {
		t.Fatal("a withheld result holds the code or the link's token")
	}
	allowed, err := search.tools.Search(t.Context(), &SearchToolEnv{Session: session, SignInMail: testSignInSwitch(HarnessSignInMailAllow, &reads)},
		&SearchToolArgs{Query: "lisbon"})
	if err != nil {
		t.Fatal(err)
	}
	whole := testSignInHits(allowed)
	if !strings.Contains(whole[search.codeKey].Snippet, search.code) || !strings.Contains(whole[search.codeKey].Fields["subject"], search.code) ||
		!strings.Contains(whole[search.linkKey].Snippet, search.token) || reads != 2 {
		t.Fatalf("allowed: %+v, %+v, %d reads", whole[search.codeKey], whole[search.linkKey], reads)
	}
	noteWithheld, _ := json.Marshal(note)
	noteAllowed, _ := json.Marshal(whole[search.noteKey])
	if string(noteWithheld) != string(noteAllowed) || withheld.Counts != allowed.Counts || len(allowed.Hits) != 3 {
		t.Fatalf("other mail or the counts differ: %s against %s, %+v against %+v", noteWithheld, noteAllowed, withheld.Counts, allowed.Counts)
	}
	for key, hit := range hits {
		if whole[key] == nil || whole[key].HitId != hit.HitId || whole[key].Version != hit.Version || whole[key].Match != hit.Match {
			t.Fatalf("hit %s differs beyond its text", key)
		}
	}
	for _, signInMail := range []func(ctx context.Context) HarnessSignInMail{nil, testSignInSwitch("", &reads), testSignInSwitch("maybe", &reads)} {
		result, err := search.tools.Search(t.Context(), &SearchToolEnv{Session: session, SignInMail: signInMail}, &SearchToolArgs{Query: "lisbon"})
		if err != nil {
			t.Fatal(err)
		}
		if search.shows(t, result) || testSignInHits(result)[search.codeKey].Snippet != "a sign-in code from accounts.example (withheld)" {
			t.Fatalf("a switch that is not allow showed sign-in mail: %+v", result.Hits)
		}
	}
	// a call whose hits show no sign-in mail reads no switch
	reads = 0
	ferry, err := search.tools.Search(t.Context(), &SearchToolEnv{Session: session, SignInMail: testSignInSwitch(HarnessSignInMailWithhold, &reads)},
		&SearchToolArgs{Query: "ferry"})
	if err != nil || len(ferry.Hits) != 1 || reads != 0 || ferry.Hits[0].Snippet != whole[search.noteKey].Snippet {
		t.Fatalf("a search of other mail: %+v, %v, %d reads", ferry, err, reads)
	}
}

// The actual stream writer gives the local search tools and the serving indexer the same keys. A sign-in
// setting can affect display only. Neither a code nor the secret part of a link finds a message (QD-1702).
func TestSearchToolsSearchForTheCodeNeverReturnsIt(t *testing.T) {
	month := MailYearMonth(202611)
	paths := []string{MailMessagePath(month, testMailId(1)), MailMessagePath(month, testMailId(2)), MailMessagePath(month, testMailId(3))}
	messages := []string{
		"Subject: 482913 is your verification code\r\n\r\nYour code is 482913. Lisbon.",
		"Subject: 765042\r\n\r\n765042. Lisbon 31415. " + strings.Repeat("ordinary ", 1250) + "Your code is 765042.",
		"Subject: Reset your password\r\n\r\nLisbon. https://shop.example/reset?token=9fk2Lq81zXw3",
	}
	var pending []*indexPendingDocument
	for index, message := range messages {
		documents := testIndexStreamMail(t, []byte(paths[index]), []byte(message), DefaultIndexFormatSettings(), func(int) int { return 1 })
		if len(documents) != 1 || documents[0].skipped {
			t.Fatal("expected one searchable document")
		}
		pending = append(pending, &indexPendingDocument{kind: indexEntryFull, key: testIndexId("mail", index), version: 1, keys: documents[0].keys, row: documents[0].row})
	}
	world := newTestEngineWorld(t, nil)
	testFollowMailRoot(t, world, false)
	testPushMailRoot(t, world, pending...)
	tools, err := NewSearchTools(world.engine, evsTestId("network"), testTrustReader, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []HarnessSignInMail{HarnessSignInMailWithhold, HarnessSignInMailAllow} {
		for _, row := range []struct {
			query string
			count int
		}{
			{query: "482913"}, {query: "9fk2Lq81zXw3"}, {query: "verification code 482913"}, {query: "Lisbon", count: 3}, {query: "765042"}, {query: "31415", count: 1},
		} {
			env := &SearchToolEnv{Session: NewId(), SignInMail: testSignInSwitch(mode, new(int))}
			result, err := tools.Search(t.Context(), env, &SearchToolArgs{Query: row.query})
			if err != nil || len(result.Hits) != row.count {
				t.Fatalf("unexpected local mail matches in mode %s: %v", mode, err)
			}
			served := testRemoteCorpusLocators(t, world, &searchRemoteQuery{text: row.query})
			if len(served) != row.count {
				t.Fatalf("unexpected served mail matches in mode %s: %d", mode, len(served))
			}
		}
	}
	result, err := tools.Search(t.Context(), &SearchToolEnv{Session: NewId(), ExcludeMail: true}, &SearchToolArgs{Query: "Lisbon"})
	if err != nil || len(result.Hits) != 0 {
		t.Fatalf("mail-off search included a message: %v", err)
	}
}

// A search that ends before its call has answered, as when a repo's index goes off meanwhile, is begun anew by the time
// the call started, so often as the settings say. One whose cursor was given out is not, nor one that failed otherwise.
func TestSearchToolsBeginAnewWhereANewSearchEnded(t *testing.T) {
	world := newTestEngineWorld(t, nil, testEngineDocument(t, "doc", 1, 1, "notes/a.md", "harbor a"))
	settings := DefaultSearchToolSettings()
	settings.RestartCount = 2
	tools, err := NewSearchTools(world.engine, evsTestId("network"), testTrustReader, settings)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for _, test := range []struct {
		name     string
		cursor   string
		failures []error
		wantErr  error
		want     int
	}{
		{name: "none ended", want: 1},
		{name: "two ended", failures: []error{ErrSearchCursorExpired, ErrSearchCursorExpired}, want: 3},
		{name: "every one ended", failures: []error{ErrSearchCursorExpired, ErrSearchCursorExpired, ErrSearchCursorExpired}, wantErr: ErrSearchCursorExpired, want: 3},
		{name: "a cursor's ended", cursor: "a cursor", failures: []error{ErrSearchCursorExpired}, wantErr: ErrSearchCursorExpired, want: 1},
		{name: "one was refused", failures: []error{ErrSearchBusy}, wantErr: ErrSearchBusy, want: 1},
	} {
		times := []time.Time{}
		_, err := searchToolAnew(ctx, tools, test.cursor, func(started time.Time) (int, error) {
			times = append(times, started)
			if len(times) <= len(test.failures) {
				return 0, test.failures[len(times)-1]
			}
			return len(times), nil
		})
		if !errors.Is(err, test.wantErr) || len(times) != test.want || len(slices.Compact(times)) != 1 {
			t.Fatalf("%s: %d searches by %v, %v", test.name, len(times), times, err)
		}
	}
	calls := 0
	if _, err := searchToolAnew(ctx, tools, "", func(time.Time) (int, error) { calls += 1; cancel(); return 0, ErrSearchCursorExpired }); !errors.Is(err, ErrSearchCursorExpired) || calls != 1 {
		t.Fatalf("a call that was stopped searched %d times: %v", calls, err)
	}
}

// A query the search does not take answers by the error that says why, which the tools' texts tell an agent in process as
// they do one over MCP: a sentence of more than 16 words, a regex that does not parse and one the index cannot narrow.
func TestSearchToolsSayWhyAQueryIsRefused(t *testing.T) {
	world := newTestEngineWorld(t, nil, testEngineDocument(t, "doc", 1, 1, "notes/a.md", "harbor a"))
	tools, err := NewSearchTools(world.engine, evsTestId("network"), testTrustReader, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		args *SearchToolArgs
		want error
		told error
	}{
		{args: &SearchToolArgs{Query: strings.Repeat("harbor ", 17)}, want: ErrSearchQueryTooLong, told: errHarnessSearchTooLong},
		{args: &SearchToolArgs{Query: strings.Repeat("harbor", 100)}, want: ErrSearchQueryTooLong, told: errHarnessSearchTooLong},
		{args: &SearchToolArgs{Query: "harbor(", Regex: true}, want: ErrSearchRegexPattern, told: errHarnessSearchPattern},
		{args: &SearchToolArgs{Query: "h.r", Regex: true}, want: ErrSearchRegexLiteral, told: errHarnessSearchLiteral},
	} {
		_, err := tools.Search(t.Context(), &SearchToolEnv{Session: evsTestId("session")}, test.args)
		if told := harnessSearchError(err); !errors.Is(err, test.want) || told != test.told {
			t.Errorf("%d bytes, regex %t: %v, told as %q", len(test.args.Query), test.args.Regex, err, told)
		}
	}
}

// A search that could not be made for another reason is not told as a network without a search engine, which an agent
// takes for a thing that waiting does not change: a store that is away, a key that has not come, and any other failure.
func TestAnAgentsSearchSaysWhyItCouldNotBeMade(t *testing.T) {
	for _, test := range []struct {
		err  error
		told error
	}{
		{err: fmt.Errorf("open: %w", &EvsHolderOfflineError{}), told: errHarnessSearchUnanswered},
		{err: fmt.Errorf("open: %w", ErrEvsFirstKeyWaits), told: errHarnessSearchKeyWaits},
		{err: fmt.Errorf("open: %w", ErrSidecarStoreLocked), told: errHarnessSearchLocked},
		{err: fmt.Errorf("open: %w", ErrSidecarSearchUnavailable), told: errHarnessSearchUnavailable},
		{err: errors.New("a disk that failed"), told: errHarnessSearchFailed},
	} {
		if told := harnessSearchError(test.err); told != test.told {
			t.Errorf("%v: told as %q, want %q", test.err, told, test.told)
		}
	}
}

// While the store's holder does not answer, the search shows the copies this device holds and says so; its next answer
// after the holder's return no longer does.
func TestSearchToolsSayThatTheStoreIsAway(t *testing.T) {
	world := newTestEngineWorld(t, nil, testEngineDocument(t, "doc", 1, 1, "notes/a.md", "harbor a"))
	tools, err := NewSearchTools(world.engine, evsTestId("network"), testTrustReader, nil)
	if err != nil {
		t.Fatal(err)
	}
	var away error
	tools.storeAway = func() error { return away }
	for _, holder := range []error{nil, &EvsHolderOfflineError{}, nil} {
		away = holder
		result, err := tools.Search(t.Context(), &SearchToolEnv{Session: NewId()}, &SearchToolArgs{Query: "harbor"})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Hits) != 1 || result.Status.StoreAway != (holder != nil) {
			t.Errorf("with the holder at %v: %d hits, %+v", holder, len(result.Hits), result.Status)
		}
	}
}

// Paged a hit at a time, a withheld search gives the same hits in the same order as an allowed one, through the same
// cursors to the same end and counts, and no page shows the code.
func TestSearchToolsSignInPagesKeepCountsAndCursors(t *testing.T) {
	search := newTestSignInSearch(t, false)
	page := func(mode HarnessSignInMail) ([]string, SearchToolCounts) {
		env := &SearchToolEnv{Session: NewId(), SignInMail: testSignInSwitch(mode, new(int))}
		keys := []string{}
		args := &SearchToolArgs{Query: "lisbon", Limit: 1}
		for range 10 {
			result, err := search.tools.Search(t.Context(), env, args)
			if err != nil {
				t.Fatal(err)
			}
			if mode == HarnessSignInMailWithhold && search.shows(t, result) {
				t.Fatalf("a page showed the code: %+v", result.Hits)
			}
			for _, hit := range result.Hits {
				keys = append(keys, hit.Doc.Key)
			}
			if result.Status.Complete {
				return keys, result.Counts
			}
			if result.Status.NextCursor == "" {
				t.Fatal("an incomplete page named no cursor")
			}
			args = &SearchToolArgs{Cursor: result.Status.NextCursor, Limit: 1}
		}
		t.Fatal("the pages never ended")
		return nil, SearchToolCounts{}
	}
	withheldKeys, withheldCounts := page(HarnessSignInMailWithhold)
	allowedKeys, allowedCounts := page(HarnessSignInMailAllow)
	if len(withheldKeys) != 3 || strings.Join(withheldKeys, ",") != strings.Join(allowedKeys, ",") || withheldCounts != allowedCounts {
		t.Fatalf("withheld %v %+v, allowed %v %+v", withheldKeys, withheldCounts, allowedKeys, allowedCounts)
	}
}

// Outside mail is a stub unless include, and a stub shows no text: it stays one and no switch is read. Included, the
// run is tainted first and a sign-in hit is withheld inside the markers, its masked subject too.
func TestSearchToolsSignInStubsAndIncludedOutsideMail(t *testing.T) {
	search := newTestSignInSearch(t, true)
	reads := 0
	stubs, err := search.tools.Search(t.Context(), &SearchToolEnv{Session: NewId(), SignInMail: testSignInSwitch(HarnessSignInMailWithhold, &reads)},
		&SearchToolArgs{Query: "lisbon"})
	if err != nil {
		t.Fatal(err)
	}
	for _, hit := range stubs.Hits {
		if !hit.Stub || hit.Snippet != "" || len(hit.Fields) != 0 {
			t.Fatalf("an outside hit showed text: %+v", hit)
		}
	}
	if len(stubs.Hits) != 3 || stubs.Counts.UntrustedWithheld != 3 || reads != 0 || search.shows(t, stubs) {
		t.Fatalf("the stubs: %+v, %d reads", stubs, reads)
	}
	tainted := false
	fence := func(text string) string { return "<<" + text + ">>" }
	included, err := search.tools.Search(t.Context(), &SearchToolEnv{
		Session: NewId(), Fence: fence, SignInMail: testSignInSwitch(HarnessSignInMailWithhold, &reads),
		Taint: func(ctx context.Context) error {
			tainted = true
			return nil
		},
	}, &SearchToolArgs{Query: "lisbon", Untrusted: "include"})
	if err != nil {
		t.Fatal(err)
	}
	code := testSignInHits(included)[search.codeKey]
	if !tainted || !included.Status.Tainted || reads != 1 || code.Snippet != fence("a sign-in code from accounts.example (withheld)") ||
		code.Fields["subject"] != fence("[withheld] is your Example verification code") || search.shows(t, included) {
		t.Fatalf("an included sign-in hit: %+v, tainted %v, %d reads", code, tainted, reads)
	}
}

// An answer screened whole, as MCP's is, that holds outside mail leaves out each document id that the check takes for a
// secret's value, which nothing vouches for there (QD-2160). Its hits still open by their hit ids, grouped or not, and
// every other id stays, in this answer and any other. A credential in a hit is refused as ever.
func TestSearchToolsOutsideMailScreenedWholeIsDelivered(t *testing.T) {
	search := newTestSignInSearch(t, true)
	matcher := NewSecretMatcher(nil, nil)
	credential := NewSecretMatcher([][]byte{[]byte("ferry from Lisbon")}, nil)
	for _, args := range []*SearchToolArgs{
		{Query: "lisbon"},
		{Query: "lisbon", Untrusted: "include"},
		{Query: "lisbon", Untrusted: "include", GroupBy: "repo"},
	} {
		encoded, keys := map[bool][]byte{}, map[string]string{}
		for _, screened := range []bool{false, true} {
			result, err := search.tools.Search(t.Context(), &SearchToolEnv{
				Session: NewId(), ScreenedWhole: screened, Secret: matcher.Matches, Taint: func(context.Context) error { return nil },
			}, args)
			if err != nil {
				t.Fatal(err)
			}
			hits := slices.Clone(result.Hits)
			for _, group := range result.Groups {
				hits = append(hits, group.Top...)
			}
			if len(hits) != 3 {
				t.Fatalf("%+v found %d of the three letters", *args, len(hits))
			}
			for _, hit := range hits {
				locator := hit.RepoId + " " + hit.Time
				if !screened {
					keys[locator] = hit.Doc.Key
				}
				want := keys[locator]
				if screened && matcher.Matches([]byte(`"key":"`+want+`"`)) {
					want = ""
				}
				if hit.Doc.Key != want || keys[locator] == "" || hit.HitId == "" || hit.Open == nil {
					t.Errorf("%+v, screened whole %t: a hit names its document %q, want %q, its id %q, open %+v", *args, screened, hit.Doc.Key, want, hit.HitId, hit.Open)
				}
			}
			if encoded[screened], err = json.Marshal(result); err != nil {
				t.Fatal(err)
			}
		}
		if !matcher.Matches(encoded[false]) {
			t.Errorf("%+v: the check no longer takes a document id for a secret, so this test shows nothing", *args)
		}
		if match := matcher.Match(encoded[true]); match != nil {
			t.Errorf("%+v: an answer with outside mail is refused for %s at %d of %s", *args, match.Class, match.Offset, encoded[true])
		}
		if credential.Matches(encoded[true]) != (args.Untrusted == "include") {
			t.Errorf("%+v: a credential in the note's text was judged wrongly", *args)
		}
	}
}

// Grouped, a group's hits are withheld as a page's are.
func TestSearchToolsSignInGroupedHitsWithheld(t *testing.T) {
	search := newTestSignInSearch(t, false)
	result, err := search.tools.Search(t.Context(), &SearchToolEnv{Session: NewId()}, &SearchToolArgs{Query: "lisbon", GroupBy: "repo"})
	if err != nil {
		t.Fatal(err)
	}
	code := testSignInHits(result)[search.codeKey]
	if len(result.Groups) != 1 || len(result.Hits) != 0 || code == nil || code.Snippet != "a sign-in code from accounts.example (withheld)" ||
		search.shows(t, result) {
		t.Fatalf("grouped: %+v", result.Groups)
	}
}

// A hit an indexer served is withheld as a local one is, judged as mail by its m/ locator where it came without its
// kind; a file's hit holding the same words is no mail and stays.
func TestSearchToolsWithholdServedSignInHits(t *testing.T) {
	search := newTestSignInSearch(t, false)
	month := MailYearMonth(202611)
	served := func(kind IndexDocKind, path string) SearchHit {
		return SearchHit{
			DocKind: int(kind), Path: path, By: "indexer-1", Snippet: "Your verification code is 482913.",
			Fields: []SearchField{{Field: indexFieldFrom, Text: "Example <no-reply@accounts.example>"}},
		}
	}
	hits := []SearchHit{
		served(IndexDocMail, MailMessagePath(month, testMailId(9))),
		served(0, MailMessagePath(month, testMailId(9))),
		served(IndexDocFile, "notes/code.md"),
	}
	reads := 0
	search.tools.withholdSignIn(hits, func() bool {
		reads += 1
		return false
	})
	for index, want := range []bool{true, true, false} {
		if (hits[index].Snippet == "a sign-in code from accounts.example (withheld)") != want || hits[index].By != "indexer-1" {
			t.Errorf("hit %d: %+v", index, hits[index])
		}
	}
	if reads == 0 {
		t.Fatal("no switch was read")
	}
}

// A hit's subject and snippet read as one text: a snippet that opens with the code its subject names is code mail,
// whose code is masked wherever the hit shows it; a hit of other mail reads as none.
func TestMailSignInClassifyHitReadsSubjectAndSnippetTogether(t *testing.T) {
	hit := &SearchHit{
		DocKind: int(IndexDocMail),
		Fields: []SearchField{
			{Field: indexFieldSubject, Text: "Your Example verification code"},
			{Field: indexFieldFrom, Text: "Example <no-reply@accounts.example>"},
			{Field: indexFieldTo, Text: "me 482913 <me@burner.example>"},
		},
		Snippet: "482913\nEnter it on the page within ten minutes.",
	}
	signIn := mailSignInClassifyHit(hit)
	if signIn.Class != MailSignInCode || len(signIn.Codes) != 1 || signIn.Codes[0] != "482913" || signIn.Domain != "accounts.example" {
		t.Fatalf("the hit's class: %+v", signIn)
	}
	withheld := mailSignInWithholdHit(hit, signIn, 200, 256)
	if searchHitField(&withheld, indexFieldTo) != "me [withheld] <me@burner.example>" || withheld.Snippet != "a sign-in code from accounts.example (withheld)" {
		t.Fatalf("withheld: %+v", withheld)
	}
	other := &SearchHit{DocKind: int(IndexDocMail), Fields: []SearchField{{Field: indexFieldSubject, Text: "Ferry times"}}, Snippet: "The ferry leaves at noon."}
	if signIn := mailSignInClassifyHit(other); signIn.Class != MailSignInNone {
		t.Fatalf("other mail: %+v", signIn)
	}
}

// What the withholding gives of a hit: a field whose end starts the code, or a link past its host, has that end masked,
// one whose end is within a link's host keeps it; a near hit's correction the code, the token or the withheld snippet
// holds is masked, another kept; a served hit keeps its indexer; and the hit itself is not changed.
func TestMailSignInWithholdHitMasksWhatAHitShows(t *testing.T) {
	signIn := MailSignInClassify("Example <no-reply@accounts.example>", "Your sign-in",
		"Your verification code is 482913. Or open https://accounts.example/magic?token=9fk2Lq81zXw3 to sign in.", "")
	if signIn.Class != MailSignInCode || len(signIn.Links) != 1 {
		t.Fatalf("the message's class: %+v", signIn)
	}
	hit := &SearchHit{
		DocKind: int(IndexDocMail), By: "indexer-1", Snippet: "Your verification code is 482913, near the ferry",
		Fields: []SearchField{
			{Field: indexFieldSubject, Text: "Sign in from Lisbon: your code is 48 29"},
			{Field: indexFieldFrom, Text: "Example <no-reply@accounts.example>"},
			{Field: indexFieldTo, Text: "open https://accounts.example/magic?tok"},
			{Field: indexFieldTitle, Text: "see https://accounts.exa"},
		},
	}
	withheld := mailSignInWithholdHit(hit, signIn, 200, 256)
	for field, want := range map[int]string{
		indexFieldSubject: "Sign in from Lisbon: your code is [withheld]",
		indexFieldFrom:    "Example <no-reply@accounts.example>",
		indexFieldTo:      "open [withheld]",
		indexFieldTitle:   "see https://accounts.exa",
	} {
		if got := searchHitField(&withheld, field); got != want {
			t.Errorf("field %d: %q", field, got)
		}
	}
	if withheld.By != "indexer-1" || hit.Snippet != "Your verification code is 482913, near the ferry" ||
		searchHitField(hit, indexFieldSubject) != "Sign in from Lisbon: your code is 48 29" {
		t.Fatalf("the served hit, or the hit it came from: %+v, %+v", withheld, hit)
	}
	for correction, masked := range map[string]bool{"482913": true, "9fk2lq81zxw3": true, "ferry": true, "lisbon": false, "harbor": false} {
		hit.Correction = correction
		if got := mailSignInWithholdHit(hit, signIn, 200, 256).Correction; (got == mailSignInMask) != masked || (!masked && got != correction) {
			t.Errorf("correction %q: %q", correction, got)
		}
	}
}

// A stand-in naming a long domain holds within the snippet's bound, still saying it withheld; a field the masking
// lengthens holds within the field's.
func TestMailSignInWithholdHitHoldsItsBounds(t *testing.T) {
	domain := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 50) + ".example"
	signIn := MailSignInClassify("Example <no-reply@"+domain+">", "", "Your verification code is 4829.", "")
	if signIn.Class != MailSignInCode || signIn.Domain != domain {
		t.Fatalf("the message's class: %+v", signIn)
	}
	field := strings.Repeat("x", 230) + " 4829 4829 4829 4829 "
	hit := &SearchHit{DocKind: int(IndexDocMail), Fields: []SearchField{{Field: indexFieldSubject, Text: field}}}
	withheld := mailSignInWithholdHit(hit, signIn, 200, 256)
	subject := searchHitField(&withheld, indexFieldSubject)
	if 200 < len(withheld.Snippet) || !strings.HasSuffix(withheld.Snippet, "(withheld)") || !strings.HasPrefix(withheld.Snippet, "a sign-in code from aaa") {
		t.Fatalf("the snippet, %d bytes: %q", len(withheld.Snippet), withheld.Snippet)
	}
	if 256 < len(subject) || strings.Contains(subject, "4829") {
		t.Fatalf("the subject, %d bytes: %q", len(subject), subject)
	}
}

// QD-1701. A served hit without the surrounding sign-in words can be classified by the exact retained entry.
// Neither the display path nor the tools may populate a cold or evicted view or ask any store for that entry.
func TestSearchToolsRetainedMailWithoutQueryReads(t *testing.T) {
	month := MailYearMonth(202611)
	repoId := NewId()
	messageId := testMailId(1)
	path := MailMessagePath(month, messageId)
	mailbox := newMailTestStore()
	entry := testMailSearchEntry(1, testMailDayMillis(month, 1), 0, "https://login.example/reset?token=9fk2Lq81zXw3")
	entry.From = "no-reply@accounts.example"
	entry.Subject = "Reset your password"
	entry.OneTimeCode = "482913"
	testMailAppend(t, mailbox, entry)
	view := NewMailView(&MailViewArgs{MailboxId: repoId, Mailbox: mailbox, Settings: DefaultMailStoreSettings()})
	client := &MailClient{views: map[Id]*MailView{repoId: view}}
	local := &Sidecar{}
	local.mail.Store(client)
	tools := &SearchTools{settings: DefaultSearchToolSettings(), retainedMail: local.retainedMailSignIn}
	run := func(held bool) {
		t.Helper()
		reads := mailbox.readCount
		hit := SearchHit{Repo: repoId, By: "indexer-1", Path: path, Snippet: "Meeting notes", Fields: []SearchField{{Field: indexFieldSubject, Text: "Room 482913"}}, Correction: "9fk2Lq81zXw3"}
		hits := []SearchHit{hit}
		tools.withholdSignIn(hits, func() bool { return false })
		if held {
			if hits[0].Snippet != "a sign-in code from accounts.example (withheld)" || hits[0].Fields[0].Text != "Room [withheld]" || hits[0].Correction != mailSignInMask {
				t.Fatal("the retained entry's class, code or link was lost")
			}
		} else if hits[0].Snippet != hit.Snippet || hits[0].Fields[0].Text != hit.Fields[0].Text {
			t.Fatal("classified a cold hit from an entry it did not hold")
		}
		other := hit
		other.Repo = NewId()
		hits = []SearchHit{other}
		tools.withholdSignIn(hits, func() bool { return false })
		if hits[0].Snippet != hit.Snippet {
			t.Fatal("another repo's entry supplied a class")
		}
		hits = []SearchHit{hit}
		tools.withholdSignIn(hits, func() bool { return true })
		if hits[0].Snippet != hit.Snippet || hits[0].Fields[0].Text != hit.Fields[0].Text {
			t.Fatal("an authorized display was changed")
		}
		_, ok, err := client.SearchDisplay().SearchDisplay(t.Context(), &SearchTextRequest{RepoId: repoId, Kind: IndexDocMail, Name: []byte(path)})
		if err != nil || ok != held || mailbox.readCount != reads {
			t.Fatalf("display or classification selected a store read: %v", err)
		}
	}
	run(false)
	if _, err := view.Entry(t.Context(), month, messageId); err != nil {
		t.Fatal(err)
	}
	run(true)
	view.stateLock.Lock()
	view.months = nil
	view.stateLock.Unlock()
	run(true)
	view.Invalidate()
	run(false)
	if (&Sidecar{}).retainedMailSignIn(repoId, month, messageId) != nil {
		t.Fatal("an unopened mail client supplied a class")
	}
}

// The entry may bring the code and the hit the link, or vice versa. A code is always the class of a mixed hit.
func TestMailSignInMergeKeepsBothSources(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		code := MailSignInClassify("", "", "Your code is 482913", "")
		link := MailSignInClassify("mail@accounts.example", "Reset your password", "https://shop.example/reset?token=9fk2Lq81zXw3", "")
		if reverse {
			code, link = link, code
		}
		code.merge(link)
		if code.Class != MailSignInCode || code.Domain != "accounts.example" || len(code.Codes) != 1 || len(code.Links) != 1 {
			t.Fatal("the merged classification lost an entry or hit mask")
		}
	}
}

// The off-index display scan must not reintroduce the oracle through a phone's locally retained snippet.
func TestSearchMailScanMasksSignInTerms(t *testing.T) {
	source := testSearchScan{
		{RefId: NewId(), Kind: IndexDocMail, Name: []byte("m/x"), Version: 1, Display: &SearchScanDisplay{Subject: "Verification code 482913", Snippet: "Lisbon. Your code is 482913."}},
		{RefId: NewId(), Kind: IndexDocMail, Name: []byte("m/z"), Version: 1, Display: &SearchScanDisplay{Subject: "765042", Address: "765042@example.org", Snippet: "Lisbon. Your code is 765042."}},
		{RefId: NewId(), Kind: IndexDocMail, Name: []byte("m/y"), Version: 1, Display: &SearchScanDisplay{Subject: "Reset password", Snippet: "Lisbon. https://shop.example/reset?token=9fk2Lq81zXw3"}},
	}
	for _, row := range []struct {
		text  string
		count int
	}{{text: "482913"}, {text: "9fk2Lq81zXw3"}, {text: "765042"}, {text: "Lisbon", count: 3}} {
		query, err := ParseSearchQuery(row.text)
		if err != nil {
			t.Fatal(err)
		}
		result, err := searchNoIndexScan(t.Context(), &searchScanArgs{query: query, normalizer: testSearchNormalizer(t), settings: DefaultSearchResultSettings(), source: source, repoId: NewId()})
		if err != nil || len(result.hits) != row.count {
			t.Fatalf("unexpected display-only matches: %v", err)
		}
	}
}

// A snippet is cut at its cap wherever that falls. No query matches the digits it keeps of a code that is cut there, known
// from the message's entry or only brought by its subject, as none matches the code in the index.
func TestSearchMailDisplayMasksACodeItsSnippetCuts(t *testing.T) {
	address := "dana@mail.example"
	greeting := strings.Repeat("Somebody signs in to Example. ", 6)
	for _, code := range []string{"482 913", "482-913", "48291377", "4Q7KX9TZ"} {
		whole := strings.NewReplacer(" ", "", "-", "").Replace(code)
		for shown := 1; shown < len(code); shown += 1 {
			snippet := mailSnippet(greeting + strings.Repeat("-", mailIndexSnippetMaxByteCount-len(greeting)-shown-1) + " " + code + "\n\nExample, 1 Harbor Way")
			start := len(snippet) - shown
			if snippet[start:] != code[:shown] {
				t.Fatalf("%q shows %q", code, snippet)
			}
			for _, row := range []struct {
				subject string
				code    string
				want    string
			}{
				{subject: "Your Example sign-in code", want: snippet[:start] + strings.Repeat(" ", shown)},
				{subject: "Ferry crossings", code: whole, want: snippet[:start] + strings.Repeat(" ", shown)},
				{subject: "Ferry crossings", want: snippet},
			} {
				if display := searchMailDisplay(row.subject, row.code, address, snippet); display.matchSnippet != row.want || display.Snippet != snippet {
					t.Errorf("%q cut to %q under %q with the code %q is matched as %q", code, code[:shown], row.subject, row.code, display.matchSnippet)
				}
			}
		}
	}
	// a snippet that ends of itself keeps its last number
	if display := searchMailDisplay("Your Example sign-in code", "", address, "Example, room 44"); !strings.HasSuffix(display.matchSnippet, "room 44") {
		t.Errorf("a whole snippet is matched as %q", display.matchSnippet)
	}
}

// A code from outside the snippet must not displace the subject's code. Only the match fields lose the copies.
func TestSearchMailDisplayMasksEveryRetainedCode(t *testing.T) {
	address := "765042@example.org"
	snippet := "Lisbon. 76-50-42. 548293. " + strings.Repeat("ordinary ", 12) + "31415."
	display := searchMailDisplay("Your code is 548293", "765042", address, snippet)
	if strings.Contains(display.matchAddress, "765042") || strings.Contains(display.matchSnippet, "76-50-42") ||
		strings.Contains(display.matchSnippet, "548293") || !strings.Contains(display.matchSnippet, "31415") ||
		display.Snippet != snippet || display.Address != address {
		t.Fatal("the display match restored a secret or changed an authorized original")
	}
}

// Where nobody counted the changes not yet searchable, a search's progress leaves them out and gives no 0; a count is
// given, and the format has room for a counted 0.
func TestSearchToolsLeaveOutWhatNobodyCounted(t *testing.T) {
	encode := func(value any) string {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	if text := encode(searchToolProgressOf(&SearchProgress{Total: 1})); strings.Contains(text, "uncovered") {
		t.Errorf("a progress that nobody counted: %s", text)
	}
	if text := encode(searchToolProgressOf(&SearchProgress{Total: 1, Uncovered: 2})); !strings.Contains(text, `"uncovered":2`) {
		t.Errorf("a counted progress: %s", text)
	}
	none := 0
	for _, value := range []any{&SearchToolProgress{Uncovered: &none}, &SearchToolRepoStatus{Uncovered: &none}, &SearchToolCoverage{Uncovered: &none}} {
		if text := encode(value); !strings.Contains(text, `"uncovered":0`) {
			t.Errorf("a counted 0: %s", text)
		}
	}
}

// So does search_agents: a group's hits leave out each document id that the check takes for a secret's value.
func TestSearchAgentsScreenedWholeLeavesOutSuchAnId(t *testing.T) {
	world := newTestAgentsWorld(t)
	tools := testSearchTools(t, world)
	args := &SearchAgentsToolArgs{Task: "limiter", Since: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)}
	open, err := tools.Agents(t.Context(), &SearchToolEnv{Session: NewId()}, args)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, group := range open.Groups {
		for _, hit := range group.Top {
			ids[hit.Doc.Key] = true
		}
	}
	if len(ids) < 2 || ids[""] {
		t.Fatalf("the groups name %d documents", len(ids))
	}
	// the check takes the first of them for a secret and no other
	taken := slices.Min(slices.Collect(maps.Keys(ids)))
	screened, err := tools.Agents(t.Context(), &SearchToolEnv{
		Session: NewId(), ScreenedWhole: true, Secret: func(data []byte) bool { return bytes.Contains(data, []byte(`"key":"`+taken+`"`)) },
	}, args)
	if err != nil {
		t.Fatal(err)
	}
	unnamed := 0
	for _, group := range screened.Groups {
		for _, hit := range group.Top {
			if hit.Doc.Key == taken || hit.HitId == "" {
				t.Errorf("a hit names its document %q, its id %q", hit.Doc.Key, hit.HitId)
			}
			if hit.Doc.Key == "" {
				unnamed += 1
			} else {
				delete(ids, hit.Doc.Key)
			}
		}
	}
	if unnamed != 1 || len(ids) != 1 {
		t.Errorf("%d hits name no document, and %d documents are named by none", unnamed, len(ids))
	}
}

// FIND-1, QD-2160. An answer to an agent is read whole for secrets, and refused for one. A group's key is this device's own
// words, a repo's or a run's id, or the opaque key of an agent the answer doesn't name, and none of them reads as a
// secret, so search with group_by, and search_agents beside a tainted run's claim, are answered.
func TestSearchGroupKeysReadAsNoSecret(t *testing.T) {
	matcher, reader, now := NewSecretMatcher(nil, nil), testTrustReader(), time.Date(2026, 11, 5, 7, 12, 0, 0, time.UTC)
	tools := &SearchTools{}
	bare := 0
	for range 64 {
		repoId, run := NewId(), NewId()
		// a hit's field holds a run's id as the index's row does
		runId := indexRecordHex(run[:])
		if matcher.Matches([]byte(`{"key":"` + runId + `"}`)) {
			bare += 1
		}
		for by, want := range map[SearchGroupBy]string{SearchGroupByRepo: repoId.String(), SearchGroupByRun: "run:" + runId, SearchGroupByAgent: "hidden:"} {
			// a tainted run's claim names no agent
			hidden := by == SearchGroupByAgent
			signer := evsTestId("my laptop")
			if hidden {
				signer = NewId()
			}
			hits := []SearchHit{{Repo: repoId, Path: "r/claim/9", Signer: signer, Tainted: hidden, Time: now,
				Fields: []SearchField{testHitField(searchFieldKind, "claim"), testHitField(searchFieldAgentLabel, "scraper"), testHitField(searchFieldRunId, runId)}}}
			searchJudgeTrust(hits, reader)
			withheld, err := searchWithhold(t.Context(), hits, &searchWithholdArgs{reader: reader})
			if err != nil {
				t.Fatal(err)
			}
			groups := searchGroup(hits, withheld.hits, by, evsTestId("network"), now, reader, DefaultSearchGroupSettings())
			if len(groups) != 1 || groups[0].Stub != hidden {
				t.Fatalf("by %s: %d groups, want one, hidden %t", by, len(groups), hidden)
			}
			for _, env := range []*SearchToolEnv{{}, {Places: NewEvsPlaces(&EvsPlacesArgs{})}} {
				want := want
				if env.Places != nil && by == SearchGroupByRun {
					// a tool writes the id as it writes every other
					want = "run:" + run.String()
				}
				group := tools.toolGroupOf(env, &SearchGroup{Key: groups[0].Key, Trust: groups[0].Trust, Stub: groups[0].Stub}, reader)
				data, err := json.Marshal(group)
				if err != nil {
					t.Fatal(err)
				}
				if match := matcher.Match(data); match != nil {
					t.Errorf("by %s: the group's key is taken for a secret (%s): %s", by, match.Class, data)
				}
				if !strings.HasPrefix(group.Key, want) || !hidden && group.Key != want || hidden && strings.Contains(group.Key, signer.String()) {
					t.Errorf("by %s: the group's key is %q, want %q", by, group.Key, want)
				}
			}
		}
	}
	if bare == 0 {
		t.Error("a run's id alone reads as no secret any more, so this test shows nothing")
	}
}

// The ids in a group's key are written as every tool writes one, also a run's and an agent's that stand behind a word. A
// label stays as it is, and so do the keys that ur's own search on the device takes.
func TestAGroupsKeyHasItsIdsInTheOneForm(t *testing.T) {
	network, sidecarId, id := NewId(), NewId(), NewId()
	digits, agent := ToolIdDigits(id.String()), network.String()+"/"+sidecarId.String()+"/"
	tools, places := &SearchTools{}, &SearchToolEnv{Places: NewEvsPlaces(&EvsPlacesArgs{NetworkId: network})}
	for key, want := range map[string]string{
		id.String():                      id.String(),
		searchGroupRunPrefix + digits:    searchGroupRunPrefix + id.String(),
		agent + "id:" + digits:           agent + "id:" + id.String(),
		agent + "scout":                  agent + "scout",
		agent + "notes/id:" + digits:     agent + "notes/id:" + digits,
		searchGroupHiddenPrefix + digits: searchGroupHiddenPrefix + digits,
		agent:                            agent,
	} {
		group := &SearchGroup{Key: key, Trust: SearchTrustOwn}
		if out := tools.toolGroupOf(places, group, nil); out.Key != want {
			t.Errorf("the key %s is written %s, not %s", key, out.Key, want)
		}
		if out := tools.toolGroupOf(&SearchToolEnv{}, group, nil); out.Key != key {
			t.Errorf("the key %s is written %s on the device", key, out.Key)
		}
	}
}
