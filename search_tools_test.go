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
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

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
		hits[hit.Doc.Key] = hit
	}
	for _, group := range result.Groups {
		for _, hit := range group.Top {
			hits[hit.Doc.Key] = hit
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

// A search for the code, or for the link's token, finds its message and never returns the code or the token in a hit,
// a field, a snippet or a correction; allowed, it does.
func TestSearchToolsSearchForTheCodeNeverReturnsIt(t *testing.T) {
	search := newTestSignInSearch(t, false)
	for _, query := range []string{search.code, search.token, "verification code " + search.code} {
		for _, fuzzy := range []bool{false, true} {
			result, err := search.tools.Search(t.Context(), &SearchToolEnv{Session: NewId()}, &SearchToolArgs{Query: query, Fuzzy: fuzzy})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Hits) == 0 {
				t.Fatalf("%q found nothing", query)
			}
			if search.shows(t, result) {
				t.Fatalf("%q returned what it searched for: %+v", query, result.Hits[0])
			}
		}
		allowed, err := search.tools.Search(t.Context(), &SearchToolEnv{Session: NewId(), SignInMail: testSignInSwitch(HarnessSignInMailAllow, new(int))},
			&SearchToolArgs{Query: query})
		if err != nil || !search.shows(t, allowed) {
			t.Fatalf("%q allowed: %v", query, err)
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
