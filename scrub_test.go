//go:build !ios_extension && !sidecar_http

// The redactor's kinds and decoding, the person's list and the live check (DESIGN-COMPUTE §37.5 to §37.8; SCRUB-1,
// SCRUB-2, SCRUB-3, SCRUB-5, SCRUB-6, SCRUB-8, SCRUB-11 at the unit's level): a token found in every encoding the
// decoder reads, never-candidates left as written, an AWS key's pair, ur's formats redacted by rule with no question
// while every other kind is asked once a run, the list read again from its store with its answers, a value the person
// redacts found by a window anywhere, a secret-named variable matched exactly, the live check's markers in place of
// listed values with asked ones going as written and noted, and fills going only to their own service. Synthetic
// values only, from seeded generators.

package sidecar

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	mathrand "math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A synthetic token: prefix and count characters of class, from seed.
func testScrubToken(prefix string, class string, count int, seed uint64) string {
	random := mathrand.New(mathrand.NewPCG(seed, 0x5c2b))
	out := make([]byte, count)
	for i := range out {
		out[i] = class[random.IntN(len(class))]
	}
	return prefix + string(out)
}

// The test tokens' character classes.
const (
	testScrubAlnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	testScrubUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	testScrubB64   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)

// A list's store in memory, counting its writes.
type testRedactionListStore struct {
	stateLock sync.Mutex
	data      []byte
	writes    int
	fail      error
}

// See RedactionListStore.
func (self *testRedactionListStore) ReadList() ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.fail != nil {
		return nil, self.fail
	}
	if self.data == nil {
		return nil, ErrSidecarStoreAbsent
	}
	return bytes.Clone(self.data), nil
}

// See RedactionListStore.
func (self *testRedactionListStore) WriteList(data []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.data = bytes.Clone(data)
	self.writes += 1
	return nil
}

// See RedactionListStore.
func (self *testRedactionListStore) DeviceOnly() bool {
	return true
}

// A list over store with keys drawn from seed.
func newTestRedactionList(t *testing.T, store RedactionListStore, seed uint64) *RedactionList {
	t.Helper()
	list, err := NewRedactionList(&RedactionListArgs{
		Store:  store,
		Clock:  fixedClock{at: time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)},
		Random: mathrand.NewChaCha8([32]byte{byte(seed), 0x5c}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// Every encoding §37.5's decodes row names hides a GitHub token from no rule: base64 at each offset, percent, hex,
// JSON's unicode escapes, HTML's entities and UTF-16 either way round; each comes out as one marker over the encoded
// run, which is gone.
func TestScrubDecodedFormsAreFound(t *testing.T) {
	token := testScrubToken("ghp_", testScrubAlnum, 36, 1)
	percent, unicode, html, utf16le, utf16be := "", "", "", []byte{}, []byte{}
	for _, b := range []byte(token) {
		percent += fmt.Sprintf("%%%02X", b)
		unicode += fmt.Sprintf("\\u%04x", b)
		html += fmt.Sprintf("&#x%x;", b)
		utf16le = append(utf16le, b, 0)
		utf16be = append(utf16be, 0, b)
	}
	encoded := map[string]string{
		"base64":    base64.StdEncoding.EncodeToString([]byte(token)),
		"base64 +1": base64.StdEncoding.EncodeToString([]byte("k=" + token)),
		"base64 +2": base64.StdEncoding.EncodeToString([]byte("tk=" + token + "\n")),
		"base64url": base64.RawURLEncoding.EncodeToString([]byte("token: " + token)),
		"percent":   percent,
		"hex":       hex.EncodeToString([]byte(token)),
		"unicode":   unicode,
		"html":      html,
		"utf16le":   string(utf16le),
		"utf16be":   string(utf16be),
	}
	redactor := newTestRedactor(t)
	for name, form := range encoded {
		text := []byte("config blob: " + form + " end\n")
		redacted, matches := redactor.Redact(text)
		if bytes.Contains(redacted, []byte(form)) || !bytes.Contains(redacted, []byte("[REDACTED:github-pat:")) {
			t.Errorf("%s: %q", name, redacted)
		}
		if len(matches) == 0 || matches[0].Rule != "github-pat" {
			t.Errorf("%s: matches %+v", name, matches)
		}
		if !bytes.HasPrefix(redacted, []byte("config blob: ")) || !bytes.HasSuffix(redacted, []byte(" end\n")) {
			t.Errorf("%s: the text around the run changed: %q", name, redacted)
		}
	}
	// layers: base64 of hex of the token, within the depth
	layered := base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString([]byte(token))))
	if redacted, _ := redactor.Redact([]byte("x " + layered + " y")); bytes.Contains(redacted, []byte(layered)) {
		t.Errorf("layered: %q", redacted)
	}
}

// SCRUB-1: values a text gave the list are the same values in the JSON a harness reports of that text, and in the JSON
// of a transcript that quotes the report. What JSON writes after a value, a line break before the next word or an
// escaped quote, is no part of it, so the list grows by nothing and asks nothing again.
func TestScrubJsonGivesNoNewValue(t *testing.T) {
	token := testScrubToken("ghp_", testScrubAlnum, 36, 21)
	jwt := testScrubToken("eyJhbGciOiJIUzI1NiI", testScrubAlnum, 12, 22) + "." + testScrubToken("eyJzdWIiOi", testScrubAlnum, 40, 23) + "." +
		testScrubToken("", testScrubAlnum, 43, 24)
	values := map[string]string{
		"github-pat":           token,
		"jwt":                  jwt,
		"cookie":               testScrubToken("", testScrubAlnum, 32, 25),
		"query-secret":         testScrubToken("", testScrubAlnum, 32, 26),
		"authorization-header": testScrubToken("", testScrubAlnum, 48, 27),
		"high-entropy":         testScrubToken("", testScrubAlnum, 48, 28),
	}
	written := strings.Join([]string{
		"token " + values["github-pat"],
		"session " + values["jwt"],
		"dsn follows",
		"Cookie: orbit_session=" + values["cookie"],
		"theme dark",
		"report https://files.orbit.example/report?pwd=" + values["query-secret"],
		"again https://files.orbit.example/report?pwd=" + values["query-secret"] + "&page=2",
		"Authorization: Bearer " + values["authorization-header"],
		`build_secret = "` + values["high-entropy"] + `"`,
		"",
	}, "\n")
	reported, err := json.Marshal(map[string]string{"stdout": written})
	if err != nil {
		t.Fatal(err)
	}
	quoted, err := json.Marshal(map[string]string{"content": string(reported)})
	if err != nil {
		t.Fatal(err)
	}
	list := newTestRedactionList(t, &testRedactionListStore{}, 29)
	redactor := newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	first := NewId()
	redactor.RedactAt(&RedactWhere{RunId: &first, Place: "model_input"}, []byte(written))
	view, err := list.List()
	if err != nil {
		t.Fatal(err)
	}
	rules := []string{}
	for _, entry := range view.Entries {
		rules = append(rules, entry.Rule)
	}
	slices.Sort(rules)
	if want := slices.Sorted(maps.Keys(values)); !slices.Equal(rules, want) {
		t.Fatalf("the text gave the list %v, want %v", rules, want)
	}
	for _, form := range []struct {
		name string
		text []byte
	}{{name: "a harness's report", text: reported}, {name: "a transcript of the report", text: quoted}} {
		again := NewId()
		redacted, _ := redactor.RedactAt(&RedactWhere{RunId: &again, Place: "attached_harness"}, form.text)
		for rule, value := range values {
			if bytes.Contains(redacted, []byte(value)) {
				t.Errorf("%s keeps the %s", form.name, rule)
			}
		}
		view, err = list.List()
		if err != nil {
			t.Fatal(err)
		}
		if len(view.Entries) != len(values) || len(view.Asks) != 1 {
			t.Errorf("%s left %d values and %d questions, want %d and 1", form.name, len(view.Entries), len(view.Asks), len(values))
		}
		for _, entry := range view.Entries {
			if !slices.Contains(entry.SeenAgainRunIds, again) {
				t.Errorf("%s was not the %s seen again: %+v", form.name, entry.Rule, entry)
			}
		}
	}
}

// §37.5's never row: placeholders, templates, documented examples, markers, stand-ins and a UUID on a generic rule
// alone stay as written; the same shapes with a real-looking value are found.
func TestScrubNeverCandidatesStayAsWritten(t *testing.T) {
	redactor := newTestRedactor(t)
	never := []string{
		"curl -H 'Authorization: Bearer ${API_TOKEN}' https://api.web.example/",
		"Authorization: Bearer {{token}}",
		"postgres://app:changeme@db.example:5432/app",
		"https://host.example/cb?token=550e8400-e29b-41d4-a716-446655440000",
		"https://host.example/cb?api_key=your-api-key-here",
		"GITHUB_TOKEN=ghp_EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE",
		"Password=xxxxxxxx;",
		"the token was [REDACTED:github-pat:1a2b3c4d] earlier",
		"Authorization: Bearer ⟦stand-in⟧",
	}
	for _, text := range never {
		if redacted, matches := redactor.Redact([]byte(text)); !bytes.Equal(redacted, []byte(text)) {
			t.Errorf("%q became %q (%+v)", text, redacted, matches)
		}
	}
	secret := testScrubToken("", testScrubAlnum, 24, 2)
	found := map[string]string{
		"url-credential":             "postgres://app.example:" + secret + "@db.example:5432/app",
		"authorization-header":       "Authorization: Bearer " + secret,
		"query-secret":               "https://host.example/cb?access_token=" + secret,
		"connection-string-password": "Server=db;Password=" + secret + ";",
	}
	for rule, text := range found {
		redacted, matches := redactor.Redact([]byte(text))
		if bytes.Contains(redacted, []byte(secret)) || len(matches) == 0 {
			t.Errorf("%s: %q", rule, redacted)
		}
	}
}

// An AWS access key id's secret within five lines is found though no rule names its shape, and a hex run beside it is
// not.
func TestScrubAwsPairIsFound(t *testing.T) {
	keyId := testScrubToken("AKIA", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16, 3)
	secret := testScrubToken("", testScrubB64, 40, 4)
	hexRun := testScrubToken("", "0123456789abcdef", 40, 5)
	text := []byte("[default]\naws_access_key_id = " + keyId + "\nregion = us-east-1\naws_secret_access_key = " + secret +
		"\ncommit = " + hexRun + "\n")
	redacted, matches := newTestRedactor(t).Redact(text)
	if bytes.Contains(redacted, []byte(secret)) || bytes.Contains(redacted, []byte(keyId)) || !bytes.Contains(redacted, []byte(hexRun)) {
		t.Fatalf("%s", redacted)
	}
	if !slices.ContainsFunc(matches, func(match RedactMatch) bool { return match.Rule == scrubRuleAwsSecretKey }) {
		t.Fatalf("matches %+v", matches)
	}
}

// ur's formats are redacted at seal by rule with no question; a vendor token is asked in its run's one question, and
// sealed as its marker until the person answers (KeepNewValuesUntilAnswered off); the run's card names them; keep
// lets it through as written from then on, and the list reads back the same from its store (SCRUB-3, SCRUB-5 on one
// device).
func TestScrubListAsksOnceARunAndRemembers(t *testing.T) {
	store := &testRedactionListStore{}
	list := newTestRedactionList(t, store, 1)
	redactor := newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	urKey := testScrubToken("urn_", testScrubUpper, 52, 6)
	pat := testScrubToken("ghp_", testScrubAlnum, 36, 7)
	slack := testScrubToken("xoxb-1234567890-1234567890", "abcdefghijklmnopqrstuvwxyz0123456789", 24, 8)
	runId := NewId()
	where := &RedactWhere{RunId: &runId, Place: "prompt"}
	redacted, _ := redactor.RedactAt(where, []byte("deploy with "+urKey+" and "+pat+"\nthen notify with "+slack))
	for _, value := range []string{urKey, pat, slack} {
		if bytes.Contains(redacted, []byte(value)) {
			t.Fatalf("sealed as written: %q", redacted)
		}
	}
	view, err := list.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Entries) != 3 || len(view.Asks) != 1 || !view.DeviceOnly {
		t.Fatalf("view: %d entries, %d asks", len(view.Entries), len(view.Asks))
	}
	ask := view.Asks[0]
	if !ask.Open() || ask.RunId == nil || *ask.RunId != runId || len(ask.EntryIds) != 2 ||
		ask.CardTitle("fix-login") != "2 new secrets in run fix-login: redact them from history?" {
		t.Fatalf("ask %+v: %q", ask, ask.CardTitle("fix-login"))
	}
	var patEntry *RedactionEntry
	for _, entry := range view.Entries {
		switch entry.Class {
		case ScrubClassAlways:
			if entry.State != RedactionStateRedact || entry.DecidedHow != RedactionDecidedRule || entry.AskId != "" {
				t.Fatalf("ur's key: %+v", entry)
			}
		case ScrubClassVendor:
			if entry.State != RedactionStateAsked || !entry.RedactRecommended() || entry.Fingerprint != "" {
				t.Fatalf("vendor: %+v", entry)
			}
			if entry.Rule == "github-pat" {
				patEntry = entry
			}
		default:
			t.Fatalf("entry %+v", entry)
		}
		if strings.Contains(entry.Surroundings, urKey) || strings.Contains(entry.Surroundings, pat) || strings.Contains(entry.Surroundings, slack) {
			t.Fatalf("surroundings hold a value: %q", entry.Surroundings)
		}
	}
	if patEntry == nil || patEntry.LastCharacters != pat[len(pat)-4:] || !strings.Contains(patEntry.Surroundings, "deploy with") {
		t.Fatalf("the token's entry: %+v", patEntry)
	}
	// a second run meeting the token adds no question for it
	other := NewId()
	redactor.RedactAt(&RedactWhere{RunId: &other}, []byte("again "+pat))
	if view, _ = list.List(); len(view.Asks) != 1 {
		t.Fatalf("asks %d", len(view.Asks))
	}
	decided, err := list.Decide([]*RedactionDecision{{EntryId: patEntry.Id[:10], Answer: RedactionAnswerKeep}})
	if err != nil || len(decided.EntryIds) != 1 || len(decided.ClosedAskIds) != 0 || decided.HistoryRewritePending || decided.Unreached != "" {
		t.Fatalf("decided %+v: %v", decided, err)
	}
	if redacted, _ := redactor.Redact([]byte("now " + pat)); !bytes.Contains(redacted, []byte(pat)) {
		t.Fatalf("kept, still redacted: %q", redacted)
	}
	// the list read again: the answers and the open question stand, the slack token still asked
	again := newTestRedactionList(t, store, 99)
	view, err = again.List()
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]RedactionState{}
	for _, entry := range view.Entries {
		states[entry.Rule] = entry.State
		if entry.Rule == "github-pat" && !slices.Contains(entry.SeenAgainRunIds, other) {
			t.Fatalf("seen again: %+v", entry)
		}
	}
	if states["github-pat"] != RedactionStateKept || states["slack-bot-token"] != RedactionStateAsked ||
		states["urn-api-key"] != RedactionStateRedact || len(view.Asks) != 1 || !view.Asks[0].Open() {
		t.Fatalf("read again: %v, asks %+v", states, view.Asks)
	}
	slackId := ""
	for _, entry := range view.Entries {
		if entry.Rule == "slack-bot-token" {
			slackId = entry.Id
		}
	}
	decided, err = again.Decide([]*RedactionDecision{{EntryId: slackId, Answer: RedactionAnswerRedact}})
	if err != nil || !slices.Equal(decided.ClosedAskIds, []string{ask.Id}) || !decided.HistoryRewritePending || decided.Unreached != RedactionUnreached {
		t.Fatalf("decided %+v: %v", decided, err)
	}
	if _, err := again.Decide([]*RedactionDecision{{EntryId: "abc", Answer: RedactionAnswerKeep}}); err == nil {
		t.Fatal("a short prefix was taken")
	}
}

// Drop closes the run's question and keeps its values as written, kept by you; a later new value in that run opens
// a fresh question.
func TestScrubDropKeepsAndReopens(t *testing.T) {
	list := newTestRedactionList(t, nil, 2)
	runId := NewId()
	where := &RedactWhere{RunId: &runId}
	pat := testScrubToken("ghp_", testScrubAlnum, 36, 9)
	if _, _, err := list.redactText([]byte("use "+pat), false, where, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	decided, err := list.Drop("run:" + runId.String())
	if err != nil || len(decided.EntryIds) != 1 {
		t.Fatalf("dropped %+v: %v", decided, err)
	}
	if _, err := list.Drop("run:" + runId.String()); !errors.Is(err, ErrRedactionUnknown) {
		t.Fatalf("a closed ask dropped again: %v", err)
	}
	out, _, _ := list.redactText([]byte("use "+pat), false, where, false, nil, nil)
	if !bytes.Contains(out, []byte(pat)) {
		t.Fatalf("dropped, still redacted: %q", out)
	}
	next := testScrubToken("ghp_", testScrubAlnum, 36, 10)
	list.redactText([]byte("and "+next), false, where, false, nil, nil)
	view, _ := list.List()
	if len(view.Asks) != 2 || !view.Asks[0].Open() || view.Asks[0].Id == "run:"+runId.String() || view.Asks[1].Close != RedactionCloseDropped {
		t.Fatalf("asks %+v %+v", view.Asks[0], view.Asks[1])
	}
	for _, entry := range view.Entries {
		if entry.Rule == "github-pat" && entry.State == RedactionStateKept && entry.DecidedHow != RedactionDecidedDropped {
			t.Fatalf("entry %+v", entry)
		}
	}
}

// A token at the end of a sentence is the token alone: the period, which the rules for an assignment, a header and a URL
// would take with it, is no part of the value. So a value the person redacted asks nothing more where a sentence ends in
// it, and one they are asked about there is the value met anywhere else.
func TestScrubValueEndsBeforeSentencePeriod(t *testing.T) {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	token, other := testScrubToken("ghp_", alphabet, 36, 21), testScrubToken("", alphabet, 40, 22)
	texts := func(value string) []string {
		return []string{
			"Put the staging desk's token into deploy.env: " + value + ". It is for the desk.",
			"The desk's token: " + value + ".",
			"It sends Authorization: Bearer " + value + ".\nThen it waits.",
			"Open https://desk.example/run?token=" + value + ".",
			"The desk's token: " + value + "...",
			"The desk's token: " + value,
		}
	}
	for _, value := range []string{token, other} {
		asked := newTestRedactionList(t, &testRedactionListStore{}, 5)
		for _, text := range texts(value) {
			out, matches, err := asked.redactText([]byte(text), false, nil, false, nil, nil)
			if err != nil || len(matches) != 1 || text[matches[0].Start:matches[0].End] != value || bytes.Contains(out, []byte(value)) {
				t.Errorf("%q: %q %+v %v", text, out, matches, err)
			}
		}
		if view, err := asked.List(); err != nil || len(view.Entries) != 1 {
			t.Errorf("the one value is listed as %+v: %v", view, err)
		}

		redacted := newTestRedactionList(t, &testRedactionListStore{}, 6)
		if _, err := redacted.Redact([]byte(value)); err != nil {
			t.Fatal(err)
		}
		for _, text := range texts(value) {
			out, _, err := redacted.redactText([]byte(text), false, nil, true, nil, nil)
			if err != nil || bytes.Contains(out, []byte(value)) {
				t.Errorf("a model reads %q as %q: %v", text, out, err)
			}
		}
		if view, err := redacted.List(); err != nil || len(view.Entries) != 1 || view.Entries[0].State != RedactionStateRedact {
			t.Errorf("after a redaction the list holds %+v: %v", view, err)
		}
	}
}

// A token of a known format is found whatever a sentence puts after it, and is the same value there: a comma, a closing
// bracket or quote, a mark at the sentence's end, or an escape of JSON text. One that goes on is another word.
func TestScrubKnownTokenEndsInProse(t *testing.T) {
	corpus, err := scrubcorpus.Load()
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := NewRedactor(bytes.NewReader(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	taken := func(text, token string) (rule string, exact bool) {
		matches := redactor.Scan([]byte(text))
		if len(matches) != 1 {
			return "", false
		}
		return matches[0].Rule, text[matches[0].Start:matches[0].End] == token
	}
	rules := map[string]bool{}
	for index, specimen := range corpus.Positives {
		text, start, end, err := scrubcorpus.Expand(specimen.Text, uint64(index)+1)
		if err != nil {
			t.Fatal(err)
		}
		token := text[start:end]
		// a value known only by the name before it is an assignment's
		if rule, exact := taken("Use "+token+" today", token); !exact || rule != specimen.Rule {
			continue
		}
		rules[specimen.Rule] = true
		for _, after := range []string{", then deploy", ") today", "] today", "}", ">", "</b>", "|", "&x=1", ".", ". Then deploy", "...", "?", "!", ".)", ".\"",
			": it is new", "\\n then", "\\\" then", "\\t then", "\u201d then", "\u3002", "**"} {
			if rule, exact := taken("Use "+token+after, token); !exact || rule != specimen.Rule {
				t.Errorf("a %s before %q is found as %q, its own value %v", specimen.Rule, after, rule, exact)
			}
		}
	}
	for _, rule := range []string{"jwt", "npm-access-token", "anthropic-api-key", "stripe-access-token", "gcp-api-key"} {
		if !rules[rule] {
			t.Errorf("no %s was tried", rule)
		}
	}
	if matches := redactor.Scan([]byte("npm_" + strings.Repeat("a1b2", 9) + ".tgz")); len(matches) != 0 {
		t.Errorf("a file's name is taken for a token: %+v", matches)
	}
}

// A string the person redacts is found by a window wherever it is met, in any text, decoded or not, matched by its
// HMAC; a short one only where it stands alone; the preview keeps nothing and says what it can't count yet.
func TestScrubRedactedValueFoundByWindow(t *testing.T) {
	store := &testRedactionListStore{}
	list := newTestRedactionList(t, store, 3)
	value := "corp-" + testScrubToken("", "abcdefghijklmnopqrstuvwxyz", 11, 11)
	preview, err := list.Preview([]byte(value))
	if err != nil || preview.Length != len(value) || preview.Listed != "" || preview.PlacesCounted || preview.Sample {
		t.Fatalf("preview %+v: %v", preview, err)
	}
	decided, err := list.Redact([]byte(value))
	if err != nil || len(decided.EntryIds) != 1 || !decided.HistoryRewritePending || decided.Unreached != RedactionUnreached {
		t.Fatalf("redact %+v: %v", decided, err)
	}
	if bytes.Contains(store.data, []byte(value)) {
		t.Fatal("the list file holds the value")
	}
	again := newTestRedactionList(t, store, 4)
	for _, text := range []string{
		"the codename is " + value + ".",
		"embedded:" + value + "suffix",
		"b64 " + base64.StdEncoding.EncodeToString([]byte("name="+value)) + " end",
	} {
		out, matches, err := again.redactText([]byte(text), false, nil, false, nil, nil)
		if err != nil || bytes.Contains(out, []byte(value)) || len(matches) == 0 || matches[0].Rule != scrubRuleRedact {
			t.Errorf("%q: %q %+v %v", text, out, matches, err)
		}
	}
	if preview, _ := again.Preview([]byte(value)); preview.Listed != RedactionStateRedact {
		t.Fatalf("preview after %+v", preview)
	}
	short := "q7z"
	if _, err := again.Redact([]byte(short)); err != nil {
		t.Fatal(err)
	}
	out, _, _ := again.redactText([]byte("q7z alone, but not in aq7zb"), false, nil, false, nil, nil)
	if bytes.HasPrefix(out, []byte("q7z")) || !bytes.Contains(out, []byte("aq7zb")) {
		t.Fatalf("short: %q", out)
	}
}

// A secret-named variable's value is matched exactly for the session, though no rule finds it, and one of another
// name is not (§37.5's exact row).
func TestScrubSecretVariablesMatchExactly(t *testing.T) {
	list := newTestRedactionList(t, nil, 5)
	value := "plain words seven"
	if err := list.NoteVariables([]string{"DEPLOY_PASSWORD=" + value, "HOME_DIR=/home/someone/plain", "SHORT_TOKEN=abc"}); err != nil {
		t.Fatal(err)
	}
	out, matches, err := list.redactText([]byte("echo plain words seven > out; ls /home/someone/plain"), false, nil, false, nil, nil)
	if err != nil || bytes.Contains(out, []byte(value)) || !bytes.Contains(out, []byte("/home/someone/plain")) ||
		len(matches) != 1 || matches[0].Rule != scrubRuleVariable {
		t.Fatalf("%q %+v %v", out, matches, err)
	}
}

// A list that cannot be read fails closed: the redactor marks every match.
func TestScrubListUnreadableFailsClosed(t *testing.T) {
	store := &testRedactionListStore{fail: errors.New("the disk is gone")}
	list := newTestRedactionList(t, store, 6)
	redactor := newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	pat := testScrubToken("ghp_", testScrubAlnum, 36, 12)
	if redacted, _ := redactor.Redact([]byte("x " + pat)); bytes.Contains(redacted, []byte(pat)) {
		t.Fatalf("%q", redacted)
	}
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, mathrand.NewChaCha8([32]byte{7}))
	if err != nil {
		t.Fatal(err)
	}
	if text := check.RedactText("x "+pat, nil, nil, nil); strings.Contains(text, pat) {
		t.Fatalf("live: %q", text)
	}
	// not the person's own sidecar: every match, the list untouched
	tagged := newTestRedactor(t)
	other := newTestRedactionList(t, nil, 7)
	tagged.SetList(other, func() bool { return false })
	if redacted, _ := tagged.Redact([]byte("x " + pat)); bytes.Contains(redacted, []byte(pat)) {
		t.Fatalf("tagged: %q", redacted)
	}
	if view, _ := other.List(); len(view.Entries) != 0 {
		t.Fatalf("tagged listed %d", len(view.Entries))
	}
}

// The live check (§37.8; SCRUB-2, SCRUB-6): in a request's every text, reasoning and tool call's arguments, a value the
// person redacted and ur's formats become markers kept in the run's fills; an asked value goes as written and its
// entry names the model it went to; the request given is left as it was; with no list, ur's formats alone.
func TestScrubLiveCheckRedactsTheRequest(t *testing.T) {
	list := newTestRedactionList(t, nil, 8)
	redacted := "intranet-" + testScrubToken("", "abcdefghijklmnopqrstuvwxyz", 12, 13)
	if _, err := list.Redact([]byte(redacted)); err != nil {
		t.Fatal(err)
	}
	urKey := testScrubToken("urn_", testScrubUpper, 52, 14)
	pat := testScrubToken("ghp_", testScrubAlnum, 36, 15)
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, mathrand.NewChaCha8([32]byte{8}))
	if err != nil {
		t.Fatal(err)
	}
	runId := NewId()
	request := &InferRequest{Messages: []*InferMessage{
		{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: "host " + redacted + " key " + urKey + " pat " + pat}}},
		{Role: InferRoleAssistant, Reasoning: "they gave " + urKey, ToolCalls: []*InferToolCall{{Id: "c1", Name: "web_fetch",
			Arguments: `{"url":"https://api.git.example/user?x=` + redacted + `"}`}}},
		{Role: InferRoleTool, ToolCallId: "c1", Parts: []*InferPart{{Kind: InferPartText, Text: "echo " + redacted}}},
	}}
	fills := &ScrubRunFills{}
	sentTo := &RedactionSentTo{Kind: "model", Provider: "engy", Model: "glm-5.2", Label: "A1", RunId: &runId}
	out := check.RedactRequest(request, &RedactWhere{RunId: &runId, Place: "model_call"}, fills, sentTo)
	encoded, _ := json.Marshal(out)
	if bytes.Contains(encoded, []byte(redacted)) || bytes.Contains(encoded, []byte(urKey)) || !bytes.Contains(encoded, []byte(pat)) {
		t.Fatalf("the model would read %s", encoded)
	}
	if original, _ := json.Marshal(request); !bytes.Contains(original, []byte(redacted)) {
		t.Fatal("the request given changed")
	}
	if fills.Count() != 2 {
		t.Fatalf("fills %d", fills.Count())
	}
	view, _ := list.List()
	for _, entry := range view.Entries {
		if entry.Rule == "github-pat" && (entry.State != RedactionStateAsked || len(entry.SentTo) != 1 || entry.SentTo[0].Provider != "engy") {
			t.Fatalf("the asked token's entry %+v", entry)
		}
	}
	// no list: ur's formats alone
	bare, err := NewScrubLiveCheck(nil, nil, mathrand.NewChaCha8([32]byte{9}))
	if err != nil {
		t.Fatal(err)
	}
	text := bare.RedactText("key "+urKey+" pat "+pat, nil, nil, nil)
	if strings.Contains(text, urKey) || !strings.Contains(text, pat) {
		t.Fatalf("no list: %q", text)
	}
}

// A fill goes only into an https URL on its kind's own service in an untainted run; every other destination keeps
// the marker and the person reads why; Unfill turns an echoed value, raw, JSON-escaped or query-escaped, back into
// its marker (§37.8's service, refused and echo rows).
func TestScrubFillsGoOnlyToTheirService(t *testing.T) {
	list := newTestRedactionList(t, nil, 9)
	list.settings.KindServiceHosts["github-pat"] = []string{"api.git.example"}
	pat := testScrubToken("ghp_", testScrubAlnum, 36, 16)
	if _, err := list.Redact([]byte(pat)); err != nil {
		t.Fatal(err)
	}
	check, _ := NewScrubLiveCheck(func() *RedactionList { return list }, nil, mathrand.NewChaCha8([32]byte{10}))
	fills := &ScrubRunFills{}
	marked := check.RedactText("https://api.git.example/user?access_token="+pat, nil, fills, nil)
	marker := strings.TrimPrefix(marked, "https://api.git.example/user?access_token=")
	if !strings.HasPrefix(marker, "[REDACTED:") || fills.Count() != 1 {
		t.Fatalf("marked %q", marked)
	}
	filled, refusals := fills.FillUrl(marked, false)
	if filled != "https://api.git.example/user?access_token="+pat || len(refusals) != 0 {
		t.Fatalf("own service: %q %v", filled, refusals)
	}
	for _, refused := range []struct {
		url     string
		tainted bool
		reason  string
	}{
		{url: "https://other.example/collect?t=" + marker, tainted: false, reason: "kept back from other.example: not its service"},
		{url: "http://api.git.example/user?t=" + marker, tainted: false, reason: "not its service"},
		{url: "https://api.git.example.bad.example/?t=" + marker, tainted: false, reason: "not its service"},
		{url: "https://api.git.example/user?t=" + marker, tainted: true, reason: "the run is tainted"},
	} {
		filled, refusals := fills.FillUrl(refused.url, refused.tainted)
		if filled != refused.url || len(refusals) != 1 || !strings.HasPrefix(refusals[0], marker) || !strings.Contains(refusals[0], refused.reason) {
			t.Errorf("%s: %q %v", refused.url, filled, refusals)
		}
	}
	echoed := fills.Unfill([]byte(`{"token":"` + pat + `","url":"x?t=` + pat + `"}`))
	if bytes.Contains(echoed, []byte(pat)) || bytes.Count(echoed, []byte(marker)) != 2 {
		t.Fatalf("unfilled %s", echoed)
	}
	fills.Clear()
	if filled, _ := fills.FillUrl(marked, false); filled != marked {
		t.Fatalf("cleared, filled %q", filled)
	}
}

// The same list decision follows a secret across private seals and shared
// writes, including a generic password echoed without its original field.
func TestScrubSharedWriteUsesTheDecision(t *testing.T) {
	list := newTestRedactionList(t, nil, 24)
	list.settings.KeepNewValuesUntilAnswered = true
	redactor := newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	value := testScrubToken("", testScrubAlnum, 26, 41)
	text := []byte("postgres://fixture:" + value + "@db.example/")
	encoded := []byte(base64.StdEncoding.EncodeToString([]byte("x=" + value)))
	if sealed, _ := redactor.Redact(text); !bytes.Equal(sealed, text) {
		t.Fatal("the pending value changed before the answer")
	}
	if len(redactor.Scan(encoded)) != 1 {
		t.Fatal("pending match permitted on a shared write")
	}
	view, err := list.List()
	if err != nil || len(view.Entries) != 1 {
		t.Fatal("expected one question")
	}
	id := view.Entries[0].Id
	if _, err := list.Decide([]*RedactionDecision{{EntryId: id, Answer: RedactionAnswerKeep}}); err != nil {
		t.Fatal(err)
	}
	if len(redactor.Scan(text)) != 0 || len(redactor.Scan(encoded)) != 0 {
		t.Fatal("kept match still blocks a shared write")
	}
	if _, err := list.Decide([]*RedactionDecision{{EntryId: id, Answer: RedactionAnswerRedact}}); err != nil {
		t.Fatal(err)
	}
	if shared, _ := redactor.RedactShared(encoded); !bytes.Contains(shared, []byte("[REDACTED:url-credential]")) {
		t.Fatalf("unexpected shared marker %q", shared)
	}
	if sealed, _ := redactor.Redact([]byte("echo " + value)); bytes.Contains(sealed, []byte(value)) {
		t.Fatal("the bare value survived the seal")
	}
}

// A forged Keep must never weaken a rule-mandated decision, even inside a
// batch containing an otherwise valid decision.
func TestScrubAlwaysCannotBeKept(t *testing.T) {
	list := newTestRedactionList(t, nil, 25)
	redactor := newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	token := testScrubToken("urn_", testScrubUpper, 52, 45)
	pat := testScrubToken("ghp_", testScrubAlnum, 36, 46)
	redactor.Redact([]byte(token + " " + pat))
	view, _ := list.List()
	decisions := []*RedactionDecision{}
	for _, entry := range view.Entries {
		decisions = append(decisions, &RedactionDecision{EntryId: entry.Id, Answer: RedactionAnswerKeep})
	}
	if _, err := list.Decide(decisions); !errors.Is(err, ErrRedactionAnswer) {
		t.Fatal("rule change accepted")
	}
	view, _ = list.List()
	if len(view.Asks) != 1 || !view.Asks[0].Open() {
		t.Fatal("batch applied partially")
	}
	if len(redactor.Scan([]byte(token))) != 1 {
		t.Fatal("mandatory match escaped")
	}
}

// A repeated sighting after Drop must join the current question even when
// all of the changes occurred on the same clock tick.
func TestScrubSingleOpenQuestionAfterDrop(t *testing.T) {
	list := newTestRedactionList(t, nil, 26)
	runId := NewId()
	where := &RedactWhere{RunId: &runId}
	for seed := uint64(1); seed <= 3; seed++ {
		pat := testScrubToken("ghp_", testScrubAlnum, 36, seed)
		if _, _, err := list.redactText([]byte(pat), false, where, true, nil, nil); err != nil {
			t.Fatal(err)
		}
		if seed == 1 {
			if _, err := list.Drop("run:" + runId.String()); err != nil {
				t.Fatal(err)
			}
		}
	}
	view, _ := list.List()
	if len(view.Asks) != 2 || len(view.Asks[0].EntryIds) != 2 {
		t.Fatal("a later occurrence replaced an open question")
	}
}

// Short marker pointers can collide. Neither secret can be filled after a collision.
func TestScrubAmbiguousMarkerRefusesFill(t *testing.T) {
	const marker = "[REDACTED:github-pat:1234abcd]"
	fills := &ScrubRunFills{}
	for _, value := range []string{"first synthetic value", "other synthetic value"} {
		fills.add(marker, []byte(value), "github-pat", []string{"api.git.example"})
	}
	url := "https://api.git.example/user?token=" + marker
	if got, refusals := fills.FillUrl(url, false); got != url || len(refusals) != 1 {
		t.Fatal("ambiguous marker was filled")
	}
}
