// §16.7's redactor (record_redact.go): recall 1.0 on scrubcorpus's synthetic corpus with false positives capped,
// an auth key's bundle covered whole, markers stable under one key and only under it, idempotence, PII by the harness
// config, and time linear in a 1 MiB adversarial line, counted by the work the rules do.

package sidecar

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// RedactCorpusForTest is sidecartest/scrubcorpus as these tests use it. The external test package installs it, since the
// root and its internal tests import no sidecartest (§4.4).
type RedactCorpusForTest struct {
	// The matches in the benign texts a rule may have before its allowlist has to grow.
	FalsePositiveCap int
	Positives        []RedactSpecimenForTest
	Negatives        []string
	// Fills every placeholder of text from seed, and answers where the secret between « and » then stands.
	Expand func(text string, seed uint64) (expanded string, start int, end int, err error)
	// An ASCII text as written and in each encoding the redactor decodes.
	Forms func(text string) map[string][]byte
}

// RedactSpecimenForTest is one text that holds a secret of Rule's kind between « and ».
type RedactSpecimenForTest struct {
	Rule string
	Text string
}

// LoadRedactCorpusForTest reads the corpus (record_redact_corpus_test.go).
var LoadRedactCorpusForTest func() (*RedactCorpusForTest, error)

// The corpus, which must decode.
func loadRedactTestCorpus(t *testing.T) *RedactCorpusForTest {
	t.Helper()
	corpus, err := LoadRedactCorpusForTest()
	if err != nil {
		t.Fatal(err)
	}
	return corpus
}

// A corpus text expanded from its seed: every placeholder filled, and the secret's span between « and ».
func expandRedactTestText(t *testing.T, text string, seed uint64) (string, int, int) {
	t.Helper()
	expanded, start, end, err := loadRedactTestCorpus(t).Expand(text, seed)
	if err != nil {
		t.Fatal(err)
	}
	return expanded, start, end
}

// A redactor with a key from crypto/rand.
func newTestRedactor(t *testing.T) *Redactor {
	t.Helper()
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return redactor
}

// Every rule compiles, and every id is a marker's form.
func TestRedactRulesCompile(t *testing.T) {
	marker := regexp.MustCompile(`^[a-z0-9-]+$`)
	for _, compiled := range redactCompiledRules() {
		if !marker.MatchString(compiled.rule.id) {
			t.Errorf("rule id %q", compiled.rule.id)
		}
		for _, keyword := range compiled.rule.keywords {
			if keyword != strings.ToLower(keyword) {
				t.Errorf("%s: keyword %q is not lowercase", compiled.rule.id, keyword)
			}
		}
	}
}

// Recall 1.0 on the synthetic corpus: each positive's secret leaves the text, and a match of its rule covers it; no
// negative redacts more than the cap allows.
func TestRedactorRecall(t *testing.T) {
	corpus := loadRedactTestCorpus(t)
	redactor := newTestRedactor(t)
	for i, positive := range corpus.Positives {
		text, start, end := expandRedactTestText(t, positive.Text, uint64(i+1))
		secret := text[start:end]
		redacted, matches := redactor.Redact([]byte(text))
		if bytes.Contains(redacted, []byte(secret)) {
			t.Errorf("%s: the secret survived in %q", positive.Rule, redacted)
		}
		covered := slices.ContainsFunc(matches, func(match RedactMatch) bool {
			return match.Rule == positive.Rule && match.Start <= start && end <= match.End
		})
		if !covered {
			t.Errorf("%s: no match of the rule covers the secret: %+v", positive.Rule, matches)
		}
		if !bytes.Contains(redacted, []byte("[REDACTED:"+positive.Rule+":")) {
			t.Errorf("%s: no marker of the rule in %q", positive.Rule, redacted)
		}
	}
	falsePositiveCount := 0
	for _, negative := range corpus.Negatives {
		if _, matches := redactor.Redact([]byte(negative)); len(matches) != 0 {
			falsePositiveCount += 1
			t.Logf("false positive %+v in %q", matches, negative)
		}
	}
	if corpus.FalsePositiveCap < falsePositiveCount {
		t.Errorf("%d false positives, cap %d", falsePositiveCount, corpus.FalsePositiveCap)
	}
	covered := map[string]bool{}
	for _, positive := range corpus.Positives {
		covered[positive.Rule] = true
	}
	for _, id := range []string{"private-key", "jwt", "ur-authkey", "ur-invite", "urn-api-key", "ur-oauth-secret", "high-entropy",
		"pii-email", "pii-phone"} {
		if !covered[id] {
			t.Errorf("the corpus holds no case of %s", id)
		}
	}
}

// An auth key's client-only bundle is covered with its bearer, as one marker (§7.8).
func TestAuthKeyBundleRedactedWhole(t *testing.T) {
	text, _, _ := expandRedactTestText(t, "token ur-authkey-{b32lower:26}-{b32lower:52}#{b64url:180} end", 7)
	bundle := text[strings.Index(text, "#"):strings.Index(text, " end")]
	redacted, matches := newTestRedactor(t).Redact([]byte(text))
	if len(matches) != 1 || matches[0].Rule != "ur-authkey" {
		t.Fatalf("matches %+v", matches)
	}
	if bytes.Contains(redacted, []byte(bundle[1:])) || bytes.Contains(redacted, []byte("#")) {
		t.Errorf("the bundle survived: %q", redacted)
	}
	if !strings.HasPrefix(string(redacted), "token [REDACTED:ur-authkey:") || !strings.HasSuffix(string(redacted), "] end") {
		t.Errorf("redacted %q", redacted)
	}
}

// A private key's marker covers its block and no more: a credential on the next line is found and asked about by its own
// rule. A key a payload cut before its END is covered as far as it goes (§16.7; SCRUB-2).
func TestPrivateKeyMarkerEndsWithItsBlock(t *testing.T) {
	cut, _, _ := expandRedactTestText(t, "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n{alnum:96}", 11)
	token, _, _ := expandRedactTestText(t, "ghp_{alnum:36}", 12)
	for _, body := range []string{"{alnum:200}", "{alnum:20}"} {
		block, _, _ := expandRedactTestText(t, "-----BEGIN PRIVATE KEY-----\n"+body+"\n-----END PRIVATE KEY-----", 13)
		redacted, matches := newTestRedactor(t).Redact([]byte("deploy with\n" + block + "\npush " + token + "\nand nothing else\n"))
		if len(matches) != 2 || matches[0].Rule != "private-key" || matches[1].Rule != "github-pat" {
			t.Fatalf("the block and the token matched %+v", matches)
		}
		if !regexp.MustCompile(`^deploy with\n\[REDACTED:private-key:[0-9a-f]{8}\]\npush \[REDACTED:github-pat:[0-9a-f]{8}\]\nand nothing else\n$`).Match(redacted) {
			t.Errorf("redacted %q", redacted)
		}
	}
	redacted, matches := newTestRedactor(t).Redact([]byte("deploy with\n" + cut))
	if len(matches) != 1 || !regexp.MustCompile(`^deploy with\n\[REDACTED:private-key:[0-9a-f]{8}\]$`).Match(redacted) {
		t.Errorf("a cut key left %q (%+v)", redacted, matches)
	}
}

// The same secret under one key reads as one marker; another key, or the next epoch, gives another.
func TestMarkerStablePerKey(t *testing.T) {
	text, start, end := expandRedactTestText(t, "a=«ghp_{alnum:36}» b=ghp_", 3)
	secret := text[start:end]
	text = text + secret[len("ghp_"):]
	redactor := newTestRedactor(t)
	redacted, matches := redactor.Redact([]byte(text))
	if len(matches) != 2 {
		t.Fatalf("matches %+v", matches)
	}
	markers := regexp.MustCompile(`\[REDACTED:github-pat:[0-9a-f]{8}\]`).FindAll(redacted, -1)
	if len(markers) != 2 || !bytes.Equal(markers[0], markers[1]) {
		t.Fatalf("markers %q", markers)
	}
	other, _ := newTestRedactor(t).Redact([]byte(text))
	if bytes.Equal(other, redacted) {
		t.Error("another key gave the same marker")
	}
	if err := redactor.Rotate(rand.Reader); err != nil {
		t.Fatal(err)
	}
	if rotated, _ := redactor.Redact([]byte(text)); bytes.Equal(rotated, redacted) {
		t.Error("a rotated key gave the same marker")
	}
}

func TestRedactIsIdempotent(t *testing.T) {
	corpus := loadRedactTestCorpus(t)
	redactor := newTestRedactor(t)
	for i, positive := range corpus.Positives {
		text, _, _ := expandRedactTestText(t, positive.Text, uint64(i+1))
		once, _ := redactor.Redact([]byte(text))
		twice, matches := redactor.Redact(once)
		if !bytes.Equal(once, twice) || len(matches) != 0 {
			t.Errorf("%s: a second pass changed %q to %q (%+v)", positive.Rule, once, twice, matches)
		}
		shared, _ := redactor.RedactShared([]byte(text))
		if again, matches := redactor.RedactShared(shared); !bytes.Equal(shared, again) || len(matches) != 0 {
			t.Errorf("%s: a second shared pass changed %q", positive.Rule, shared)
		}
	}
}

// Shared text takes the marker with no HMAC; Scan rewrites nothing and reports no PII; PII off leaves PII alone.
func TestRedactSharedScanAndPii(t *testing.T) {
	text, _, _ := expandRedactTestText(t, "mail alice@example.com the key ghp_{alnum:36} now", 5)
	redactor := newTestRedactor(t)
	shared, _ := redactor.RedactShared([]byte(text))
	if string(shared) != "mail [REDACTED:pii-email] the key [REDACTED:github-pat] now" {
		t.Errorf("shared %q", shared)
	}
	scanned := redactor.Scan([]byte(text))
	if len(scanned) != 1 || scanned[0].Rule != "github-pat" {
		t.Errorf("scan %+v", scanned)
	}
	redactor.SetPiiHashing(false)
	redacted, matches := redactor.Redact([]byte(text))
	if len(matches) != 1 || !bytes.Contains(redacted, []byte("alice@example.com")) {
		t.Errorf("with PII off: %q, %+v", redacted, matches)
	}
}

// An identifier field that matches anything becomes its first match's shared marker whole, its matches reported for
// the caller's gaps; one that matches nothing, or a marker already, is left as it is (MCP-M10-02; §16.11's redaction
// row).
func TestRedactFieldWhole(t *testing.T) {
	text, _, _ := expandRedactTestText(t, "src/ghp_{alnum:36}/main.go", 6)
	redactor := newTestRedactor(t)
	field, matches := redactor.RedactField([]byte(text))
	if string(field) != "[REDACTED:github-pat]" || len(matches) != 1 || matches[0].Rule != "github-pat" {
		t.Errorf("a field %q, %+v", field, matches)
	}
	for _, kept := range []string{"src/main.go", "claude-opus", "[REDACTED:github-pat]"} {
		if field, matches := redactor.RedactField([]byte(kept)); string(field) != kept || len(matches) != 0 {
			t.Errorf("%q became %q (%+v)", kept, field, matches)
		}
	}
}

// No match, and so no error or log built from one, carries the value it covers.
func TestRedactMatchesCarryNoValue(t *testing.T) {
	text, start, end := expandRedactTestText(t, "STRIPE_KEY=«sk_live_{alnum:24}»\n", 11)
	_, matches := newTestRedactor(t).Redact([]byte(text))
	if printed := fmt.Sprintf("%+v %v", matches, matches); strings.Contains(printed, text[start:end]) {
		t.Errorf("a match prints its value: %s", printed)
	}
}

// A 1 MiB line built to wake every rule and near-miss each: the redactor hands its regexes at most one pass of the
// text per rule, RE2 makes each pass linear, and the line redacts whole.
func TestLinearTime(t *testing.T) {
	unit := "key=abcdefghi curl -H x ey eyJ.eyJ ghp_ AKIA @ + sk_live_ urn_ ur-authkey- -----BEGIN PRIVATE KEY----- " +
		"token: x [REDACTED:jwt] passwd=ab s. hvs. xoxb- glpat- "
	line := []byte(strings.Repeat(unit, 1024*1024/len(unit)+1)[:1024*1024])
	matches, work := findRedactMatches(line, true)
	ruleCount := len(redactCompiledRules())
	if ruleCount*len(line) < work {
		t.Errorf("work %d over %d rules' single pass of %d bytes", work, ruleCount, len(line))
	}
	redacted, _ := newTestRedactor(t).Redact(line)
	if len(redacted) == 0 {
		t.Error("nothing came back")
	}
	t.Logf("%d matches, %d bytes of regex work", len(matches), work)
}
