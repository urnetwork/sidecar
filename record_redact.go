// §16.7's redactor (R-MCP-5, D-MCP-5, I-7), as DESIGN-COMPUTE §37.5 to §37.8 changed it (CO-74, CO-75): before
// anything capture holds is sealed, the secrets a rule (record_redact_rules.go, record_redact_entropy.go,
// scrub_rules.go) finds, as written and in their decoded forms (scrub_decode.go), become
//
//	[REDACTED:<rule>:<8 hex of HMAC(key, value)>]
//
// so equal secrets read as one marker and no reader learns the value. Which become markers depends on whether the
// person's redaction list (scrub_list.go) is attached:
//
//   - With no list, as on a tagged sidecar, which never holds the person's key, or while the list cannot be read
//     (failing closed), every match becomes a marker, as §16.7 had it. The key is then the redactor's own, 32 random
//     bytes drawn at each unlock and kept in memory through a lock, so redaction goes on while the daemon is Locked
//     and holds no R_n (MCP.md's reading 5).
//   - With the list, the key is the person's K_r, and each match goes by the list: ur's own formats and PEM private
//     keys always become markers, with no ask; a value the person chose to redact, or a string they gave `redact`,
//     becomes its marker wherever a window finds it; a value kept by them stays as written; and a new value is asked
//     about on its run's card and sealed as written until they answer (CO-75's "kept until you answer";
//     ScrubSettings.KeepNewValuesUntilAnswered), when the history rewrite takes it out if they redact it. It is its
//     marker meanwhile in a body no replacement may stand for (recordRedactedKind), and wherever RedactWhere.Masked
//     says so.
//
// Text a network's members share takes RedactShared's [REDACTED:<rule>] instead, since no HMAC of a shared secret may
// travel (RECORD-M6-11); shared writes that refuse on a secret call Scan, which rewrites nothing and reports PII as
// no secret.
//
// Each rule runs only when one of its keywords is in the lowercased text, and every rule is RE2, so a 1 MiB payload
// costs time linear in its length, its decodings bounded by ScrubSettings.DecodeByteMultiple. A redaction is itself a
// coverage gap: Redact answers what it covered, by rule, class and offset, never by value, and no error here carries
// a value. A marker already in the text is left alone, so redacting twice changes nothing. The restore point is never
// redacted (§16.7): restore needs exact bytes, and they never leave the device.
//
// DESIGN-COMPUTE §24.9 (Q-CTXH-15, D-CTXH-11; CTXH-M11-03): record.redact.pii's hashing spares kinds 54 and 55, a
// run's session history, which stays in the author's vault, owner-bound and never indexed, so a resumed or continued
// run keeps the addresses the person typed and the attendees a calendar read returned; the secret rules still apply
// to them (RedactKind). An export of their bodies hashes PII where the history leaves the member's devices.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The marker's format values.
const (
	// The redaction key's bytes.
	redactKeyByteCount = 32
	// The HMAC bytes a local marker shows, as 8 hex characters.
	redactMarkerHashByteCount = 4
)

// A marker either form leaves, which a later pass leaves alone.
var redactMarkerPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`\[REDACTED:([a-z0-9-]+)(?::[0-9a-f]{8})?\]`)
})

// One rule's compiled form.
type redactCompiledRule struct {
	rule         *redactRule
	pattern      *regexp.Regexp
	allow        []*regexp.Regexp
	allowMatch   []*regexp.Regexp
	keywordBytes [][]byte
}

// The rules, compiled once. A rule that does not compile is a bug the tests catch, so it panics at first use.
var redactCompiledRules = sync.OnceValue(func() []*redactCompiledRule {
	compiled := []*redactCompiledRule{}
	for _, rule := range append(append(slices.Clone(redactRules), redactEntropyRule), scrubGenericRules...) {
		compiledRule := &redactCompiledRule{rule: rule, pattern: regexp.MustCompile(rule.pattern)}
		for _, allow := range rule.allow {
			compiledRule.allow = append(compiledRule.allow, regexp.MustCompile(allow))
		}
		for _, allow := range rule.allowMatch {
			compiledRule.allowMatch = append(compiledRule.allowMatch, regexp.MustCompile(allow))
		}
		for _, keyword := range rule.keywords {
			compiledRule.keywordBytes = append(compiledRule.keywordBytes, []byte(keyword))
		}
		compiled = append(compiled, compiledRule)
	}
	return compiled
})

// Whether a keyword of the rule is in lowered, the text lowercased: the prefilter that keeps most rules from running.
func (self *redactCompiledRule) prefilter(lowered []byte) bool {
	if len(self.keywordBytes) == 0 {
		return true
	}
	for _, keyword := range self.keywordBytes {
		if bytes.Contains(lowered, keyword) {
			return true
		}
	}
	return false
}

// One secret a rule found: text[Start:End], by rule and class. Never the value.
type RedactMatch struct {
	Rule  string
	Class ScrubClass
	Start int
	End   int
}

// The secrets in text, sorted by start and merged where they overlap, the earlier rule naming a merged span. Spans
// inside a marker already there are left out. work counts the bytes the rules' regexes were handed, which is the
// redactor's cost: at most one pass of the text per rule.
func findRedactMatches(text []byte, withPii bool) (matches []RedactMatch, work int) {
	return redactMatchesIn(text, withPii, true, nil)
}

// withGeneric takes the rules that go by a value's name and shape beside those of a known format, and is false only for
// a result's decoded text (SecretMatcher.MatchesDecoded). Leaving the rules out before their spans merge keeps a known
// format's match that one of them overlaps.
//
// Only the local search delivery check supplies public document identifiers (QD-2160).
// Test exact ranges before combining spans so a second or overlapping rule still refuses.
func redactMatchesIn(text []byte, withPii bool, withGeneric bool, publicDocumentKeys map[[2]int]bool) (matches []RedactMatch, work int) {
	lowered := bytes.ToLower(text)
	// markers do not overlap and come in order, so the first that ends past start is the only one that can meet it
	markers := redactMarkerPattern().FindAllIndex(text, -1)
	insideMarker := func(start int, end int) bool {
		at, _ := slices.BinarySearchFunc(markers, start, func(marker []int, start int) int {
			if marker[1] <= start {
				return -1
			}
			return 1
		})
		return at < len(markers) && markers[at][0] < end
	}
	type ruleSpan struct {
		match RedactMatch
		order int
	}
	spans := []ruleSpan{}
	for order, compiled := range redactCompiledRules() {
		if compiled.rule.pii && !withPii {
			continue
		}
		if !withGeneric && scrubRuleClass(compiled.rule) == ScrubClassGeneric {
			continue
		}
		if !compiled.prefilter(lowered) {
			continue
		}
		work += len(text)
		for _, groups := range compiled.pattern.FindAllSubmatchIndex(text, -1) {
			start, end := redactSecretSpan(compiled.rule, groups)
			if start < 0 || start == end {
				continue
			}
			if compiled.rule.sentenceEnd {
				end = start + len(bytes.TrimRight(text[start:end], "."))
				if start == end {
					continue
				}
			}
			secret := text[start:end]
			if compiled.rule.id == "pii-email" && scrubUrlPasswordPrefix().Match(text[max(0, start-160):start]) {
				// A connection string's password and host belong to the
				// credential rule. Together they are not an email address.
				continue
			}
			if 0 < compiled.rule.entropy && redactShannonEntropy(secret) <= compiled.rule.entropy {
				continue
			}
			if slices.ContainsFunc(compiled.allow, func(allow *regexp.Regexp) bool { return allow.Match(secret) }) {
				continue
			}
			whole := text[groups[0]:groups[1]]
			if slices.ContainsFunc(compiled.allowMatch, func(allow *regexp.Regexp) bool { return allow.Match(whole) }) {
				continue
			}
			if insideMarker(start, end) {
				continue
			}
			if compiled.rule == redactEntropyRule && publicDocumentKeys[[2]int{start, end}] {
				continue
			}
			class := scrubRuleClass(compiled.rule)
			if scrubNeverCandidate(class, secret) {
				continue
			}
			spans = append(spans, ruleSpan{match: RedactMatch{Rule: compiled.rule.id, Class: class, Start: start, End: end}, order: order})
		}
	}
	slices.SortFunc(spans, func(a ruleSpan, b ruleSpan) int {
		if a.match.Start != b.match.Start {
			return a.match.Start - b.match.Start
		}
		return a.order - b.order
	})
	for _, span := range spans {
		if last := len(matches) - 1; 0 <= last && span.match.Start < matches[last].End {
			if span.match.Class == ScrubClassAlways {
				matches[last].Class, matches[last].Rule = span.match.Class, span.match.Rule
			}
			matches[last].End = max(matches[last].End, span.match.End)
			continue
		}
		matches = append(matches, span.match)
	}
	return matches, work
}

// Where a match's secret is: the rule's group, else the first non-empty group, else the whole match. -1 for none.
func redactSecretSpan(rule *redactRule, groups []int) (int, int) {
	if rule.secretGroup != 0 {
		if len(groups) <= 2*rule.secretGroup+1 {
			return -1, -1
		}
		return groups[2*rule.secretGroup], groups[2*rule.secretGroup+1]
	}
	for group := 1; 2*group+1 < len(groups); group += 1 {
		if start, end := groups[2*group], groups[2*group+1]; 0 <= start && start < end {
			return start, end
		}
	}
	return groups[0], groups[1]
}

// text with each match replaced by the marker marker answers for it.
func applyRedactMatches(text []byte, matches []RedactMatch, marker func(match RedactMatch) string) []byte {
	if len(matches) == 0 {
		return bytes.Clone(text)
	}
	out := make([]byte, 0, len(text))
	at := 0
	for _, match := range matches {
		out = append(out, text[at:match.Start]...)
		out = append(out, marker(match)...)
		at = match.End
	}
	return append(out, text[at:]...)
}

// The redactor of one network's capture. Its own key is drawn at construction and at each Rotate; the person's list,
// where attached, brings K_r.
type Redactor struct {
	stateLock sync.Mutex
	key       []byte
	// whether PII is hashed, the harness config's record.redact.pii (QD-116): hash by default
	pii bool
	// the person's list, nil for none, and whether this sidecar is the person's own, read at each redaction: false,
	// as on a tagged sidecar or before its config is known, leaves the list out
	list     *RedactionList
	personal func() bool
	// the decoding settings while no list is attached
	scrub *ScrubSettings
}

// A redactor with a fresh key from random, hashing PII.
func NewRedactor(random io.Reader) (*Redactor, error) {
	self := &Redactor{pii: true, scrub: DefaultScrubSettings()}
	if err := self.Rotate(random); err != nil {
		return nil, err
	}
	return self, nil
}

// Draws a new key from random, starting a new epoch: what the spool calls at each unlock. The old key is zeroed.
func (self *Redactor) Rotate(random io.Reader) error {
	key := make([]byte, redactKeyByteCount)
	if _, err := io.ReadFull(random, key); err != nil {
		return errors.New("no randomness for a redaction key")
	}
	testHookSecret("K_redact", key)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.key)
	self.key = key
	return nil
}

// Attaches the person's redaction list, used while personal answers true: on the person's own devices and their agents' enclaves,
// never on a tagged sidecar (DESIGN-COMPUTE §37.5's tagged row). A nil list detaches it.
func (self *Redactor) SetList(list *RedactionList, personal func() bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.list, self.personal = list, personal
}

// The attached list where it applies now, else nil.
func (self *Redactor) activeList() *RedactionList {
	self.stateLock.Lock()
	list, personal := self.list, self.personal
	self.stateLock.Unlock()
	if list == nil || personal == nil || !personal() {
		return nil
	}
	return list
}

// Hashes the daemon's secret-named variables at session start. A tagged
// sidecar neither reads them nor holds the person's list.
func (self *Redactor) StartSession() error {
	list := self.activeList()
	if list == nil || list.settings.Environment == nil {
		return nil
	}
	return list.NoteVariables(list.settings.Environment())
}

// Sets whether PII is hashed, from the harness config's record.redact.pii: true for hash, false for off.
func (self *Redactor) SetPiiHashing(hash bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pii = hash
}

// A copy of the key and the PII setting.
func (self *Redactor) state() ([]byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return bytes.Clone(self.key), self.pii
}

// text with every secret the file's comment marks, and PII while it is hashed, replaced by its marker, and what was
// covered, by rule, class and offset in text. A match is a coverage gap for the caller to record.
func (self *Redactor) Redact(text []byte) ([]byte, []RedactMatch) {
	key, pii := self.state()
	defer clear(key)
	return self.redactWith(key, text, pii, nil)
}

// Redact, the list told where the text was met, so a new value's question is its run's (DESIGN-COMPUTE §37.7).
func (self *Redactor) RedactAt(where *RedactWhere, text []byte) ([]byte, []RedactMatch) {
	key, pii := self.state()
	defer clear(key)
	return self.redactWith(key, text, pii, where)
}

// RedactAt for text that sentTo had as written before it came here, as an attached harness's own model has: each is
// noted on every value of the list text holds, one that is sealed as written too (DESIGN-COMPUTE §37.10, §37.13).
func (self *Redactor) RedactSentAt(where *RedactWhere, text []byte, sentTo ...*RedactionSentTo) ([]byte, []RedactMatch) {
	key, pii := self.state()
	defer clear(key)
	return self.redactWith(key, text, pii, where, sentTo...)
}

// The kinds record.redact.pii's hashing spares (DESIGN-COMPUTE §24.9, Q-CTXH-15): a run's session entries and blobs.
func RecordKindPiiExempt(kind RecordKind) bool {
	return kind == RecordKindSessionEntry || kind == RecordKindSessionBlob
}

// Redact for text a body of kind holds: every secret replaced, and PII while it is hashed unless the kind is exempt
// (RecordKindPiiExempt), so kinds 54 and 55 keep addresses and numbers as written.
func (self *Redactor) RedactKind(kind RecordKind, text []byte) ([]byte, []RedactMatch) {
	return self.RedactKindAt(kind, nil, text)
}

// RedactKind, the list told where the text was met, as RedactAt tells it.
func (self *Redactor) RedactKindAt(kind RecordKind, where *RedactWhere, text []byte) ([]byte, []RedactMatch) {
	key, pii := self.state()
	defer clear(key)
	if replaced, _ := recordRedactedKind(kind); !replaced {
		// nothing takes a value out of such an entry once the person redacts it
		masked := RedactWhere{}
		if where != nil {
			masked = *where
		}
		masked.Masked = true
		where = &masked
	}
	return self.redactWith(key, text, pii && !RecordKindPiiExempt(kind), where)
}

// Redact's marking: by the person's list where one applies and reads, else every candidate under key, PII when pii.
func (self *Redactor) redactWith(key []byte, text []byte, pii bool, where *RedactWhere, sentTo ...*RedactionSentTo) ([]byte, []RedactMatch) {
	if list := self.activeList(); list != nil {
		if out, matches, err := list.redactText(text, pii, where, false, nil, sentTo...); err == nil {
			return out, matches
		}
		return scrubUnavailable(text)
	}
	candidates := scrubFindCandidates(text, pii, self.scrub, nil)
	spans := make([]scrubSpan, 0, len(candidates))
	for _, candidate := range candidates {
		mac := hmac.New(sha256.New, key)
		mac.Write(candidate.value)
		sum := mac.Sum(nil)
		spans = append(spans, scrubSpan{start: candidate.start, end: candidate.end, rule: candidate.rule, class: candidate.class,
			marker: fmt.Sprintf("[REDACTED:%s:%s]", candidate.rule, hex.EncodeToString(sum[:redactMarkerHashByteCount]))})
	}
	return scrubApply(text, spans)
}

// text with every secret, and PII while it is hashed, replaced by [REDACTED:<rule>], with no HMAC: for text a
// network's members share, such as the directory's (RECORD-M6-11).
func (self *Redactor) RedactShared(text []byte) ([]byte, []RedactMatch) {
	return self.shared(text, true)
}

// An identifier field (a model, a project, a branch, a tool name, a path) redacted whole, as §16.11's redaction row
// redacts one: text as it is where nothing matches, else its first match's [REDACTED:<rule>], with no HMAC, since such
// fields project to logs a network's members share; and what was covered. A match is a coverage gap for the caller to
// record, and a field that is a marker already is left as it is.
func (self *Redactor) RedactField(text []byte) ([]byte, []RedactMatch) {
	_, matches := self.shared(text, true)
	if len(matches) == 0 {
		return text, nil
	}
	return []byte("[REDACTED:" + matches[0].Rule + "]"), matches
}

// The secrets in text, rewriting nothing: what a shared write refuses on, and what Sidecar.SecretMatcher takes as
// the redactor's token forms. PII is no credential, so it is never reported here.
func (self *Redactor) Scan(text []byte) []RedactMatch {
	_, matches := self.shared(text, false)
	return matches
}

// Shared fields use the same decoded spans and exact-value windows as private
// history. A scan never opens a question or puts a keyed marker on a shared log.
func (self *Redactor) shared(text []byte, includePii bool) ([]byte, []RedactMatch) {
	self.stateLock.Lock()
	pii := includePii && self.pii
	settings := self.scrub
	self.stateLock.Unlock()
	if settings == nil {
		settings = DefaultScrubSettings()
	}
	var windows func([]byte) []scrubCandidate
	list := self.activeList()
	if list != nil {
		list.stateLock.Lock()
		defer list.stateLock.Unlock()
		if err := list.loadWithLock(); err != nil {
			return scrubUnavailable(text)
		}
		windows = list.windowCandidatesWithLock
		settings = list.decodeSettingsWithLock()
	}
	spans := []scrubSpan{}
	for _, candidate := range scrubFindCandidates(text, pii, settings, windows) {
		if list != nil && candidate.class != ScrubClassAlways && candidate.class != ScrubClassPii {
			if entry := list.lookupWithLock(candidate.value); entry != nil && entry.State == RedactionStateKept {
				continue
			}
		}
		spans = append(spans, scrubSpan{start: candidate.start, end: candidate.end, rule: candidate.rule, class: candidate.class, marker: "[REDACTED:" + candidate.rule + "]"})
	}
	return scrubApply(text, spans)
}

// The rule of the one match that stands for a list that does not read.
const scrubListUnavailableRule = "list-unavailable"

// An unreadable list may contain an arbitrary string. Rule matching alone
// cannot prove that unmarked text is safe.
func scrubUnavailable(text []byte) ([]byte, []RedactMatch) {
	if len(text) == 0 {
		return nil, nil
	}
	return []byte("[REDACTED:" + scrubListUnavailableRule + "]"), []RedactMatch{{Rule: scrubListUnavailableRule, Start: 0, End: len(text)}}
}

// The rule names a marker may carry, sorted, each once: for a reader that counts redactions by rule.
func RedactRuleIds() []string {
	ids := []string{}
	for _, compiled := range redactCompiledRules() {
		if !slices.Contains(ids, compiled.rule.id) {
			ids = append(ids, compiled.rule.id)
		}
	}
	slices.SortFunc(ids, strings.Compare)
	return ids
}
