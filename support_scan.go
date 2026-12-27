//go:build !ios_extension && !sidecar_http

// The secret scan of a support message (DESIGN-COMPUTE §28.6's secrets row), run on the device over the text, each
// attached file's name and each text file, whole:
//
//	credentials  what the daemon holds, and the shapes a leaked token takes (Sidecar.SecretMatcher), with any a host adds
//	             (SupportSecretSource)
//	list         the record's redaction patterns as every text that others read is scanned (Sidecar.ScanSharedWrite):
//	             in each form §37.5 decodes, every match the person has not kept and each value on their redaction list,
//	             which no pattern knows, so what they hid from their history is not told to support
//	sign-in      a sign-in code a phrase of SupportSettings.SignInCodeWords stands right beside, as a sentence or a
//	             program's key names it, and a sign-in, reset or magic link that carries its secret (§23.4). Mail's own
//	             rule takes any number near the word "code", which a report about a program is full of
//
// A message that waits, for the network or the person's decision, is scanned once more as it leaves, since the person may
// have hidden a value it holds by then, here or on another of their devices.
//
// A match says its class and where it starts, never the match. Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// The classes of a sign-in match (SupportRefusalError.SecretClass).
const (
	supportSecretSignInCode = "sign-in-code"
	supportSecretSignInLink = "sign-in-link"
)

// What a message is scanned with.
type supportScanner struct {
	matchers []*SecretMatcher
	// Sidecar.ScanSharedWrite
	shared   func(text []byte) ([]RedactMatch, error)
	settings *SupportSettings
}

// The first secret in text, nil for none. An error is a list that cannot be asked, so the message is not sent.
func (self *supportScanner) find(text []byte) (*SecretMatch, error) {
	for _, matcher := range self.matchers {
		if match := matcher.Match(text); match != nil {
			return match, nil
		}
	}
	matches, err := self.shared(text)
	if err != nil {
		return nil, err
	}
	if len(matches) != 0 {
		return &SecretMatch{Class: matches[0].Rule, Offset: matches[0].Start}, nil
	}
	return supportSignIn(text, self.settings), nil
}

// The first secret in text, the files' names and each text file, read by index in the message's order: read answers a
// text file's bytes whole, which the scan reads whole (§28.7), and a release the scan calls once it is done with them, so
// a file read from storage is held one at a time; read's error ends the scan with it. An image the scan cannot read is
// never read.
func (self *supportScanner) scan(text string, names []string, fileTypes []uint32, read func(index int) ([]byte, func(), error)) (*SupportRefusalError, error) {
	refused := func(data []byte, fileIndex int) (*SupportRefusalError, error) {
		match, err := self.find(data)
		if match == nil || err != nil {
			return nil, err
		}
		return &SupportRefusalError{Refusal: SupportRefusalSecretInMessage, SecretClass: match.Class, SecretOffset: match.Offset, FileIndex: fileIndex}, nil
	}
	if found, err := refused([]byte(text), -1); found != nil || err != nil {
		return found, err
	}
	for i, name := range names {
		found, err := refused([]byte(name), i)
		if err != nil {
			return nil, err
		}
		if found != nil {
			// an offset in the file would point into its bytes
			found.SecretOffset = 0
			return found, nil
		}
	}
	for i, fileType := range fileTypes {
		if fileType != supportFileTypeText {
			// an image the scan cannot read, which is why a file always asks the person (§28.7)
			continue
		}
		data, release, err := read(i)
		if err != nil {
			return nil, err
		}
		found, err := refused(data, i)
		release()
		if found != nil || err != nil {
			return found, err
		}
	}
	return nil, nil
}

// What the person's list and patterns find in one part of a message: its text, a file's name or a text file. A queued
// message never changes, so a place names the same bytes whenever it is scanned, and the outbox keeps no value beside it.
type supportHiddenSpans struct {
	// each one's start and end, in the part's order
	Spans [][2]int `json:"spans,omitempty"`
	// in place of more than SupportSettings.HiddenSpanMaxCount spans, their hash
	Sum []byte `json:"sum,omitempty"`
}

// Whether every byte that found has hidden is hidden here too: a value the person keeps since, a part of one or two that
// are found as one now is nothing new to them. Of a part with too many places to keep only the same ones are.
func (self *supportHiddenSpans) covers(found *supportHiddenSpans) bool {
	if len(self.Sum) != 0 || len(found.Sum) != 0 {
		return bytes.Equal(self.Sum, found.Sum)
	}
	for _, span := range found.Spans {
		start := span[0]
		for _, told := range self.Spans {
			if told[0] <= start && start < told[1] {
				start = told[1]
			}
		}
		if start < span[1] {
			return false
		}
	}
	return true
}

// Every place of a message that the person's list and patterns find, part by part: the text, each file's name and each text
// file, which tell what the person was told of from what they hide later. It takes what scan takes.
func (self *supportScanner) places(text string, names []string, fileTypes []uint32, read func(index int) ([]byte, func(), error)) ([]supportHiddenSpans, error) {
	parts := make([]supportHiddenSpans, 0, 1+len(names)+len(fileTypes))
	note := func(data []byte) error {
		matches, err := self.shared(data)
		if err != nil {
			return err
		}
		part := supportHiddenSpans{}
		for _, match := range matches {
			part.Spans = append(part.Spans, [2]int{match.Start, match.End})
		}
		slices.SortFunc(part.Spans, func(a [2]int, b [2]int) int { return slices.Compare(a[:], b[:]) })
		if self.settings.HiddenSpanMaxCount < len(part.Spans) {
			sum := sha256.New()
			for _, span := range part.Spans {
				fmt.Fprintf(sum, "%d %d\n", span[0], span[1])
			}
			part = supportHiddenSpans{Sum: sum.Sum(nil)}
		}
		parts = append(parts, part)
		return nil
	}
	if err := note([]byte(text)); err != nil {
		return nil, err
	}
	for _, name := range names {
		if err := note([]byte(name)); err != nil {
			return nil, err
		}
	}
	for i, fileType := range fileTypes {
		if fileType != supportFileTypeText {
			continue
		}
		data, release, err := read(i)
		if err != nil {
			return nil, err
		}
		err = note(data)
		release()
		if err != nil {
			return nil, err
		}
	}
	return parts, nil
}

// What each message is scanned with; secrets are those the host adds, nil for none. A message no scan can read is never
// sent unchecked.
func (self *SupportClient) scanner(secrets SupportSecretSource) (*supportScanner, error) {
	matcher, err := self.host.SecretMatcher()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSupportUnchecked, err)
	}
	scanner := &supportScanner{matchers: []*SecretMatcher{matcher}, shared: self.host.ScanSharedWrite, settings: self.settings}
	if secrets != nil {
		scanner.matchers = append(scanner.matchers, NewSecretMatcher(secrets.SupportSecrets(), nil))
	}
	return scanner, nil
}

// Refuses a message that waited where it holds what the person hid since it was written, as Send would now: it stays on
// this device as not sent, for the person to remove or to send again as it is. One they decided to send goes while nothing
// is found beside what they were told of. An enumerated report, a person's own too, has nobody's words and needs no list:
// that the list does not read may be the very failure it reports. arrived says that support holds the message's words and
// its files' names, so that what its text files hold is all that is looked at.
func (self *SupportClient) checkHidden(owner supportWriteOwner, item *supportOutboxItem, arrived bool) error {
	if item.Tier == SupportTierAuto {
		return nil
	}
	body := &SupportBody{}
	if err := json.Unmarshal(item.Body, body); err != nil {
		return err
	}
	if now := self.clock.Now(); !self.decisionsAsked && self.settings.RetryFirstInterval <= now.Sub(time.UnixMilli(item.CreatedMillis)) &&
		!clockBeforeEnd(now, self.decisionsTaken.Add(self.settings.RetryFirstInterval)) {
		// it waited, as while this device was offline, and the person may have hidden something on another meanwhile. Where
		// their decisions do not come, the messages of this pass wait for them once, and the next pass asks again
		self.decisionsAsked = true
		if self.host.supportTakeDecisions(self.ctx) {
			self.decisionsTaken = now
		}
	}
	scanner, err := self.scanner(self.currentSources().Secrets)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(body.Files))
	for _, file := range body.Files {
		names = append(names, file.Name)
	}
	read := func(index int) ([]byte, func(), error) {
		data, err := self.readOutboxAttachment(item.ClientRef, index+1, owner.store.Open)
		return data, func() { clear(data) }, err
	}
	text, scannedNames := body.Text, names
	if arrived {
		text, scannedNames = "", nil
	}
	found, err := scanner.scan(text, scannedNames, item.FileTypes, read)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSupportUnchecked, err)
	}
	if found == nil {
		return nil
	}
	places, err := scanner.places(body.Text, names, item.FileTypes, read)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSupportUnchecked, err)
	}
	if item.SecretConfirmed && len(item.Hidden) == len(places) {
		first := 0
		if arrived {
			// the text files' parts come after the text's and the names'
			first = 1 + len(names)
		}
		if slices.EqualFunc(item.Hidden[first:], places[first:], func(told supportHiddenSpans, now supportHiddenSpans) bool { return told.covers(&now) }) {
			return nil
		}
	}
	// what the person is told of now, which their Resend decides about
	item.SecretConfirmed, item.Hidden = false, places
	// refused here and not by the service: its class says that no other try mends it
	return errors.Join(&supportServiceError{result: SupportLogPostResultClientError}, found)
}

// What may stand between a code and the phrase before it: "(OTP) is ", " for Example is ", " - ", "\": \"". And between a
// code and the phrase after it: " is your ", " as my Example ", whose words before the phrase are its group. The verbs are
// those of the languages SupportSettings.SignInCodeWords has phrases of, and Chinese, Japanese and Korean set no space.
var (
	supportCodeAfterPattern = &lazyRegexp{expression: `^["'\\` + "`" + `*)\]」』】]*(?:(?:\s+(?:for|to)(?:\s+[\pL\pN.@-]+){1,4})?(?:\s+(?:is|was|ist|war|lautet|est|es|è|é)|\s*[:：])|\s*(?:是|为|為|は|는|은)|)` +
		`(?:\s+[-–—>]+\s)?[\s:：="'\\` + "`" + `*(\[「『【]*$`}
	supportCodeBeforePattern = &lazyRegexp{expression: `^["'` + "`" + `*)\]」』】]*(?:\s+(?:is|as|ist|als|est|comme|es|como|è|come)\s+((?:[\pL-]+\s+){0,3})|` +
		`\s*(?:是|为|為|は|는|은)[\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}\s]*)$`}
)

// Text with a space for each hyphen, underscore and line break, so a phrase is found however its words are joined, at the
// same offsets.
var supportPhraseSpaces = strings.NewReplacer("-", " ", "_", " ", "\n", " ", "\r", " ", "\t", " ")

// The name of a file with an extension.
var supportFileNamePattern = &lazyRegexp{expression: `\.[A-Za-z]{1,5}$`}

// The first sign-in link or code in text, nil for none.
func supportSignIn(text []byte, settings *SupportSettings) *SecretMatch {
	if bytes.Contains(text, []byte("://")) {
		for _, span := range mailSignInUrlPattern.FindAllIndex(text, -1) {
			if supportSignInLink(strings.TrimRight(string(text[span[0]:span[1]]), ".,;:!?"), settings) {
				return &SecretMatch{Class: supportSecretSignInLink, Offset: span[0]}
			}
		}
	}
	// lowered rune by rune, so an offset is the same in both
	whole := indexMailCodeText(text)
	lower := mailCodeLower(whole)
	spaced := supportPhraseSpaces.Replace(lower)
	phrases := slices.Clone(settings.SignInCodeWords)
	for _, phrase := range settings.SignInCodeWords {
		if joined := strings.ReplaceAll(phrase, " ", ""); joined != phrase {
			phrases = append(phrases, joined)
		}
	}
	first := -1
	for _, phrase := range phrases {
		for offset := 0; offset < len(spaced); {
			index := strings.Index(spaced[offset:], phrase)
			if index < 0 {
				break
			}
			start, end := offset+index, offset+index+len(phrase)
			offset = end
			if !mailCodeUnspaced(phrase) && (mailCodeLetterAt(lower, start, -1) || mailCodeLetterAt(lower, end, 1)) {
				continue
			}
			if at := supportCodeBeside(whole, lower, start, end, settings); 0 <= at && (first < 0 || at < first) {
				first = at
			}
		}
	}
	if first < 0 {
		return nil
	}
	return &SecretMatch{Class: supportSecretSignInCode, Offset: first}
}

// Where a code right beside the phrase at [start, end) of text starts, -1 for none.
func supportCodeBeside(text string, lower string, start int, end int, settings *SupportSettings) int {
	from, to := max(0, start-settings.SignInCodeContextByteCount), min(len(text), end+settings.SignInCodeContextByteCount)
	for 0 < from && !utf8.RuneStart(text[from]) {
		from -= 1
	}
	for to < len(text) && !utf8.RuneStart(text[to]) {
		to += 1
	}
	for _, candidate := range mailCodeCandidates(supportSpaced(text[from:to])) {
		candidate.start, candidate.end = candidate.start+from, candidate.end+from
		if candidate.start == from && 0 < from || candidate.end == to && to < len(text) {
			// it may go on past what was looked at
			continue
		}
		beside := end <= candidate.start && supportCodeAfterPattern.MatchString(lower[end:candidate.start])
		if candidate.end <= start {
			between := supportCodeBeforePattern.FindStringSubmatch(lower[candidate.end:start])
			beside = between != nil && !slices.ContainsFunc(strings.Fields(between[1]), func(word string) bool {
				return slices.Contains(settings.SignInCodeNotWords, word)
			})
		}
		if beside && !mailCodeRefused(lower, candidate) && !supportCodeCounts(lower, candidate, settings) {
			return candidate.start
		}
	}
	return -1
}

// text with spaces for the letters of a script that sets none between its words, at the same offsets, so that a number
// between two of them is one of its own.
func supportSpaced(text string) string {
	var spaced strings.Builder
	spaced.Grow(len(text))
	for _, character := range text {
		if mailCodeUnspaced(string(character)) {
			spaced.WriteString(strings.Repeat(" ", utf8.RuneLen(character)))
		} else {
			spaced.WriteRune(character)
		}
	}
	return spaced.String()
}

// Whether a number counts or places something, as "4821 lines" and "line 4821" do.
func supportCodeCounts(lower string, candidate mailCodeCandidate, settings *SupportSettings) bool {
	if mailCodePrecededBy(lower, candidate.start, settings.SignInCodePlaceWords) {
		return true
	}
	after := strings.TrimLeft(lower[candidate.end:], " ")
	return slices.ContainsFunc(settings.SignInCodeUnitWords, func(word string) bool {
		return strings.HasPrefix(after, word) && !mailCodeLetterAt(after, len(word), 1)
	})
}

// Whether link is a sign-in link that carries its secret: in its query, its fragment, or a part of its path after the
// word that makes it one.
func supportSignInLink(link string, settings *SupportSettings) bool {
	parsed, err := url.Parse(link)
	if err != nil || !mailSignInRules.link(link, false) {
		return false
	}
	path := parsed.EscapedPath()
	// what follows the # of a repository's page is a line or a comment of it
	source := slices.ContainsFunc(strings.Split(path, "/"), settings.signInSource)
	return supportPathSecret(path, settings) || supportQuerySecret(parsed.RawQuery, false, settings) ||
		supportQuerySecret(parsed.EscapedFragment(), source, settings)
}

// Whether a part of a link's path says that a page of a repository follows.
func (self *SupportSettings) signInSource(segment string) bool {
	return slices.Contains(self.SignInPathSourceWords, strings.ToLower(segment))
}

// Whether a part of a link that no key names is long enough for a secret, and holds a run like one: "client-credentials-v2"
// and "session.go" are words.
func supportSecretPart(part string, settings *SupportSettings) bool {
	return settings.SignInPathSecretMinCharacterCount <= len(part) && !supportFileNamePattern.MatchString(part) && mailSignInRules.segmentSecret(part) &&
		slices.ContainsFunc(strings.Split(part, "-"), func(run string) bool {
			return settings.SignInPathSecretRunMinCharacterCount <= len(run) && strings.ContainsAny(run, "0123456789")
		})
}

// Whether a link's path has a secret after its sign-in word. The path of a source file or an issue names such words too,
// so no part of it is one where a word before it says that a repository's page follows.
func supportPathSecret(path string, settings *SupportSettings) bool {
	word := false
	for _, segment := range strings.Split(path, "/") {
		if word && settings.signInSource(segment) {
			return false
		}
		if word && supportSecretPart(segment, settings) {
			return true
		}
		words := mailSignInRules.words(segment)
		word = word || slices.ContainsFunc(mailSignInRules.LinkWords, func(each string) bool { return words[each] })
	}
	return false
}

// Whether a link's query or fragment has a secret: the value of any key but one that holds none, which may be a link that
// carries one, and what no key names where it is a number or could be a part of a path that is one. source is a fragment of
// a repository's page, where only a key names a secret.
func supportQuerySecret(query string, source bool, settings *SupportSettings) bool {
	for _, pair := range strings.FieldsFunc(query, func(r rune) bool { return r == '&' || r == ';' || r == '?' }) {
		key, value, named := strings.Cut(pair, "=")
		if !named {
			value = mailSignInUnescaped(pair)
			if !source && (supportPathSecret(value, settings) || supportSecretPart(value, settings) ||
				mailCodeAllDigits(value) && mailSignInRules.segmentSecret(value)) {
				return true
			}
			continue
		}
		value, key = mailSignInUnescaped(value), strings.ToLower(key)
		if slices.Contains(mailSignInRules.PlainKeys, key) || slices.Contains(settings.SignInLinkPlainKeys, key) ||
			slices.ContainsFunc(mailSignInRules.PlainKeyPrefixes, func(prefix string) bool { return strings.HasPrefix(key, prefix) }) {
			path, rest := value, ""
			if at := strings.IndexAny(value, "?#"); 0 <= at {
				path, rest = value[:at], value[at+1:]
			}
			if supportPathSecret(path, settings) || supportQuerySecret(rest, false, settings) {
				return true
			}
			continue
		}
		if slices.ContainsFunc(strings.Fields(value), mailSignInRules.segmentSecret) {
			return true
		}
	}
	return false
}
