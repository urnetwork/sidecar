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
// have hidden a value it holds by then. One its person confirmed is asked about the list alone, and leaves with the places
// they confirmed and no others: their yes to one value is none to another they hid after it.
//
// A match says its class and where it starts, never the match. Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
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

// Reads text, the files' names and each text file in the message's order, by index, until visit answers true or an error:
// read answers a text file's bytes whole, which the scan reads whole (§28.7), and a release the walk calls once visit is
// done with them, so a file read from storage is held one at a time; read's error ends the walk with it. An image the scan
// cannot read is never read, which is why a file always asks the person (§28.7).
func supportScanWalk(text string, names []string, fileTypes []uint32, read func(index int) ([]byte, func(), error),
	visit func(data []byte, place supportScanPlace) (bool, error)) error {
	if done, err := visit([]byte(text), supportScanPlace{File: -1}); done || err != nil {
		return err
	}
	for i, name := range names {
		if done, err := visit([]byte(name), supportScanPlace{File: i, Name: true}); done || err != nil {
			return err
		}
	}
	for i, fileType := range fileTypes {
		if fileType != supportFileTypeText {
			continue
		}
		data, release, err := read(i)
		if err != nil {
			return err
		}
		done, err := visit(data, supportScanPlace{File: i})
		release()
		if done || err != nil {
			return err
		}
	}
	return nil
}

// Where in a message the scan reads: its text at File -1, else the name or the bytes of the file at that index.
type supportScanPlace struct {
	File int  `json:"file"`
	Name bool `json:"name,omitempty"`
}

// One match of the person's list in a message, by its bytes in the place it stands in. A queued message never changes, so
// a place names the same bytes whenever it is scanned, and the outbox keeps no copy of a value.
type supportHiddenSpan struct {
	supportScanPlace
	Start int `json:"start"`
	End   int `json:"end"`
	rule  string
}

// Every match of the person's list in a message.
type supportHiddenSpans struct {
	Spans []supportHiddenSpan `json:"spans"`
}

// Whether span lies in one of these.
func (self *supportHiddenSpans) covers(span supportHiddenSpan) bool {
	return slices.ContainsFunc(self.Spans, func(held supportHiddenSpan) bool {
		return held.supportScanPlace == span.supportScanPlace && held.Start <= span.Start && span.End <= held.End
	})
}

// The first secret in text, the files' names and each text file (supportScanWalk), nil for none.
func (self *supportScanner) scan(text string, names []string, fileTypes []uint32, read func(index int) ([]byte, func(), error)) (*SupportRefusalError, error) {
	var found *SupportRefusalError
	err := supportScanWalk(text, names, fileTypes, read, func(data []byte, place supportScanPlace) (bool, error) {
		match, err := self.find(data)
		if match == nil || err != nil {
			return false, err
		}
		found = supportSecretFound(match.Class, match.Offset, place)
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return found, nil
}

// The refusal of a match of class at offset in place.
func supportSecretFound(class string, offset int, place supportScanPlace) *SupportRefusalError {
	if place.Name {
		// an offset in the file would point into its bytes
		offset = 0
	}
	return &SupportRefusalError{Refusal: SupportRefusalSecretInMessage, SecretClass: class, SecretOffset: offset, FileIndex: place.File}
}

// Every match of the person's list in the message, the list asked about all of it. An error is a list that cannot be
// asked, so the message is not sent. A place with more than SupportSettings.HiddenSpanMaxCount counts as one match, all
// of it, so what the outbox keeps of a file of nothing but listed values stays small.
func (self *supportScanner) hidden(text string, names []string, fileTypes []uint32, read func(index int) ([]byte, func(), error)) (*supportHiddenSpans, error) {
	hidden := &supportHiddenSpans{Spans: []supportHiddenSpan{}}
	err := supportScanWalk(text, names, fileTypes, read, func(data []byte, place supportScanPlace) (bool, error) {
		matches, err := self.shared(data)
		if err != nil {
			return false, err
		}
		if self.settings.HiddenSpanMaxCount < len(matches) {
			matches = []RedactMatch{{Rule: matches[0].Rule, Start: 0, End: len(data)}}
		}
		for _, match := range matches {
			hidden.Spans = append(hidden.Spans, supportHiddenSpan{supportScanPlace: place, Start: match.Start, End: match.End, rule: match.Rule})
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	return hidden, nil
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
// this device as not sent, for the person to remove or to send again as it is. The matches of their list come with the
// refusal, nil for none: those are what a Resend confirms. One they confirmed is refused for a place they did not confirm.
// An automatic report has nobody's words.
func (self *SupportClient) checkHidden(owner supportWriteOwner, item *supportOutboxItem) (*supportHiddenSpans, error) {
	if item.Auto != nil || item.SecretConfirmed && item.Hidden == nil {
		// an earlier build kept only that the person confirmed it
		return nil, nil
	}
	body := &SupportBody{}
	if err := json.Unmarshal(item.Body, body); err != nil {
		return nil, err
	}
	scanner, err := self.scanner(self.currentSources().Secrets)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(body.Files))
	for _, file := range body.Files {
		names = append(names, file.Name)
	}
	read := func(index int) ([]byte, func(), error) {
		data, err := self.readOutboxAttachment(item.ClientRef, index+1, owner.store.Open)
		return data, func() { clear(data) }, err
	}
	var found *SupportRefusalError
	if !item.SecretConfirmed {
		if found, err = scanner.scan(body.Text, names, item.FileTypes, read); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSupportUnchecked, err)
		}
		if found == nil {
			return nil, nil
		}
	}
	hidden, err := scanner.hidden(body.Text, names, item.FileTypes, read)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSupportUnchecked, err)
	}
	if item.SecretConfirmed {
		i := slices.IndexFunc(hidden.Spans, func(span supportHiddenSpan) bool { return !item.Hidden.covers(span) })
		if i < 0 {
			return nil, nil
		}
		found = supportSecretFound(hidden.Spans[i].rule, hidden.Spans[i].Start, hidden.Spans[i].supportScanPlace)
	}
	return hidden, found
}

// What may stand between a code and the phrase before it: "(OTP) is ", " for Example is ", " - ", "\": \"". And between a
// code and the phrase after it: " is your ", " as my Example ", whose words before the phrase are its group. The verbs are
// those of the languages SupportSettings.SignInCodeWords has phrases of, and Chinese, Japanese and Korean set no space.
var (
	supportCodeAfterPattern = regexp.MustCompile(`^["'\\` + "`" + `*)\]」』】]*(?:(?:\s+(?:for|to)(?:\s+[\pL\pN.@-]+){1,4})?(?:\s+(?:is|was|ist|war|lautet|est|es|è|é)|\s*[:：])|\s*(?:是|为|為|は|는|은)|)` +
		`(?:\s+[-–—>]+\s)?[\s:：="'\\` + "`" + `*(\[「『【]*$`)
	supportCodeBeforePattern = regexp.MustCompile(`^["'` + "`" + `*)\]」』】]*(?:\s+(?:is|as|ist|als|est|comme|es|como|è|come)\s+((?:[\pL-]+\s+){0,3})|` +
		`\s*(?:是|为|為|は|는|은)[\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}\s]*)$`)
)

// Text with a space for each hyphen, underscore and line break, so a phrase is found however its words are joined, at the
// same offsets.
var supportPhraseSpaces = strings.NewReplacer("-", " ", "_", " ", "\n", " ", "\r", " ", "\t", " ")

// The name of a file with an extension.
var supportFileNamePattern = regexp.MustCompile(`\.[A-Za-z]{1,5}$`)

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
