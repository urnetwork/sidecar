//go:build !ios_extension && !sidecar_http

// The secret scan of a support message (DESIGN-COMPUTE §28.6's secrets row), run on the device over the text, each
// attached file's name and each text file, whole:
//
//	credentials  what the daemon holds, and the shapes a leaked token takes (Sidecar.SecretMatcher), with any a host adds
//	             (SupportSecretSource)
//	list         the record's redaction patterns as every text that others read is scanned (Sidecar.ScanSharedWrite):
//	             in each form §37.5 decodes, every match the person has not kept and each value on their redaction list,
//	             which no pattern knows, so what they hid from their history is not told to support
//	sign-in      a sign-in code a phrase of SupportSettings.SignInCodeWords stands right beside, and a sign-in, reset or
//	             magic link that carries its secret (§23.4). Mail's own rule takes any number near the word "code", which
//	             a report about a program is full of
//
// A match says its class and where it starts, never the match. Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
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

// What may stand between a code and the phrase before it, and between a code and the phrase after it.
var (
	supportCodeAfterPattern  = regexp.MustCompile(`^(?:\s+(?:is|was))?[\s:="'` + "`" + `*(]*$`)
	supportCodeBeforePattern = regexp.MustCompile(`^["'` + "`" + `*)]*\s+is\s+(?:[\pL-]+\s+){0,3}$`)
)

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
	first := -1
	for _, phrase := range settings.SignInCodeWords {
		for offset := 0; offset < len(lower); {
			index := strings.Index(lower[offset:], phrase)
			if index < 0 {
				break
			}
			start, end := offset+index, offset+index+len(phrase)
			offset = end
			if !mailCodeUnspaced(phrase) && (mailCodeLetterAt(lower, start, -1) || mailCodeLetterAt(lower, end, 1)) {
				continue
			}
			if at := supportCodeBeside(whole, lower, start, end, settings.SignInCodeContextByteCount); 0 <= at && (first < 0 || at < first) {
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
func supportCodeBeside(text string, lower string, start int, end int, contextByteCount int) int {
	from, to := max(0, start-contextByteCount), min(len(text), end+contextByteCount)
	for 0 < from && !utf8.RuneStart(text[from]) {
		from -= 1
	}
	for to < len(text) && !utf8.RuneStart(text[to]) {
		to += 1
	}
	for _, candidate := range mailCodeCandidates(text[from:to]) {
		candidate.start, candidate.end = candidate.start+from, candidate.end+from
		if candidate.start == from && 0 < from || candidate.end == to && to < len(text) {
			// it may go on past what was looked at
			continue
		}
		beside := end <= candidate.start && supportCodeAfterPattern.MatchString(lower[end:candidate.start]) ||
			candidate.end <= start && supportCodeBeforePattern.MatchString(lower[candidate.end:start])
		if beside && !mailCodeRefused(lower, candidate) {
			return candidate.start
		}
	}
	return -1
}

// Whether link is a sign-in link that carries its secret: in its query, its fragment, or a part of its path after the
// word that makes it one. The path of a source file or an issue names such words too, so a part of it is a secret only
// with a digit, at SignInPathSecretMinCharacterCount characters, and where it is no file's name.
func supportSignInLink(link string, settings *SupportSettings) bool {
	parsed, err := url.Parse(link)
	if err != nil || !mailSignInRules.link(link, false) {
		return false
	}
	word := false
	for _, segment := range strings.Split(parsed.EscapedPath(), "/") {
		if word && settings.SignInPathSecretMinCharacterCount <= len(segment) && strings.ContainsAny(segment, "0123456789") &&
			!supportFileNamePattern.MatchString(segment) && mailSignInRules.segmentSecret(segment) {
			return true
		}
		words := mailSignInRules.words(segment)
		word = word || slices.ContainsFunc(mailSignInRules.LinkWords, func(each string) bool { return words[each] })
	}
	for _, query := range []string{parsed.RawQuery, parsed.EscapedFragment()} {
		for _, pair := range strings.FieldsFunc(query, func(r rune) bool { return r == '&' || r == ';' || r == '?' }) {
			_, value, named := strings.Cut(pair, "=")
			if !named {
				value = pair
			}
			if mailSignInRules.segmentSecret(mailSignInUnescaped(value)) {
				return true
			}
		}
	}
	return false
}
