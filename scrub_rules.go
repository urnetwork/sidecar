// What the redactor finds, by class (DESIGN-COMPUTE §37.5; D-SCRUB-1, Q-SCRUB-7, Q-SCRUB-11, Q-SCRUB-14): each of
// §16.7's rules (record_redact_rules.go) has a class, which decides whether a new value is asked about or redacted
// with no ask, and what its card recommends:
//
//	always    ur's own formats and PEM private keys: redacted at seal and before every model call, with no ask (CO-75)
//	vendor    formats with a prefix, gitleaks' vendored subset, JWTs and a key pair's other half: near-certain, so
//	          their card recommends Redact
//	generic   high-entropy assignments, credentials in URLs, connection strings, Authorization headers, cookies,
//	          signed URLs and secrets in query strings: mostly false positives, so their card recommends neither
//	exact     the values of the person's secret-named variables, hashed at a session's start and matched exactly
//	redact    a string the person gave `redact` (§37.12)
//	pii       email addresses and phone numbers, record.redact.pii's, never on the list
//
// Never a candidate: placeholders and templates, vendors' documented example keys, sidecar's own markers and
// stand-ins, a generic value that is a UUID, and PEM blocks that hold no private key, which no rule matches.
//
// The rules are versioned: ScrubRulesVersion names the set, and each run's coverage names it (§37.5's versions
// row). The rescan a new version starts is scrub_review.go's.

package sidecar

import (
	"bytes"
	"regexp"
	"sync"
)

// A redaction class (the file's comment).
type ScrubClass string

// The classes. Format values.
const (
	ScrubClassAlways  ScrubClass = "always"
	ScrubClassVendor  ScrubClass = "vendor"
	ScrubClassGeneric ScrubClass = "generic"
	ScrubClassExact   ScrubClass = "exact"
	ScrubClassRedact  ScrubClass = "redact"
	ScrubClassPii     ScrubClass = "pii"
)

// The version of the rule set: 2 since §37.5's generic kinds, decoding and pairs joined §16.7's subset, 3 since a known
// token ends at the mark or bracket prose puts after it, 4 since a value is found across the lines its encoding is
// printed in. A version number.
const ScrubRulesVersion = 4

// The rule ids the redactor writes beside the rules' own. Format values.
const (
	// a key pair's other half, found near its first (§37.5's exact row)
	scrubRuleAwsSecretKey = "aws-secret-key"
	// a string the person gave `redact` (§37.6's entry row)
	scrubRuleRedact = "redact"
	// a secret-named variable's value, matched exactly (§37.5's exact row)
	scrubRuleVariable = "secret-variable"
)

// The rules whose class is always: ur's own formats and PEM private keys (Q-SCRUB-11, CO-75).
var scrubAlwaysRuleIds = map[string]bool{
	"private-key":     true,
	"ur-authkey":      true,
	"ur-invite":       true,
	"urn-api-key":     true,
	"ur-oauth-secret": true,
}

// The rule's class: its own where it names one, always for ur's formats, pii for PII, else vendor.
func scrubRuleClass(rule *redactRule) ScrubClass {
	switch {
	case rule.class != "":
		return rule.class
	case scrubAlwaysRuleIds[rule.id]:
		return ScrubClassAlways
	case rule.pii:
		return ScrubClassPii
	}
	return ScrubClassVendor
}

// The class of a rule id the redactor wrote: generic for one of the generic rules, the rule's class for any other
// rule, and the redactor's own ids' classes.
func ScrubRuleIdClass(ruleId string) ScrubClass {
	switch ruleId {
	case scrubRuleAwsSecretKey:
		return ScrubClassVendor
	case scrubRuleRedact:
		return ScrubClassRedact
	case scrubRuleVariable:
		return ScrubClassExact
	}
	for _, compiled := range redactCompiledRules() {
		if compiled.rule.id == ruleId {
			return scrubRuleClass(compiled.rule)
		}
	}
	return ScrubClassGeneric
}

// §37.5's generic kinds beyond §16.7's high-entropy assignments and curl's auth flags: placeholders are allowed away
// by scrubNeverCandidate after the match.
var scrubGenericRules = []*redactRule{
	// a credential in a URL or a connection string: scheme://user:pass@host
	{
		id:       "url-credential",
		class:    ScrubClassGeneric,
		keywords: []string{"://"},
		pattern:  "(?i)\\b[a-z][a-z0-9+.-]{1,24}://[^\\s:/?#@'\"<>]{1,128}:([^\\s/?#@'\"<>]{3,256})@[^\\s/?#'\"<>]{1,255}",
	},
	// an Authorization header's credential, or a bearer token in error text
	{
		id:       "authorization-header",
		class:    ScrubClassGeneric,
		keywords: []string{"authorization", "bearer"},
		pattern: "(?i)(?:\\bauthorization[\"']?\\s*[:=]\\s*[\"']?(?:bearer|basic|token|digest)\\s+|\\bbearer\\s+)" +
			"([A-Za-z0-9._~+/-]{8,}=*)",
		entropy:     3,
		sentenceEnd: true,
	},
	// a session cookie's value, which holds no backslash (RFC 6265): in JSON text one opens an escape after it
	{
		id:       "cookie",
		class:    ScrubClassGeneric,
		keywords: []string{"cookie"},
		pattern: "(?i)\\b(?:set-)?cookie[\"']?\\s*[:=]\\s*[\"']?[^\\r\\n]{0,512}?\\b[\\w.-]{0,32}(?:sess|session|sid|token|auth|jwt|" +
			"secret|key)[\\w.-]{0,32}=((?:[^;\\s\"',\\\\]|\\\\/){8,})",
		entropy: 3,
	},
	// a signed URL's signature or security token
	{
		id:       "signed-url",
		class:    ScrubClassGeneric,
		keywords: []string{"signature", "sig=", "security-token"},
		pattern:  "(?i)[?&](?:x-amz-signature|x-goog-signature|signature|sig|x-amz-security-token)=([A-Za-z0-9%._~+/=-]{16,})",

		sentenceEnd: true,
	},
	// a secret in a query string, which holds no backslash either
	{
		id:       "query-secret",
		class:    ScrubClassGeneric,
		keywords: []string{"token=", "key=", "secret=", "password=", "passwd=", "pwd=", "auth="},
		pattern: "(?i)[?&](?:access_token|refresh_token|id_token|api_key|apikey|api-key|token|auth|key|secret|" +
			"client_secret|password|passwd|pwd)=((?:[^&#\\s\"'<>\\\\]|\\\\/){8,})",
		entropy:     3,
		sentenceEnd: true,
	},
	// a connection string's password: Password=...; or Pwd=...;
	{
		id:       "connection-string-password",
		class:    ScrubClassGeneric,
		keywords: []string{"password=", "pwd="},
		pattern:  "(?i)(?:^|[;\\s\"'])(?:password|pwd)\\s*=\\s*([^;\\s\"']{4,128})",
		entropy:  2.5,
	},
}

// Values that are never a secret: placeholders and templates, documented examples, markers and stand-ins
// (§37.5's never row).
var scrubNeverPatterns = sync.OnceValue(func() []*regexp.Regexp {
	return []*regexp.Regexp{
		regexp.MustCompile(`\$\{[^}]*\}`),
		regexp.MustCompile(`\{\{[^}]*\}\}`),
		regexp.MustCompile(`^<[^<>]+>$`),
		regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*$`),
		regexp.MustCompile(`(?i)example`),
		regexp.MustCompile(`(?i)placeholder`),
		regexp.MustCompile(`(?i)changeme`),
		regexp.MustCompile(`(?i)^your[-_ ]`),
		regexp.MustCompile(`(?i)[-_]here$`),
		regexp.MustCompile(`(?i)x{5,}`),
		regexp.MustCompile(`\*{3,}`),
		regexp.MustCompile(`\[REDACTED:`),
		regexp.MustCompile(`⟦`),
	}
})

// The user part immediately before a connection string's password.
var scrubUrlPasswordPrefix = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`://[^[:space:]:/?#@'"<>]{1,128}:$`)
})

// A UUID or GUID, which a generic rule never takes on entropy alone.
var scrubUuidPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$`)
})

// Whether a value of class is never a candidate (the file's comment). ur's formats, the person's own strings and
// exact values are always taken.
func scrubNeverCandidate(class ScrubClass, value []byte) bool {
	if class != ScrubClassVendor && class != ScrubClassGeneric {
		return false
	}
	for _, pattern := range scrubNeverPatterns() {
		if pattern.Match(value) {
			return true
		}
	}
	return class == ScrubClassGeneric && scrubUuidPattern().Match(value)
}

// An AWS secret access key's shape: 40 characters of base64's alphabet with a slash or a plus where it may.
// An equals sign can introduce an unquoted value but cannot follow the key.
var scrubAwsSecretPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^A-Za-z0-9/+])([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)`)
})

// The other halves of the key pairs in text: for each AWS access key id a rule found, a secret access key's shape
// within pairLineCount lines either side, whose entropy passes 4 bits a character and which is not hex.
func scrubPairMatches(text []byte, matches []RedactMatch, pairLineCount int) []RedactMatch {
	pairs := []RedactMatch{}
	for _, match := range matches {
		if match.Rule != "aws-access-token" {
			continue
		}
		start, end := scrubLinesAround(text, match.Start, match.End, pairLineCount)
		for _, groups := range scrubAwsSecretPattern().FindAllSubmatchIndex(text[start:end], -1) {
			secret := text[start+groups[2] : start+groups[3]]
			if redactShannonEntropy(secret) <= 4 || scrubHexOnly(secret) {
				continue
			}
			pairs = append(pairs, RedactMatch{Rule: scrubRuleAwsSecretKey, Class: ScrubClassVendor, Start: start + groups[2],
				End: start + groups[3]})
		}
	}
	return pairs
}

// The span of the lines that hold text[start:end] and lineCount lines either side of them.
func scrubLinesAround(text []byte, start int, end int, lineCount int) (int, int) {
	start = bytes.LastIndexByte(text[:start], '\n') + 1
	for count := 0; count < lineCount && 0 < start; count += 1 {
		start = bytes.LastIndexByte(text[:start-1], '\n') + 1
	}
	for count := 0; count <= lineCount; count += 1 {
		at := bytes.IndexByte(text[end:], '\n')
		if at < 0 {
			return start, len(text)
		}
		if count == lineCount {
			return start, end + at
		}
		end += at + 1
	}
	return start, end
}

// Whether value is hex digits alone.
func scrubHexOnly(value []byte) bool {
	for _, b := range value {
		if !scrubIsHex(b) {
			return false
		}
	}
	return 0 < len(value)
}
