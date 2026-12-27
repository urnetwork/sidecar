//go:build !ios_extension

// The addresses internet mail carries (SPEC.md section 4.2's local set, RFC 5321's Domain): what the sender's MAIL and
// RCPT templates can express, and so what a send takes from a person or a mail client in the first place. On every leg,
// the page's among them, since a draft is refused where it is written, not once it is queued.

package sidecar

import (
	"strings"
)

// SPEC.md 4.2: a local part's most octets.
const smtpLocalMaxByteCount = 64

// Whether an octet is in SPEC.md 4.2's local set: RFC 5321's atext and dot, less % and !.
func smtpLocalOctet(octet byte) bool {
	switch {
	case 'a' <= octet && octet <= 'z', 'A' <= octet && octet <= 'Z', '0' <= octet && octet <= '9':
		return true
	}
	return strings.IndexByte("#$&'*+-/=?^_`{|}~.", octet) != -1
}

// Whether a local part is one MAIL, RCPT or From can carry (SPEC.md 4.2): 1 to 64 octets of the local
// set, with no leading, trailing or doubled dot, which the sidecar keeps to though the relation does
// not.
func smtpLocalPartForm(local string) bool {
	if local == "" || smtpLocalMaxByteCount < len(local) || local[0] == '.' || local[len(local)-1] == '.' || strings.Contains(local, "..") {
		return false
	}
	for i := range len(local) {
		if !smtpLocalOctet(local[i]) {
			return false
		}
	}
	return true
}

// An envelope address split as SPEC.md 4.2 takes it: its local part, and its domain in lowercase. Not
// ok for a quoted local part, a source route, a non-ASCII address, or anything else no MAIL or RCPT
// template can express; such a recipient gets a DSN instead of a place in the transaction.
func SplitSmtpEnvelopeAddress(address string) (local string, domain string, ok bool) {
	at := strings.LastIndexByte(address, '@')
	if at < 0 {
		return "", "", false
	}
	local, domain = address[:at], strings.ToLower(address[at+1:])
	if !smtpLocalPartForm(local) || !smtpDomainForm(domain) {
		return "", "", false
	}
	return local, domain, true
}

// Whether a name is RFC 5321's Domain: dot-separated labels of 1 to 63 letters, digits and hyphens,
// a letter or digit at each end of each, 255 octets in all. Nothing in such a name can end a path, a
// tag or a line, which is why every name a preamble or a header carries is held to it (SPEC.md
// section 6).
func smtpDomainForm(name string) bool {
	if name == "" || 255 < len(name) {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || 63 < len(label) || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
