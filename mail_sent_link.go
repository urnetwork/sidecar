//go:build !ios_extension && !sidecar_http

// Where the links of a message go (mail_sent.go; DESIGN-UI.md B12, QD-1745): what the page says before one opens.
//
//	web     http and https, with a host and no name before it, which would make one address look like another. The host
//	        is its ASCII form, so a look-alike shows the code it stands for, and every other letter of the address is an
//	        escape, so none turns it around or goes unseen. The address that opens is the one shown
//	mail    a mailto link's addresses, subject and text, each cleaned and bounded, and an address's domain as a link's
//	        host. Its Bcc is dropped, since the person would send to someone they were not shown, and so is a file it
//	        names
//	words   the host a link's words name, where they are an address and nothing else: another host than the link's is
//	        told apart by its registrable domain, so www. and a sender's own subdomains are the same place
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// The most people one mailto link names.
const mailSentMailToMaxCount = 20

// Letters that only look like others become the code they stand for, and a name no host can have is refused.
var mailSentHostProfile = idna.New(
	idna.MapForLookup(),
	idna.BidiRule(),
	idna.StrictDomainName(true),
	idna.VerifyDNSLength(true),
	// names with two hyphens in third place are in use; mailSentHost checks the ends of each label
	idna.CheckHyphens(false),
)

// name as the host an app shows and opens, "" for one that is no host.
func mailSentHost(name string) string {
	host, err := mailSentHostProfile.ToASCII(strings.TrimSuffix(name, "."))
	if err != nil || host == "" {
		return ""
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return ""
		}
	}
	return strings.ToLower(host)
}

// An address as a sender writes it, without what browsers pass over: the spaces around it, and line breaks and tabs
// inside it.
func mailSentAddress(value string) string {
	value = strings.TrimFunc(value, func(character rune) bool { return character <= 0x20 })
	// byte for byte: a byte that is no character stands as sent, and is escaped as itself (mailSentAscii)
	return strings.NewReplacer("\n", "", "\r", "", "\t", "").Replace(value)
}

// address with each byte past ASCII as its escape: a query's stand as sent in net/url's own form.
func mailSentAscii(address string) string {
	if !strings.ContainsFunc(address, func(character rune) bool { return unicode.MaxASCII < character }) {
		return address
	}
	builder := strings.Builder{}
	for index := range len(address) {
		if one := address[index]; one <= unicode.MaxASCII {
			builder.WriteByte(one)
		} else {
			fmt.Fprintf(&builder, "%%%02X", one)
		}
	}
	return builder.String()
}

// An http or https address in ASCII, and its host; false for one that is not plainly anyone's.
func mailSentWebAddress(value string, maxByteCount int) (string, string, bool) {
	if strings.HasPrefix(value, "//") {
		// the page's own scheme, which mail has none of
		value = "https:" + value
	}
	if maxByteCount < len(value) || strings.ContainsFunc(value, isMailControl) {
		return "", "", false
	}
	address, err := url.Parse(strings.ReplaceAll(value, " ", "%20"))
	if err != nil || (address.Scheme != "http" && address.Scheme != "https") || address.User != nil || address.Opaque != "" {
		return "", "", false
	}
	host := mailSentHost(address.Hostname())
	if host == "" {
		// an IPv6 address among them: no person knows whose it is
		return "", "", false
	}
	port := address.Port()
	address.Host = host
	if port != "" {
		address.Host += ":" + port
	}
	opened := mailSentAscii(address.String())
	if maxByteCount < len(opened) {
		return "", "", false
	}
	return opened, host, true
}

// The link href opens, nil for none of the web's or mail's.
func mailSentLinkOf(href string, settings *MailSentSettings) *MailSentLink {
	href = mailSentAddress(href)
	if settings.LinkMaxByteCount+settings.MailToTextMaxByteCount < len(href) {
		return nil
	}
	if len("mailto:") <= len(href) && strings.EqualFold(href[:len("mailto:")], "mailto:") {
		if mailTo := mailSentMailToOf(href[len("mailto:"):], settings); mailTo != nil {
			return &MailSentLink{MailTo: mailTo}
		}
		return nil
	}
	opened, host, ok := mailSentWebAddress(href, settings.LinkMaxByteCount)
	if !ok {
		return nil
	}
	return &MailSentLink{Url: opened, Host: host}
}

// What a mailto address after its scheme asks to be written (RFC 6068), nil where it names nobody to write to.
func mailSentMailToOf(value string, settings *MailSentSettings) *MailSentMailTo {
	path, query, _ := strings.Cut(value, "?")
	mailTo := &MailSentMailTo{To: []string{}}
	count := 0
	addresses := func(into []string, list string) []string {
		for _, one := range strings.Split(list, ",") {
			address := mailSentPerson(one)
			if address != "" && count < mailSentMailToMaxCount {
				into = append(into, address)
				count += 1
			}
		}
		return into
	}
	if path, err := url.PathUnescape(path); err == nil {
		mailTo.To = addresses(mailTo.To, path)
	}
	for _, field := range strings.Split(query, "&") {
		name, escaped, _ := strings.Cut(field, "=")
		// a plus is a plus here (RFC 6068 section 5)
		text, err := url.PathUnescape(escaped)
		if err != nil {
			continue
		}
		switch strings.ToLower(name) {
		case "to":
			mailTo.To = addresses(mailTo.To, text)
		case "cc":
			mailTo.Cc = addresses(mailTo.Cc, text)
		case "subject":
			mailTo.Subject = mailSentLine(text, mailIndexSubjectMaxByteCount)
		case "body":
			mailTo.Text = mailCleanText([]byte(text), settings.MailToTextMaxByteCount)
		}
	}
	if len(mailTo.To) == 0 {
		return nil
	}
	return mailTo
}

// One address of a mailto link without its name, which is the link's word for someone and not the person's, its domain
// as a link's host is; "" for none, and for one that has to be written in quotes.
func mailSentPerson(value string) string {
	if MailAddressMaxByteCount < len(value) {
		return ""
	}
	parsed, err := mail.ParseAddress(value)
	if err != nil || strings.ContainsFunc(parsed.Address, func(character rune) bool { return isMailControl(character) || unicode.IsSpace(character) }) {
		return ""
	}
	at := strings.LastIndexByte(parsed.Address, '@')
	host := mailSentHost(parsed.Address[at+1:])
	if host == "" {
		return ""
	}
	address := parsed.Address[:at+1] + host
	if again, err := mail.ParseAddress(address); err != nil || again.Address != address || MailAddressMaxByteCount < len(address) {
		return ""
	}
	return address
}

// value as one line of at most maxByteCount bytes, which again is itself.
func mailSentLine(value string, maxByteCount int) string {
	return strings.TrimRight(mailCleanLine(value, maxByteCount), " ")
}

// The host a link's words name, in ASCII, where they are one address and nothing else; "" for any other words.
func mailSentNamedHost(words string) string {
	words = strings.TrimFunc(words, func(character rune) bool {
		return unicode.IsSpace(character) || isMailControl(character) || strings.ContainsRune(".,;:!?'\"()<>[]", character)
	})
	if words == "" || strings.ContainsFunc(words, unicode.IsSpace) {
		return ""
	}
	name, rest, scheme := strings.Cut(words, "://")
	if scheme {
		if !strings.EqualFold(name, "http") && !strings.EqualFold(name, "https") {
			return ""
		}
		words = rest
	}
	if end := strings.IndexAny(words, "/?#"); 0 <= end {
		words = words[:end]
	}
	if strings.ContainsRune(words, '@') && !scheme {
		// a person's address, not a host's
		return ""
	}
	words = words[strings.LastIndexByte(words, '@')+1:]
	words, _, _ = strings.Cut(words, ":")
	if !strings.Contains(words, ".") {
		return ""
	}
	host := mailSentHost(words)
	if host == "" {
		return ""
	}
	if suffix, managed := publicsuffix.PublicSuffix(host); !managed || suffix == host {
		// a file's name or a version number, unless the words are written as an address
		if !scheme {
			return ""
		}
	}
	return host
}

// Whether two hosts are the same place: the same registrable domain, or the same host where they have none.
func mailSentSameHost(host string, other string) bool {
	if host == other {
		return true
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	otherDomain, otherErr := publicsuffix.EffectiveTLDPlusOne(other)
	return err == nil && otherErr == nil && domain == otherDomain
}
