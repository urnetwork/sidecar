//go:build !ios_extension

// The web addresses in a message's text that a tap may open (§15.7's Links, QD-1745; DESIGN-UI.md's B12). A message's
// screen asks before it opens one: it shows the host in ASCII, so a letter that only looks like another reads as the
// code it stands for, and the full address below it. Nothing here resolves, dials or fetches: finding an address is
// reading the text.
//
// An address that hides whose it is stays plain text: one with a user name before its host, a percent sign or a
// backslash there, or a host no lookup takes. The rule is Android's (BurnerMessagePresentation.kt's burnerLinks), here
// for every app.

package sidecar

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"

	"golang.org/x/net/idna"
)

// One address of the web in a message's text.
type MailWebLink struct {
	// Where it stands in the text, in UTF-16 code units, as the apps' strings count.
	Start int `json:"start"`
	End   int `json:"end"`
	// As the text writes it.
	Url string `json:"url"`
	// Whose it is, lower case and in ASCII, an internationalized name in its encoded form.
	Host string `json:"host"`
}

// What MailWebLinks takes of a text.
type MailWebLinkSettings struct {
	// The longest address a tap opens; a longer one stays plain text: 2,048.
	UrlMaxByteCount int
	// The most addresses of one text; those after it stay plain text: 1,024.
	MaxCount int
}

// The one default.
func DefaultMailWebLinkSettings() *MailWebLinkSettings {
	return &MailWebLinkSettings{UrlMaxByteCount: 2048, MaxCount: 1024}
}

// An address runs to the first space, quote or angle bracket.
var mailWebLinkPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\bhttps?://[^\s<>"]+`)
})

// What ends a sentence rather than the address in it.
const mailWebLinkSentenceEnds = ".,;:!?'*_"

// The closing brackets, each with its opening one.
var mailWebLinkBrackets = map[byte]string{')': "(", ']': "[", '}': "{"}

// The addresses of text a tap may open, in its order. Nil settings take the defaults.
func MailWebLinks(text string, settings *MailWebLinkSettings) []*MailWebLink {
	if settings == nil {
		settings = DefaultMailWebLinkSettings()
	}
	links := []*MailWebLink{}
	readTo, unitCount := 0, 0
	for _, found := range mailWebLinkPattern().FindAllStringIndex(text, -1) {
		if settings.MaxCount <= len(links) {
			break
		}
		url := mailWebLinkTrim(text[found[0]:found[1]])
		host := mailWebLinkHost(url)
		if host == "" || settings.UrlMaxByteCount < len(url) {
			continue
		}
		unitCount += mailUtf16Count(text[readTo:found[0]])
		readTo = found[0]
		links = append(links, &MailWebLink{Start: unitCount, End: unitCount + mailUtf16Count(url), Url: url, Host: host})
	}
	return links
}

// Takes off what closes the sentence or the brackets around an address.
func mailWebLinkTrim(url string) string {
	for url != "" {
		last := url[len(url)-1]
		if open, closes := mailWebLinkBrackets[last]; closes {
			// a bracket the address did not open closes the text around it
			if strings.Count(url, string(last)) <= strings.Count(url, open) {
				break
			}
		} else if strings.IndexByte(mailWebLinkSentenceEnds, last) < 0 {
			break
		}
		url = url[:len(url)-1]
	}
	return url
}

// Whose address url is, "" for one that is not plainly anyone's.
func mailWebLinkHost(url string) string {
	_, authority, ok := strings.Cut(url, "://")
	if !ok {
		return ""
	}
	if end := strings.IndexAny(authority, "/?#"); 0 <= end {
		authority = authority[:end]
	}
	// a user name before the host, or a character a browser may read as the end of it, hides the host
	if strings.ContainsAny(authority, `@%\`) {
		return ""
	}
	host := authority
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		if end < 0 {
			return ""
		}
		address, err := netip.ParseAddr(host[1:end])
		if err != nil || !address.Is6() || !mailWebLinkPort(host[end+1:]) {
			return ""
		}
		return "[" + address.String() + "]"
	}
	if colon := strings.IndexByte(host, ':'); 0 <= colon {
		if !mailWebLinkPort(host[colon:]) {
			return ""
		}
		host = host[:colon]
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil || slices.Contains(strings.Split(strings.TrimSuffix(ascii, "."), "."), "") {
		return ""
	}
	return ascii
}

// Whether text is what may follow a host: nothing, or a colon and a port.
func mailWebLinkPort(text string) bool {
	if text == "" || text == ":" {
		return true
	}
	port, ok := strings.CutPrefix(text, ":")
	if !ok {
		return false
	}
	_, err := strconv.ParseUint(port, 10, 16)
	return err == nil
}

// The UTF-16 code units of text, an invalid byte one, as the character that stands for it in JSON.
func mailUtf16Count(text string) int {
	count := 0
	for _, r := range text {
		count += utf16.RuneLen(r)
	}
	return count
}
