package fill

// The rules for what a site is. A login is filled into the one https host it was saved for, by whole name, on the default
// port. The public suffix list decides what is a site at all, and which names one passkey may be for.

import (
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// The most bytes of a host name (RFC 1035 §2.3.4), and of one label.
const (
	hostMaxByteCount  = 253
	labelMaxByteCount = 63
)

const originScheme = "https://"

// The origin that a browser names, as https://<host>: "" for anything that takes no fill. That is every scheme but https,
// every port but 443, a user, a path, a query or a fragment beside it, an address, a single label and a public suffix.
// Names in other scripts are compared in their ASCII form, and one trailing root dot is dropped.
func Origin(value string) string {
	return originOf(value, false)
}

// The origin that a login's stored site stands for. A bare host stands for its https origin, and a page's path, query and
// fragment name the same site.
func StoredOrigin(value string) string {
	value = strings.TrimSpace(value)
	if !strings.Contains(value, "://") {
		value = originScheme + value
	}
	return originOf(value, true)
}

func originOf(value string, stored bool) string {
	if strings.Contains(value, "\\") || !stored && strings.ContainsAny(value, "#?") {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Opaque != "" {
		return ""
	}
	if !stored && (parsed.RawPath != "" || parsed.Path != "" && parsed.Path != "/") {
		return ""
	}
	if strings.Contains(parsed.Host, ":") && parsed.Port() != "443" {
		return ""
	}
	host, err := idna.Lookup.ToASCII(strings.TrimSuffix(parsed.Hostname(), "."))
	if err != nil || strings.HasSuffix(host, ".") {
		return ""
	}
	host = strings.ToLower(host)
	if _, ok := Domain(host); !ok {
		return ""
	}
	return originScheme + host
}

// The host of an origin that Origin or StoredOrigin answered.
func Host(origin string) string {
	return strings.TrimPrefix(origin, originScheme)
}

// The registrable domain of host, the public suffix list's eTLD+1, in lowercase. False for a name that is not an LDH host
// name, that ends in a numeric label, or that is a public suffix itself.
func Domain(host string) (string, bool) {
	host = strings.TrimSuffix(asciiLower(host), ".")
	if host == "" || hostMaxByteCount < len(host) {
		return "", false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !hostLabel(label) {
			return "", false
		}
	}
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		// an address, not a name
		return "", false
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return "", false
	}
	return domain, true
}

// Whether label is 1 to 63 lowercase letters, digits and hyphens, with no hyphen at an end.
func hostLabel(label string) bool {
	if label == "" || labelMaxByteCount < len(label) || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, character := range []byte(label) {
		if !('a' <= character && character <= 'z' || '0' <= character && character <= '9' || character == '-') {
			return false
		}
	}
	return true
}

// Lowercase of ASCII letters alone: other scripts have their own rules, which idna holds.
func asciiLower(text string) string {
	return strings.Map(func(character rune) rune {
		if 'A' <= character && character <= 'Z' {
			return character + ('a' - 'A')
		}
		return character
	}, text)
}

// The origins that a login's stored sites stand for, each once, in their order, at most limit.
func Origins(urls []string, limit int) []string {
	origins := []string{}
	for _, value := range urls {
		if limit <= len(origins) {
			break
		}
		if origin := StoredOrigin(value); origin != "" && !slices.Contains(origins, origin) {
			origins = append(origins, origin)
		}
	}
	return origins
}

// Whether one of a login's stored sites is exactly origin, which Origin answered.
func Holds(urls []string, origin string) bool {
	return origin != "" && slices.ContainsFunc(urls, func(value string) bool { return StoredOrigin(value) == origin })
}

// ur.io's own passkeys are approval keys: they prove that a person approved, apart from what asked. Burner's are on every
// device of the member's, so it never makes, lists or uses one of these, on a phone as on a computer. The key stays with
// the device's own unlock.
const approvalRpId = "ur.io"

// Whether rpId is the site of approval keys, or a name under it, however it is written.
func Approves(rpId string) bool {
	rpId = strings.TrimSuffix(asciiLower(rpId), ".")
	return rpId == approvalRpId || strings.HasSuffix(rpId, "."+approvalRpId)
}

// Whether rpId can name a relying party that Burner has passkeys for: a lowercase host name with a registrable domain and no
// root dot, and not the site of approval keys.
func CheckRpId(rpId string) bool {
	if Approves(rpId) || rpId == "" || rpId != asciiLower(rpId) || strings.HasSuffix(rpId, ".") {
		return false
	}
	_, ok := Domain(rpId)
	return ok
}

// Whether a login's site is the relying party's: one of its stored sites has rpId's registrable domain, so the passkey of
// login.shop.example belongs to the login of shop.example. Any stored web address names its site here, http too.
func HoldsRpId(urls []string, rpId string) bool {
	rpDomain, ok := Domain(rpId)
	if !ok {
		return false
	}
	return slices.ContainsFunc(urls, func(value string) bool {
		domain, ok := Domain(storedHost(value))
		return ok && domain == rpDomain
	})
}

// The lowercase host that a stored web address or a bare host names, "" for none.
func storedHost(value string) string {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		parsed, err = url.Parse(originScheme + value)
		if err != nil || parsed.Host == "" {
			return ""
		}
	}
	return asciiLower(strings.TrimSuffix(parsed.Hostname(), "."))
}

// Whether origin's page may use rpId's passkeys: its host is rpId or a name under it (WebAuthn §5.1.3).
func OriginOfRpId(origin string, rpId string) bool {
	host := Host(origin)
	return host == rpId || strings.HasSuffix(host, "."+rpId)
}

// The name of a site as its login's address has it before the @: the first label of the registrable domain, its letters and
// digits alone, "" where nothing is left.
func SiteWord(host string) string {
	word := host
	if domain, ok := Domain(host); ok {
		word = domain
	}
	if label, _, ok := strings.Cut(word, "."); ok {
		word = label
	}
	return strings.Map(func(character rune) rune {
		if 'a' <= character && character <= 'z' || '0' <= character && character <= '9' {
			return character
		}
		return -1
	}, asciiLower(word))
}

// What a system says a form is for (Apple's ASCredentialServiceIdentifier).
type Service struct {
	// ServiceUrl, ServiceDomain or ServiceApp.
	Kind  string
	Value string
}

// The kinds of a Service.
const (
	// a web page's address
	ServiceUrl = "url"
	// a domain that the system tied to the app that asks, by the app's associated domains
	ServiceDomain = "domain"
	// an app that names no site, by its own id
	ServiceApp = "app"
)

// The origins that a form is for, the first the most exact. The system names a page by its address, and the domains that
// it lists beside one are the page's parents, which are other sites: only the address counts then. For an app it names the
// domains that the app and the site have tied to each other. Of those, a parent of an earlier one is left out, since the
// system lists the parents of what was asked for in the same way. None for an app that names no site: the system says
// nothing of who asks, so nothing can be tied to a site.
func ServiceOrigins(services []Service) []string {
	origins := []string{}
	add := func(origin string) {
		if origin == "" || slices.Contains(origins, origin) {
			return
		}
		for _, earlier := range origins {
			if strings.HasSuffix(Host(earlier), "."+Host(origin)) {
				return
			}
		}
		origins = append(origins, origin)
	}
	page := slices.ContainsFunc(services, func(service Service) bool { return service.Kind == ServiceUrl })
	for _, service := range services {
		switch {
		case page && service.Kind == ServiceUrl && strings.HasPrefix(asciiLower(strings.TrimSpace(service.Value)), originScheme):
			// a page's address holds its path and query, which name no other site
			add(StoredOrigin(service.Value))
		case !page && service.Kind == ServiceDomain:
			add(StoredOrigin(service.Value))
		}
	}
	return origins
}
