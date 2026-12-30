package curl

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// An address as curl reads one: its bytes stay as they are written, but for the host's name and the dots of the path.
type address struct {
	scheme string
	// Credentials as they are written, percent signs and all.
	user        string
	password    string
	hasUser     bool
	hasPassword bool
	// In ASCII, an IPv6 address without brackets.
	host string
	// As it is written, "" for the scheme's own.
	port        string
	path        string
	query       string
	hasQuery    bool
	fragment    string
	hasFragment bool
	// The scheme stands in the text, and wasn't guessed.
	hasScheme bool
}

// How an address is read.
type addressRules struct {
	// What an address without a scheme has, "" to go by its host's name, as curl does.
	scheme string
	// /../ and /./ stay.
	keepsDots bool
	// Spaces and bytes beyond ASCII are taken and written with percent signs, as of a redirect.
	encodes bool
}

const (
	textMalformed = "Malformed input to a URL function"
	textNoHost    = "No host part in the URL"
	textBadHost   = "Bad hostname"
	textBadPort   = "Port number was not a decimal number between 0 and 65535"
	textBadIpv6   = "Bad IPv6 address"
	textSlashes   = "Unsupported number of slashes following scheme"
)

// Reads an address. The error has curl's words for what is wrong with it.
func parseAddress(text string, rules addressRules) (*address, error) {
	for i := range len(text) {
		if text[i] < ' ' || text[i] == 0x7f || text[i] == ' ' && !rules.encodes {
			return nil, failed(StatusBadAddress, textMalformed)
		}
	}
	parsed := &address{}
	rest := text
	if length := schemeLength(text); 0 < length {
		parsed.scheme, rest = strings.ToLower(text[:length]), text[length+1:]
		parsed.hasScheme = true
		slashes := len(rest) - len(strings.TrimLeft(rest, "/"))
		if slashes < 1 || 3 < slashes {
			return nil, failed(StatusBadAddress, textSlashes)
		}
		rest = rest[slashes:]
	}
	if at := strings.IndexByte(rest, '#'); 0 <= at {
		rest, parsed.fragment, parsed.hasFragment = rest[:at], rest[at+1:], at+1 < len(rest)
	}
	if at := strings.IndexByte(rest, '?'); 0 <= at {
		rest, parsed.query, parsed.hasQuery = rest[:at], rest[at+1:], true
	}
	if at := strings.IndexByte(rest, '/'); 0 <= at {
		rest, parsed.path = rest[:at], rest[at:]
	}
	if at := strings.LastIndexByte(rest, '@'); 0 <= at {
		parsed.user, parsed.password, parsed.hasPassword = strings.Cut(rest[:at], ":")
		parsed.hasUser, rest = true, rest[at+1:]
	}
	if err := parsed.readHost(rest); err != nil {
		return nil, err
	}
	if parsed.scheme == "" {
		parsed.scheme = guessScheme(parsed.host, rules.scheme)
	}
	parsed.clean(rules)
	return parsed, nil
}

// The path and the query as they are sent.
func (self *address) clean(rules addressRules) {
	if rules.encodes {
		self.path, self.query, self.fragment = encodeLoose(self.path, false), encodeLoose(self.query, true), encodeLoose(self.fragment, false)
	}
	if !rules.keepsDots {
		self.path = removeDots(self.path)
	}
	if self.path == "" {
		self.path = "/"
	}
}

// The length of a scheme that a text begins with, 0 where it has none: a word, a colon and a slash.
func schemeLength(text string) int {
	for i := range len(text) {
		switch b := text[i]; {
		case 'a' <= b && b <= 'z', 'A' <= b && b <= 'Z':
		case 0 < i && ('0' <= b && b <= '9' || b == '+' || b == '-' || b == '.'):
		case b == ':' && 0 < i && i < 40 && strings.HasPrefix(text[i+1:], "/"):
			return i
		default:
			return 0
		}
	}
	return 0
}

func guessScheme(host string, usual string) string {
	if usual != "" {
		return usual
	}
	for _, scheme := range []string{"ftp", "dict", "ldap", "imap", "smtp", "pop3"} {
		if len(scheme) < len(host) && strings.EqualFold(host[:len(scheme)+1], scheme+".") {
			return scheme
		}
	}
	return "http"
}

// Reads the host and its port.
func (self *address) readHost(text string) error {
	host, port := text, ""
	if strings.HasPrefix(text, "[") {
		end := strings.IndexByte(text, ']')
		if end < 0 {
			return failed(StatusBadAddress, textBadIpv6)
		}
		host, port = text[1:end], text[end+1:]
		if port != "" && port[0] != ':' {
			return failed(StatusBadAddress, textBadPort)
		}
		ip, err := netip.ParseAddr(strings.Replace(host, "%25", "%", 1))
		if err != nil || !ip.Is6() {
			return failed(StatusBadAddress, textBadIpv6)
		}
		self.host = ip.String()
	} else if at := strings.LastIndexByte(text, ':'); 0 <= at {
		host, port = text[:at], text[at:]
	}
	if port = strings.TrimPrefix(port, ":"); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || strings.HasPrefix(port, "+") {
			return failed(StatusBadAddress, textBadPort)
		}
		self.port = strconv.FormatUint(number, 10)
	}
	if self.host != "" {
		return nil
	}
	if host == "" {
		return failed(StatusBadAddress, textNoHost)
	}
	if strings.Contains(host, "%") {
		decoded, ok := decodePercent(host)
		if !ok {
			return failed(StatusBadAddress, textBadHost)
		}
		host = decoded
	}
	if ip, ok := numberHost(host); ok {
		self.host = ip
		return nil
	}
	for i := range len(host) {
		if host[i] <= ' ' || host[i] == 0x7f || strings.IndexByte("/:#?!@{}[]\\$'\"^`*<>=;,+&()%|", host[i]) != -1 {
			return failed(StatusBadAddress, textBadHost)
		}
	}
	for i := range len(host) {
		if 0x7f < host[i] {
			name, err := idna.Lookup.ToASCII(host)
			if err != nil {
				return failed(StatusBadAddress, textBadHost)
			}
			host = name
			break
		}
	}
	self.host = host
	return nil
}

// An IPv4 address however it is written: in one to four parts, each decimal, octal or hexadecimal.
func numberHost(host string) (string, bool) {
	parts := strings.Split(strings.TrimSuffix(host, "."), ".")
	if 4 < len(parts) {
		return "", false
	}
	value := uint64(0)
	for i, part := range parts {
		if part == "" || strings.ContainsAny(part, "_+-") || part[0] < '0' || '9' < part[0] {
			return "", false
		}
		base := 10
		if lower := strings.ToLower(part); strings.HasPrefix(lower, "0x") {
			part, base = part[2:], 16
		} else if 1 < len(part) && part[0] == '0' {
			part, base = part[1:], 8
		}
		number, err := strconv.ParseUint(part, base, 32)
		if err != nil {
			return "", false
		}
		if i < len(parts)-1 {
			if 255 < number {
				return "", false
			}
			value |= number << (8 * (3 - i))
			continue
		}
		if 1<<(8*(4-i))-1 < number {
			return "", false
		}
		value |= number
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(value>>24), byte(value>>16), byte(value>>8), byte(value)), true
}

func (self *address) isSecure() bool { return self.scheme == "https" }

func (self *address) portNumber() uint16 {
	if self.port == "" {
		if self.isSecure() {
			return 443
		}
		return 80
	}
	number, _ := strconv.ParseUint(self.port, 10, 16)
	return uint16(number)
}

// The host as an address has it, an IPv6 one in brackets.
func (self *address) shownHost() string {
	if strings.Contains(self.host, ":") {
		return "[" + strings.Replace(self.host, "%", "%25", 1) + "]"
	}
	return self.host
}

// The host as a Host header has it.
func (self *address) hostHeader() string {
	host := self.shownHost()
	if port := self.portNumber(); !(port == 80 && !self.isSecure() || port == 443 && self.isSecure()) {
		host += ":" + strconv.Itoa(int(port))
	}
	return host
}

func (self *address) target() string {
	if self.hasQuery {
		return self.path + "?" + self.query
	}
	return self.path
}

func (self *address) String() string {
	text := self.scheme + "://"
	if self.hasUser {
		text += self.user
		if self.hasPassword {
			text += ":" + self.password
		}
		text += "@"
	}
	text += self.shownHost()
	if self.port != "" {
		text += ":" + self.port
	}
	text += self.target()
	if self.hasFragment {
		text += "#" + self.fragment
	}
	return text
}

// The address without what is nobody else's: the credentials and the fragment.
func (self *address) plain() string {
	plain := *self
	plain.hasUser, plain.hasFragment = false, false
	return plain.String()
}

// Where a redirect leads.
func (self *address) follow(location string, keepsDots bool) (*address, error) {
	rules := addressRules{encodes: true, keepsDots: keepsDots}
	if 0 < schemeLength(location) {
		return parseAddress(location, rules)
	}
	if strings.HasPrefix(location, "//") {
		return parseAddress(self.scheme+":"+location, rules)
	}
	next := *self
	next.hasFragment, next.fragment = false, ""
	rest := location
	if at := strings.IndexByte(rest, '#'); 0 <= at {
		rest, next.fragment, next.hasFragment = rest[:at], rest[at+1:], at+1 < len(rest)
	}
	path, query, hasQuery := strings.Cut(rest, "?")
	if path != "" || hasQuery {
		next.query, next.hasQuery = query, hasQuery
	}
	if strings.HasPrefix(path, "/") {
		next.path = path
	} else if path != "" {
		next.path = self.path[:strings.LastIndexByte(self.path, '/')+1] + path
	}
	for i := range len(location) {
		if location[i] < ' ' || location[i] == 0x7f {
			return nil, failed(StatusBadAddress, textMalformed)
		}
	}
	next.clean(rules)
	return &next, nil
}

// The file's name at the end of the path, with the last folder's for a path that ends with a slash, "" for none.
func (self *address) fileName() string {
	path := strings.TrimSuffix(self.path, "/")
	return path[strings.LastIndexAny(path, "/\\")+1:]
}

// Takes /./ and /../ out of a path, as RFC 3986 has it.
func removeDots(path string) string {
	if !strings.Contains(path, "/.") && !strings.Contains(strings.ToLower(path), "/%2e") {
		return path
	}
	kept := []string{}
	parts := strings.Split(path, "/")
	for i, part := range parts {
		isLast := i == len(parts)-1
		switch strings.ReplaceAll(strings.ReplaceAll(part, "%2e", "."), "%2E", ".") {
		case ".":
			if isLast {
				kept = append(kept, "")
			}
		case "..":
			if 1 < len(kept) {
				kept = kept[:len(kept)-1]
			}
			if isLast {
				kept = append(kept, "")
			}
		default:
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, "/")
}

// Writes spaces and bytes beyond ASCII with percent signs, and a query's spaces as +.
func encodeLoose(text string, isQuery bool) string {
	encoded := strings.Builder{}
	for i := range len(text) {
		switch b := text[i]; {
		case b == ' ' && isQuery:
			encoded.WriteByte('+')
		case b == ' ', 0x7f <= b:
			fmt.Fprintf(&encoded, "%%%02x", b)
		default:
			encoded.WriteByte(b)
		}
	}
	return encoded.String()
}

// Writes everything but letters, digits and -._~ with percent signs, as curl_easy_escape does.
func encodeAll(text string) string {
	encoded := strings.Builder{}
	for i := range len(text) {
		switch b := text[i]; {
		case 'a' <= b && b <= 'z', 'A' <= b && b <= 'Z', '0' <= b && b <= '9', b == '-', b == '.', b == '_', b == '~':
			encoded.WriteByte(b)
		default:
			fmt.Fprintf(&encoded, "%%%02X", b)
		}
	}
	return encoded.String()
}

// Reads percent signs, false where what comes of them has bytes that no name and no credential has.
func decodePercent(text string) (string, bool) {
	decoded := strings.Builder{}
	for i := 0; i < len(text); i++ {
		b := text[i]
		if b == '%' && i+2 < len(text) {
			if number, err := strconv.ParseUint(text[i+1:i+3], 16, 8); err == nil {
				b = byte(number)
				i += 2
			}
		}
		if b < ' ' || b == 0x7f {
			return "", false
		}
		decoded.WriteByte(b)
	}
	return decoded.String(), true
}
