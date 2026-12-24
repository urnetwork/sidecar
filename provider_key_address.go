//go:build !ios_extension && !sidecar_http

// The address a person enters for a key of any OpenAI-compatible service (DESIGN-THIRD-PASS §56.3; D-OWN-4, R-OWN-7).
// Whoever runs it reads everything an agent sends there, and the key with it, so its rules are stricter than a web
// fetch's:
//
//	written    https only; a DNS name with a dot, never an address of any spelling; no user name, query, fragment or
//	           escape; a path of letters, digits and -._~ alone, with no . or .. part; port 443, or one from 1024 that a
//	           public exit passes. One spelling is kept, and only what reads back as itself is ever used
//	refused    a name of the local network or of nobody, a name of the network's own or of URnetwork's, and a listed
//	           provider's, whose own row has the right form and the right words
//	each time  the name is looked up through the call's own exit, and every address it answers must be public
//	           (checkProviderKeyAddrs): one that isn't refuses the whole answer. The dial then takes only the addresses
//	           checked. A name can be public today and 192.168.1.1 tomorrow, so a check is never kept for the next call
//
// The list of what is public is the egress's one list (fetch_address.go's EgressAddressCheck, over connect's
// SidecarEgressPublic), with nothing it lets through by exception: those blocks hold services of the local router and
// of the network operator, never a provider. Package functions are safe for concurrent use.

package sidecar

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// HTTPS's port, which every listed provider serves on.
const providerKeyHttpsPort uint16 = 443

// Why an address isn't taken: identifiers, which the apps put into words.
type ProviderKeyAddressCode string

const (
	// Not https, or no scheme at all.
	ProviderKeyAddressCodeHttps ProviderKeyAddressCode = "not_https"
	// A user name, a query, a fragment, an escape, or a character no address needs.
	ProviderKeyAddressCodeForm ProviderKeyAddressCode = "address_form"
	// A host that is an address in any spelling, has no dot, or is no name.
	ProviderKeyAddressCodeName ProviderKeyAddressCode = "not_a_name"
	// A name of the local network, or of nobody.
	ProviderKeyAddressCodeLocal ProviderKeyAddressCode = "local_name"
	// A name of the person's own network, or of URnetwork.
	ProviderKeyAddressCodeOwn ProviderKeyAddressCode = "own_name"
	// A listed provider's own host.
	ProviderKeyAddressCodeListed ProviderKeyAddressCode = "listed_provider"
	// A port no call may take.
	ProviderKeyAddressCodePort ProviderKeyAddressCode = "port_refused"
	// The name answered an address that isn't public, or none.
	ProviderKeyAddressCodePrivate ProviderKeyAddressCode = "private_address"
)

// An address refused, by its code. Provider is the listed provider's id under listed_provider. No text of it repeats
// what was entered.
type ProviderKeyAddressError struct {
	Code     ProviderKeyAddressCode
	Provider string
	message  string
}

// Every refusal of an address wraps this.
var ErrProviderKeyAddress = errors.New("provider key: address refused")

// The code and what to do.
func (self *ProviderKeyAddressError) Error() string {
	return fmt.Sprintf("%s: %s: %s", ErrProviderKeyAddress, self.Code, self.message)
}

// ErrProviderKeyAddress.
func (self *ProviderKeyAddressError) Unwrap() error {
	return ErrProviderKeyAddress
}

// A refusal of code.
func providerKeyAddressRefusal(code ProviderKeyAddressCode, message string) *ProviderKeyAddressError {
	return &ProviderKeyAddressError{Code: code, message: message}
}

// Names of the local network, or of nobody, with everything under them: RFC 6761's and RFC 6762's, RFC 8375's
// home.arpa, RFC 7686's onion, RFC 9476's alt, ICANN's reserved internal, and the names routers and companies use.
// arpa holds no service, only the reverse of addresses.
var providerKeyLocalNames = []string{
	"localhost", "local", "localdomain", "internal", "intranet", "private", "corp", "home", "lan", "arpa",
	"test", "example", "invalid", "onion", "alt",
}

// URnetwork's own names, with everything under them (§56.3): a prompt must not reach URnetwork's servers.
var providerKeyOwnNames = []string{"ur.io", "ur.network", "bringyour.com"}

// Whole blocks no provider is in, some of which the egress's list lets through by exception: the port control and TURN
// anycast addresses, which a home router or an operator answers, and every address made of another. Facts of the
// address registry, not tunables.
var providerKeyNoHostPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.0.0/24"),
	// AS112's, automatic multicast tunneling's and the 6to4 relays' anycast blocks
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.175.48.0/24"),
	// Teredo, ORCHID, and the anycast services beside them
	netip.MustParsePrefix("2001::/23"),
	// 6to4, whatever address is inside
	netip.MustParsePrefix("2002::/16"),
	// NAT64, its local prefix and IPv4-compatible addresses, whatever address is inside
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("::/96"),
}

// An address as it is kept and called: a lowercase name, a port, and a path that is empty or begins with a slash and
// ends without one.
type ProviderKeyAddress struct {
	Host string
	Port uint16
	Path string
}

// The one spelling: https://host[:port][/path], with a port only where it isn't 443.
func (self *ProviderKeyAddress) String() string {
	text := "https://" + self.Host
	if self.Port != providerKeyHttpsPort {
		text += ":" + strconv.Itoa(int(self.Port))
	}
	return text + self.Path
}

// What an address is held to beside the rules every device shares.
type ProviderKeyAddressArgs struct {
	// Nil reads the defaults.
	Settings *ProviderKeySettings
	// The egress's bounds of a name and its ports; nil reads the defaults.
	Fetch *FetchSettings
	// The network's private suffixes (§12.9's <net>.<root> and its alias zone).
	PrivateSuffixes []string
	// The hosts of the services this device uses, whatever environment they are of.
	ServiceHosts []string
}

// The address text names under every written rule of §56.3, or a ProviderKeyAddressError. White space around it is
// dropped, as is a final slash and the /chat/completions a person copies along with the address.
func ParseProviderKeyAddress(text string, args *ProviderKeyAddressArgs) (*ProviderKeyAddress, error) {
	if args == nil {
		args = &ProviderKeyAddressArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultProviderKeySettings()
	}
	fetchSettings := args.Fetch
	if fetchSettings == nil {
		fetchSettings = DefaultFetchSettings()
	}
	form := providerKeyAddressRefusal(ProviderKeyAddressCodeForm, "an address is https://, a name, and a path of letters, digits and -._~")
	text = strings.TrimSpace(text)
	if settings.AddressMaxByteCount < len(text) {
		return nil, form
	}
	const scheme = "https://"
	if len(text) < len(scheme) || !strings.EqualFold(text[:len(scheme)], scheme) {
		return nil, providerKeyAddressRefusal(ProviderKeyAddressCodeHttps, "an address begins with https://")
	}
	authority, path, _ := strings.Cut(text[len(scheme):], "/")
	hostText, portText, ported := strings.Cut(authority, ":")
	if strings.ContainsAny(authority, "@?#%\\") {
		return nil, form
	}
	// an IPv6 address holds more than one colon, or stands in brackets
	if strings.ContainsAny(authority, "[]") || strings.Contains(portText, ":") {
		return nil, providerKeyAddressRefusal(ProviderKeyAddressCodeName, "use the service's name, not its address")
	}
	path, ok := providerKeyAddressPath(path)
	if !ok {
		return nil, form
	}

	port := providerKeyHttpsPort
	if ported {
		number, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || strconv.FormatUint(number, 10) != portText {
			return nil, providerKeyAddressRefusal(ProviderKeyAddressCodePort, "the port is 443, or one from 1024")
		}
		port = uint16(number)
	}
	if port != providerKeyHttpsPort && port < fetchSettings.EgressPortMin || !EgressPortAllowed(port, fetchSettings) {
		return nil, providerKeyAddressRefusal(ProviderKeyAddressCodePort, "the port is 443, or one from 1024 that a public exit passes")
	}

	host, ok := egressHostName(hostText, fetchSettings)
	if !ok || !providerKeyPublicTop(host) {
		if host == "localhost" {
			return nil, providerKeyAddressRefusal(ProviderKeyAddressCodeLocal, "that name is of this device")
		}
		return nil, providerKeyAddressRefusal(ProviderKeyAddressCodeName, "use the service's full name, such as models.example.com, not its address")
	}
	if EgressPrivateName(host, providerKeyLocalNames) {
		return nil, providerKeyAddressRefusal(ProviderKeyAddressCodeLocal, "that name is of a local network")
	}
	if EgressPrivateName(host, providerKeyOwnNames) || EgressPrivateName(host, args.PrivateSuffixes) || EgressPrivateName(host, args.ServiceHosts) {
		return nil, providerKeyAddressRefusal(ProviderKeyAddressCodeOwn, "that name is of your network or of URnetwork")
	}
	for _, definition := range providerKeyDefinitions {
		if definition.Host == host || EgressPrivateName(host, definition.Domains) {
			refusal := providerKeyAddressRefusal(ProviderKeyAddressCodeListed, "connect it as "+definition.Name)
			refusal.Provider = definition.Id
			return nil, refusal
		}
	}

	address := &ProviderKeyAddress{Host: host, Port: port, Path: path}
	// the standard library must read the one spelling as this reading does, so that no other part of the way takes the
	// text for another place
	parsed, err := url.Parse(address.String())
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Hostname() != host || parsed.EscapedPath() != path ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return nil, form
	}
	return address, nil
}

// The path as it is kept, from the text after the host's slash: one slash before each part, none at the end, and
// without a call's own path; false for a part or a character §56.3 refuses.
func providerKeyAddressPath(text string) (string, bool) {
	text = strings.TrimSuffix(text, "/")
	if text == "" {
		return "", true
	}
	for _, part := range strings.Split(text, "/") {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
		for _, c := range []byte(part) {
			if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-._~", c) >= 0) {
				return "", false
			}
		}
	}
	path := "/" + text
	for {
		shorter, found := strings.CutSuffix(path, ProviderKeyDefinitionOf(ProviderKeyCustom).CallPath)
		if !found {
			return path, true
		}
		path = shorter
	}
}

// Whether host has a dot and its last label is a name's: a letter first. A last label that begins with a digit makes
// the whole an IPv4 address to some readers, as 127.1, 0x7f.1 and 1.2.3.0x4 are, so none is taken.
func providerKeyPublicTop(host string) bool {
	last := strings.LastIndexByte(host, '.')
	return 0 < last && last+1 < len(host) && 'a' <= host[last+1] && host[last+1] <= 'z'
}

// The address a record holds, taken only where it stands in the one spelling under the rules every device shares. The
// network's own names, which change, are the egress's to refuse again at each lookup (EgressPrivateName).
func readProviderKeyAddress(text string) (*ProviderKeyAddress, error) {
	address, err := ParseProviderKeyAddress(text, nil)
	if err != nil {
		return nil, err
	}
	if address.String() != text {
		return nil, providerKeyAddressRefusal(ProviderKeyAddressCodeForm, "an address that is not in its one spelling")
	}
	return address, nil
}

// The addresses of one answer, all of them, where every one is public: see the file header. network adds the network's
// own blocks and an exit's own addresses where the caller knows them; nil adds none.
func checkProviderKeyAddrs(addrs []netip.Addr, network *EgressAddressCheck) ([]netip.Addr, error) {
	refused := providerKeyAddressRefusal(ProviderKeyAddressCodePrivate, "the name answers an address that isn't public")
	checked, err := network.CheckAll(addrs)
	if err != nil {
		return nil, refused
	}
	for _, addr := range checked {
		unmapped := addr.Unmap()
		if slices.ContainsFunc(providerKeyNoHostPrefixes, func(prefix netip.Prefix) bool { return prefix.Contains(unmapped) }) {
			return nil, refused
		}
	}
	return checked, nil
}
