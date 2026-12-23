//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"net/netip"
	"net/url"
	"strings"
)

// Why a person should read a destination twice before a value goes there (§37.15). The app has the words.
const (
	HumanDestinationPlainHttp = "plain_http"
	// no address with a scheme and a host that this device can read
	HumanDestinationUnreadable = "unreadable"
	// letters of another alphabet, which a resolver reads as Punycode
	HumanDestinationPunycode = "punycode"
	// a digit or two letters that stand in for a well-known name's, as in paypa1 or arnazon
	HumanDestinationLookalike = "lookalike"
	HumanDestinationIpAddress = "ip_address"
)

// The gravest of the HumanDestination* reasons, "" for none, and for an enclave and a request without an address: they
// have none to look at twice.
// It is worked out on each read: Warning is part of what an approval signs and a saved value is bound to, so it stays.
func (self HumanDestination) Flag() string {
	if self.EnclaveId != (Id{}) || self.Origin == "" {
		return ""
	}
	parsed, err := url.Parse(self.Origin)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return HumanDestinationUnreadable
	}
	if parsed.Scheme != "https" {
		return HumanDestinationPlainHttp
	}
	host := strings.ToLower(parsed.Hostname())
	if _, err := netip.ParseAddr(host); err == nil {
		return HumanDestinationIpAddress
	}
	ascii, converted := ApprovalUntrustedHost(host)
	if !converted {
		return HumanDestinationUnreadable
	}
	if humanHostEndsInNumber(ascii) {
		return HumanDestinationIpAddress
	}
	flag := ""
	for label := range strings.SplitSeq(ascii, ".") {
		if strings.HasPrefix(label, "xn--") {
			return HumanDestinationPunycode
		}
		for token := range strings.SplitSeq(label, "-") {
			// a brand's own spelling is confusable with itself
			if IsBrandConfusableDnsName(token) && !IsReservedDnsLabel(token) {
				flag = HumanDestinationLookalike
			}
		}
	}
	return flag
}

// Whether host, a name in lower case, ends in a number, as 2130706433, 0x7f.1 and 127.1 do: a browser and some
// resolvers read such a name as an address (the URL standard's "ends in a number"), which netip.ParseAddr does not.
func humanHostEndsInNumber(host string) bool {
	host = strings.TrimSuffix(host, ".")
	label := host[strings.LastIndexByte(host, '.')+1:]
	if digits, isHex := strings.CutPrefix(label, "0x"); isHex {
		return strings.Trim(digits, "0123456789abcdef") == ""
	}
	return label != "" && strings.Trim(label, "0123456789") == ""
}
