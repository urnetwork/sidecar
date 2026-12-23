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
	// letters of another alphabet, which a resolver reads as Punycode, or a host that has no such form
	HumanDestinationPunycode = "punycode"
	// a digit or two letters that stand in for a well-known name's, as in paypa1 or arnazon
	HumanDestinationLookalike = "lookalike"
	HumanDestinationIpAddress = "ip_address"
)

// The gravest of the HumanDestination* reasons, "" for none and for an enclave, which has a name and no address.
// It is worked out on each read: Warning is part of what an approval signs and a saved value is bound to, so it stays.
func (self HumanDestination) Flag() string {
	parsed, err := url.Parse(self.Origin)
	if err != nil {
		return HumanDestinationPunycode
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	if parsed.Scheme != "https" {
		return HumanDestinationPlainHttp
	}
	host := parsed.Hostname()
	if _, err := netip.ParseAddr(host); err == nil {
		return HumanDestinationIpAddress
	}
	ascii, converted := ApprovalUntrustedHost(host)
	if !converted {
		return HumanDestinationPunycode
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
