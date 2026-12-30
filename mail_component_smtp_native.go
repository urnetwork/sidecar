//go:build !sidecar_http && !js && !ios_extension

// The parts of a sender that a page has none of (mail_component_smtp_js.go): connect's DohCache as its resolver, the
// device's own HTTPS for a domain's MTA-STS policy, and the network's DKIM records read at the zone's authority.

package sidecar

import (
	"net/http"
	"time"

	"github.com/urnetwork/connect"
)

// A resolver of one sender's own over connect's default resolvers.
func newMailSenderDoh() *MailSenderResolver {
	cache := connect.NewDohCache(connect.DefaultDohSettings())
	return &MailSenderResolver{Doh: cache, Close: cache.Close}
}

// The transport a sender's MTA-STS policies come over: api's own, from this device's address.
func mailSenderMtaStsTransport(sidecar *Sidecar, api *SidecarApi) http.RoundTripper {
	return api.Transport()
}

// The lookup of the network's own DKIM records that a new signing key awaits.
func mailSenderRecordLookup(root string, resolver *MailSenderResolver, clock Clock, timeout time.Duration) mailKeyLookup {
	authority := newMailAuthority(root, resolver.Doh, clock, timeout)
	authority.anchors = resolver.Anchors
	if resolver.DialAuthority != nil {
		authority.exchange = mailAuthorityExchange(resolver.DialAuthority)
	}
	return authority.lookup
}
