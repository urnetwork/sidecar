//go:build !sidecar_http && js && !ios_extension

// A sender in ur.io's page Worker (owner decision 1214): it proves and sends while the page is open, and is the sender
// every device runs but for the parts a browser has none of. Its resolver asks over fetch (mail_page_doh.go), a domain's
// MTA-STS policy comes through the Sidecar's egress (smtp_mtasts_egress.go), and no lookup goes to a zone's authority.

package sidecar

import (
	"net/http"
	"time"
)

// A resolver of one sender's own over fetch, the receiver's.
func newMailSenderDoh() *MailSenderResolver {
	return &MailSenderResolver{Doh: newMailReceiverDoh().Doh}
}

// The transport a sender's MTA-STS policies come over: a provider's, since a page may not read another site's file.
func mailSenderMtaStsTransport(sidecar *Sidecar, api *SidecarApi) http.RoundTripper {
	return sidecar.smtpMtaStsEgress()
}

// No page opens a datagram to an authority: with none, a new signing key awaits its resolver's answer.
func mailSenderRecordLookup(root string, resolver *MailSenderResolver, clock Clock, timeout time.Duration) mailKeyLookup {
	return nil
}
