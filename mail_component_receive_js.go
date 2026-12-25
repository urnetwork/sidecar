//go:build !sidecar_http && js && !ios_extension

// A receiver in ur.io's page Worker (D-SOCK-18; owner decision 1150): it listens while the page is open and is the
// receiver every host runs, but for two parts a browser has none of: its resolver asks over fetch (mail_page_doh.go),
// and no sender reaches it at a public address, so it has no direct MX and checks no records at the zone's authority.

package sidecar

import (
	"net/http"
)

// A resolver of one receiver's own over fetch.
func newMailReceiverDoh() *MailReceiverResolver {
	settings := DefaultMailPageDohSettings()
	settings.Prepare = func(request *http.Request) {
		// fetch's own options, which net/http takes off the request: no cookie, and no answer but the resolver's own
		request.Header.Set("js.fetch:credentials", "omit")
		request.Header.Set("js.fetch:mode", "cors")
		request.Header.Set("js.fetch:redirect", "error")
	}
	return &MailReceiverResolver{Doh: NewMailPageDoh(settings, nil)}
}

// The browser looks up no record for the receiver.
func mailReceiverRecordLookup(root string, lookups *mailReceiverLookups, clock Clock) mailKeyLookup {
	return nil
}

// The browser serves no receiver directly.
func serveMailReceiverDirect(receiver *MailReceiver, sessions *MailSessionServer, config *MailConfig, args *mailReceiverFactoryArgs) {
}
