//go:build !ios_extension

package sidecar

import "net/http"

// A copy of client that answers a redirect as it came, for every client that sends a credential. `net/http` hands a
// bearer on to a redirect's address on the same host name, whatever its port, and on a subdomain, and with a 307 or 308
// the body too, to any address: so the credential would leave the endpoint it is for. The copy shares client's
// transport, jar and timeout.
func HttpClientWithoutRedirects(client *http.Client) *http.Client {
	held := *client
	held.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &held
}
