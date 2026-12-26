// A page of the key origin reads its own network's zone (sidecar DESIGN.md §18.8, §18.9): its mail needs what DNS says of
// the network's addresses, and in a browser alone no app or ur is there to look (§15.9). GET /dns/zone names the origins of
// api.browser_origins, exactly and one at a time, and answers their preflight; every other route, the write beside it
// among them, answers a browser as it always did, with no CORS header, so the browser keeps the answer from the page and
// sends no write at all.
//
// The origin lets a page read an answer and nothing more. Who asks is the service token's network and sidecar, as for
// every other caller (authenticateServiceToken), and no answer allows credentials, so a browser adds none of its own. The
// load balancer names no origin for this block: warp's cors_origins would open every one of its routes.

package dnsservice

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// The answer headers a page may read beside the safelisted ones: the group its connection used, without which it takes no
// answer (§18.8's tls row), how long to wait, and the clock.
const dnsBrowserExposedHeaders = "Sidecar-Tls-Group, Retry-After, Date"

// How long a browser may keep a preflight's answer, in seconds: 10 minutes, so an origin taken off the list is refused
// soon after.
const dnsBrowserPreflightMaxAge = "600"

var errDnsBrowserOrigin = errors.New("api.browser_origins holds what is not an exact https origin a browser sends")

// Whether origin is one a public page sends: https, a lowercase name that is no address, loopback or wildcard, no default
// port and nothing after the host.
func checkDnsBrowserOrigin(origin string) error {
	parsed, err := url.Parse(origin)
	if err != nil {
		return errDnsBrowserOrigin
	}
	host := parsed.Hostname()
	_, addressErr := netip.ParseAddr(host)
	if origin != "https://"+parsed.Host || host == "" || host != strings.ToLower(host) || strings.Contains(host, "*") ||
		parsed.User != nil || parsed.Port() == "443" || addressErr == nil ||
		host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return errDnsBrowserOrigin
	}
	return nil
}

// Names the request's origin on the answer where the list holds it, and says whether it did. An answer that depends on the
// origin says so to caches.
func (self *DnsApi) allowBrowserOrigin(writer http.ResponseWriter, request *http.Request) bool {
	if len(self.settings.Api.BrowserOrigins) == 0 {
		return false
	}
	writer.Header().Add("Vary", "Origin")
	origins := request.Header.Values("Origin")
	if len(origins) != 1 || !slices.Contains(self.settings.Api.BrowserOrigins, origins[0]) {
		return false
	}
	writer.Header().Set("Access-Control-Allow-Origin", origins[0])
	writer.Header().Set("Access-Control-Expose-Headers", dnsBrowserExposedHeaders)
	return true
}

// A browser's question before it sends a page's token: the route's one method and the token's header, for a listed origin,
// and 403 for any other.
func (self *DnsApi) servePreflight(method string) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if !self.allowBrowserOrigin(writer, request) {
			http.Error(writer, "forbidden", http.StatusForbidden)
			return
		}
		writer.Header().Set("Access-Control-Allow-Methods", method)
		writer.Header().Set("Access-Control-Allow-Headers", "Authorization")
		writer.Header().Set("Access-Control-Max-Age", dnsBrowserPreflightMaxAge)
		writer.WriteHeader(http.StatusNoContent)
	}
}
