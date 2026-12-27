// Which pages may read a service's answers (DESIGN.md §18.8, §18.9). A browser hands a page the answer of another origin
// only where that answer names the page's own, and asks first, by a preflight, before it sends the page's token. A
// service that a page of ur.io's key origin calls names that origin on the routes the page needs, and on no other:
// Allow compares the whole origin, scheme and host, with the environment's list, and never writes back one that isn't on
// it.
//
// The origin lets a page read an answer and nothing more. Who asks is the service token's network and sidecar, as for
// every other caller, and no answer allows credentials, so a browser adds none of its own. The load balancer names no
// origin for these services: its list would open every one of their routes.

package pageorigin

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
const exposedHeaders = "Sidecar-Tls-Group, Retry-After, Date"

// How long a browser may keep a preflight's answer, in seconds: 10 minutes, so an origin taken off the list is refused
// soon after.
const preflightMaxAge = "600"

var ErrOrigin = errors.New("not an exact https origin that a browser sends")

// Whether origin is one a public page sends: https, a lowercase name that is no address, loopback or wildcard, no default
// port and nothing after the host.
func Check(origin string) error {
	parsed, err := url.Parse(origin)
	if err != nil {
		return ErrOrigin
	}
	host := parsed.Hostname()
	_, addressErr := netip.ParseAddr(host)
	if origin != "https://"+parsed.Host || host == "" || host != strings.ToLower(host) || strings.Contains(host, "*") ||
		parsed.User != nil || parsed.Port() == "443" || addressErr == nil ||
		host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".") {
		return ErrOrigin
	}
	return nil
}

// Names the request's origin on the answer where origins holds it, and says whether it did. An answer that depends on the
// origin says so to caches. With no origins the answer is as it was before there were any.
func Allow(origins []string, writer http.ResponseWriter, request *http.Request) bool {
	if len(origins) == 0 {
		return false
	}
	writer.Header().Add("Vary", "Origin")
	asked := request.Header.Values("Origin")
	if len(asked) != 1 || !slices.Contains(origins, asked[0]) {
		return false
	}
	writer.Header().Set("Access-Control-Allow-Origin", asked[0])
	writer.Header().Set("Access-Control-Expose-Headers", exposedHeaders)
	return true
}

// Answers a browser's question before it sends a page's token to a route: the route's one method and the headers it
// takes, for a listed origin, and 403 for any other.
func Preflight(origins []string, method string) http.HandlerFunc {
	// a page's transport asks every GET past the browser's cache (sdk js/sidecarworker/tls_group.go), and a browser sends
	// no header that this answer leaves out
	headers := "Authorization, Cache-Control"
	if method == http.MethodPost {
		headers = "Authorization, Content-Type"
	}
	return func(writer http.ResponseWriter, request *http.Request) {
		if !Allow(origins, writer, request) {
			http.Error(writer, "forbidden", http.StatusForbidden)
			return
		}
		writer.Header().Set("Access-Control-Allow-Methods", method)
		writer.Header().Set("Access-Control-Allow-Headers", headers)
		writer.Header().Set("Access-Control-Max-Age", preflightMaxAge)
		writer.WriteHeader(http.StatusNoContent)
	}
}
