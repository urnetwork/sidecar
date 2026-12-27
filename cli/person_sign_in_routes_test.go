package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// What answers another terminal takes a sign-in that was typed (person_sign_in_page.go).
var urTypedSignInRoutes = []string{"POST /oauth/device_approve", "POST /oauth/device_consent"}

// Every test of a command that acts as the person stops where the command asks for a route that nobody named: a person
// who signs in with Google, Apple or a wallet would hear no there.
func init() {
	testingUrPersonAsks = func(route string) {
		if !sidecar.TerminalSignInTakes(route) && !slices.Contains(urTypedSignInRoutes, route) {
			panic(route + " is not among sidecar.TerminalSignInRoutes: name it there if a sign-in by ur.io's page may ask for it")
		}
	}
}

func TestUrPersonSignInRouteIsThePathAlone(t *testing.T) {
	if route := urPersonRoute("GET", "/network/sessions?cursor=a%2Fb"); route != "GET /network/sessions" {
		t.Errorf("the route is %q", route)
	}
}

// What stays a sign-in, opens another one, or says where money goes is never among them.
func TestTerminalSignInRoutesHoldNothingThatStays(t *testing.T) {
	routes := sidecar.TerminalSignInRoutes()
	if !slices.IsSorted(routes) || len(slices.Compact(slices.Clone(routes))) != len(routes) {
		t.Error("the routes are not in order, each once")
	}
	for _, route := range routes {
		_, path, _ := strings.Cut(route, " ")
		own := path == "/auth/network-delete" || path == "/auth/network-switch"
		if strings.HasPrefix(path, "/auth/") && !own || strings.HasPrefix(path, "/device/") || strings.HasPrefix(path, "/oauth/device_") ||
			strings.HasPrefix(path, "/wallet/") || strings.HasPrefix(path, "/sn/") || strings.HasPrefix(path, "/account/wallet") || path == "/account/payout-wallet" {
			t.Errorf("a sign-in by ur.io's page may ask for %s", route)
		}
	}
	for _, route := range urTypedSignInRoutes {
		if sidecar.TerminalSignInTakes(route) {
			t.Errorf("a sign-in by ur.io's page answers another terminal: %s", route)
		}
	}
}
