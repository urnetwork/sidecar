//go:build !ios_extension

// What a sign-in that `ur` got on ur.io's page may ask the api for (cli/person_sign_in_page.go, the server's POST
// /auth/terminal-sign-in): the calls of `ur`'s own commands, one by one. The server refuses it every other route, so one
// that a stranger talked a person into allowing changes no way to sign in, shares no device and says nowhere that money
// goes. A new command of `ur` names its route here; until then the server says no, and `ur`'s own tests stop at it.
//
// A network's charges, spending and statement and a refund are not among them: `ur` asks for each with a token for that
// one command (cli/cmd_compute_sign_in.go). Neither is what answers another terminal (POST /oauth/device_consent and
// device_approve), which takes a sign-in that was typed, so one never opens the next.

package sidecar

import (
	"slices"
)

// "METHOD /path" each, in order.
var terminalSignInRoutes = []string{
	"GET /account/api-keys",
	"GET /account/networks",
	"GET /compute/paygo",
	"GET /compute/tiers",
	"GET /network/auth-keys",
	"GET /network/clients",
	"GET /network/dns",
	"GET /network/name",
	"GET /network/sessions",
	"GET /network/team-billing",
	"GET /network/team-settings",
	"GET /network/usage",
	"GET /network/user",
	"GET /oauth/applications",
	"GET /oauth/charge-grants",
	"GET /sidecar/availability",
	"GET /sidecar/label", // the daemon asks whether an account that was just deleted is
	"GET /subscription/details",
	"GET /subscription/stripe/prices",
	"POST /account/api-key",
	"POST /account/api-key/remove",
	"POST /auth/network-delete",
	"POST /auth/network-switch", // hands its end on
	"POST /compute/checkout",
	"POST /compute/credits/crypto",
	"POST /compute/paygo",
	"POST /names/case",
	"POST /names/case-act",
	"POST /network/auth-key-revoke",
	"POST /network/auth-keys",
	"POST /network/dns/alias-claim",
	"POST /network/dns/alias-release",
	"POST /network/dns/connect",
	"POST /network/dns/custom-host-add",
	"POST /network/dns/custom-host-remove",
	"POST /network/member-readmit",
	"POST /network/name/claim",
	"POST /network/name/claim-cancel",
	"POST /network/name/hand-over",
	"POST /network/name/object",
	"POST /network/name/show-handle",
	"POST /network/name/x-finish",
	"POST /network/name/x-start",
	"POST /network/revoke-other-sessions",
	"POST /network/revoke-session",
	"POST /network/team-checkout",
	"POST /network/team-create",
	"POST /network/team-delete",
	"POST /network/user/update",
	"POST /oauth/application-revoke",
	"POST /oauth/charge-grant-revoke",
	"POST /stripe/create-checkout-session",
	"POST /stripe/customer-portal",
	"POST /subscription/cancel",
	"POST /subscription/resume",
	"POST /subscription/verify-stripe-checkout",
}

// The routes, "METHOD /path" each. The caller may change the slice.
func TerminalSignInRoutes() []string {
	return slices.Clone(terminalSignInRoutes)
}

// Whether route, "METHOD /path", is one of them.
func TerminalSignInTakes(route string) bool {
	return slices.Contains(terminalSignInRoutes, route)
}
