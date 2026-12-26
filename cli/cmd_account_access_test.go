// ur account sessions, api-keys and apps against a fake api: no session, key or site is real.

package cli

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
)

var (
	testUrPhoneSessionId = sidecar.Id{0x53, 2}
	testUrOwnSessionId   = sidecar.Id{0x53, 3}
)

// This computer's own daemon, which works by testUrOwnSessionId.
func testUrTeamOwnMethod() *sidecar.DaemonMethod {
	return &sidecar.DaemonMethod{Name: urMethodTeamOwn, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		return &urTeamOwnReply{NetworkId: testUrPersonNetworkId, SessionId: &testUrOwnSessionId}, nil
	}}
}

// The list has every page and leaves out the command's own sign-in. One session or all others end after a yes, and the
// others' end names this computer's own, so that ur here stays signed in.
func TestUrAccountSessions(t *testing.T) {
	const list, end, others = "GET /network/sessions", "POST /network/revoke-session", "POST /network/revoke-other-sessions"
	phone := testUrPhoneSessionId.String()
	first := `{"sessions":[{"session_id":"` + testUrPersonSessionId.String() + `","current":true,"kind":"password"},` +
		`{"session_id":"` + phone + `","kind":"google","session_kind":"signin","create_time":"2026-12-01T00:00:00Z","last_used":{"unix_time":1797984000,"city":"Lisbon","country":"Portugal","device_type":"android"}}],"next_cursor":"more"}`
	second := `{"sessions":[{"session_id":"` + testUrOwnSessionId.String() + `","kind":"device_adopt","session_kind":"client","client_kind":"device","last_used":{"device_type":"cli"}}]}`
	answers := map[string]string{list: first + "\n" + second, others: `{"status":"revoked","state":"enforced","revoked_count":2}`}
	done := testUrPersonSignedOut + "\n" + testUrPersonSignedOut
	runTestUrAccess(t, []string{end, others}, answers, []*sidecar.DaemonMethod{testUrTeamOwnMethod()}, []*testUrAccessCase{
		{name: "listed", args: []string{"account", "sessions"}, says: []string{
			phone + "  Android  Google  Lisbon, Portugal  signed in 2026-12-01  last used 2026-12-23 00:00 UTC\n",
			testUrOwnSessionId.String() + "  Command line (this computer)  Device pairing  last use unavailable\n"}, never: []string{testUrPersonSessionId.String()}},
		{name: "a list that never ends", args: []string{"account", "sessions"}, answers: map[string]string{list: first}, exit: urExitFailed, says: []string{"didn't end"}},
		{name: "one ended", args: []string{"account", "sessions", "end", phone}, yes: "y", route: end, body: `"session_id":"` + phone + `"`,
			answers: map[string]string{end: `{"status":"revoked","state":"enforced"}` + "\n" + done}, says: []string{"Android in Lisbon, Portugal will be signed out.", "Sign out this session?", "signed out " + phone}},
		{name: "one that isn't done yet", args: []string{"account", "sessions", "end", phone}, yes: "y", route: end, body: phone, exit: urExitFailed,
			answers: map[string]string{end: `{"status":"prepared"}` + "\n" + done}, says: []string{"didn't say that it is done"}},
		{name: "no", args: []string{"account", "sessions", "end", phone}, says: []string{"nothing changed"}},
		{name: "this computer's own", args: []string{"account", "sessions", "end", testUrOwnSessionId.String()}, yes: "n", says: []string{"ur here will be signed out."}},
		{name: "none of the person's", args: []string{"account", "sessions", "end", sidecar.Id{9}.String()}, exit: urExitFailed, says: []string{"no such session"}},
		{name: "all others", args: []string{"account", "sessions", "end", "--others"}, yes: "y", route: others, body: `"device_session_id":"` + testUrOwnSessionId.String() + `"`,
			says: []string{"except hosted proxies. This computer stays signed in.", "Sign out all other sessions?", "signed out 2\n"}},
	})
	// with no daemon to name it, the person hears that this computer's session may end too
	runTestUrAccess(t, []string{end, others}, answers, nil, []*testUrAccessCase{
		{name: "all others, no daemon", args: []string{"account", "sessions", "end", "--others"}, yes: "y", route: others, body: `{"operation_id":`,
			says: []string{"ur on this computer is signed out too, if it uses this account."}, never: []string{"stays signed in"}},
	})
}

// A new key is shown once on the terminal, a lost or empty answer is never called a key, and one that goes is named first.
func TestUrAccountApiKeys(t *testing.T) {
	const list, create, remove = "GET /account/api-keys", "POST /account/api-key", "POST /account/api-key/remove"
	keyId := sidecar.Id{0x4b, 1}.String()
	answers := map[string]string{
		list:   `{"api_keys":[{"id":"` + keyId + `","name":"home server","create_time":"2026-12-01T00:00:00Z","expire_time":"2027-12-01T00:00:00Z"}]}`,
		create: `{"id":"` + keyId + `","api_key":"urn_synthetic","expire_time":"2027-03-01T00:00:00Z"}`,
		remove: `{}`,
	}
	runTestUrAccess(t, []string{create, remove}, answers, nil, []*testUrAccessCase{
		{name: "listed", args: []string{"account", "api-keys"}, says: []string{keyId + "  home server  made 2026-12-01  ends 2027-12-01\n"}},
		{name: "none", args: []string{"account", "api-keys"}, answers: map[string]string{list: `{"api_keys":[]}`}, says: []string{"You don't have any API keys."}},
		{name: "made", args: []string{"account", "api-keys", "create", "home server", "--expires=90d"}, yes: "y", route: create, body: `{"duration_seconds":7776000,"name":"home server"}`,
			says: []string{"has full access to your account until you delete it", "It won't be shown again", "made " + keyId, "it ends 2027-03-01"}, secret: "urn_synthetic"},
		{name: "not made", args: []string{"account", "api-keys", "create", "x"}, yes: "n", says: []string{"nothing changed"}},
		{name: "refused", args: []string{"account", "api-keys", "create", "x"}, yes: "y", route: create, body: `{"name":"x"}`, exit: urExitFailed,
			answers: map[string]string{create: `{"error":{"message":"Too many API keys."}}`}, says: []string{"no key was made: Too many API keys."}},
		{name: "an answer without the key", args: []string{"account", "api-keys", "create", "x"}, yes: "y", route: create, exit: urExitFailed,
			answers: map[string]string{create: `{"id":"` + keyId + `"}`}, says: []string{"couldn't confirm the API key was created"}},
		{name: "deleted", args: []string{"account", "api-keys", "delete", keyId}, yes: "y", route: remove, body: `{"id":"` + keyId + `"}`,
			says: []string{`"home server" will stop working right away`, "deleted " + keyId}},
		{name: "no such key", args: []string{"account", "api-keys", "delete", sidecar.Id{9}.String()}, exit: urExitFailed, says: []string{"no such key"}},
	})
}

// Sites and applications stand in one list. A site is forgotten whole or stops charging alone, and only the person's own
// application ends here, with what outlives it said.
func TestUrAccountApps(t *testing.T) {
	const sites, applications, revoke, end = "GET /oauth/charge-grants", "GET /oauth/applications", "POST /oauth/charge-grant-revoke", "POST /oauth/application-revoke"
	grantId := sidecar.Id{0x47, 1}.String()
	answers := map[string]string{
		sites: `{"sites":[{"origin":"https://shop.example","last_sign_in_time":"2026-12-02T00:00:00Z","charge":{"grant_id":"` + grantId + `","expire_time":"2999-01-01T00:00:00Z","month_start":"2026-12-01","month_byte_count":1610612736}},` +
			`{"origin":"https://news.example","charge":{"grant_id":"` + grantId + `","expire_time":"2999-01-01T00:00:00Z","revoked":true}}]}`,
		applications: `{"applications":[{"client_id":"synthetic-client","client_name":"Synthetic app","verified":false,"redirect_host":"app.example","scopes":["mcp"],"approve_time":"2026-12-03T00:00:00Z","own":true},` +
			`{"client_id":"other-client","verified":true,"scopes":["mcp"],"approve_time":"2026-12-03T00:00:00Z","email":"kim@account.example"}]}`,
		revoke: `{"forgotten":true}`,
		end:    `{"ended":true,"remains":{"resources":[{"resource":"https://api.example","until_time":"2026-12-26T12:00:00Z"}],"mcp_enclave":true}}`,
	}
	runTestUrAccess(t, []string{revoke, end}, answers, nil, []*testUrAccessCase{
		{name: "listed", args: []string{"account", "apps"}, says: []string{
			"https://shop.example  Paid from your data balance  1.50 GiB of paid data in December 2026  signed in 2026-12-02\n",
			"https://news.example  Sign-in only\n",
			"synthetic-client  Synthetic app  not verified, app.example  mcp  approved 2026-12-03\n",
			"other-client  mcp  approved 2026-12-03  by kim@account.example\n"}},
		{name: "none", args: []string{"account", "apps"}, answers: map[string]string{sites: `{"sites":[]}`, applications: `{"applications":[]}`}, says: []string{"No connected apps"}},
		{name: "forgotten", args: []string{"account", "apps", "end", "shop.example"}, yes: "y", route: revoke, body: `{"origin":"https://shop.example"}`,
			says: []string{"Remove the saved sign-in and all data payment authorizations", "Forget this site?", "forgot https://shop.example"}},
		{name: "the payment alone", args: []string{"account", "apps", "end", "https://shop.example", "--payment"}, yes: "y", route: revoke, body: `{"grant_id":"` + grantId + `"}`,
			says: []string{"keep the saved sign-in", "no longer pays for https://shop.example"}},
		{name: "a payment that ended", args: []string{"account", "apps", "end", "news.example", "--payment"}, exit: urExitFailed, says: []string{"pays for nothing"}},
		{name: "an application", args: []string{"account", "apps", "end", "synthetic-client"}, yes: "y", route: end, body: `{"client_id":"synthetic-client"}`,
			says: []string{"ended synthetic-client", "https://api.example works until 2026-12-26 12:00 UTC", "is billed, until you stop it"}},
		{name: "another member's", args: []string{"account", "apps", "end", "other-client"}, exit: urExitFailed, says: []string{"no such site or application of yours"}},
		{name: "no", args: []string{"account", "apps", "end", "shop.example"}, says: []string{"nothing changed"}},
	})
}
