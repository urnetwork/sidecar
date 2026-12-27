// ur admin auth-keys against a fake api, and what the person's own commands share in their tests: no key is real.

package cli

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// One command of the signed-in person's: what the server got and what the person read.
type testUrAccessCase struct {
	name    string
	args    []string
	yes     string
	answers map[string]string
	// the change that reaches the server, none for ""
	route string
	body  string
	exit  int
	// on the terminal or in ur's output
	says  []string
	never []string
	// what the terminal alone may show
	secret string
}

// Runs each case as a person at a terminal: a change reaches the server once, with this body, and only after a yes; a
// secret stands on the terminal once and nowhere else; and the sign-in's session ends. changes are the routes that change
// something.
func runTestUrAccess(t *testing.T, changes []string, answers map[string]string, methods []*sidecar.DaemonMethod, cases []*testUrAccessCase) {
	t.Helper()
	for _, test := range cases {
		all := map[string]string{}
		for _, some := range []map[string]string{answers, test.answers} {
			for route, answer := range some {
				all[route] = answer
			}
		}
		api := newTestUrPersonApi(all)
		cli, stdout, stderr := newTestUrCli("")
		if methods != nil {
			cli, stdout, stderr = startTestUrSocketCli(t, methods...)
		}
		tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, test.yes)
		exit := testUrRun(cli, test.args...)
		sent := []testUrPersonCall{}
		for _, route := range changes {
			for _, call := range api.sent(route) {
				if route != "POST /network/revoke-session" || !strings.Contains(call.body, testUrPersonSessionId.String()) {
					sent = append(sent, call)
				}
			}
		}
		switch {
		case exit != test.exit:
			t.Errorf("%s: exit %d: %q %q", test.name, exit, stdout, stderr)
		case test.route == "" && len(sent) != 0:
			t.Errorf("%s: sent %+v", test.name, sent)
		case test.route != "" && (len(sent) != 1 || sent[0].route != test.route || !strings.Contains(sent[0].body, test.body)):
			t.Errorf("%s: sent %+v, want one %s with %s", test.name, sent, test.route, test.body)
		}
		output := stdout.String() + stderr.String()
		checkTestUrAdminTeamText(t, test.name, tty.written.String()+output, test.says, append([]string{"unsigned"}, test.never...))
		if test.secret != "" && (strings.Count(tty.written.String(), test.secret) != 1 || strings.Contains(output, test.secret)) {
			t.Errorf("%s: the secret isn't on the terminal alone, once: %q %q", test.name, tty.written.String(), output)
		}
		if ends := api.sent("POST /network/revoke-session"); len(ends) == 0 || !strings.Contains(ends[len(ends)-1].body, testUrPersonSessionId.String()) {
			t.Errorf("%s: the sign-in's session didn't end: %+v", test.name, ends)
		}
	}
}

// A key that brings devices in is made for as long and as many as the person said, shown once on the terminal, and ended
// by the id that the list gives.
func TestAdminAuthKeys(t *testing.T) {
	const list, create, revoke = "GET /network/auth-keys", "POST /network/auth-keys", "POST /network/auth-key-revoke"
	keyId := sidecar.Id{0x4b, 2}.String()
	answers := map[string]string{
		list:   `{"auth_keys":[{"auth_key_id":"` + keyId + `","tags":["0123456789abcdef0123456789abcdef"],"create_time":"2026-12-01T00:00:00Z","expire_time":"2026-12-31T00:00:00Z","uses":1,"max_uses":5,"ephemeral":true}]}`,
		create: `{"auth_key_id":"` + keyId + `","auth_key":"ur-authkey-synthetic"}`,
		revoke: `{"bundle_still_admits":false}`,
	}
	runTestUrAccess(t, []string{create, revoke}, answers, nil, []*testUrAccessCase{
		{name: "listed", args: []string{"admin", "auth-keys"}, says: []string{keyId + "  made 2026-12-01  ends 2026-12-31  used 1 of 5  temporary devices  1 tags\n"}},
		{name: "none", args: []string{"admin", "auth-keys", "list"}, answers: map[string]string{list: `{"auth_keys":[]}`}, says: []string{"no keys"}},
		{name: "one device for a day", args: []string{"admin", "auth-keys", "create"}, yes: "y", route: create, body: `{"duration_seconds":86400,"max_uses":1}`,
			says: []string{"Whoever has the key can bring 1 device into dana-net until ", "still waits for approval", "Make this key?", "made " + keyId}, secret: "ur-authkey-synthetic"},
		{name: "five temporary ones for a week", args: []string{"admin", "auth-keys", "create", "--expires=7d", "--uses=5", "--ephemeral"}, yes: "y", route: create,
			body: `{"duration_seconds":604800,"ephemeral":true,"max_uses":5}`, says: []string{"up to 5 devices", "they leave when they go offline"}, secret: "ur-authkey-synthetic"},
		{name: "no", args: []string{"admin", "auth-keys", "create"}, says: []string{"nothing changed"}},
		{name: "a role that may not", args: []string{"admin", "auth-keys", "create"}, yes: "y", route: create, exit: urExitFailed, answers: map[string]string{create: `403 {"error":"Synthetic no."}`}, says: []string{"no key was made"}},
		{name: "an answer without the key", args: []string{"admin", "auth-keys", "create"}, yes: "y", route: create, exit: urExitFailed, answers: map[string]string{create: `{"auth_key_id":"` + keyId + `"}`}, says: []string{"lists what was made"}},
		{name: "ended", args: []string{"admin", "auth-keys", "revoke", keyId}, yes: "y", route: revoke, body: `{"auth_key_id":"` + keyId + `"}`, says: []string{"It adds no more devices. Devices already added stay.", "ended " + keyId}},
		{name: "ended, and a copy still admits", args: []string{"admin", "auth-keys", "revoke", keyId}, yes: "y", route: revoke,
			answers: map[string]string{revoke: `{"bundle_still_admits":true,"note":"Synthetic note."}`}, says: []string{"Synthetic note."}},
		{name: "none of the person's", args: []string{"admin", "auth-keys", "revoke", sidecar.Id{9}.String()}, exit: urExitFailed, says: []string{"no such key"}},
	})
	// what the server would refuse isn't asked, and nobody signs in for it
	for _, args := range [][]string{{"create", "--expires=1m"}, {"create", "--expires=91d"}, {"create", "--uses=0"}, {"revoke", "x"}} {
		api := newTestUrPersonApi(answers)
		cli, _, stderr := newTestUrCli("")
		startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, "y")
		if exit := testUrRun(cli, append([]string{"admin", "auth-keys"}, args...)...); exit != urExitFailed || len(api.calls) != 0 {
			t.Errorf("%q: exit %d after %d calls: %q", args, exit, len(api.calls), stderr)
		}
	}
}

// --network goes on in another network of the person's, with a sign-in there. Both sign-ins end.
func TestUrPersonGoesToAnotherNetwork(t *testing.T) {
	teamId, teamSessionId := sidecar.Id{0x4e, 5}, sidecar.Id{0x53, 5}
	inTeam := testUrPersonByJwt("team", map[string]any{"network_id": teamId, "network_name": "acme", "session_id": teamSessionId, "member_id": sidecar.Id{0x4d, 5}})
	answers := map[string]string{
		"GET /account/networks":     `{"networks":[{"network_id":"` + teamId.String() + `","network_name":"acme","role":"admin"}]}`,
		"POST /auth/network-switch": `{"by_jwt":"` + inTeam + `"}`,
		"GET /network/auth-keys":    `{"auth_keys":[]}`,
	}
	api := newTestUrPersonApi(answers)
	cli, stdout, stderr := newTestUrCli("")
	startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword)
	if exit := testUrRun(cli, "admin", "auth-keys", "--network=acme"); exit != urExitOk || stdout.String() != "no keys\n" {
		t.Fatalf("exit %d: %q %q", exit, stdout, stderr)
	}
	ends := api.sent("POST /network/revoke-session")
	if read := api.sent("GET /network/auth-keys"); len(read) != 1 || read[0].bearer != inTeam || len(ends) != 2 ||
		!strings.Contains(ends[0].body, testUrPersonSessionId.String()) || ends[1].bearer != inTeam || !strings.Contains(ends[1].body, teamSessionId.String()) {
		t.Errorf("read %d times, ended %+v", len(read), ends)
	}
	api = newTestUrPersonApi(answers)
	cli, _, stderr = newTestUrCli("")
	startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword)
	if exit := testUrRun(cli, "admin", "auth-keys", "--network=other"); exit != urExitFailed || !strings.Contains(stderr.String(), "no network called other") || len(api.sent("POST /auth/network-switch")) != 0 {
		t.Errorf("a network of somebody else: exit %d: %q", exit, stderr)
	}
}

// The composed daemon serves an app's auth key names, the act that files one behind the person's confirmation, and a
// target with no daemon serves neither.
func TestUrAdminAuthKeyMethodsAreRegistered(t *testing.T) {
	target := &testUrDevicesTarget{}
	startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) { target.daemon = daemon })
	confirms := map[string]bool{}
	for _, extension := range urDaemonMethodExtensions {
		for _, method := range extension(target) {
			confirms[method.Name] = method.Confirm
		}
	}
	for name, confirm := range map[string]bool{sidecar.DaemonMethodAuthKeyNames: false, sidecar.DaemonMethodAuthKeyName: true} {
		if got, ok := confirms[name]; !ok || got != confirm {
			t.Errorf("%s: registered %t, confirm %t", name, ok, got)
		}
	}
	if methods := urAdminAuthKeyMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Errorf("a target with no daemon serves %d methods", len(methods))
	}
}
