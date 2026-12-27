// ur admin idp beside add: what the person is asked, what reaches the server and what ur says of its answer. No secret
// and no word here is real.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

const (
	testUrIdpId     = "00000000-0000-0000-0000-0000000000a1"
	testUrIdpOther  = "00000000-0000-0000-0000-0000000000a2"
	testUrIdpSecret = "synthetic-idp-secret-4f1e"
	testUrIdpWord   = "synthetic-repair-word"
)

func testUrIdpState(required bool, idpIds ...string) string {
	providers := []string{}
	for i, idpId := range idpIds {
		providers = append(providers, fmt.Sprintf(`{"idp_id":%q,"issuer":"https://idp%d.example","client_id":"c%d","client_auth":"client_secret","used":%t}`, idpId, i, i, i == 0))
	}
	return fmt.Sprintf(`"idp":{"connected":%t,"sso_required":%t,"access_days":7,"providers":[%s]}`, 0 < len(idpIds), required, strings.Join(providers, ","))
}

// ur at a terminal where the person types lines, run by themselves or by an agent's program.
func newTestUrIdpCli(underHarness bool, lines ...string) (cli *urCli, tty *testTty, output func() string) {
	cli, stdout, stderr := newTestUrCli("")
	tty = &testTty{lines: lines}
	cli.openTty = func() (urTty, error) { return tty, nil }
	cli.updateHost = &urUpdateHost{underHarness: func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return underHarness, nil }}
	return cli, tty, func() string { return tty.written.String() + stdout.String() + stderr.String() }
}

// Each change says what it does and is asked for on the terminal, and only a yes becomes a command to agree to. A no,
// an empty secret and an agent's program run none. What the server refuses or doesn't confirm is no success.
func TestAdminIdpChangesAreThePersonsOwn(t *testing.T) {
	answer := ""
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return answer })
	secrets := []*sidecar.AdminCommandSecret{}
	previous := urAdminRunSecretCommand
	urAdminRunSecretCommand = func(ctx context.Context, cli *urCli, command *sidecar.AdminCommand, device bool, secret *sidecar.AdminCommandSecret) ([]byte, error) {
		if !secret.Matches(testUrIdpBody(t, command)["client_secret_commitment"].(string)) || string(secret.Secret()) != testUrIdpSecret {
			t.Error("the command commits to another secret than the one that was typed")
		}
		secrets = append(secrets, secret)
		return urAdminRunCommand(ctx, cli, command, nil, device)
	}
	t.Cleanup(func() { urAdminRunSecretCommand = previous })
	const secretPath, removePath, requirePath = "/network/idp-secret", "/network/idp-remove", "/network/sso-required"
	for _, test := range []struct {
		name         string
		args         []string
		typed        []string
		underHarness bool
		answer       string
		path         string
		body         map[string]any
		device       bool
		exit         int
		says         []string
	}{
		{name: "a new secret", args: []string{"secret", testUrIdpId}, typed: []string{testUrIdpSecret}, answer: "{" + testUrIdpState(true, testUrIdpId) + "}", path: secretPath, body: map[string]any{"idp_id": testUrIdpId},
			says: []string{"Make the new secret at your provider first. The old one is replaced here.", "the new client secret is saved"}},
		{name: "no secret typed", args: []string{"secret", testUrIdpId}, typed: []string{""}, exit: urExitFailed, says: []string{"no client secret was typed"}},
		{name: "a new secret for one that is gone", args: []string{"secret", testUrIdpId}, typed: []string{testUrIdpSecret}, answer: `{"error":{"code":"provider_gone","message":"x"}}`, path: secretPath, body: map[string]any{"idp_id": testUrIdpId},
			exit: urExitFailed, says: []string{"the provider is already removed"}},
		{name: "a secret by an agent", args: []string{"secret", testUrIdpId}, typed: []string{testUrIdpSecret}, underHarness: true, exit: urExitFailed, says: []string{"this is yours alone"}},
		{name: "a provider by its name", args: []string{"secret", "idp.example"}, typed: []string{testUrIdpSecret}, exit: urExitFailed, says: []string{"named by its id"}},
		{name: "removed", args: []string{"remove", testUrIdpId, "--device"}, typed: []string{"y"}, device: true, path: removePath, body: map[string]any{"idp_id": testUrIdpId},
			answer: "{" + testUrIdpState(false, testUrIdpOther) + `,"late_members":[{"member_id":"` + testUrIdpOther + `","email":"late@team.example","role":"member","reauth_deadline":"2026-12-01T10:00:00Z"}]}`,
			says: []string{"Remove " + testUrIdpId + "?", "stay out until you let them back in", "the provider is removed", testUrIdpOther + "  https://idp0.example", "not required to sign in",
				"access ended", "late@team.example  member  ended 2026-12-01", "ur admin idp readmit <member> --network=<team>"}},
		{name: "not removed by a no", args: []string{"remove", testUrIdpId}, typed: []string{"n"}, says: []string{"nothing changed"}},
		{name: "a removal by an agent", args: []string{"remove", testUrIdpId}, typed: []string{"y"}, underHarness: true, exit: urExitFailed, says: []string{"this is yours alone"}},
		{name: "a removal that the server doesn't confirm", args: []string{"remove", testUrIdpId}, typed: []string{"y"}, path: removePath, body: map[string]any{"idp_id": testUrIdpId}, answer: "{" + testUrIdpState(false, testUrIdpId) + "}",
			exit: urExitFailed, says: []string{"didn't say that it was done"}},
		{name: "required", args: []string{"require", "on"}, typed: []string{"yes"}, path: requirePath, body: map[string]any{"required": true}, answer: "{" + testUrIdpState(true, testUrIdpId) + "}",
			says: []string{"Nobody can sign in to the Team another way. Sign in through the provider yourself first.", "Require your provider's sign-in?", "nobody can sign in to the Team another way now"}},
		{name: "not required by a no", args: []string{"require", "on"}, typed: []string{"n"}, says: []string{"nothing changed"}},
		{name: "required before the Owner's own sign-in", args: []string{"require", "on"}, typed: []string{"y"}, path: requirePath, body: map[string]any{"required": true}, answer: `{"error":{"code":"own_sign_in_first","message":"x"}}`,
			exit: urExitFailed, says: []string{"sign in through your provider yourself first"}},
		{name: "required by an agent", args: []string{"require", "off"}, typed: []string{"y"}, underHarness: true, exit: urExitFailed, says: []string{"this is yours alone"}},
		{name: "no longer required", args: []string{"require", "off"}, typed: []string{"y"}, path: requirePath, body: map[string]any{"required": false}, answer: "{" + testUrIdpState(false, testUrIdpId) + "}",
			says: []string{"Allow other ways to sign in?", "their own way again"}},
		{name: "no longer required, which the server doesn't confirm", args: []string{"require", "off"}, typed: []string{"y"}, path: requirePath, body: map[string]any{"required": false}, answer: "{}",
			exit: urExitFailed, says: []string{"didn't say that it was done"}},
	} {
		answer = test.answer
		before, secretsBefore := len(*runs), len(secrets)
		cli, _, output := newTestUrIdpCli(test.underHarness, test.typed...)
		if exit := testUrRun(cli, append([]string{"admin", "idp"}, test.args...)...); exit != test.exit {
			t.Errorf("%s: exit %d: %s", test.name, exit, output())
		}
		checkTestUrAdminTeamText(t, test.name, output(), test.says, []string{testUrIdpSecret})
		sent := (*runs)[before:]
		if test.path == "" {
			if len(sent) != 0 {
				t.Errorf("%s ran %d commands", test.name, len(sent))
			}
			continue
		}
		if len(sent) != 1 || sent[0].command.Method != "POST" || sent[0].command.Path != test.path || sent[0].device != test.device {
			t.Errorf("%s ran %+v", test.name, sent)
			continue
		}
		body := testUrIdpBody(t, sent[0].command)
		if (body["client_secret_commitment"] != nil) != (test.path == secretPath) || (len(secrets) != secretsBefore) != (test.path == secretPath) {
			t.Errorf("%s: %d secrets beside %s", test.name, len(secrets)-secretsBefore, sent[0].command.Body)
		}
		delete(body, "client_secret_commitment")
		if !maps.Equal(body, test.body) {
			t.Errorf("%s sent %s", test.name, sent[0].command.Body)
		}
	}
	cli, _, _ := newTestUrIdpCli(false)
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	for _, args := range [][]string{{"secret", testUrIdpId}, {"remove", testUrIdpId}, {"require", "off"}} {
		before := len(*runs)
		if exit := testUrRun(cli, append([]string{"admin", "idp"}, args...)...); exit != urExitFailed || len(*runs) != before {
			t.Errorf("%q with no terminal: exit %d", args, exit)
		}
	}
}

func testUrIdpBody(t *testing.T, command *sidecar.AdminCommand) map[string]any {
	t.Helper()
	body := map[string]any{}
	if err := json.Unmarshal(command.Body, &body); err != nil {
		t.Error(err)
	}
	return body
}

// The list says each provider, which one is used, whether it is required and who is outside. How long somebody keeps
// access is said where no directory ends it at once.
func TestAdminIdpList(t *testing.T) {
	answer := ""
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return answer })
	const days = "can keep access for up to 7 days"
	for _, test := range []struct {
		name   string
		args   []string
		answer string
		says   []string
		never  []string
	}{
		{name: "two", answer: "{" + testUrIdpState(true, testUrIdpId, testUrIdpOther) + `,"scim":{"enabled":false}}`,
			says: []string{testUrIdpId + "  https://idp0.example  client c0  client_secret  used to sign in\n", testUrIdpOther + "  https://idp1.example  client c1  client_secret\n", "\nrequired to sign in\n", days}, never: []string{"access ended"}},
		{name: "with a directory", args: []string{"list"}, answer: "{" + testUrIdpState(false, testUrIdpId) + `,"scim":{"enabled":true}}`, says: []string{"not required to sign in"}, never: []string{days}},
		{name: "none", answer: "{" + testUrIdpState(false) + `}`, says: []string{"no provider connected\n"}, never: []string{days, "required"}},
		{name: "somebody outside", answer: "{" + testUrIdpState(false) + `,"late_members":[{"member_id":"m","email":"late@team.example","role":"admin","reauth_deadline":"2026-12-01T10:00:00Z"}],"more_late_members":true}`,
			says: []string{"late@team.example  admin  ended 2026-12-01", "more people than shown here"}},
	} {
		answer = test.answer
		before := len(*runs)
		cli, _, output := newTestUrIdpCli(false)
		if exit := testUrRun(cli, append([]string{"admin", "idp"}, test.args...)...); exit != urExitOk {
			t.Errorf("%s: exit %d: %s", test.name, exit, output())
		}
		checkTestUrAdminTeamText(t, test.name, output(), test.says, test.never)
		if sent := (*runs)[before:]; len(sent) != 1 || sent[0].command.Method != "GET" || sent[0].command.Path != "/network/team-settings" || len(sent[0].command.Body) != 0 {
			t.Errorf("%s ran %+v", test.name, sent)
		}
	}
}

// An Owner whom the provider keeps out signs in their own way, is refused, and repairs the provider with the word that
// came with the refusal, or with the one that a switch to the Team answers. The word goes to the repair alone and is
// never shown. Whoever gets none repairs nothing.
func TestAdminIdpRepair(t *testing.T) {
	const login, repairs, switches, networks = "POST /auth/login-with-password", "POST /auth/team-repair", "POST /auth/network-switch", "GET /account/networks"
	teamId := sidecar.Id{0x4e, 7}.String()
	given := `"repair":{"token":"` + testUrIdpWord + `","network_id":"` + teamId + `","network_name":"acme","expire_time":"2026-12-27T00:00:00Z"}`
	refused := `403 {"error":"Sign in with your team's IdP.","code":"team_sso_required",` + given + `}`
	open := func(acts ...string) string { return `"open":["` + strings.Join(acts, `","`) + `"]` }
	read := `{` + testUrIdpState(true, testUrIdpId) + `,` + open("secret", "remove", "not_require") + `}`
	readSecretAlone := `{` + testUrIdpState(true, testUrIdpId) + `,` + open("secret") + `}`
	closed := `{"networks":[{"network_id":"` + testUrPersonNetworkId.String() + `","network_name":"dana-net","role":"owner"}],"closed":[{"network_id":"` + teamId + `","network_name":"acme","role":"owner","reason":"sign_in_due"}]}`
	for _, test := range []struct {
		name         string
		args         []string
		typed        []string
		underHarness bool
		answers      map[string]string
		// the act that reached the server after the read, "" for none, and what it says beside the word
		act  string
		body string
		exit int
		says []string
		// "" for nothing
		never string
		// no repair was used at all
		unused bool
	}{
		{name: "shown", answers: map[string]string{login: refused, repairs: read},
			says: []string{"acme takes only its provider's sign-in, so yours didn't work", testUrIdpId, "ur admin idp repair secret", "ur admin idp repair remove", "ur admin idp repair require off"}},
		{name: "shown while another Owner can sign in", answers: map[string]string{login: refused, repairs: readSecretAlone},
			says: []string{"ur admin idp repair secret", "another Owner can still sign in"}},
		{name: "shown to an Owner who is only late", answers: map[string]string{login: refused, repairs: `{` + testUrIdpState(false, testUrIdpId) + `,` + open("secret", "remove") + `}`},
			says: []string{"your last sign-in through acme's provider is too long ago", "\nnot required to sign in\n", "ur admin idp repair remove"}, never: "takes only"},
		{name: "a new secret", args: []string{"secret"}, typed: []string{testUrIdpSecret}, answers: map[string]string{login: refused, repairs: read + "\n" + `{` + testUrIdpState(true, testUrIdpId) + `,"done":["secret"]}`},
			act: "secret", body: `"client_secret":"` + testUrIdpSecret + `","idp_id":"` + testUrIdpId + `"`, says: []string{"the new client secret is saved", "now sign in through your Team again"}},
		{name: "a new secret for one of two", args: []string{"secret"}, typed: []string{testUrIdpSecret}, answers: map[string]string{login: refused, repairs: `{` + testUrIdpState(true, testUrIdpId, testUrIdpOther) + `,` + open("secret") + `}`},
			exit: urExitFailed, says: []string{"Name one by its id"}},
		{name: "a new secret for the named one", args: []string{"secret", testUrIdpOther}, typed: []string{testUrIdpSecret},
			answers: map[string]string{login: refused, repairs: `{` + testUrIdpState(true, testUrIdpId, testUrIdpOther) + `,` + open("secret") + `}` + "\n" + `{` + testUrIdpState(true, testUrIdpId, testUrIdpOther) + `,"done":["secret"]}`},
			act:     "secret", body: `"idp_id":"` + testUrIdpOther + `"`, says: []string{"the new client secret is saved"}},
		{name: "removed", args: []string{"remove"}, typed: []string{"y"}, answers: map[string]string{login: refused, repairs: read + "\n" + `{` + testUrIdpState(false) + `,"done":["remove"]}`},
			act: "remove", body: `"idp_id":"` + testUrIdpId + `"`, says: []string{"Remove https://idp0.example?", "the provider is removed", "now sign in your own way"}},
		{name: "not removed by a no", args: []string{"remove"}, typed: []string{"n"}, answers: map[string]string{login: refused, repairs: read}, says: []string{"nothing changed"}},
		{name: "not removed while another Owner can sign in", args: []string{"remove"}, typed: []string{"y"}, answers: map[string]string{login: refused, repairs: readSecretAlone}, exit: urExitFailed, says: []string{"another Owner can still sign in"}},
		{name: "another Owner who came back meanwhile", args: []string{"require", "off"}, typed: []string{"y"}, answers: map[string]string{login: refused, repairs: read + "\n" + `{"error":{"code":"other_owner","message":"x"}}`},
			act: "not_require", exit: urExitFailed, says: []string{"another Owner can still sign in"}},
		{name: "no longer required", args: []string{"require", "off"}, typed: []string{"y"}, answers: map[string]string{login: refused, repairs: read + "\n" + `{` + testUrIdpState(false, testUrIdpId) + `,"done":["not_require"]}`},
			act: "not_require", says: []string{"Allow other ways to sign in?", "now sign in your own way"}},
		{name: "ended", answers: map[string]string{login: refused, repairs: `{"error":{"code":"expired","message":"x"}}`}, exit: urExitFailed, says: []string{"this repair has ended"}},
		{name: "refused with no repair", answers: map[string]string{login: `403 {"error":"x","code":"team_sso_required"}`}, exit: urExitFailed, says: []string{"you can't repair this Team's sign-in"}, unused: true},
		{name: "another refusal that holds a word", answers: map[string]string{login: `403 {"error":"Synthetic no.","code":"other",` + given + `}`}, exit: urExitFailed, says: []string{"Synthetic no."}, unused: true},
		{name: "another Team than the one asked for", args: []string{"--network=other"}, answers: map[string]string{login: refused}, exit: urExitFailed, says: []string{"repairs acme, and no other Team"}, unused: true},
		{name: "an agent", underHarness: true, answers: map[string]string{login: refused, repairs: read}, exit: urExitFailed, says: []string{"this is yours alone"}, unused: true},
		{name: "beside a network of their own", args: []string{"secret"}, typed: []string{testUrIdpSecret},
			answers: map[string]string{networks: closed, switches: `{"network_id":"` + teamId + `",` + given + `}`, repairs: read + "\n" + `{` + testUrIdpState(true, testUrIdpId) + `,"done":["secret"]}`},
			act:     "secret", body: `"idp_id":"` + testUrIdpId + `"`, says: []string{"the new client secret is saved"}},
		{name: "a Team that gives no repair", args: []string{"--network=acme"}, answers: map[string]string{networks: closed, switches: `{"error":{"message":"x"}}`}, exit: urExitFailed, says: []string{"you can't repair this Team's sign-in"}, unused: true},
		{name: "a Team that they can sign in to", args: []string{"--network=dana-net"}, answers: map[string]string{networks: closed}, exit: urExitFailed, says: []string{"nothing to repair"}, unused: true},
		{name: "no Team that is closed", answers: map[string]string{networks: `{"networks":[]}`}, exit: urExitFailed, says: []string{"--network=<name>"}, unused: true},
	} {
		api := newTestUrPersonApi(test.answers)
		cli, stdout, stderr := newTestUrCli("")
		tty := startTestUrPerson(t, cli, api, append([]string{testUrPersonAddress, testUrPersonPassword}, test.typed...)...)
		if test.underHarness {
			cli.updateHost = &urUpdateHost{underHarness: func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return true, nil }}
		}
		exit := testUrRun(cli, append([]string{"admin", "idp", "repair"}, test.args...)...)
		output := tty.written.String() + stdout.String() + stderr.String()
		if exit != test.exit {
			t.Errorf("%s: exit %d: %s", test.name, exit, output)
		}
		never := []string{testUrIdpWord, testUrIdpSecret, testUrPersonPassword, "unsigned"}
		if test.never != "" {
			never = append(never, test.never)
		}
		checkTestUrAdminTeamText(t, test.name, output, test.says, never)
		calls := api.sent(repairs)
		switch {
		case test.unused:
			if len(calls) != 0 {
				t.Errorf("%s used a repair: %d calls", test.name, len(calls))
			}
			continue
		case len(calls) == 0 || !strings.Contains(calls[0].body, `"action":"read"`):
			t.Errorf("%s read nothing: %+v", test.name, calls)
			continue
		case test.act == "" && len(calls) != 1, test.act != "" && (len(calls) != 2 || !strings.Contains(calls[1].body, `"action":"`+test.act+`"`) || !strings.Contains(calls[1].body, test.body)):
			t.Errorf("%s sent %+v", test.name, calls)
		}
		for _, call := range calls {
			if call.bearer != "" || !strings.Contains(call.body, `"token":"`+testUrIdpWord+`"`) {
				t.Errorf("%s: a call with a sign-in or without the word: %+v", test.name, call)
			}
		}
		// the word went to no other route, and a sign-in that was given is over
		for _, call := range api.calls {
			if call.route != repairs && strings.Contains(call.body+call.bearer, testUrIdpWord) {
				t.Errorf("%s: %s got the word", test.name, call.route)
			}
		}
		if ends := api.sent("POST /network/revoke-session"); (len(ends) == 1) != (test.answers[login] == "") {
			t.Errorf("%s: %d sign-ins ended", test.name, len(ends))
		}
	}
	// printed any way, a repair is its Team's id
	repair := &urTeamRepair{Token: testUrIdpWord, NetworkId: teamId, NetworkName: "acme"}
	for _, text := range []string{fmt.Sprint(repair), fmt.Sprintf("%+v", repair), fmt.Sprintf("%#v", repair)} {
		if strings.Contains(text, testUrIdpWord) {
			t.Errorf("a repair prints its word: %s", text)
		}
	}
}

// One person comes back to the Team that the command names, after the person at the terminal read who and where and said
// yes. A no, somebody who isn't outside, a command that leaves out one of the two and an agent let nobody in.
func TestAdminIdpReadmitsOnePerson(t *testing.T) {
	const settings, readmit = "GET /network/team-settings", "POST /network/member-readmit"
	teamId, lateId := sidecar.Id{0x4e, 8}, sidecar.Id{0x4d, 8}.String()
	inTeam := testUrPersonByJwt("team", map[string]any{"network_id": teamId, "network_name": "acme", "session_id": sidecar.Id{0x53, 8}, "member_id": sidecar.Id{0x4d, 9}})
	answers := map[string]string{
		"GET /account/networks":     `{"networks":[{"network_id":"` + teamId.String() + `","network_name":"acme","role":"admin"}]}`,
		"POST /auth/network-switch": `{"by_jwt":"` + inTeam + `"}`,
		settings: "{" + testUrIdpState(false) + `,"late_members":[{"member_id":"` + lateId + `","email":"late@team.example","role":"member","reauth_deadline":"2026-12-01T10:00:00Z"},` +
			`{"member_id":"` + testUrIdpOther + `","email":"other@team.example","role":"member","reauth_deadline":"2026-12-02T10:00:00Z"}]}`,
		readmit: `{"member_ids":["` + lateId + `"]}`,
	}
	for _, test := range []struct {
		name         string
		args         []string
		yes          string
		underHarness bool
		readmitted   string
		// what the switch to the Team answers in place of a sign-in
		switched string
		sent     bool
		exit     int
		says     []string
	}{
		{name: "by address", args: []string{"Late@team.example", "--network=acme"}, yes: "y", sent: true, says: []string{lateId + "  late@team.example  member  ended 2026-12-01", "Let this person back in to acme?", "back in: " + lateId}},
		{name: "by id", args: []string{lateId, "--network=acme"}, yes: "y", sent: true, says: []string{"back in: " + lateId}},
		{name: "a no", args: []string{lateId, "--network=acme"}, yes: "n", says: []string{"nothing changed"}},
		{name: "one the role may not let in", args: []string{lateId, "--network=acme"}, yes: "y", sent: true, readmitted: `{"member_ids":[]}`, exit: urExitFailed, says: []string{"this person is not back in"}},
		{name: "nobody outside", args: []string{"dana@team.example", "--network=acme"}, yes: "y", exit: urExitFailed, says: []string{"acme has nobody outside by this address or id"}},
		{name: "another Team", args: []string{lateId, "--network=other"}, yes: "y", exit: urExitFailed, says: []string{"no network called other"}},
		{name: "an agent", args: []string{lateId, "--network=acme"}, yes: "y", underHarness: true, exit: urExitFailed, says: []string{"this is yours alone"}},
		{name: "a Team that takes another provider's sign-in alone", args: []string{lateId, "--network=acme"}, yes: "y", switched: `{"error":{"code":"team_sso_required","message":"x"}}`, exit: urExitFailed,
			says: []string{"nobody was let in", "in an app or on ur.io"}},
	} {
		all := maps.Clone(answers)
		if test.switched != "" {
			all["POST /auth/network-switch"] = test.switched
		}
		if test.readmitted != "" {
			all[readmit] = test.readmitted
		}
		api := newTestUrPersonApi(all)
		cli, stdout, stderr := newTestUrCli("")
		tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, test.yes)
		if test.underHarness {
			cli.updateHost = &urUpdateHost{underHarness: func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return true, nil }}
		}
		if exit := testUrRun(cli, append([]string{"admin", "idp", "readmit"}, test.args...)...); exit != test.exit {
			t.Errorf("%s: exit %d: %s", test.name, exit, stderr)
		}
		checkTestUrAdminTeamText(t, test.name, tty.written.String()+stdout.String()+stderr.String(), test.says, []string{"unsigned", testUrPersonPassword, "other@team.example"})
		sent := api.sent(readmit)
		if (len(sent) == 1) != test.sent || 1 < len(sent) || test.sent && (sent[0].bearer != inTeam || sent[0].body != `{"member_ids":["`+lateId+`"]}`) {
			t.Errorf("%s sent %+v", test.name, sent)
		}
		if test.underHarness && len(api.calls) != 0 {
			t.Errorf("%s asked the server %d times", test.name, len(api.calls))
		}
	}
	for _, args := range [][]string{{lateId}, {"--network=acme"}, {lateId, testUrIdpOther, "--network=acme"}} {
		api := newTestUrPersonApi(answers)
		cli, _, _ := newTestUrCli("")
		startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, "y")
		if exit := testUrRun(cli, append([]string{"admin", "idp", "readmit"}, args...)...); exit == urExitOk || len(api.calls) != 0 {
			t.Errorf("%q: exit %d after %d calls", args, exit, len(api.calls))
		}
	}
}

// Every other act that asks for the person's own sign-in tells an Owner whom the provider keeps out how to repair it.
func TestARefusedSignInNamesTheRepair(t *testing.T) {
	api := newTestUrPersonApi(map[string]string{
		"POST /auth/login-with-password": `403 {"error":"x","code":"team_sso_required","repair":{"token":"` + testUrIdpWord + `","network_id":"n","network_name":"acme"}}`,
	})
	cli, stdout, stderr := newTestUrCli("")
	tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword)
	if exit := testUrRun(cli, "admin", "auth-keys"); exit != urExitFailed {
		t.Errorf("exit %d", exit)
	}
	checkTestUrAdminTeamText(t, "auth-keys", tty.written.String()+stdout.String()+stderr.String(), []string{"acme wants its provider's sign-in, and didn't take yours", "ur admin idp repair"}, []string{testUrIdpWord})
}
