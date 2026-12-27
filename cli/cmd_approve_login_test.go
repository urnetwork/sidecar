package cli

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The person sees the command and its code, after a sign-in here, and only their yes allows it, with the receipt of what
// was shown. A no ends the other terminal's wait, and a code that nothing waits with is answered in words.
func TestUrApproveLogin(t *testing.T) {
	const consent, approve = "POST /oauth/device_consent", "POST /oauth/device_approve"
	teamId := sidecar.Id{0x4e, 5}
	inTeam := testUrPersonByJwt("team", map[string]any{"network_id": teamId, "network_name": "acme", "session_id": sidecar.Id{0x53, 5}})
	shown := `{"client_name":"URnetwork CLI","network_name":"dana-net","admin_command":{"method":"POST","path":"/network/auth-keys",` +
		`"body":{"max_uses":1,"duration_seconds":300,"note\u001b[2J":"x"},"consent_code":"K7QF-2M9P","consent_receipt":"synthetic-receipt"}}`
	for _, test := range []struct {
		name    string
		args    []string
		answer  []string
		answers map[string]string
		exit    int
		body    string
		bearer  string
		says    string
	}{
		{name: "yes", answer: []string{"y"}, body: `{"approve":true,"consent_receipt":"synthetic-receipt","user_code":"BCDF-GHJK"}`, says: "allowed: the other terminal goes on"},
		{name: "no", answer: []string{"n"}, body: `{"approve":false,"user_code":"BCDF-GHJK"}`, says: "not allowed"},
		{name: "no answer at all", exit: urExitFailed},
		{name: "in a Team", args: []string{"--network=acme"}, answer: []string{"y"}, bearer: inTeam, says: "allowed",
			body: `{"approve":true,"consent_receipt":"synthetic-receipt","user_code":"BCDF-GHJK"}`},
		{name: "an account with no password", exit: urExitFailed, answers: map[string]string{"POST /auth/login": `{"auth_allowed":["google"]}`}, says: "Make a sign-in code"},
		{name: "nothing waits", answer: []string{"y"}, exit: urExitFailed, answers: map[string]string{consent: `400 {"error":"invalid_grant"}`}, says: "nothing waits with this code"},
		{name: "an older sign-in", answer: []string{"y"}, exit: urExitFailed, answers: map[string]string{consent: `{"client_name":"URnetwork CLI","reauthentication_required":true}`}, says: "a sign-in of the last minutes"},
		{name: "a command without its code", answer: []string{"y"}, exit: urExitFailed, answers: map[string]string{consent: strings.Replace(shown, "K7QF-2M9P", "", 1)}, says: "nothing was allowed"},
	} {
		answers := map[string]string{
			consent: shown, approve: `{"approved":true}`,
			"GET /account/networks":     `{"networks":[{"network_id":"` + teamId.String() + `","network_name":"acme","role":"admin"}]}`,
			"POST /auth/network-switch": `{"by_jwt":"` + inTeam + `"}`,
		}
		for route, answer := range test.answers {
			answers[route] = answer
		}
		// a page would give a sign-in that may answer nobody
		previous := newUrcliEnv
		newUrcliEnv = func(cli *urCli) (*urcliEnv, error) {
			t.Errorf("%s: asks ur.io's page for a sign-in", test.name)
			return nil, errUrPersonStopped
		}
		t.Cleanup(func() { newUrcliEnv = previous })
		api := newTestUrPersonApi(answers)
		cli, stdout, stderr := newTestUrCli("")
		tty := startTestUrPerson(t, cli, api, append([]string{testUrPersonAddress, testUrPersonPassword}, test.answer...)...)
		exit := testUrRun(cli, append([]string{"approve", "login", "BCDF-GHJK"}, test.args...)...)
		if said := stdout.String() + stderr.String(); exit != test.exit || !strings.Contains(said, test.says) {
			t.Errorf("%s: exit %d, %q", test.name, exit, said)
		}
		sent := api.sent(approve)
		if test.body == "" {
			if len(sent) != 0 {
				t.Errorf("%s: answered %+v", test.name, sent)
			}
			continue
		}
		if len(sent) != 1 || sent[0].body != test.body || test.bearer != "" && sent[0].bearer != test.bearer {
			t.Errorf("%s: answered %+v", test.name, sent)
		}
		screen := tty.written.String()
		for _, want := range []string{"URnetwork CLI wants to run one command in your network ", "  POST /network/auth-keys\n    duration_seconds: 300\n    max_uses: 1\n", "  K7QF-2M9P\n", "someone else is asking"} {
			if !strings.Contains(screen, want) {
				t.Errorf("%s: the terminal never said %q:\n%s", test.name, want, screen)
			}
		}
		if strings.ContainsRune(screen, '\x1b') || strings.Contains(screen+stdout.String()+stderr.String(), "synthetic-receipt") {
			t.Errorf("%s: %q", test.name, screen)
		}
	}
}
