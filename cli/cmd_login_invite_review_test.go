// What ur login --invite shows of an invitation before a sign-in is used, and what stops there.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The person sees the team, the role, who invites and until when, and only a yes signs in. A refusal and an outage sign in to nothing.
// Nothing shows the link.
func TestLoginShowsWhatAnInviteIsFor(t *testing.T) {
	const reading = `{"network_name":"acme\u001b[2J","invited_role":"admin","inviter_email":"dana@team.example","expire_time":"2030-01-02T12:00:00Z"}`
	for _, c := range []struct {
		name   string
		status int
		answer string
		line   string
		// no terminal
		blind  bool
		says   []string
		fails  string
		signIn bool
	}{
		{name: "a yes", status: 200, answer: reading, line: "y", says: []string{"the team acme", "as admin", "from dana@team.example", "until 2030-01-0"}, signIn: true},
		{name: "a no", status: 200, answer: reading, line: "", says: []string{"the team acme"}, fails: "no team was joined"},
		{name: "no terminal", status: 200, answer: reading, blind: true, says: []string{"the team acme"}, fails: "this needs a terminal"},
		{name: "accepted", status: 200, answer: `{"network_name":"acme","invited_role":"member","accepted":true}`, line: "yes", says: []string{"one more device"}, signIn: true},
		{name: "a name that changed hands", status: 200, answer: `{"network_name":"acme","invited_role":"member","name_changed_ms":1893585600000}`, line: "n", says: []string{"changed hands on 2030-01-0"}, fails: "no team was joined"},
		{name: "ended", status: 200, answer: `{"error":{"code":"invite_expired","message":"synthetic"}}`, line: "y", fails: "has ended"},
		{name: "wrong or unknown", status: 200, answer: `{"error":{"code":"invite_invalid","message":"synthetic"}}`, line: "y", fails: "doesn't exist any more"},
		{name: "a later code", status: 200, answer: `{"error":{"code":"invite_later","message":"synthetic words"}}`, line: "y", fails: "synthetic words"},
		{name: "too often", status: 429, answer: `{}`, line: "y", fails: "looked at too often"},
		{name: "an outage", status: 503, answer: `{}`, line: "y", fails: "(503)"},
		{name: "no team", status: 200, answer: `{}`, line: "y", fails: "names no team"},
	} {
		func() {
			link := newTestUrInviteLink(t)
			bearer, _, _ := strings.Cut(link, "#")
			parsed, err := sidecar.ParseMemberInvite(link, nil)
			if err != nil {
				t.Fatal(c.name+":", err)
			}
			reads := 0
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				reads += 1
				body := map[string]string{}
				if err := json.NewDecoder(request.Body).Decode(&body); err != nil || request.Method != http.MethodPost || request.URL.String() != urInviteReadPath ||
					len(body) != 1 || body["invite_bearer"] != parsed.Bearer() || request.Header.Get("Authorization") != "" {
					t.Errorf("%s: asked %s %s with %d fields, %v", c.name, request.Method, request.URL, len(body), err)
				}
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.answer))
			}))
			defer api.Close()

			cli, stdout, stderr := newTestUrCli("")
			cli.reviewInvite = reviewUrLoginInvite
			cli.serviceUrls = func(settings *sidecar.SidecarSettings) error {
				settings.ApiUrl = api.URL
				return nil
			}
			tty := &testTty{lines: []string{c.line}}
			if !c.blind {
				cli.openTty = func() (urTty, error) { return tty, nil }
			}
			signIns := 0
			cli.login = func(context.Context, *urCli, *urLoginInvite) (string, func(), error) {
				signIns += 1
				return "", nil, errors.New("synthetic")
			}
			code := cli.main(t.Context(), []string{"ur", "login", "--separate", "--invite=" + link})
			if reads != 1 || (signIns == 1) != c.signIn || c.fails != "" && (code == urExitOk || !strings.Contains(stderr.String(), c.fails)) {
				t.Fatalf("%s: %d reads, %d sign-ins, exit %d: %q", c.name, reads, signIns, code, stderr)
			}
			for _, says := range c.says {
				if !strings.Contains(stdout.String(), says) {
					t.Errorf("%s: it lacks %q: %q", c.name, says, stdout)
				}
			}
			shown := stdout.String() + stderr.String() + tty.written.String()
			for _, never := range []string{link, bearer, strings.TrimPrefix(link, bearer), "\x1b"} {
				if strings.Contains(shown, never) {
					t.Error(c.name + ": it shows a secret of the invite, or a control of its team's name")
				}
			}
		}()
	}
}
