// A person's sign-in on the terminal and what it is for (person_sign_in.go), against a fake api: no account, no password
// and no server is real.

package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

const (
	testUrPersonAddress  = "dana@account.example"
	testUrPersonPassword = "synthetic password"
)

var (
	testUrPersonNetworkId = sidecar.Id{0x4e, 1}
	testUrPersonSessionId = sidecar.Id{0x53, 1}
)

// A sign-in that nobody signed: ur reads its claims, and the fake api knows it by its text.
func testUrPersonByJwt(name string, more map[string]any) string {
	claims := map[string]any{"network_id": testUrPersonNetworkId, "network_name": "dana-net", "session_id": testUrPersonSessionId}
	for key, value := range more {
		claims[key] = value
	}
	payload, _ := json.Marshal(claims)
	return "synthetic-" + name + "." + base64.RawURLEncoding.EncodeToString(payload) + ".unsigned"
}

type testUrPersonCall struct {
	route  string
	query  url.Values
	bearer string
	body   string
}

// The fake api: what each route answers, a status other than 200 before its body as "403 {...}". A route with several
// answers gives them in order and stays at the last.
type testUrPersonApi struct {
	stateLock sync.Mutex
	answers   map[string][]string
	calls     []testUrPersonCall
	// the route whose answer is lost, "" for none
	drop string
}

func (self *testUrPersonApi) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	body, _ := io.ReadAll(r.Body)
	route := r.Method + " " + r.URL.Path
	self.calls = append(self.calls, testUrPersonCall{route: route, query: r.URL.Query(), bearer: strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), body: string(body)})
	if route == self.drop {
		panic(http.ErrAbortHandler)
	}
	answers := self.answers[route]
	if len(answers) == 0 {
		http.Error(w, `{"error":"no such route in this test"}`, http.StatusNotFound)
		return
	}
	if 1 < len(answers) {
		self.answers[route] = answers[1:]
	}
	answer, status := answers[0], http.StatusOK
	if !strings.HasPrefix(answer, "{") {
		fmt.Sscanf(answer, "%d", &status)
		answer = answer[4:]
	}
	w.WriteHeader(status)
	io.WriteString(w, answer)
}

// The bodies that reached route, in order.
func (self *testUrPersonApi) sent(route string) []testUrPersonCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.calls), func(call testUrPersonCall) bool { return call.route != route })
}

const testUrPersonSignedOut = `{"operation_id":"00000000-0000-0000-0000-000000000001"}`

// An api where the password signs in to dana-net, and more answers.
func newTestUrPersonApi(answers map[string]string) *testUrPersonApi {
	api := &testUrPersonApi{answers: map[string][]string{
		"POST /auth/login":               {`{"auth_allowed":["email","password"]}`},
		"POST /auth/login-with-password": {`{"network":{"by_jwt":"` + testUrPersonByJwt("password", nil) + `"}}`},
		"GET /network/user":              {`{"network_user":{"network_name":"dana-net"}}`},
		"POST /network/revoke-session":   {testUrPersonSignedOut},
	}}
	for route, answer := range answers {
		api.answers[route] = strings.Split(answer, "\n")
	}
	return api
}

// Points cli at api, with a person at its terminal who types lines and runs ur themselves.
func startTestUrPerson(t *testing.T, cli *urCli, api *testUrPersonApi, lines ...string) *testTty {
	t.Helper()
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	cli.serviceUrls = func(settings *sidecar.SidecarSettings) error {
		settings.ApiUrl = server.URL
		return nil
	}
	cli.updateHost = &urUpdateHost{underHarness: func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return false, nil }}
	tty := &testTty{lines: lines}
	cli.openTty = func() (urTty, error) { return tty, nil }
	return tty
}

// Each way in gives the one command its answer, a refusal ends it, and nothing that was typed or answered as a secret
// is printed anywhere. The session ends with the command.
func TestUrPersonSignIn(t *testing.T) {
	const words = "twelve synthetic words that are no real phrase of anybody at all ever"
	code := testUrPersonByJwt("code", nil)
	for _, test := range []struct {
		name    string
		lines   []string
		answers map[string]string
		route   string
		body    string
		exit    int
		stdout  string
		stderr  string
	}{
		{name: "a password", lines: []string{testUrPersonAddress, testUrPersonPassword}, route: "POST /auth/login-with-password", stdout: "dana-net\n",
			body: `{"password":"` + testUrPersonPassword + `","user_auth":"` + testUrPersonAddress + `","verify_otp_numeric":true}`},
		{name: "a wrong password first", lines: []string{testUrPersonAddress, "wrong synthetic", testUrPersonPassword}, route: "POST /auth/login-with-password", stdout: "dana-net\n",
			answers: map[string]string{"POST /auth/login-with-password": `{"error":{"message":"Invalid user or password."}}` + "\n" + `{"network":{"by_jwt":"` + testUrPersonByJwt("password", nil) + `"}}`}},
		{name: "wrong three times", lines: []string{testUrPersonAddress, "a", "b", "c", testUrPersonPassword}, exit: urExitFailed, stderr: "Invalid user or password.",
			answers: map[string]string{"POST /auth/login-with-password": `{"error":{"message":"Invalid user or password."}}`}},
		{name: "a password and the code it sends", lines: []string{testUrPersonAddress, testUrPersonPassword, "123456"}, route: "POST /auth/verify", stdout: "dana-net\n",
			body: `{"user_auth":"` + testUrPersonAddress + `","verify_code":"123456"}`,
			answers: map[string]string{
				"POST /auth/login-with-password": `{"verification_required":{"user_auth":"` + testUrPersonAddress + `"}}`,
				"POST /auth/verify":              `{"network":{"by_jwt":"` + code + `"}}`,
			}},
		{name: "a code that wasn't sent", lines: []string{testUrPersonAddress, testUrPersonPassword}, exit: urExitFailed, stderr: "no code was sent: Too many codes.",
			answers: map[string]string{"POST /auth/login-with-password": `{"verification_required":{"user_auth":"` + testUrPersonAddress + `","send_error":{"message":"Too many codes."}}}`}},
		{name: "no password", lines: []string{testUrPersonAddress, ""}, exit: urExitFailed, stderr: "nobody signed in"},
		{name: "nobody's address", lines: []string{testUrPersonAddress}, exit: urExitFailed, stderr: "no account has this address",
			answers: map[string]string{"POST /auth/login": `{}`}},
		{name: "somebody who signs in with Google", lines: []string{testUrPersonAddress}, exit: urExitFailed, stderr: "Make a sign-in code",
			answers: map[string]string{"POST /auth/login": `{"auth_allowed":["google"]}`}},
		{name: "a sign-in code", lines: []string{"", "synthetic-code"}, route: "POST /auth/code-login", stdout: "dana-net\n", body: `{"auth_code":"synthetic-code"}`,
			answers: map[string]string{"POST /auth/code-login": `{"by_jwt":"` + code + `"}`}},
		{name: "a used code", lines: []string{"", "synthetic-code"}, exit: urExitFailed, stderr: "Invalid code.",
			answers: map[string]string{"POST /auth/code-login": `{"error":{"message":"Invalid code."}}`}},
		{name: "a seed phrase", lines: []string{"", words}, route: "POST /auth/login", stdout: "dana-net\n", body: `{"result_errors":true,"seedphrase":"` + words + `"}`,
			answers: map[string]string{"POST /auth/login": `{"network":{"by_jwt":"` + code + `"}}`}},
		{name: "an answer that is no sign-in", lines: []string{"", "synthetic-code"}, exit: urExitFailed, stderr: "answered no sign-in",
			answers: map[string]string{"POST /auth/code-login": `{"by_jwt":"synthetic"}`}},
	} {
		api := newTestUrPersonApi(test.answers)
		cli, stdout, stderr := newTestUrCli("")
		tty := startTestUrPerson(t, cli, api, test.lines...)
		exit := testUrRun(cli, "account", "name")
		if exit != test.exit || stdout.String() != test.stdout || !strings.Contains(stderr.String(), test.stderr) || test.stderr == "" && stderr.Len() != 0 {
			t.Errorf("%s: exit %d: %q %q", test.name, exit, stdout, stderr)
		}
		shown := tty.written.String() + stdout.String() + stderr.String()
		for _, secret := range []string{testUrPersonPassword, "synthetic-code", words, "unsigned", "wrong synthetic"} {
			if strings.Contains(shown, secret) {
				t.Errorf("%s: shows %q", test.name, secret)
			}
		}
		if calls := api.sent(test.route); test.route != "" && (len(calls) == 0 || test.body != "" && calls[0].body != test.body) {
			t.Errorf("%s: sent %+v", test.name, calls)
		}
		ends := api.sent("POST /network/revoke-session")
		if signedIn := test.exit == urExitOk; signedIn != (len(ends) == 1) || signedIn && (!strings.Contains(ends[0].body, `"session_id":"`+testUrPersonSessionId.String()+`"`) || ends[0].bearer == "") {
			t.Errorf("%s: ended %+v", test.name, ends)
		}
	}
}

// An agent's program is refused before anything is asked or sent, and so is a command with no terminal.
func TestUrPersonSignInIsThePersonsAlone(t *testing.T) {
	for _, args := range [][]string{
		{"account", "name"}, {"account", "name", "other-net"}, {"account", "delete"}, {"admin", "team", "create"}, {"admin", "domain-mail", "dana.example"},
		{"approve", "login", "BCDF-GHJK"}, {"pro"}, {"pro", "buy", "monthly"}, {"pro", "end"}, {"pro", "resume"},
		{"compute", "paygo", "on"}, {"compute", "paygo", "off"}, {"compute", "billing"},
	} {
		for _, way := range []string{"an agent", "a caller that isn't known", "no terminal"} {
			api := newTestUrPersonApi(nil)
			cli, stdout, stderr := newTestUrCli("")
			tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, "y", "dana-net")
			switch way {
			case "an agent":
				cli.updateHost.underHarness = func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return true, nil }
			case "a caller that isn't known":
				cli.updateHost.underHarness = func(context.Context, *urCli, *urUpdateSettings) (bool, error) {
					return false, errors.New("no process table")
				}
			case "no terminal":
				cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
			}
			if exit := testUrRun(cli, args...); exit == urExitOk || len(api.calls) != 0 || tty.written.Len() != 0 || stdout.Len() != 0 {
				t.Errorf("%v for %s: exit %d, %d calls: %q %q", args, way, exit, len(api.calls), stdout, stderr)
			}
		}
	}
}

// An older sign-in's code can't do what needs one of now, and the person reads what to do.
func TestUrPersonSignInAgain(t *testing.T) {
	api := newTestUrPersonApi(map[string]string{"GET /network/user": `403 {"error":"Sign in again.","code":"sign_in_again"}`})
	cli, stdout, stderr := newTestUrCli("")
	startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword)
	if exit := testUrRun(cli, "account", "name"); exit != urExitFailed || stdout.Len() != 0 || !strings.Contains(stderr.String(), "make a new code there") {
		t.Errorf("exit %d: %q %q", exit, stdout, stderr)
	}
}

// ur account name <name> renames after a yes that says both names, and says a refusal in the server's words.
func TestUrAccountNameChanges(t *testing.T) {
	const route = "POST /network/user/update"
	for _, test := range []struct {
		name   string
		to     string
		yes    string
		answer string
		sent   int
		exit   int
		says   string
	}{
		{name: "yes", to: "dana-works", yes: "y", answer: `{}`, sent: 1, says: "Network name changed to dana-works"},
		{name: "no", to: "dana-works", yes: "", says: "nothing changed"},
		{name: "the same name", to: "dana-net", says: "it is dana-net already"},
		{name: "refused", to: "dana-works", yes: "y", answer: `{"error":{"message":"This network name is already taken"}}`, sent: 1, exit: urExitFailed, says: "already taken"},
	} {
		api := newTestUrPersonApi(map[string]string{route: test.answer})
		cli, stdout, stderr := newTestUrCli("")
		tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, test.yes)
		exit := testUrRun(cli, "account", "name", test.to)
		sent := api.sent(route)
		if exit != test.exit || len(sent) != test.sent || !strings.Contains(stdout.String()+stderr.String(), test.says) || test.sent == 1 && sent[0].body != `{"network_name":"dana-works"}` {
			t.Errorf("%s: exit %d, sent %+v: %q %q", test.name, exit, sent, stdout, stderr)
		}
		if asked := strings.Contains(tty.written.String(), "from dana-net to dana-works?"); asked != (test.to != "dana-net") {
			t.Errorf("%s: asked %q", test.name, tty.written.String())
		}
	}
}
