// A person's sign-in on the terminal by ur.io's page (person_sign_in_page.go), and where ur asks for an answer
// (urcli_where.go), against a fake issuer: no account, no provider and no server is real.

package cli

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/docopt/docopt-go"
)

// The fake issuer with a terminal's sign-in as its one command, and answer to it.
func newTestUrTerminalSignIn(t *testing.T, answer any) *testUrcliServer {
	t.Helper()
	fake := newTestUrcliServer(t)
	fake.commandPath, fake.commandBody, fake.scope, fake.answer = "/auth/terminal-sign-in", `{"minutes":15}`, "sign_in", answer
	return fake
}

// Who has no password, or presses Enter, signs in on the page, for this one command: the api takes the sign-in that the
// page gave, it ends with the command, and nothing of it is shown.
func TestUrPersonSignsInOnThePage(t *testing.T) {
	byJwt := testUrPersonByJwt("page", nil)
	for _, test := range []struct {
		name    string
		lines   []string
		answers map[string]string
		answer  any
		approve bool
		exit    int
		stderr  string
	}{
		{name: "Enter", lines: []string{""}, answer: map[string]any{"by_jwt": byJwt, "network_name": "dana-net"}, approve: true},
		{name: "an address that signs in with Google", lines: []string{testUrPersonAddress}, answer: map[string]any{"by_jwt": byJwt}, approve: true,
			answers: map[string]string{"POST /auth/login": `{"auth_allowed":["google"]}`}},
		{name: "a no on the page", lines: []string{""}, answer: map[string]any{"by_jwt": byJwt}, exit: urExitFailed, stderr: "access_denied"},
		{name: "a team that takes its provider alone", lines: []string{""}, approve: true, exit: urExitFailed, stderr: "through its provider",
			answer: map[string]any{"error": map[string]any{"code": "team_sso_required", "message": "Sign in through its provider."}}},
		{name: "no sign-in in the answer", lines: []string{""}, approve: true, answer: map[string]any{}, exit: urExitFailed, stderr: "answered no sign-in"},
	} {
		api := newTestUrPersonApi(test.answers)
		cli, stdout, stderr := newTestUrCli("")
		tty := startTestUrPerson(t, cli, api, test.lines...)
		fake := newTestUrTerminalSignIn(t, test.answer)
		installTestUrcliEnv(t, fake, test.approve)
		made := newUrcliEnv
		newUrcliEnv = func(cli *urCli) (*urcliEnv, error) {
			env, err := made(cli)
			if err == nil {
				// the page's code is on the person's terminal, which signInOnPage writes to
				env.openBrowser = func(authorizationUrl string) error {
					fake.browser(&tty.written, test.approve)(authorizationUrl)
					return nil
				}
			}
			return env, err
		}
		exit := testUrRun(cli, "account", "name")
		newUrcliEnv = made
		if exit != test.exit || !strings.Contains(stderr.String(), test.stderr) || exit == urExitOk && stdout.String() != "dana-net\n" {
			t.Errorf("%s: exit %d: %q %q", test.name, exit, stdout, stderr)
		}
		for _, secret := range []string{"unsigned", testUrcliAccessToken, "synthetic-code"} {
			if strings.Contains(tty.written.String()+stdout.String()+stderr.String(), secret) {
				t.Errorf("%s: shows %q", test.name, secret)
			}
		}
		if used := api.sent("GET /network/user"); (exit == urExitOk) != (len(used) == 1 && used[0].bearer == byJwt) {
			t.Errorf("%s: read with %+v", test.name, used)
		}
		if ends := api.sent("POST /network/revoke-session"); (exit == urExitOk) != (len(ends) == 1) {
			t.Errorf("%s: ended %d sessions", test.name, len(ends))
		}
	}
}

// Over SSH, or with no screen, there is no browser in front of the person.
func TestUrFindsNoBrowserInFrontOfThePerson(t *testing.T) {
	found := func(string) (string, error) { return "/usr/bin/xdg-open", nil }
	missing := func(string) (string, error) { return "", errors.New("not found") }
	for _, test := range []struct {
		name     string
		env      map[string]string
		goos     string
		lookPath func(string) (string, error)
		none     bool
	}{
		{"a Linux desktop", map[string]string{"DISPLAY": ":0"}, "linux", found, false},
		{"a Wayland desktop", map[string]string{"WAYLAND_DISPLAY": "wayland-0"}, "linux", found, false},
		{"a desktop that opens nothing", map[string]string{"DISPLAY": ":0"}, "linux", missing, true},
		{"a Linux server", nil, "linux", found, true},
		{"SSH to a desktop", map[string]string{"DISPLAY": ":10", "SSH_CONNECTION": "192.0.2.1 50000 192.0.2.2 22"}, "linux", found, true},
		{"a Mac", nil, "darwin", missing, false},
		{"SSH to a Mac", map[string]string{"SSH_TTY": "/dev/ttys001"}, "darwin", missing, true},
		{"Windows", nil, "windows", missing, false},
		{"SSH to Windows", map[string]string{"SSH_CLIENT": "192.0.2.1 50000 22"}, "windows", missing, true},
	} {
		if none := urNoBrowserHere(func(name string) string { return test.env[name] }, test.goos, test.lookPath); none != test.none {
			t.Errorf("%s: no browser = %t", test.name, none)
		}
	}
}

// With no browser here ur asks for an answer on another device by itself, opens nothing, and a sign-up's page offers a
// new account first.
func TestUrLoginAsksOnAnotherDeviceWhereThereIsNoBrowser(t *testing.T) {
	previous := urcliDeviceWait
	urcliDeviceWait = func(ctx context.Context, timeout time.Duration) error { return ctx.Err() }
	t.Cleanup(func() { urcliDeviceWait = previous })
	for _, newAccount := range []bool{false, true} {
		fake := newTestUrcliDeviceServer(t, urcliDeviceAuthorizationPending)
		terminal := installTestUrcliEnv(t, fake.testUrcliServer, true)
		made := newUrcliEnv
		newUrcliEnv = func(cli *urCli) (*urcliEnv, error) {
			env, err := made(cli)
			if err == nil {
				env.noBrowser = func() bool { return true }
				env.openBrowser = func(string) error { t.Error("opens a browser that nobody sees"); return nil }
				env.newAccount = cli.newAccount
			}
			return env, err
		}
		authKey, drop, err := urcliLogin(context.Background(), &urCli{newAccount: newAccount}, nil)
		newUrcliEnv = made
		if drop != nil {
			drop()
		}
		if err != nil || authKey != fake.authKey {
			t.Fatalf("new account %t: %v", newAccount, err)
		}
		if strings.Contains(terminal.String(), "?prompt=create") != newAccount || strings.Contains(terminal.String(), "127.0.0.1:") && strings.Contains(terminal.String(), "redirect_uri") {
			t.Errorf("new account %t: the terminal says %q", newAccount, terminal)
		}
	}
}

// ur signup without --agent is a person's: ur login, on a page that offers a new account first.
func TestUrSignupIsThePersonsWithoutAgent(t *testing.T) {
	cli, _, _ := newTestUrCli("")
	stop := errors.New("stops here")
	asked := []string{}
	login := func(way string) urLoginFunction {
		return func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
			if !cli.newAccount || invite != nil {
				t.Errorf("%s: a new account = %t", way, cli.newAccount)
			}
			asked = append(asked, way)
			return "", nil, stop
		}
	}
	cli.login, cli.loginDevice = login("here"), login("another device")
	for _, device := range []bool{false, true} {
		if err := runUrSignup(context.Background(), cli, docopt.Opts{"--device": device}); !errors.Is(err, stop) {
			t.Errorf("device %t: %v", device, err)
		}
	}
	if strings.Join(asked, ", ") != "here, another device" || cli.newAccount {
		t.Errorf("asked %v, a new account = %t", asked, cli.newAccount)
	}
}

// The browser's page is told of the new account, and a login's is not.
func TestUrSignupsPageOffersANewAccount(t *testing.T) {
	for _, newAccount := range []bool{false, true} {
		fake := newTestUrcliServer(t)
		terminal := installTestUrcliEnv(t, fake, true)
		made := newUrcliEnv
		newUrcliEnv = func(cli *urCli) (*urcliEnv, error) {
			env, err := made(cli)
			if err == nil {
				env.newAccount = newAccount
				env.openBrowser = func(authorizationUrl string) error {
					if parsed, err := url.Parse(authorizationUrl); err != nil || (parsed.Query().Get("prompt") == "create") != newAccount {
						t.Errorf("new account %t: the page is %s", newAccount, authorizationUrl)
					}
					return fake.browser(terminal, true)(authorizationUrl)
				}
			}
			return env, err
		}
		_, drop, err := urcliLogin(context.Background(), &urCli{}, nil)
		newUrcliEnv = made
		if drop != nil {
			drop()
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}
