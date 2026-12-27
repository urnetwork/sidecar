package cli

// ur connect's service forms, ur connections and ur disconnect (cmd_connect.go, cmd_connections.go,
// cmd_connections_connect.go; CONN-M13-10): each form to its method with its params, the acts confirmed on /dev/tty
// first; the enrollment's form unchanged beside them; a harness's process refused by the daemon before a handler runs;
// a person's own definition's check shown before anything is asked; a list naming no token; a disconnect showing the
// links it removes first. On a stand-in daemon's connections methods, no goldens on disk.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The canary a token or a client secret would carry; none may reach ur's output or its terminal.
const (
	testUrConnectionsTokenCanary  = "refresh-canary-7d1e"
	testUrConnectionsSecretCanary = "client-secret-canary-3b9f"
	testUrConnectionsSignInUrl    = "https://accounts.google.example/o/oauth2/v2/auth?client_id=synthetic&state=synthetic"
)

// A stand-in daemon's connections methods: what each was sent, confirmed or not, and what each answers in turn.
type testUrConnectionsStand struct {
	stateLock sync.Mutex
	calls     []string
	confirmed []bool
	params    []json.RawMessage
	// each method's answers, the last repeated
	replies map[string][]any
	// whether the daemon reads the caller as under a harness
	underHarness bool
}

func (self *testUrConnectionsStand) methods() []*sidecar.DaemonMethod {
	methods := []*sidecar.DaemonMethod{}
	for _, name := range []string{sidecar.DaemonMethodConnectionsLs, sidecar.DaemonMethodConnectionsServices, sidecar.DaemonMethodConnectionsShow,
		sidecar.DaemonMethodConnectionsDisconnectPlan, sidecar.DaemonMethodConnectionsDisconnect, sidecar.DaemonMethodConnectionsConnectCheck,
		sidecar.DaemonMethodConnectionsConnect, sidecar.DaemonMethodConnectionsEgress, sidecar.DaemonMethodConnectionsLeavePlan,
		sidecar.DaemonMethodConnectionsLeave, sidecar.DaemonMethodConnectionsAnswer, sidecar.DaemonMethodConnectionsReplaceLs,
		sidecar.DaemonMethodConnectionsReplaceDismiss} {
		if name == sidecar.DaemonMethodConnectionsReplaceLs && self.replies[name] == nil {
			// a daemon from before it
			continue
		}
		methods = append(methods, &sidecar.DaemonMethod{
			Name: name,
			Confirm: name == sidecar.DaemonMethodConnectionsDisconnect || name == sidecar.DaemonMethodConnectionsConnect ||
				name == sidecar.DaemonMethodConnectionsEgress || name == sidecar.DaemonMethodConnectionsLeave ||
				name == sidecar.DaemonMethodConnectionsAnswer || name == sidecar.DaemonMethodConnectionsReplaceDismiss,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				reply := func() any {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					self.calls = append(self.calls, name)
					self.confirmed = append(self.confirmed, call.Confirmed)
					self.params = append(self.params, append(json.RawMessage{}, call.Params...))
					replies := self.replies[name]
					if len(replies) == 0 {
						return nil
					}
					reply := replies[0]
					if 1 < len(replies) {
						self.replies[name] = replies[1:]
					}
					return reply
				}()
				if name == sidecar.DaemonMethodConnectionsConnect && call.Notify != nil {
					if _, refused := reply.(*sidecar.DaemonConnectionRefusalReply); !refused {
						if err := call.Notify(sidecar.DaemonNotifyConnectionsConnectBrowser, &sidecar.DaemonConnectionBrowser{
							Url: testUrConnectionsSignInUrl, RedirectUri: "http://127.0.0.1:49152/cb/google"}); err != nil {
							return nil, err
						}
					}
				}
				return reply, nil
			},
		})
	}
	return urConnectionsGuardMethods(methods, func(ctx context.Context, call *sidecar.DaemonCall) bool {
		return urConnectionsUnderHarness(ctx, call)
	})
}

func (self *testUrConnectionsStand) recorded() ([]string, []bool, []json.RawMessage) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls), slices.Clone(self.confirmed), slices.Clone(self.params)
}

// The params the index'th call sent, decoded into params.
func (self *testUrConnectionsStand) sent(t *testing.T, index int, params any) {
	t.Helper()
	_, _, sent := self.recorded()
	if len(sent) <= index {
		t.Fatalf("no call %d", index)
	}
	if err := json.Unmarshal(sent[index], params); err != nil {
		t.Fatal(err)
	}
}

// A view of a Google connection labeled personal.
func testUrConnectionsView() *sidecar.ConnectionView {
	return &sidecar.ConnectionView{
		RepoId: sidecar.NewId(),
		ConnectionStatus: sidecar.ConnectionStatus{Label: "personal", Service: "google", Account: "bo@mail.example", State: sidecar.ConnectionStateActive,
			Features: []sidecar.ConnectionFeature{{Name: "calendar", On: true}, {Name: "mail", On: false}},
			Scopes:   []string{"openid", "https://www.googleapis.example/auth/calendar"}},
		Egress:        sidecar.AclComputeEgressAuto,
		ConnectedAtMs: 1767323045000,
		RefreshedAtMs: 1767326645000,
	}
}

// A stand whose network lists Google with two features, and whose methods answer as a connected Google would.
func newTestUrConnectionsStand() *testUrConnectionsStand {
	view := testUrConnectionsView()
	link := &sidecar.CalendarLinkView{RepoId: sidecar.NewId(), Label: "work", Form: sidecar.CalendarLinkFormGoogle, Calendar: "Work"}
	return &testUrConnectionsStand{replies: map[string][]any{
		sidecar.DaemonMethodConnectionsServices: {[]*sidecar.ServiceListedService{{Id: "google", Name: "Google", Features: []*sidecar.ServiceListedWords{
			{Name: "calendar", Words: "reads and adds events"}, {Name: "mail", Words: "reads and sends mail"}}}}},
		sidecar.DaemonMethodConnectionsLs:   {[]*sidecar.ConnectionView{view}},
		sidecar.DaemonMethodConnectionsShow: {view},
		sidecar.DaemonMethodConnectionsConnect: {&sidecar.DaemonConnectionConnected{Connection: view,
			FeaturesOff: []string{"mail"}}},
		sidecar.DaemonMethodConnectionsConnectCheck: {&sidecar.DaemonConnectionConnectCheck{Issuer: "https://sso.service.example", Name: "sso.service.example",
			Hosts: []string{"sso.service.example"}, ApiHosts: []string{"api.service.example"}, Scopes: []string{"openid", "read"}, Revocation: true}},
		sidecar.DaemonMethodConnectionsDisconnectPlan: {&sidecar.ConnectionDisconnectPlan{RepoId: view.RepoId, Label: "personal", Service: "google",
			Account: "bo@mail.example", Links: []*sidecar.CalendarLinkView{link},
			Tokens: []*sidecar.ConnectionPlannedToken{{Platform: sidecar.DeviceSealPlatformDesktop, How: sidecar.ConnectionEndHere}}}},
		sidecar.DaemonMethodConnectionsDisconnect: {&sidecar.ConnectionDisconnected{RepoId: view.RepoId, Label: "personal", Service: "google",
			Tokens: []*sidecar.ConnectionTokenRevocation{{Platform: sidecar.DeviceSealPlatformDesktop, Outcome: sidecar.ConnectionRevokeEnded}},
			Links:  []*sidecar.CalendarLinkView{link}, Deleted: true}},
		sidecar.DaemonMethodConnectionsEgress: {&sidecar.ConnectionView{RepoId: view.RepoId, ConnectionStatus: view.ConnectionStatus,
			Egress: sidecar.AclComputeEgressDirect}},
		sidecar.DaemonMethodConnectionsReplaceLs:      {[]*sidecar.ConnectionReplaceView{}},
		sidecar.DaemonMethodConnectionsReplaceDismiss: {struct{}{}},
		sidecar.DaemonMethodConnectionsLeavePlan:      {testUrLeavePlan(view.RepoId, link)},
		sidecar.DaemonMethodConnectionsLeave: {&sidecar.ConnectionLeaving{
			Connections: []*sidecar.ConnectionDisconnected{{RepoId: view.RepoId, Label: "personal", Service: "google",
				Tokens: []*sidecar.ConnectionTokenRevocation{{Platform: sidecar.DeviceSealPlatformDesktop, Outcome: sidecar.ConnectionRevokeEnded}},
				Links:  []*sidecar.CalendarLinkView{link}, Deleted: true}},
			Plans: []*sidecar.PlanEnded{{PlanId: sidecar.PlanIdChatGpt, How: sidecar.PlanEndRevoked, Revoked: true, Deleted: true},
				{PlanId: sidecar.PlanIdGrok, How: sidecar.PlanEndPage, Deleted: true}},
		}},
	}}
}

// What leaving would end: the Google connection with its calendar link, both plan logins, and an app password's link.
func testUrLeavePlan(repoId sidecar.Id, link *sidecar.CalendarLinkView) *sidecar.ConnectionLeavePlan {
	return &sidecar.ConnectionLeavePlan{
		Connections: []*sidecar.ConnectionDisconnectPlan{{RepoId: repoId, Label: "personal", Service: "google", Account: "bo@mail.example",
			Links: []*sidecar.CalendarLinkView{link}, Tokens: []*sidecar.ConnectionPlannedToken{{Platform: sidecar.DeviceSealPlatformDesktop, How: sidecar.ConnectionEndHere}}}},
		Plans: []*sidecar.PlanEndPlan{{PlanId: sidecar.PlanIdChatGpt, RepoId: sidecar.NewId(), Account: "bo@plan.example", How: sidecar.PlanEndRevoked},
			{PlanId: sidecar.PlanIdGrok, RepoId: sidecar.NewId(), Account: "bo", How: sidecar.PlanEndPage}},
		Links: []*sidecar.CalendarLinkToReplace{{Link: &sidecar.CalendarLinkView{RepoId: sidecar.NewId(), Label: "home"}, Revoke: "revoke it at account.example"}},
	}
}

// A ur over a stand-in daemon serving stand's methods, its terminal answering lines; nil lines leave it with none. The
// pages ur would open in the browser are recorded in the output's opened.
func testUrConnectionsCli(t *testing.T, stand *testUrConnectionsStand, lines []string) (*urCli, *testUrComputeOutput, *testTty) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range stand.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: lines}
	if lines == nil {
		cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
	} else {
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	output := &testUrComputeOutput{stdout: stdout, stderr: stderr}
	var openedLock sync.Mutex
	openBrowser, underHarness := urConnectOpenBrowser, urConnectionsUnderHarness
	urConnectOpenBrowser = func(page string) error {
		openedLock.Lock()
		defer openedLock.Unlock()
		output.opened = append(output.opened, page)
		return nil
	}
	urConnectionsUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool { return stand.underHarness }
	t.Cleanup(func() { urConnectOpenBrowser, urConnectionsUnderHarness = openBrowser, underHarness })
	return cli, output, tty
}

// Each of §15.1's connect forms reaches its method with its params: a service's features in words shown and the
// person's yes before the sign-in, whose page ur opens; --add and --here by label; --egress confirmed, then the route
// the daemon set shown; the forms docopt cannot tell apart are usage errors.
func TestUrConnectFormsParse(t *testing.T) {
	stand := newTestUrConnectionsStand()
	cli, output, tty := testUrConnectionsCli(t, stand, []string{"yes", "yes", "yes", "yes"})
	if code := cli.main(context.Background(), []string{"ur", "connect", "google", "--feature=calendar", "--label=personal"}); code != urExitOk {
		t.Fatalf("connect google: exit %d: %s", code, output.stderr.String())
	}
	calls, confirmed, _ := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodConnectionsServices, sidecar.DaemonMethodConnectionsConnect}) || confirmed[0] || !confirmed[1] {
		t.Fatalf("connect google called %v confirmed %v", calls, confirmed)
	}
	params := &sidecar.DaemonConnectionConnectParams{}
	stand.sent(t, 1, params)
	if params.Purpose != sidecar.ConnectPurposeNew || params.Service != "google" || !slices.Equal(params.Features, []string{"calendar"}) ||
		params.Label != "personal" || params.Issuer != "" || params.ClientSecret != "" {
		t.Fatalf("connect google sent %+v", params)
	}
	out := output.stdout.String()
	if !strings.Contains(out, "reads and adds events") || strings.Contains(out, "reads and sends mail") ||
		!strings.Contains(out, testUrConnectionsSignInUrl) || !strings.Contains(out, "connected   personal: google as bo@mail.example") ||
		!strings.Contains(out, "did not grant mail") {
		t.Fatalf("connect google printed %q", out)
	}
	if !slices.Equal(output.opened, []string{testUrConnectionsSignInUrl}) {
		t.Fatalf("the browser opened %v", output.opened)
	}
	if !strings.Contains(tty.written.String(), "Connect Google as personal?") {
		t.Fatalf("the terminal was asked %q", tty.written.String())
	}

	for _, c := range []struct {
		args    []string
		purpose sidecar.ConnectPurpose
		feature string
	}{
		{args: []string{"ur", "connect", "personal", "--add=mail"}, purpose: sidecar.ConnectPurposeAddFeature, feature: "mail"},
		{args: []string{"ur", "connect", "personal", "--here"}, purpose: sidecar.ConnectPurposeUseHere},
	} {
		before, _, _ := stand.recorded()
		if code := cli.main(context.Background(), c.args); code != urExitOk {
			t.Fatalf("%v: exit %d: %s", c.args, code, output.stderr.String())
		}
		after, confirmed, _ := stand.recorded()
		if len(after) != len(before)+1 || after[len(before)] != sidecar.DaemonMethodConnectionsConnect || !confirmed[len(before)] {
			t.Fatalf("%v called %v", c.args, after[len(before):])
		}
		params := &sidecar.DaemonConnectionConnectParams{}
		stand.sent(t, len(before), params)
		if params.Purpose != c.purpose || params.Label != "personal" || params.Service != "" ||
			(c.feature != "" && !slices.Equal(params.Features, []string{c.feature})) {
			t.Fatalf("%v sent %+v", c.args, params)
		}
	}

	if code := cli.main(context.Background(), []string{"ur", "connect", "personal", "--egress=direct"}); code != urExitOk ||
		!strings.Contains(output.stdout.String(), "egress      personal direct") || !strings.Contains(tty.written.String(), "Route the connection personal straight") {
		t.Fatalf("--egress: exit %d: %s", code, output.stderr.String())
	}
	egress := &sidecar.DaemonConnectionEgressParams{}
	calls, confirmed, _ = stand.recorded()
	stand.sent(t, len(calls)-1, egress)
	if calls[len(calls)-1] != sidecar.DaemonMethodConnectionsEgress || !confirmed[len(calls)-1] || egress.Label != "personal" ||
		egress.Egress != sidecar.AclComputeEgressDirect {
		t.Fatalf("--egress sent %v %+v", calls, egress)
	}

	for _, args := range [][]string{
		{"ur", "connect"},
		{"ur", "connect", "google", "--token=ur-authkey-synthetic"},
		{"ur", "connect", "personal", "--add=mail", "--here"},
		{"ur", "connect", "google", "--issuer=https://sso.service.example"},
	} {
		before, _, _ := stand.recorded()
		if code := cli.main(context.Background(), args); code != urExitUsage {
			t.Errorf("%v: exit %d", args, code)
		}
		if after, _, _ := stand.recorded(); len(after) != len(before) {
			t.Errorf("%v called %v", args, after[len(before):])
		}
	}
	if code := cli.main(context.Background(), []string{"ur", "connect", "personal", "--egress=sideways"}); code != urExitFailed {
		t.Errorf("an unknown route: exit %d", code)
	}
	if code := cli.main(context.Background(), []string{"ur", "connect", "google", "--feature=photos"}); code != urExitFailed ||
		!strings.Contains(output.stderr.String(), "has no feature photos") {
		t.Errorf("an unknown feature: exit %d: %s", code, output.stderr.String())
	}
	if code := cli.main(context.Background(), []string{"ur", "connect", "dropbox"}); code != urExitFailed ||
		!strings.Contains(output.stderr.String(), "lists no service dropbox") {
		t.Errorf("an unlisted service: exit %d: %s", code, output.stderr.String())
	}
}

// The enrollment's form is unchanged beside the services': a key goes to enroll and never to a connections method,
// and a service's form on a device that is not enrolled is refused naming ur connect --token, nothing connected.
func TestUrConnectEnrollUnchanged(t *testing.T) {
	target := &testUrDaemonTarget{}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "connect", "--token=ur-authkey-synthetic"}); code != urExitOk {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	if len(target.authKeys) != 1 || target.authKeys[0] != "ur-authkey-synthetic" || !strings.Contains(stdout.String(), "generation 1") {
		t.Fatalf("the daemon got %v; stdout %q", target.authKeys, stdout.String())
	}

	stand := newTestUrConnectionsStand()
	stand.replies[sidecar.DaemonMethodConnectionsServices] = []any{&sidecar.DaemonConnectionRefusalReply{Refusal: &sidecar.DaemonConnectionRefusal{
		Code: sidecar.DaemonConnectionCodeNotEnrolled}}}
	services, output, _ := testUrConnectionsCli(t, stand, []string{"yes"})
	if code := services.main(context.Background(), []string{"ur", "connect", "google"}); code != urExitFailed ||
		!strings.Contains(output.stderr.String(), "ur connect --token") {
		t.Fatalf("an unenrolled device: exit %d: %s", code, output.stderr.String())
	}
	if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodConnectionsConnect) {
		t.Fatalf("an unenrolled device connected: %v", calls)
	}

	// a daemon that hosts no network answers its network error, which ur reads as nothing enrolled
	empty := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodConnectionsServices, Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return nil, nil
			}}); err != nil {
			t.Fatal(err)
		}
	})
	none, _, noneErr := newTestUrCli(empty.socketPath)
	none.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := none.main(context.Background(), []string{"ur", "connect", "google"}); code != urExitFailed ||
		!strings.Contains(noneErr.String(), "not enrolled: enroll it first with ur connect --token") {
		t.Fatalf("no network: exit %d: %s", code, noneErr.String())
	}
}

// The daemon refuses connect, its check, disconnect and the route to a caller under a harness before their handlers
// run; ls and show still answer, which tell no token. Without a terminal nothing is sent at all.
func TestUrConnectRefusedToHarnessAncestor(t *testing.T) {
	stand := newTestUrConnectionsStand()
	stand.underHarness = true
	cli, output, _ := testUrConnectionsCli(t, stand, []string{"yes", "yes", "yes", "yes", "yes", "yes"})
	for _, args := range [][]string{
		{"ur", "connect", "google"},
		{"ur", "connect", "personal", "--here"},
		{"ur", "connect", "--issuer=https://sso.service.example", "--client-id=synthetic", "--api-host=api.service.example", "--scope=read"},
		{"ur", "disconnect", "personal"},
		{"ur", "disconnect", "--all"},
		{"ur", "connect", "personal", "--replace"},
		{"ur", "connections", "keep", "personal"},
	} {
		if code := cli.main(context.Background(), args); code != urExitFailed {
			t.Errorf("%v under a harness: exit %d", args, code)
		}
	}
	calls, _, _ := stand.recorded()
	for _, guarded := range urConnectionsGuardedMethods {
		if slices.Contains(calls, guarded) {
			t.Errorf("%s ran under a harness: %v", guarded, calls)
		}
	}
	if !strings.Contains(output.stderr.String(), "only a person connects") {
		t.Errorf("the refusal did not say why: %s", output.stderr.String())
	}
	if code := cli.main(context.Background(), []string{"ur", "connections", "ls"}); code != urExitOk {
		t.Errorf("ls under a harness: exit %d", code)
	}

	quiet := newTestUrConnectionsStand()
	noTty, _, _ := testUrConnectionsCli(t, quiet, nil)
	for _, args := range [][]string{{"ur", "connect", "google"}, {"ur", "connect", "personal", "--add=mail"}, {"ur", "disconnect", "personal"}, {"ur", "disconnect", "--all"}} {
		if code := noTty.main(context.Background(), args); code != urExitFailed {
			t.Errorf("%v without a terminal: exit %d", args, code)
		}
	}
	if calls, _, _ := quiet.recorded(); slices.Contains(calls, sidecar.DaemonMethodConnectionsConnect) || slices.Contains(calls, sidecar.DaemonMethodConnectionsDisconnect) ||
		slices.Contains(calls, sidecar.DaemonMethodConnectionsLeave) {
		t.Errorf("without a terminal: %v", calls)
	}
}

// A person's own definition: the issuer's hosts and scopes are shown before the terminal asks anything, a no sends no
// connect, and a yes sends the secret typed at the terminal, which no output shows.
func TestUrConnectIssuerShownFirst(t *testing.T) {
	args := []string{"ur", "connect", "--issuer=https://sso.service.example", "--client-id=synthetic", "--api-host=api.service.example",
		"--scope=openid", "--scope=read", "--label=work"}
	stand := newTestUrConnectionsStand()
	cli, output, tty := testUrConnectionsCli(t, stand, []string{"", "no"})
	if code := cli.main(context.Background(), args); code != urExitFailed {
		t.Fatalf("a no: exit %d", code)
	}
	calls, confirmed, _ := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodConnectionsConnectCheck}) || confirmed[0] {
		t.Fatalf("a no called %v", calls)
	}
	check := &sidecar.DaemonConnectionConnectParams{}
	stand.sent(t, 0, check)
	if check.Issuer != "https://sso.service.example" || check.ClientId != "synthetic" || !slices.Equal(check.ApiHosts, []string{"api.service.example"}) ||
		!slices.Equal(check.Scopes, []string{"openid", "read"}) || check.Label != "work" || check.ClientSecret != "" {
		t.Fatalf("the check sent %+v", check)
	}
	if !strings.Contains(output.stdout.String(), "api hosts   api.service.example") || !strings.Contains(output.stdout.String(), "scopes      openid, read") {
		t.Fatalf("the check showed %q", output.stdout.String())
	}
	if !strings.Contains(tty.written.String(), "Connect https://sso.service.example as work?") {
		t.Fatalf("the terminal was asked %q", tty.written.String())
	}

	stand = newTestUrConnectionsStand()
	cli, output, tty = testUrConnectionsCli(t, stand, []string{testUrConnectionsSecretCanary, "yes"})
	if code := cli.main(context.Background(), args); code != urExitOk {
		t.Fatalf("a yes: exit %d: %s", code, output.stderr.String())
	}
	calls, confirmed, _ = stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodConnectionsConnectCheck, sidecar.DaemonMethodConnectionsConnect}) || !confirmed[1] {
		t.Fatalf("a yes called %v", calls)
	}
	connect := &sidecar.DaemonConnectionConnectParams{}
	stand.sent(t, 1, connect)
	if connect.ClientSecret != testUrConnectionsSecretCanary || connect.Issuer != check.Issuer || connect.Service != "" {
		t.Fatalf("the connect sent %+v", connect)
	}
	if strings.Contains(output.stdout.String()+output.stderr.String()+tty.written.String(), testUrConnectionsSecretCanary) {
		t.Fatalf("the client secret was shown")
	}
}

// ur connections ls and show name each connection's label, service, account, state, features and route, and no token
// or identifier the store keeps; --json is the views as the daemon answered them.
func TestUrConnectionsLsNoToken(t *testing.T) {
	stand := newTestUrConnectionsStand()
	cli, output, _ := testUrConnectionsCli(t, stand, nil)
	if code := cli.main(context.Background(), []string{"ur", "connections", "ls"}); code != urExitOk {
		t.Fatalf("ls: exit %d: %s", code, output.stderr.String())
	}
	out := output.stdout.String()
	if !strings.Contains(out, "personal") || !strings.Contains(out, "bo@mail.example") || !strings.Contains(out, "active") ||
		!strings.Contains(out, "calendar") || !strings.Contains(out, "egress auto") || strings.Contains(out, testUrConnectionsTokenCanary) {
		t.Fatalf("ls printed %q", out)
	}
	if code := cli.main(context.Background(), []string{"ur", "connections", "show", "personal"}); code != urExitOk {
		t.Fatalf("show: exit %d: %s", code, output.stderr.String())
	}
	if !strings.Contains(output.stdout.String(), "feature     mail         off") || !strings.Contains(output.stdout.String(), "refreshed   2026-01-02T04:04:05Z") {
		t.Fatalf("show printed %q", output.stdout.String())
	}
	calls, _, params := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodConnectionsLs, sidecar.DaemonMethodConnectionsReplaceLs, sidecar.DaemonMethodConnectionsShow}) {
		t.Fatalf("ls and show called %v", calls)
	}
	shown := &sidecar.DaemonConnectionLabelParams{}
	if err := json.Unmarshal(params[2], shown); err != nil || shown.Label != "personal" {
		t.Fatalf("show sent %s", params[2])
	}

	jsonCli, jsonOutput, _ := testUrConnectionsCli(t, newTestUrConnectionsStand(), nil)
	if code := jsonCli.main(context.Background(), []string{"ur", "connections", "ls", "--json"}); code != urExitOk {
		t.Fatalf("ls --json: exit %d", code)
	}
	views := []map[string]any{}
	if err := json.Unmarshal([]byte(jsonOutput.stdout.String()), &views); err != nil || len(views) != 1 {
		t.Fatalf("ls --json printed %q: %v", jsonOutput.stdout.String(), err)
	}
	for name := range views[0] {
		switch name {
		case "repo_id", "label", "service", "account", "state", "features", "scopes", "reason", "egress", "generic", "connected_at_ms", "refreshed_at_ms":
		default:
			t.Errorf("ls --json carries %q", name)
		}
	}
}

// A connection a lost device could read is counted after the connections, once however many devices were lost, and ur
// connections replace says that it was signed in to again since; ur connect --replace asks first, then signs in through the
// page ur opens; keeping it asks and tells the daemon. At a provider that ends no single token ur names where to remove the
// app before it asks. A no sends neither act, and a daemon that cannot say what to replace leaves the list as it is.
func TestUrConnectionsReplaceAfterALostDevice(t *testing.T) {
	stand := newTestUrConnectionsStand()
	view := stand.replies[sidecar.DaemonMethodConnectionsLs][0].([]*sidecar.ConnectionView)[0]
	offer := func(renewed bool) *sidecar.ConnectionReplaceView {
		return &sidecar.ConnectionReplaceView{Kind: sidecar.ReplaceKindConnection, RepoId: view.RepoId, Label: "personal", Service: "google",
			Account: "bo@mail.example", Reason: "held", SidecarId: sidecar.NewId(), Renewed: renewed, Here: true}
	}
	stand.replies[sidecar.DaemonMethodConnectionsReplaceLs] = []any{[]*sidecar.ConnectionReplaceView{offer(false), offer(false)},
		[]*sidecar.ConnectionReplaceView{offer(false)}, &sidecar.DaemonConnectionRefusalReply{Refusal: &sidecar.DaemonConnectionRefusal{
			Code: sidecar.DaemonConnectionCodeUnavailable}}, []*sidecar.ConnectionReplaceView{offer(true)}}
	cli, output, tty := testUrConnectionsCli(t, stand, []string{"no", "yes", "no", "yes"})
	run := func(want int, args ...string) string {
		t.Helper()
		printed := len(output.stdout.String())
		if code := cli.main(context.Background(), append([]string{"ur"}, args...)); code != want {
			t.Fatalf("%v: exit %d: %s", args, code, output.stderr.String())
		}
		return output.stdout.String()[printed:]
	}
	const act = "may still sign in to 1 of your services and calendars: ur connections replace lists them"
	if out := run(urExitOk, "connections", "ls"); strings.Count(out, act) != 1 {
		t.Fatalf("ls printed %q", out)
	}
	const since = "you signed in again since"
	if out := run(urExitOk, "connections", "replace"); !strings.Contains(out, "ur connections replace personal") || strings.Contains(out, since) {
		t.Fatalf("the list printed %q", out)
	}
	if out := run(urExitOk, "connections", "ls"); !strings.Contains(out, "bo@mail.example") || strings.Contains(out, act) ||
		!strings.Contains(output.stderr.String(), "was not read") {
		t.Fatalf("ls with nothing known printed %q and %q", out, output.stderr.String())
	}
	if out := run(urExitOk, "connections", "replace"); !strings.Contains(out, since) {
		t.Fatalf("the list after a sign-in printed %q", out)
	}

	acts := func() []string {
		calls, confirmed, _ := stand.recorded()
		acts := []string{}
		for index, call := range calls {
			if confirmed[index] {
				acts = append(acts, call)
			}
		}
		return acts
	}
	run(urExitFailed, "connect", "personal", "--replace")
	if sent := acts(); len(sent) != 0 || !strings.Contains(tty.written.String(), "Replace the connection personal? Its sign-in ends at the provider") {
		t.Fatalf("a no sent %v after asking %q", sent, tty.written.String())
	}
	if out := run(urExitOk, "connect", "personal", "--replace"); !strings.Contains(out, testUrConnectionsSignInUrl) ||
		!strings.Contains(out, "connected   personal: google as bo@mail.example") || strings.Contains(out, "remove the app") {
		t.Fatalf("the replacement printed %q", out)
	}
	if !slices.Equal(output.opened, []string{testUrConnectionsSignInUrl}) || !slices.Equal(acts(), []string{sidecar.DaemonMethodConnectionsConnect}) {
		t.Fatalf("the replacement sent %v and opened %v", acts(), output.opened)
	}
	calls, _, _ := stand.recorded()
	replaced := &sidecar.DaemonConnectionConnectParams{}
	if stand.sent(t, len(calls)-1, replaced); replaced.Label != "personal" || replaced.Purpose != sidecar.ConnectPurposeReplace {
		t.Fatalf("the replacement sent %+v", replaced)
	}
	run(urExitFailed, "connections", "keep", "personal")
	if out := run(urExitOk, "connections", "keep", "personal"); !strings.Contains(out, "kept        personal") ||
		!slices.Equal(acts(), []string{sidecar.DaemonMethodConnectionsConnect, sidecar.DaemonMethodConnectionsReplaceDismiss}) {
		t.Fatalf("keeping it printed %q and sent %v", out, acts())
	}
	calls, _, _ = stand.recorded()
	kept := &sidecar.DaemonConnectionReplaceDismissParams{}
	if stand.sent(t, len(calls)-1, kept); kept.RepoId != view.RepoId || !strings.Contains(tty.written.String(), "A device you removed may still use its sign-in") {
		t.Fatalf("keeping it sent %+v after asking %q", kept, tty.written.String())
	}

	pageStand := newTestUrConnectionsStand()
	plan := *pageStand.replies[sidecar.DaemonMethodConnectionsDisconnectPlan][0].(*sidecar.ConnectionDisconnectPlan)
	plan.Pages = []*sidecar.ServiceRevocationPage{{Accounts: sidecar.ServiceAccountAny, Url: "https://account.service.example/apps"}}
	pageStand.replies[sidecar.DaemonMethodConnectionsDisconnectPlan] = []any{&plan}
	cli, output, tty = testUrConnectionsCli(t, pageStand, []string{"yes"})
	if out := run(urExitOk, "connect", "personal", "--replace"); !strings.Contains(out, "remove the app at https://account.service.example/apps first") ||
		!strings.Contains(tty.written.String(), "Did you remove the app there?") {
		t.Fatalf("a provider that ends no single sign-in printed %q and asked %q", out, tty.written.String())
	}
}

// ur disconnect shows the calendar links it removes before it asks; a yes sends the repo and those links' ids
// confirmed; a token the provider would not end is shown and asked about again, and only a second yes goes on anyway.
func TestUrDisconnectListsLinks(t *testing.T) {
	stand := newTestUrConnectionsStand()
	cli, output, tty := testUrConnectionsCli(t, stand, []string{"no"})
	if code := cli.main(context.Background(), []string{"ur", "disconnect", "personal"}); code != urExitFailed {
		t.Fatalf("a no: exit %d", code)
	}
	if calls, _, _ := stand.recorded(); !slices.Equal(calls, []string{sidecar.DaemonMethodConnectionsDisconnectPlan}) {
		t.Fatalf("a no called %v", calls)
	}
	shown := output.stdout.String()
	if !strings.Contains(shown, "removes the calendar link work (Work)") || !strings.Contains(shown, "ended at the provider from this device") {
		t.Fatalf("the plan showed %q", shown)
	}
	if !strings.Contains(tty.written.String(), "Disconnect personal") {
		t.Fatalf("the terminal was asked %q", tty.written.String())
	}

	stand = newTestUrConnectionsStand()
	plan := stand.replies[sidecar.DaemonMethodConnectionsDisconnectPlan][0].(*sidecar.ConnectionDisconnectPlan)
	failed := &sidecar.ConnectionDisconnected{RepoId: plan.RepoId, Label: "personal", Tokens: []*sidecar.ConnectionTokenRevocation{
		{Platform: sidecar.DeviceSealPlatformDesktop, Outcome: sidecar.ConnectionRevokeFailed, Code: "temporarily_unavailable"}}}
	stand.replies[sidecar.DaemonMethodConnectionsDisconnect] = []any{
		&sidecar.DaemonConnectionRefusalReply{Refusal: &sidecar.DaemonConnectionRefusal{Code: sidecar.DaemonConnectionCodeNotRevoked}, Disconnected: failed},
		stand.replies[sidecar.DaemonMethodConnectionsDisconnect][0],
	}
	cli, output, _ = testUrConnectionsCli(t, stand, []string{"yes", "yes"})
	if code := cli.main(context.Background(), []string{"ur", "disconnect", "personal"}); code != urExitOk {
		t.Fatalf("a yes: exit %d: %s", code, output.stderr.String())
	}
	calls, confirmed, _ := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodConnectionsDisconnectPlan, sidecar.DaemonMethodConnectionsDisconnect,
		sidecar.DaemonMethodConnectionsDisconnect}) || !confirmed[1] || !confirmed[2] {
		t.Fatalf("a yes called %v confirmed %v", calls, confirmed)
	}
	first, second := &sidecar.DaemonConnectionDisconnectParams{}, &sidecar.DaemonConnectionDisconnectParams{}
	stand.sent(t, 1, first)
	stand.sent(t, 2, second)
	if first.RepoId != plan.RepoId || !slices.Equal(first.LinkRepoIds, []sidecar.Id{plan.Links[0].RepoId}) || first.Anyway || !second.Anyway {
		t.Fatalf("the disconnects sent %+v then %+v", first, second)
	}
	out := output.stdout.String()
	if !strings.Contains(out, "failed (temporarily_unavailable)") || !strings.Contains(out, "removed the calendar link work") ||
		!strings.Contains(out, "disconnected personal") {
		t.Fatalf("the disconnect printed %q", out)
	}
}

// Making, ending and rerouting a connection are refused under a harness of any network ur hosts, not only of the one the
// call is for: with the call's own network's check passed, the daemon's own look at the caller still refuses, here one it
// cannot name.
func TestUrConnectionsGuardLooksAtEveryHostedNetwork(t *testing.T) {
	started, stop := startTestUrSupportDaemon(t, shortTestDirectory(t))
	defer stop(sidecar.SupportLogStopReasonClosed)
	underHarness := urConnectionsUnderHarness
	defer func() { urConnectionsUnderHarness = underHarness }()
	urConnectionsUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool { return false }
	guarded := 0
	for _, method := range urConnectionsMethods(&urDaemonNetwork{daemon: started.daemon}) {
		if !slices.Contains(urConnectionsGuardedMethods, method.Name) {
			continue
		}
		guarded += 1
		call := &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}, Confirmed: true}
		if _, err := method.Handler(t.Context(), call); !errors.Is(err, errUrConnectionsUnderHarness) {
			t.Errorf("%s: %v", method.Name, err)
		}
	}
	if guarded != len(urConnectionsGuardedMethods) {
		t.Fatalf("%d guarded methods", guarded)
	}
}

// Each way a sign-in ends without a connection has words of its own.
func TestUrConnectionEndingsHaveWords(t *testing.T) {
	words := map[string]string{}
	for _, code := range []string{
		sidecar.DaemonConnectionCodeDeclined, sidecar.DaemonConnectionCodeExpired, sidecar.DaemonConnectionCodeReplaced,
		sidecar.DaemonConnectionCodeOtherMember, sidecar.DaemonConnectionCodeRedirect,
	} {
		fix := urConnectionRefusalFix(&sidecar.DaemonConnectionRefusal{Code: code})
		if other, ok := words[fix]; ok || fix == "" {
			t.Errorf("%s and %s both say %q", code, other, fix)
		}
		words[fix] = code
	}
}

// What a removed device could still sign in to stands under ls and in ur connections replace, with what to do about each. A
// connection is replaced by a sign-in after the person's yes; a calendar's old password is theirs to end, and only their word
// takes it off the list. Without a yes nothing is sent, and an agent's shell can do neither.
func TestUrConnectionsReplace(t *testing.T) {
	lost := sidecar.NewId()
	google := &sidecar.ConnectionReplaceView{Kind: sidecar.ReplaceKindConnection, RepoId: sidecar.NewId(), Label: "personal", Service: "google",
		Account: "bo@mail.example", Reason: "held", SidecarId: lost, Device: "old-phone", Here: true}
	calendar := &sidecar.ConnectionReplaceView{Kind: sidecar.ReplaceKindCalendar, RepoId: sidecar.NewId(), Label: "home", Form: sidecar.CalendarLinkFormCaldav,
		Host: "caldav.calendar.example", Reason: "stood", SidecarId: lost, Device: "old-phone", Revoke: "revoke it in your provider's account settings"}
	newStand := func() *testUrConnectionsStand {
		stand := newTestUrConnectionsStand()
		stand.replies[sidecar.DaemonMethodConnectionsReplaceLs] = []any{[]*sidecar.ConnectionReplaceView{google, calendar}}
		stand.replies[sidecar.DaemonMethodConnectionsReplaceDismiss] = []any{struct{}{}}
		return stand
	}
	run := func(stand *testUrConnectionsStand, lines []string, want int, args ...string) string {
		t.Helper()
		cli, output, _ := testUrConnectionsCli(t, stand, lines)
		if code := cli.main(context.Background(), append([]string{"ur", "connections"}, args...)); code != want {
			t.Fatalf("%v: exit %d: %s", args, code, output.stderr.String())
		}
		return output.stdout.String()
	}
	if out := run(newStand(), nil, urExitOk, "ls"); !strings.Contains(out, "may still sign in to 2 of your") {
		t.Errorf("ls printed %q", out)
	}
	out := run(newStand(), nil, urExitOk, "replace")
	for _, want := range []string{"bo@mail.example", "removed device old-phone", "ur connections replace personal", "revoke it in your provider", "ur connections replace home --done"} {
		if !strings.Contains(out, want) {
			t.Errorf("the list lacks %q: %q", want, out)
		}
	}

	acts := func(stand *testUrConnectionsStand) []string {
		calls, _, _ := stand.recorded()
		return slices.DeleteFunc(calls, func(name string) bool { return name == sidecar.DaemonMethodConnectionsReplaceLs })
	}

	// a sign-in that did not come about after the old ones ended says so, and one before which nothing ended does not
	for _, ended := range []bool{true, false} {
		stand := newStand()
		stand.replies[sidecar.DaemonMethodConnectionsConnect] = []any{&sidecar.DaemonConnectionRefusalReply{
			Refusal: &sidecar.DaemonConnectionRefusal{Code: sidecar.DaemonConnectionCodeDeclined}, OldEnded: ended}}
		cli, output, _ := testUrConnectionsCli(t, stand, []string{"yes"})
		if code := cli.main(context.Background(), []string{"ur", "connections", "replace", "personal"}); code != urExitFailed ||
			strings.Contains(output.stderr.String(), "the old sign-ins have ended") != ended {
			t.Fatalf("the old sign-ins ended %t: exit %d: %q", ended, code, output.stderr.String())
		}
	}
	// a service that ends none is not said to: the person removes the app there, at its page where that is known
	google.KeepsOld = true
	for _, page := range []string{"", "https://account.service.example/apps"} {
		google.Page = page
		out := run(newStand(), []string{"no"}, urExitFailed, "replace", "personal")
		if !strings.Contains(out, "google ends no single sign-in") || !strings.Contains(out, page) {
			t.Errorf("a service that keeps the old sign-in at %q: %q", page, out)
		}
	}
	google.KeepsOld, google.Page = false, ""

	stand := newStand()
	run(stand, []string{"no"}, urExitFailed, "replace", "personal")
	run(stand, []string{"no"}, urExitFailed, "replace", "home", "--done")
	run(stand, []string{"yes"}, urExitFailed, "replace", "home")
	if sent := acts(stand); len(sent) != 0 {
		t.Fatalf("without a yes ur sent %v", sent)
	}
	stand.underHarness = true
	run(stand, []string{"yes"}, urExitFailed, "replace", "personal")
	run(stand, []string{"yes"}, urExitFailed, "replace", "home", "--done")
	if sent := acts(stand); len(sent) != 0 {
		t.Fatalf("under a harness %v ran", sent)
	}

	stand = newStand()
	run(stand, []string{"yes"}, urExitOk, "replace", "personal")
	params := &sidecar.DaemonConnectionConnectParams{}
	stand.sent(t, 1, params)
	if sent := acts(stand); !slices.Equal(sent, []string{sidecar.DaemonMethodConnectionsConnect}) || params.Purpose != sidecar.ConnectPurposeReplace ||
		params.RepoId == nil || *params.RepoId != google.RepoId {
		t.Fatalf("replaced by %v: %+v", sent, params)
	}
	stand = newStand()
	run(stand, []string{"yes"}, urExitOk, "replace", "home", "--done")
	dismissed := &sidecar.DaemonConnectionReplaceDismissParams{}
	stand.sent(t, 1, dismissed)
	if sent := acts(stand); !slices.Equal(sent, []string{sidecar.DaemonMethodConnectionsReplaceDismiss}) || dismissed.RepoId != calendar.RepoId {
		t.Fatalf("the person's word was sent as %v: %+v", sent, dismissed)
	}
}

// ur disconnect --all shows every connection, its links and every plan login before it asks; a no ends nothing; a yes sends
// exactly what was shown, confirmed; a login its company would not end is shown and asked about again, and only a second
// yes goes on anyway. A login this device has no copy of stays, and the command says where it ends.
func TestUrDisconnectAllEndsWhatItShowed(t *testing.T) {
	stand := newTestUrConnectionsStand()
	cli, output, tty := testUrConnectionsCli(t, stand, []string{"no"})
	if code := cli.main(context.Background(), []string{"ur", "disconnect", "--all"}); code != urExitFailed {
		t.Fatalf("a no: exit %d", code)
	}
	if calls, _, _ := stand.recorded(); !slices.Equal(calls, []string{sidecar.DaemonMethodConnectionsLeavePlan}) {
		t.Fatalf("a no called %v", calls)
	}
	shown := output.stdout.String()
	for _, words := range []string{"disconnect  personal: google as bo@mail.example", "removes the calendar link work (Work)",
		"plan        chatgpt as bo@plan.example: ended at the company from this device", "plan        grok as bo: removed here",
		"calendar link home: revoke it at account.example"} {
		if !strings.Contains(shown, words) {
			t.Errorf("the plan does not say %q:\n%s", words, shown)
		}
	}
	if !strings.Contains(tty.written.String(), "End all of these on all your devices") {
		t.Fatalf("the terminal was asked %q", tty.written.String())
	}

	stand = newTestUrConnectionsStand()
	plan := stand.replies[sidecar.DaemonMethodConnectionsLeavePlan][0].(*sidecar.ConnectionLeavePlan)
	partly := &sidecar.ConnectionLeaving{Plans: []*sidecar.PlanEnded{{PlanId: sidecar.PlanIdChatGpt, How: sidecar.PlanEndRevoked}}}
	stand.replies[sidecar.DaemonMethodConnectionsLeave] = []any{
		&sidecar.DaemonConnectionRefusalReply{Refusal: &sidecar.DaemonConnectionRefusal{Code: sidecar.DaemonConnectionCodeNotRevoked}, Left: partly},
		stand.replies[sidecar.DaemonMethodConnectionsLeave][0],
	}
	cli, output, _ = testUrConnectionsCli(t, stand, []string{"yes", "yes"})
	if code := cli.main(context.Background(), []string{"ur", "disconnect", "--all"}); code != urExitOk {
		t.Fatalf("a yes: exit %d: %s", code, output.stderr.String())
	}
	calls, confirmed, _ := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodConnectionsLeavePlan, sidecar.DaemonMethodConnectionsLeave, sidecar.DaemonMethodConnectionsLeave}) ||
		confirmed[0] || !confirmed[1] || !confirmed[2] {
		t.Fatalf("a yes called %v confirmed %v", calls, confirmed)
	}
	first, second := &sidecar.DaemonConnectionLeaveParams{}, &sidecar.DaemonConnectionLeaveParams{}
	stand.sent(t, 1, first)
	stand.sent(t, 2, second)
	if !slices.Equal(first.RepoIds, []sidecar.Id{plan.Connections[0].RepoId, plan.Plans[0].RepoId, plan.Plans[1].RepoId}) ||
		!slices.Equal(first.LinkRepoIds, []sidecar.Id{plan.Connections[0].Links[0].RepoId}) || first.Anyway || !second.Anyway {
		t.Fatalf("the leaves sent %+v then %+v", first, second)
	}
	out := output.stdout.String()
	for _, words := range []string{"not ended   chatgpt", "disconnected personal", "removed the calendar link work", "Disconnected chatgpt.", "Remove the app on the company's",
		"still a member of this network"} {
		if !strings.Contains(out, words) {
			t.Errorf("the leave did not say %q:\n%s", words, out)
		}
	}

	stand = newTestUrConnectionsStand()
	stand.replies[sidecar.DaemonMethodConnectionsLeave] = []any{&sidecar.DaemonConnectionRefusalReply{
		Refusal: &sidecar.DaemonConnectionRefusal{Code: sidecar.DaemonConnectionCodeNoCopy},
		Left:    &sidecar.ConnectionLeaving{Plans: []*sidecar.PlanEnded{{PlanId: sidecar.PlanIdChatGpt, NoCopy: true}}}}}
	cli, output, _ = testUrConnectionsCli(t, stand, []string{"yes"})
	if code := cli.main(context.Background(), []string{"ur", "disconnect", "--all"}); code != urExitFailed {
		t.Fatalf("a login with no copy here: exit %d", code)
	}
	if !strings.Contains(output.stdout.String(), "chatgpt: this device holds no copy of its login yet") || !strings.Contains(output.stderr.String(), "from another of your devices") {
		t.Fatalf("a login with no copy here printed %q and %q", output.stdout.String(), output.stderr.String())
	}
}

// With no connection and no login there is nothing to ask and nothing to end.
func TestUrDisconnectAllWithNothing(t *testing.T) {
	stand := newTestUrConnectionsStand()
	stand.replies[sidecar.DaemonMethodConnectionsLeavePlan] = []any{&sidecar.ConnectionLeavePlan{}}
	cli, output, tty := testUrConnectionsCli(t, stand, []string{"yes"})
	if code := cli.main(context.Background(), []string{"ur", "disconnect", "--all"}); code != urExitOk {
		t.Fatalf("nothing to end: exit %d: %s", code, output.stderr.String())
	}
	if calls, _, _ := stand.recorded(); !slices.Equal(calls, []string{sidecar.DaemonMethodConnectionsLeavePlan}) || tty.written.Len() != 0 ||
		!strings.Contains(output.stdout.String(), "no connected service and no plan login") {
		t.Fatalf("nothing to end called %v, asked %q, printed %q", calls, tty.written.String(), output.stdout.String())
	}
}
