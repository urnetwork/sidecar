// A command whose halves are the daemon's and the api's acts on one network or on none (cmd_admin_same_network.go): over
// a fake issuer and api that sign the person in to whichever network a test says, by the loopback and the device grant.

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The network the stand-in daemons act on, whatever a call names.
var testUrAdminNetworkId = sidecar.Id{0x5e, 0x01}

func (self *testUrAdminMembersTarget) adminNetwork(hello *sidecar.DaemonHello, network string) (*urAdminNetworkReply, error) {
	return &urAdminNetworkReply{NetworkId: &testUrAdminNetworkId, Name: network}, nil
}

func (self *testUrAclTarget) adminNetwork(hello *sidecar.DaemonHello, network string) (*urAdminNetworkReply, error) {
	return &urAdminNetworkReply{NetworkId: &testUrAdminNetworkId, Name: network}, nil
}

// A synthetic admin token with claims as its payload, which only the api would verify.
func testUrAdminToken(claims string) string {
	encode := func(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }
	return encode(`{"alg":"none","typ":"at+jwt"}`) + "." + encode(claims) + "." + encode("a synthetic signature")
}

func testUrAdminTokenOf(networkId sidecar.Id) string {
	return testUrAdminToken(`{"aud":["api"],"network_id":"` + networkId.String() + `"}`)
}

// A fake issuer and api: every sign-in is approved and answered with token, and every command with answer.
type testUrSignIn struct {
	server   *httptest.Server
	terminal *bytes.Buffer

	stateLock sync.Mutex
	token     string
	answer    string
	// the sign-ins answered, and the commands the api was sent
	signIns  int
	commands []string
}

func (self *testUrSignIn) serve(w http.ResponseWriter, r *http.Request) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	origin := self.server.URL
	switch r.URL.Path {
	case "/.well-known/oauth-authorization-server":
		json.NewEncoder(w).Encode(map[string]string{
			"issuer": origin, "authorization_endpoint": origin + "/authorize", "token_endpoint": origin + "/oauth/token",
			"device_authorization_endpoint": origin + "/oauth/device_authorization",
		})
	case "/oauth/device_authorization":
		json.NewEncoder(w).Encode(map[string]any{
			"device_code": testUrcliDeviceCode, "user_code": testUrcliUserCode, "verification_uri": "https://auth.example/device", "expires_in": 600, "interval": 5,
		})
	case "/oauth/token":
		self.signIns += 1
		json.NewEncoder(w).Encode(map[string]any{"access_token": self.token, "token_type": "DPoP", "expires_in": 3600, "scope": "all"})
	default:
		self.commands = append(self.commands, r.Method+" "+r.URL.Path)
		w.Write([]byte(self.answer))
	}
}

// Has the next sign-ins get token, and answers what the api was sent and how many sign-ins there were since the last.
func (self *testUrSignIn) next(token string) (commands []string, signIns int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	commands, signIns = self.commands, self.signIns
	self.token, self.commands, self.signIns = token, nil, 0
	return commands, signIns
}

// Installs the fake for ur-cli's two grants: the browser goes straight back to the loopback listener.
func installTestUrSignIn(t *testing.T) *testUrSignIn {
	t.Helper()
	fake := &testUrSignIn{terminal: &bytes.Buffer{}}
	fake.server = httptest.NewTLSServer(http.HandlerFunc(fake.serve))
	t.Cleanup(fake.server.Close)
	browser := func(authorizationUrl string) error {
		page, err := url.Parse(authorizationUrl)
		if err != nil {
			return err
		}
		query := page.Query()
		redirect := url.Values{"iss": {fake.server.URL}, "code": {"synthetic-code"}, "state": {query.Get("state")}}
		go func() {
			if response, err := http.Get(query.Get("redirect_uri") + "?" + redirect.Encode()); err == nil {
				response.Body.Close()
			}
		}()
		return nil
	}
	env := func() *urcliEnv {
		return &urcliEnv{
			settings: defaultUrcliSettings(), issuer: fake.server.URL, apiOrigin: fake.server.URL, httpClient: fake.server.Client(),
			openBrowser: browser, random: rand.Reader, now: time.Now, out: fake.terminal,
		}
	}
	previous, previousDevice := newUrcliEnv, newUrcliDeviceEnv
	t.Cleanup(func() { newUrcliEnv, newUrcliDeviceEnv = previous, previousDevice })
	newUrcliEnv = func(cli *urCli) (*urcliEnv, error) { return env(), nil }
	newUrcliDeviceEnv = func(cli *urCli) (*urcliDeviceEnv, error) {
		return &urcliDeviceEnv{
			urcliEnv: env(), device: defaultUrcliDeviceSettings(),
			wait: func(ctx context.Context, timeout time.Duration) error { return ctx.Err() },
		}, nil
	}
	return fake
}

// Every command with a half in the daemon and one at the api, under a sign-in for another network than the daemon's or
// one that names none, does nothing in either: the token is not used, the daemon is asked for no act, and ur names both
// networks. The terminal named the daemon's before the page opened. Signed in to that one, each does both halves. It
// holds with --network and, where the daemon hosts one network, without.
func TestASignInForAnotherNetworkDoesNothing(t *testing.T) {
	const email = "cleo@acme.example"
	memberId := sidecar.NewId()
	directory := `{"members":[{"member_id":"` + memberId.String() + `","email":"` + email + `","role":"member"}]}`
	policy := testUrAclPolicyFile(t, `{"grants":[{"src":["user:`+email+`"],"dst":["autogroup:self"],"allow":["dial"]}]}`)

	members := &testUrAdminMembersTarget{plan: &sidecar.MemberRevokePlan{Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, Signatures: 1}}
	membersPath := startTestControlDaemon(t, members, nil).socketPath
	membersDid := func() int { return len(members.signs) + len(members.issues) }

	acl := &testUrAclTarget{needMembers: []string{email}, plan: &sidecar.AclSavePlan{
		Tests: &sidecar.AclPolicyTestReport{}, Preview: &sidecar.AclSavePreview{}, Digest: [32]byte{91},
	}}
	aclPath := startTestControlDaemon(t, acl, nil).socketPath
	aclDid := func() int { return len(acl.saved) }

	var rolesLock sync.Mutex
	rolesSaved := 0
	rolesPath := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		methods := append(urAdminNetworkMethods(acl), &sidecar.DaemonMethod{
			Name: urMethodAdminRolesPlan,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.TeamRoleRequest{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				if len(params.Members) == 0 {
					return &sidecar.TeamRolePlanAnswer{NeedMembers: []string{email}}, nil
				}
				return &sidecar.TeamRolePlanAnswer{Digest: strings.Repeat("ab", 32), Role: testUrAdminRole(), Rules: &sidecar.AclSavePreviewAnswer{}}, nil
			},
		}, &sidecar.DaemonMethod{
			Name: urMethodAdminRolesSave, Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				rolesLock.Lock()
				defer rolesLock.Unlock()
				rolesSaved += 1
				return &sidecar.TeamRoleSaveAnswer{EntryVersion: 41}, nil
			},
		})
		for _, method := range methods {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	}).socketPath
	rolesDid := func() int {
		rolesLock.Lock()
		defer rolesLock.Unlock()
		return rolesSaved
	}

	enclave := &testUrEnclaveLaunch{needsKey: true}
	enclavePath := enclave.daemon(t).socketPath
	enclaveDid := func() int {
		if launched, _ := enclave.result(); launched != nil {
			return 1
		}
		return 0
	}
	keyCommand, err := sidecar.EnclaveIndexerKeyCommand(enclave.id, nil)
	if err != nil {
		t.Fatal(err)
	}

	invited := `{"invite_id":"i-1","invite_bearer":"synthetic-bearer","expire_time":"2026-12-31T09:00:00Z"}`
	fake := installTestUrSignIn(t)
	for _, one := range []struct {
		args       []string
		socketPath string
		networkId  sidecar.Id
		answer     string
		command    string
		did        func() int
	}{
		{[]string{"admin", "members", "invite", email, "--network=alpha"}, membersPath, testUrAdminNetworkId, invited, "POST /network/member-invite", membersDid},
		{[]string{"admin", "members", "invite", email, "--device"}, membersPath, testUrAdminNetworkId, invited, "POST /network/member-invite", membersDid},
		{[]string{"admin", "members", "remove", memberId.String(), "--network=alpha", "--device"}, membersPath, testUrAdminNetworkId, `{}`, "POST /network/member-remove", membersDid},
		{[]string{"admin", "members", "remove", memberId.String()}, membersPath, testUrAdminNetworkId, `{}`, "POST /network/member-remove", membersDid},
		{[]string{"acl", "push", policy, "--network=alpha"}, aclPath, testUrAdminNetworkId, directory, "GET /network/members", aclDid},
		{[]string{"acl", "push", policy}, aclPath, testUrAdminNetworkId, directory, "GET /network/members", aclDid},
		{[]string{"admin", "roles", "add", "contractors", "--range=/24", "--person=" + email, "--reach=tag:build#tcp:22"}, rolesPath,
			testUrAdminNetworkId, directory, "GET /network/members", rolesDid},
		{[]string{"enclave", "create", "mail", "--provider=cathedral", "--shape=cpu-1", "--role=indexer", "--network=work"}, enclavePath,
			enclave.networkId, `{"auth_key":"a synthetic key"}`, keyCommand.Method + " " + keyCommand.Path, enclaveDid},
	} {
		line := strings.Join(one.args, " ")
		fake.answer = one.answer
		before, other := one.did(), sidecar.NewId()
		run := func(token string) (code int, commands []string, signIns int, said string) {
			fake.next(token)
			fake.terminal.Reset()
			cli, _, stderr := newTestUrCli(one.socketPath)
			cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
			code = cli.main(t.Context(), append([]string{"ur"}, one.args...))
			commands, signIns = fake.next("")
			return code, commands, signIns, stderr.String()
		}
		for name, signIn := range map[string]struct {
			token string
			names []string
		}{
			"another network's":        {testUrAdminTokenOf(other), []string{one.networkId.String(), other.String()}},
			"one that names none":      {testUrAdminToken(`{"aud":["api"]}`), []string{one.networkId.String()}},
			"one that names no id":     {testUrAdminToken(`{"network_id":"alpha"}`), []string{one.networkId.String()}},
			"one that names a zero id": {testUrAdminTokenOf(sidecar.Id{}), []string{one.networkId.String()}},
			"one that does not read":   {"synthetic-admin-token", []string{one.networkId.String()}},
		} {
			code, commands, signIns, said := run(signIn.token)
			if code == urExitOk || signIns != 1 || len(commands) != 0 || one.did() != before {
				t.Errorf("ur %s, the sign-in %s: exit %d after %d sign-ins, the api was sent %q and the daemon did %d: %s",
					line, name, code, signIns, commands, one.did()-before, said)
			}
			for _, words := range append(signIn.names, "nothing was done") {
				if !strings.Contains(said, words) {
					t.Errorf("ur %s, the sign-in %s: the refusal lacks %q: %s", line, name, words, said)
				}
			}
			if shown, _, _ := strings.Cut(fake.terminal.String(), "https://"); !strings.Contains(shown, one.networkId.String()) {
				t.Errorf("ur %s opened the page before it named the network: %s", line, fake.terminal)
			}
		}
		code, commands, signIns, said := run(testUrAdminTokenOf(one.networkId))
		if code != urExitOk || signIns != 1 || !slices.Equal(commands, []string{one.command}) || one.did() != before+1 {
			t.Errorf("ur %s, signed in to the daemon's network: exit %d after %d sign-ins, the api was sent %q and the daemon did %d: %s",
				line, code, signIns, commands, one.did()-before, said)
		}
	}
}

// A login into a network this device holds, one named or one whose lost keys it starts over, takes a sign-in for that
// network alone: another's makes no key, starts nothing over and enrolls nothing, by either grant and in --recover. The
// network's own does it all.
func TestALoginIntoANetworkTakesNoOthersSignIn(t *testing.T) {
	fake := installTestUrSignIn(t)
	fake.answer = `{"auth_key_id":"` + sidecar.NewId().String() + `","auth_key":"` + newTestUrcliAuthKey(t) + `"}`
	oldId := sidecar.NewId()
	lost := urNetworkStatus{NetworkId: sidecar.NewId(), Name: "k7q2m9", SidecarId: &oldId, State: string(sidecar.SidecarStateUnenrolled), Reason: string(sidecar.SidecarReasonKeystoreLost)}
	online := urNetworkStatus{NetworkId: sidecar.NewId(), Name: "m4x8p3", SidecarId: &oldId, State: string(sidecar.SidecarStateOnline)}
	startsOver := []string{"start over " + lost.NetworkId.String(), "enroll " + lost.NetworkId.String()}
	for _, one := range []struct {
		args    []string
		network urNetworkStatus
		answers []string
		want    []string
	}{
		{[]string{"login"}, lost, []string{"y"}, startsOver},
		{[]string{"login", "--device"}, lost, []string{"y"}, startsOver},
		{[]string{"login", "--recover"}, lost, []string{"y", testUrRecoveryWords(t)}, append(slices.Clone(startsOver), "recover "+lost.NetworkId.String())},
		{[]string{"login", "--network=" + online.Name}, online, nil, []string{"enroll " + online.Name}},
		{[]string{"login", "--network=" + online.Name, "--device"}, online, nil, []string{"enroll " + online.Name}},
	} {
		line := strings.Join(one.args, " ")
		other := sidecar.NewId()
		run := func(token string) (code int, calls []string, commands []string, said string) {
			cli, _, _, state, _ := testInstallBatch(t, one.answers...)
			testInstallFile(t, filepath.Join(state, "sidecar.json"), "{}", 0o600)
			target := &testUrLostRecoverTarget{testUrStartOverTarget: testUrStartOverTarget{
				testUrSetupTarget: testUrSetupTarget{
					testUrDaemonTarget: testUrDaemonTarget{statusValue: sidecar.SidecarStatus{State: sidecar.SidecarStateUnenrolled, Reason: sidecar.SidecarReasonKeystoreLost}},
					networks:           []urNetworkStatus{one.network},
				},
				old: oldId,
			}}
			daemon := startTestControlDaemon(t, target, nil)
			stderr := &bytes.Buffer{}
			cli.stderr = stderr
			cli.socketPath = func(string) (string, error) { return daemon.socketPath, nil }
			cli.offerPresenceKey = nil
			cli.login, cli.loginDevice = urcliLogin, urcliDeviceLogin
			fake.next(token)
			code = cli.main(t.Context(), append([]string{"ur"}, one.args...))
			commands, _ = fake.next("")
			return code, target.calls, commands, stderr.String()
		}
		if code, calls, commands, said := run(testUrAdminTokenOf(other)); code == urExitOk || len(calls) != 0 || len(commands) != 0 ||
			!strings.Contains(said, "nothing was done") || !strings.Contains(said, other.String()) || !strings.Contains(said, one.network.NetworkId.String()) {
			t.Errorf("ur %s, signed in to another network: exit %d, the daemon did %q and the api was sent %q: %s", line, code, calls, commands, said)
		}
		if code, calls, commands, said := run(testUrAdminTokenOf(one.network.NetworkId)); code != urExitOk || !slices.Equal(calls, one.want) ||
			!slices.Equal(commands, []string{"POST /network/auth-keys"}) {
			t.Errorf("ur %s, signed in to its network: exit %d, the daemon did %q, want %q, and the api was sent %q: %s", line, code, calls, one.want, commands, said)
		}
	}
}

// A members target of a daemon that hosts no network yet, which would make a link all the same.
type testUrNoNetworkMembersTarget struct {
	testUrAdminMembersTarget
}

func (self *testUrNoNetworkMembersTarget) adminNetwork(hello *sidecar.DaemonHello, network string) (*urAdminNetworkReply, error) {
	return (&urDaemonNetwork{noSidecar: "nothing is enrolled"}).adminNetwork(hello, network)
}

// Where no daemon has a network, an invite is the api's alone, as before: the bearer is printed with why there is no link,
// and no daemon is asked for one, whatever it hosts by then. An invite that names a network is refused before the api is
// asked, and so is every removal, which needs the daemon's half.
func TestAnInviteWithNoNetworkHereAsksNoDaemonForItsLink(t *testing.T) {
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
		return `{"invite_id":"i-1","invite_bearer":"synthetic-bearer","expire_time":"2026-12-31T09:00:00Z"}`
	})
	target := &testUrNoNetworkMembersTarget{}
	target.plan = &sidecar.MemberRevokePlan{Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, Signatures: 1}
	cli, stdout, stderr := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	invite := []string{"ur", "admin", "members", "invite", "new.person@example.com"}
	if code := cli.main(t.Context(), invite); code != urExitOk || len(*runs) != 1 || (*runs)[0].network != nil || len(target.issues) != 0 ||
		!strings.Contains(stdout.String(), "for the person alone: synthetic-bearer\n") || !strings.Contains(stdout.String(), "nothing is enrolled") {
		t.Errorf("an invite with no network here: exit %d, %d runs, %d links: %s%s", code, len(*runs), len(target.issues), stdout, stderr)
	}
	for _, args := range [][]string{
		append(slices.Clone(invite), "--network=alpha"),
		{"ur", "admin", "members", "remove", sidecar.NewId().String()},
		{"ur", "admin", "members", "remove", sidecar.NewId().String(), "--lose-inboxes"},
	} {
		stderr.Reset()
		if code := cli.main(t.Context(), args); code == urExitOk || len(*runs) != 1 || len(target.issues) != 0 || len(target.signs) != 0 ||
			!strings.Contains(stderr.String(), "nothing is enrolled") {
			t.Errorf("%s: exit %d, %d runs, %d links, signs %v: %s", strings.Join(args, " "), code, len(*runs), len(target.issues), target.signs, stderr)
		}
	}
}

// The daemon's own answer: why where it hosts none, the only one hosted where none is named, and with several the refusal
// that lists them; a network it does not host is refused, named or not.
func TestTheDaemonNamesTheNetworkItWouldActOn(t *testing.T) {
	daemon := startTestUrDaemon(t, shortTestDirectory(t), nil).daemon
	target := &urDaemonNetwork{daemon: daemon}
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}
	refused := func(network string, reason string) {
		t.Helper()
		var refusal *sidecar.DaemonNetworkError
		if reply, err := target.adminNetwork(hello, network); !errors.As(err, &refusal) || refusal.Reason != reason {
			t.Errorf("network %q: %+v, %v, want it refused as %s", network, reply, err, reason)
		}
	}
	if reply, err := target.adminNetwork(hello, ""); err != nil || reply.NetworkId != nil || reply.None == "" {
		t.Errorf("a daemon that hosts none: %+v, %v", reply, err)
	}
	refused(sidecar.NewId().String(), "none")
	hosted := []sidecar.Id{sidecar.NewId(), sidecar.NewId()}
	for i, networkId := range hosted {
		// it holds nothing a daemon's close could close
		defer daemon.RemoveSidecar(networkId)
		if err := daemon.AddSidecar(networkId, &sidecar.Sidecar{}); err != nil {
			t.Fatal(err)
		}
		if reply, err := target.adminNetwork(hello, networkId.String()); err != nil || reply.NetworkId == nil || *reply.NetworkId != networkId {
			t.Errorf("a hosted network by its id: %+v, %v", reply, err)
		}
		if reply, err := target.adminNetwork(hello, ""); i == 0 && (err != nil || reply.NetworkId == nil || *reply.NetworkId != networkId) {
			t.Errorf("the only network hosted: %+v, %v", reply, err)
		}
	}
	refused("", "ambiguous")
	refused(sidecar.NewId().String(), "unknown")
}
