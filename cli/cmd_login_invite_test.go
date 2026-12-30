// ur login --invite, ur admin members invite and what ur approve reads for them (cmd_login_invite.go,
// cmd_admin_invite.go, cmd_approve.go). api and the daemon's members methods are stand-ins that keep what they were sent;
// the daemon's own half is sidecartest's member_invite_daemon_test.go and member_joins_read_test.go.
package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A bearer in api's form, of a fresh invite.
func newTestUrInviteBearer(t *testing.T) string {
	t.Helper()
	encoding := base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	inviteId, secret := sidecar.NewId(), make([]byte, 32)
	rand.Read(secret)
	return "ur-invite-" + encoding.EncodeToString(inviteId.Bytes()) + "-" + encoding.EncodeToString(secret)
}

func newTestUrInviter() *sidecar.DaemonMembersInviterReply {
	fill := func(value byte) []byte { return bytes.Repeat([]byte{value}, 32) }
	return &sidecar.DaemonMembersInviterReply{
		GenesisSha256: fill(1), PinVersion: 7, PinChain: fill(2), SidecarId: sidecar.NewId(), IdentityPublicKey: bytes.Repeat([]byte{3}, bridge.SigningPublicKeySize), NetworkId: sidecar.NewId(),
	}
}

// A whole link, as an inviting device makes one.
func newTestUrInviteLink(t *testing.T) string {
	t.Helper()
	link, err := newTestUrInviter().Inviter().Link(newTestUrInviteBearer(t))
	if err != nil {
		t.Fatal(err)
	}
	return link
}

// The daemon's members methods, each call kept in order and answered by the test.
type testUrMembers struct {
	stateLock sync.Mutex
	calls     []*testUrMembersCall
	// a method's reply, or the error it refuses with; a method with neither answers nothing
	replies map[string]any
}

type testUrMembersCall struct {
	method    string
	confirmed bool
	params    json.RawMessage
}

func (self *testUrMembers) register(t *testing.T, daemon *sidecar.Daemon) {
	t.Helper()
	for name, confirm := range map[string]bool{
		sidecar.DaemonMethodMembersInviter: false, sidecar.DaemonMethodMembersInviteKeep: true, sidecar.DaemonMethodMembersJoinsRead: false,
		sidecar.DaemonMethodMembersJoinAsk: true, sidecar.DaemonMethodMembersJoinState: false, sidecar.DaemonMethodMembersInviteForget: true,
	} {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.calls = append(self.calls, &testUrMembersCall{method: name, confirmed: call.Confirmed, params: slices.Clone(call.Params)})
			if err, refused := self.replies[name].(error); refused {
				return nil, err
			}
			return self.replies[name], nil
		}}); err != nil {
			t.Fatal(err)
		}
	}
}

// The params of the only call of method, nil for none.
func (self *testUrMembers) call(t *testing.T, method string, params any) bool {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	found := []*testUrMembersCall{}
	for _, call := range self.calls {
		if call.method == method {
			found = append(found, call)
		}
	}
	if len(found) == 0 {
		return false
	}
	if len(found) != 1 || json.Unmarshal(found[0].params, params) != nil {
		t.Fatalf("%d calls of %s", len(found), method)
	}
	return true
}

// Enrolls into one network, which a Team's link leads to.
type testUrInvitedTarget struct {
	testUrDaemonTarget
	networkId sidecar.Id
	// what each enrollment vouched for
	anchors []*sidecar.SidecarEnrollAnchor
}

func (self *testUrInvitedTarget) enroll(ctx context.Context, credential *sidecar.SidecarEnrollCredential, network string) (*urEnrollReply, error) {
	reply, err := self.testUrDaemonTarget.enroll(ctx, credential, network)
	if err == nil {
		self.anchors = append(self.anchors, credential.Anchor)
		reply.NetworkId, reply.Network = &self.networkId, "team"
	}
	return reply, err
}

func startTestUrMembersDaemon(t *testing.T, target urDaemonTarget, members *testUrMembers) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
		members.register(t, daemon)
	})
}

// The person signs in once for the accept alone: it names the invite and the bearer's hash, with the bearer in its header.
// The key it answers enrolls the device, which then asks to be let in with the whole link. Nothing shows the link, the
// address that the browser opens among it.
func TestLoginWithAnInviteJoinsTheTeamAndAsksToBeLetIn(t *testing.T) {
	link, memberId, networkId := newTestUrInviteLink(t), sidecar.NewId(), sidecar.NewId()
	bearer, _, _ := strings.Cut(link, "#")
	invite, err := sidecar.ParseMemberInvite(link, nil)
	if err != nil {
		t.Fatal(err)
	}
	fake := newTestUrcliServer(t)
	fake.dropCommandCount = 1
	bearerSha256 := sha256.Sum256([]byte(invite.Bearer()))
	fake.commandPath, fake.scope = "/network/member-invite-accept", "all"
	fake.commandBody = `{"bearer_sha256":"` + hex.EncodeToString(bearerSha256[:]) + `","invite_id":"` + invite.InviteId().String() + `"}`
	fake.commandHeader = http.Header{"X-Ur-Invite-Bearer": {invite.Bearer()}}
	fake.answer = map[string]any{"network_id": networkId, "member_id": memberId, "invited_role": "member", "auth_key": fake.authKey}
	terminal := installTestUrcliEnv(t, fake, true)
	// what the browser gets, which a page, its history and whoever serves it can read
	opened := []string{}
	previous := newUrcliEnv
	newUrcliEnv = func(cli *urCli) (*urcliEnv, error) {
		env, err := previous(cli)
		if err != nil {
			return nil, err
		}
		open := env.openBrowser
		env.openBrowser = func(authorizationUrl string) error {
			address, err := url.QueryUnescape(authorizationUrl)
			opened = append(opened, authorizationUrl, address)
			return errors.Join(err, open(authorizationUrl))
		}
		return env, nil
	}
	t.Cleanup(func() { newUrcliEnv = previous })

	target, members := &testUrInvitedTarget{networkId: networkId}, &testUrMembers{replies: map[string]any{}}
	daemon := startTestUrMembersDaemon(t, target, members)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "login", "--invite=" + link}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if fake.commandCount != 2 || len(target.authKeys) != 1 || target.authKeys[0] != fake.authKey {
		t.Fatalf("%d commands, %d keys", fake.commandCount, len(target.authKeys))
	}
	// the device is held to the link's log before it reads the network's
	if want := invite.Fragment().EnrollAnchor(); !reflect.DeepEqual(target.anchors, []*sidecar.SidecarEnrollAnchor{want}) {
		t.Errorf("enrolled under the anchors %+v, not the link's %+v", target.anchors, want)
	}
	asked := &sidecar.DaemonMembersJoinAskParams{}
	if !members.call(t, sidecar.DaemonMethodMembersJoinAsk, asked) || asked.Link != link || asked.MemberId != memberId || asked.Network != networkId.String() {
		t.Fatalf("asked %t for the member %t in %s", asked.Link == link, asked.MemberId == memberId, asked.Network)
	}
	if !strings.Contains(stdout.String(), "The person who invited you lets this device in") {
		t.Errorf("ur login says %q", stdout)
	}
	if len(opened) != 2 {
		t.Fatalf("%d addresses opened", len(opened)/2)
	}
	shown := stdout.String() + stderr.String() + terminal.String() + strings.Join(opened, "\n")
	for _, secret := range []string{link, bearer, strings.TrimPrefix(link, bearer+"#"), fake.authKey} {
		if secret == "" || strings.Contains(shown, secret) {
			t.Error("ur login shows a secret of the invite")
		}
	}
}

// Every answer that gives this device no key says what to do, and enrolls nothing.
func TestLoginWithAnInviteSaysWhyItIsNotIn(t *testing.T) {
	memberId := sidecar.NewId().String()
	for _, c := range []struct {
		name, answer, want string
	}{
		{name: "refused", answer: `{"error":{"message":"This invite was sent to another address."}}`, want: "the invite wasn't accepted: This invite was sent to another address."},
		{name: "no seat", answer: `{"member_id":"` + memberId + `","waiting_for_seat":true}`, want: "all its paid seats are taken"},
		{name: "a lost key", answer: `{"member_id":"` + memberId + `"}`, want: "Run the same command again for a new one"},
		{name: "no member", answer: `{"auth_key":"` + newTestUrcliAuthKey(t) + `"}`, want: "names no membership"},
		{name: "no key's form", answer: `{"member_id":"` + memberId + `","auth_key":"synthetic"}`, want: "holds no auth key"},
	} {
		t.Log(c.name)
		target, members := &testUrInvitedTarget{}, &testUrMembers{}
		cli, _, stderr := newTestUrCli(startTestUrMembersDaemon(t, target, members).socketPath)
		dropped := false
		cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
			key, err := invite.authKey([]byte(c.answer))
			return key, func() { dropped = true }, err
		}
		if code := cli.main(t.Context(), []string{"ur", "login", "--invite=" + newTestUrInviteLink(t)}); code == urExitOk || !strings.Contains(stderr.String(), c.want) {
			t.Fatalf("exit %d: %q", code, stderr)
		}
		if len(target.authKeys) != 0 || len(members.calls) != 0 || !dropped {
			t.Errorf("%d keys, %d calls, dropped %t", len(target.authKeys), len(members.calls), dropped)
		}
	}
}

// An invite is taken as the apps send it, in a page's address, and by itself.
func TestLoginTakesTheLinkThatTheAppsSend(t *testing.T) {
	invite := newTestUrInviteLink(t)
	for _, sent := range []string{invite, "https://app.example/c#" + strings.Replace(invite, "#", "%23", 1), " https://app.example/c#" + strings.Replace(invite, "#", "%23", 1) + "\n"} {
		taken, err := newUrLoginInvite(sent)
		if err != nil {
			t.Fatalf("a whole link is refused: %v", err)
		}
		if alone, err := newUrLoginInvite(invite); err != nil || taken.invite.Bearer() != alone.invite.Bearer() || taken.invite.Fragment() == nil {
			t.Errorf("another invite is taken from the page's address: %v", err)
		}
	}
	for _, half := range []string{"https://app.example/c", "https://app.example/c#", "http://app.example/c#" + invite, "https://app.example/c#x" + invite} {
		if _, err := newUrLoginInvite(half); err == nil {
			t.Errorf("%q is taken for an invite", half[:min(len(half), 24)])
		}
	}
}

// A link that is not whole signs nobody in, and is not repeated.
func TestLoginRefusesHalfALink(t *testing.T) {
	bearer := newTestUrInviteBearer(t)
	for _, half := range []string{bearer, "synthetic-invite", newTestUrInviteLink(t) + "x"} {
		cli, _, stderr := newTestUrCli("")
		cli.login = func(context.Context, *urCli, *urLoginInvite) (string, func(), error) {
			t.Error("half a link asked for a sign-in")
			return "", nil, errors.New("synthetic")
		}
		if code := cli.main(t.Context(), []string{"ur", "login", "--invite=" + half}); code == urExitOk ||
			!strings.Contains(stderr.String(), "takes the whole link") || strings.Contains(stderr.String(), half) {
			t.Errorf("exit %d: %q", code, stderr)
		}
	}
}

// A device whose daemon keeps the join goes on, since the daemon sends it again. One that kept none fails, and a link of
// another network's genesis says so.
func TestLoginWithAnInviteThatCouldNotAsk(t *testing.T) {
	for _, c := range []struct {
		name  string
		ask   error
		state *sidecar.DaemonMembersJoinStateReply
		want  string
	}{
		{name: "kept", ask: errors.New("synthetic outage"), state: &sidecar.DaemonMembersJoinStateReply{Waits: true}},
		{name: "let in already", ask: errors.New("synthetic outage"), state: &sidecar.DaemonMembersJoinStateReply{LetIn: true}},
		{name: "not kept", ask: errors.New("synthetic outage"), state: &sidecar.DaemonMembersJoinStateReply{}, want: "couldn't ask to be let in"},
		{name: "another network", ask: sidecar.ErrSidecarAnchorMismatch, state: &sidecar.DaemonMembersJoinStateReply{}, want: "isn't the network your link was made for"},
	} {
		t.Log(c.name)
		target := &testUrInvitedTarget{networkId: sidecar.NewId()}
		members := &testUrMembers{replies: map[string]any{sidecar.DaemonMethodMembersJoinAsk: c.ask, sidecar.DaemonMethodMembersJoinState: c.state}}
		cli, _, stderr := newTestUrCli(startTestUrMembersDaemon(t, target, members).socketPath)
		cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
			invite.memberId = sidecar.NewId()
			return newTestUrcliAuthKey(t), func() {}, nil
		}
		code := cli.main(t.Context(), []string{"ur", "login", "--invite=" + newTestUrInviteLink(t)})
		if (code == urExitOk) != (c.want == "") || !strings.Contains(stderr.String(), c.want) {
			t.Errorf("exit %d: %q", code, stderr)
		}
	}
}

// ur admin members invite asks the daemon first, names its network in the one command, keeps the link here and shows it.
func TestAdminInviteShowsTheLinkItKept(t *testing.T) {
	inviter, bearer := newTestUrInviter(), newTestUrInviteBearer(t)
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
		return `{"invite_id":"` + sidecar.NewId().String() + `","invite_bearer":"` + bearer + `","expire_time":"2027-01-02T03:04:05Z"}`
	})
	members := &testUrMembers{replies: map[string]any{sidecar.DaemonMethodMembersInviter: inviter}}
	cli, stdout, stderr := newTestUrCli(startTestUrMembersDaemon(t, &testUrDaemonTarget{}, members).socketPath)
	args := []string{"ur", "admin", "members", "invite", "new.person@example.com", "--role=auditor", "--expire-days=3", "--device"}
	if code := cli.main(t.Context(), args); code != urExitOk || len(*runs) != 1 {
		t.Fatalf("exit %d, %d commands: %s", code, len(*runs), stderr)
	}
	run := (*runs)[0]
	body, err := sidecar.CanonicalJson(run.command.Body)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"email":"new.person@example.com","expire_days":3,"network_id":"` + inviter.NetworkId.String() + `","role":"auditor"}`
	if run.command.Method != http.MethodPost || run.command.Path != "/network/member-invite" || string(body) != want || !run.device || urcliCommandScope(run.command) != "all" {
		t.Errorf("%s %s %s, device %t", run.command.Method, run.command.Path, body, run.device)
	}
	kept := &sidecar.DaemonMembersInviteKeepParams{}
	if !members.call(t, sidecar.DaemonMethodMembersInviteKeep, kept) || kept.Email != "new.person@example.com" || kept.Role != int32(bridge.MemberRole_MEMBER_ROLE_AUDITOR) ||
		kept.ExpireAtMs != 1798859045000 || kept.Network != inviter.NetworkId.String() {
		t.Fatalf("kept for %q as %d until %d in %s", kept.Email, kept.Role, kept.ExpireAtMs, kept.Network)
	}
	invite, err := sidecar.ParseMemberInvite(kept.Link, nil)
	if err != nil || invite.Fragment() == nil || invite.Fragment().InviterSidecarId != inviter.SidecarId || !bytes.Equal(invite.Fragment().GenesisSha256, inviter.GenesisSha256) {
		t.Fatalf("the link: %v", err)
	}
	if strings.Count(stdout.String(), kept.Link) != 1 || !strings.Contains(stdout.String(), "as auditor, until 2027-01-02T03:04:05Z") {
		t.Errorf("ur shows %q", stdout)
	}
	if bytes.Contains(run.command.Body, []byte(strings.TrimPrefix(kept.Link, bearer))) {
		t.Error("api got the link's fragment")
	}
}

// No invite is made on a device that may let nobody in, and no link is shown that would let nobody in.
func TestAdminInviteThatLetsNobodyInShowsNoLink(t *testing.T) {
	bearer := newTestUrInviteBearer(t)
	for _, c := range []struct {
		name          string
		args          []string
		inviter, keep any
		answer        string
		runs          int
		want          string
	}{
		{name: "a device that may not", inviter: errors.New("synthetic refusal"), want: "synthetic refusal"},
		{name: "an unknown role", args: []string{"--role=queen"}, inviter: newTestUrInviter(), want: "--role takes one of owner, "},
		{name: "days with a letter", args: []string{"--expire-days=7x"}, inviter: newTestUrInviter(), want: `--expire-days takes a number of days: "7x"`},
		{name: "a refusal", inviter: newTestUrInviter(), answer: `{"error":{"message":"No seat is free."}}`, runs: 1, want: "No seat is free."},
		{name: "a lost answer", inviter: newTestUrInviter(), answer: `{"expire_time":"2027-01-02T03:04:05Z"}`, runs: 1, want: "Invite new.person@example.com again"},
		{name: "not kept", inviter: newTestUrInviter(), keep: errors.New("synthetic refusal"), answer: `{"invite_bearer":"` + bearer + `","expire_time":"2027-01-02T03:04:05Z"}`, runs: 1,
			want: "this device couldn't keep it"},
	} {
		t.Log(c.name)
		runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return c.answer })
		members := &testUrMembers{replies: map[string]any{sidecar.DaemonMethodMembersInviter: c.inviter, sidecar.DaemonMethodMembersInviteKeep: c.keep}}
		cli, stdout, stderr := newTestUrCli(startTestUrMembersDaemon(t, &testUrDaemonTarget{}, members).socketPath)
		code := cli.main(t.Context(), append([]string{"ur", "admin", "members", "invite", "new.person@example.com"}, c.args...))
		if code == urExitOk || !strings.Contains(stderr.String(), c.want) || len(*runs) != c.runs {
			t.Errorf("exit %d, %d commands: %q", code, len(*runs), stderr)
		}
		if shown := stdout.String() + stderr.String(); strings.Contains(shown, "ur-invite-") {
			t.Error("a link that lets nobody in is shown")
		}
	}
}

// ur approve reads the invited people's devices before it lists, once and not for one approval, and lists the rest when
// they can't be read.
func TestApproveReadsTheInvitedDevicesFirst(t *testing.T) {
	members := &testUrMembers{replies: map[string]any{sidecar.DaemonMethodMembersJoinsRead: &sidecar.DaemonMembersJoinsTakeReply{}}}
	cli, stdout, stderr := newTestUrCli(startTestUrMembersDaemon(t, &testUrApprovalsTarget{}, members).socketPath)
	if code := cli.main(t.Context(), []string{"ur", "approve"}); code != urExitOk || !members.call(t, sidecar.DaemonMethodMembersJoinsRead, &struct{}{}) ||
		!strings.Contains(stdout.String(), "nothing waits") || strings.Contains(stderr.String(), "invited") {
		t.Fatalf("exit %d, %d calls: %q %q", code, len(members.calls), stdout, stderr)
	}
	cli.main(t.Context(), []string{"ur", "approve", sidecar.NewId().String()})
	if len(members.calls) != 1 {
		t.Errorf("one approval read the joins: %d calls", len(members.calls))
	}

	members.replies[sidecar.DaemonMethodMembersJoinsRead] = errors.New("synthetic outage")
	stdout.Reset()
	stderr.Reset()
	if code := cli.main(t.Context(), []string{"ur", "approve"}); code != urExitOk || !strings.Contains(stdout.String(), "nothing waits") ||
		!strings.Contains(stderr.String(), "devices of people you invited can't be listed now") {
		t.Errorf("exit %d: %q %q", code, stdout, stderr)
	}
}

// ur admin members invites lists what is open, a page at a time, and shows nothing a terminal would act on.
func TestAdminInvitesLists(t *testing.T) {
	inviteId, inviterId, after := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	answer := `{"invites":[{"invite_id":"` + inviteId.String() + `","email":"new.person\u001b[2J@example.com","role":"it_admin","inviter_member_id":"` + inviterId.String() +
		`","expire_time":"2027-01-02T03:04:05Z"}],"more":true}`
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return answer })
	cli, stdout, stderr := newTestUrCli("")
	if code := cli.main(t.Context(), []string{"ur", "admin", "members", "invites", "--after=" + after.String()}); code != urExitOk || len(*runs) != 1 {
		t.Fatalf("exit %d, %d commands: %s", code, len(*runs), stderr)
	}
	command := (*runs)[0].command
	if command.Method != http.MethodGet || command.Path != "/network/member-invites" || string(command.Body) != `{"after":"`+after.String()+`"}` {
		t.Errorf("%s %s %s", command.Method, command.Path, command.Body)
	}
	if out := stdout.String(); !strings.Contains(out, inviteId.String()) || !strings.Contains(out, "as it admin, until 2027-01-02T03:04:05Z, invited by "+inviterId.String()) ||
		strings.Contains(out, "\x1b") || !strings.Contains(out, "--after="+inviteId.String()) {
		t.Errorf("ur shows %q", out)
	}
	answer = `{"invites":[]}`
	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "admin", "members", "invites"}); code != urExitOk || !strings.Contains(stdout.String(), "no invite is open") || len((*runs)[1].command.Body) != 0 {
		t.Errorf("none: exit %d: %q %s", code, stdout, (*runs)[1].command.Body)
	}
}

// ur admin members uninvite takes one back, and this computer forgets what it kept of it, or says that it couldn't. A
// refusal forgets nothing.
func TestAdminUninvite(t *testing.T) {
	inviteId := sidecar.NewId()
	for _, c := range []struct {
		name, answer, want string
		forget             any
		forgets, fails     bool
	}{
		{name: "taken back", answer: `{}`, forgets: true},
		{name: "not forgotten here", answer: `{}`, forget: errors.New("synthetic failure"), want: "wasn't erased", forgets: true},
		{name: "in already", answer: `{"error":{"message":"No.","code":"accepted"}}`, want: "ur admin members remove", fails: true},
		{name: "not open", answer: `{"error":{"message":"The invite is not open any more.","code":"not_open"}}`, want: "not open any more", fails: true},
	} {
		t.Log(c.name)
		runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return c.answer })
		members := &testUrMembers{replies: map[string]any{sidecar.DaemonMethodMembersInviteForget: c.forget}}
		cli, _, stderr := newTestUrCli(startTestUrMembersDaemon(t, &testUrDaemonTarget{}, members).socketPath)
		code := cli.main(t.Context(), []string{"ur", "admin", "members", "uninvite", inviteId.String()})
		if (code != urExitOk) != c.fails || !strings.Contains(stderr.String(), c.want) || len(*runs) != 1 {
			t.Fatalf("exit %d, %d commands: %q", code, len(*runs), stderr)
		}
		command, forgotten := (*runs)[0].command, &sidecar.DaemonMembersInviteForgetParams{}
		if command.Method != http.MethodPost || command.Path != "/network/member-invite-revoke" || string(command.Body) != `{"invite_id":"`+inviteId.String()+`"}` {
			t.Errorf("%s %s %s", command.Method, command.Path, command.Body)
		}
		if members.call(t, sidecar.DaemonMethodMembersInviteForget, forgotten) != c.forgets || c.forgets && forgotten.InviteId != inviteId {
			t.Errorf("forgets %s", forgotten.InviteId)
		}
	}
}
