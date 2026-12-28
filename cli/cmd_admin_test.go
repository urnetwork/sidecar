// ur admin's Team parts (TEAM-M6-08; D-TEAM-7): each command is one admin token's, by PKCE or with --device the device
// grant, its method, path and body exactly the command run; ur-cli asks all for a Team command and auth_keys for v0's
// key; ur admin members remove shows the plan, and on a yes the server's denial and then the MemberRevoke, which a no
// never reaches, and which a member the server denied already still gets; the act method is a Confirm one, so MCP
// and unconfirmed calls never reach it; ur admin idp add takes a client secret on the terminal alone and sends it
// after the consent; and an answer a replay gave without its credential says how to make another.

package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One command a test's ur-cli ran, the network its sign-in had to be for, and whether by the device grant.
type testUrAdminRun struct {
	command *sidecar.AdminCommand
	// what the daemon signed for it, nil for a command that takes nothing
	statement []byte
	network   *urAdminNetwork
	device    bool
}

// Replaces ur-cli's run for a test: each command is recorded, and answered by answer.
func installTestUrAdminRun(t *testing.T, answer func(command *sidecar.AdminCommand) string) *[]testUrAdminRun {
	t.Helper()
	runs := &[]testUrAdminRun{}
	previous := urAdminRunCommand
	urAdminRunCommand = func(ctx context.Context, cli *urCli, command *sidecar.AdminCommand, network *urAdminNetwork, device bool) ([]byte, error) {
		*runs = append(*runs, testUrAdminRun{command: command, network: network, device: device})
		return []byte(answer(command)), nil
	}
	previousSigned := urAdminRunSignedCommand
	urAdminRunSignedCommand = func(ctx context.Context, cli *urCli, command *sidecar.AdminCommand, network *urAdminNetwork, device bool, sign urAdminSign) ([]byte, error) {
		statement, err := sign(ctx)
		if err != nil {
			return nil, err
		}
		*runs = append(*runs, testUrAdminRun{command: command, statement: statement, network: network, device: device})
		return []byte(answer(command)), nil
	}
	t.Cleanup(func() { urAdminRunCommand, urAdminRunSignedCommand = previous, previousSigned })
	return runs
}

// Each Team command runs as exactly one token's command, its method, path and body the command; --device takes the
// device grant; ur-cli asks the all scope for each and auth_keys for v0's key alone; a model's refusal fails the run.
func TestEachAdminTeamCommandIsOneTokensCommand(t *testing.T) {
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
		switch command.Path {
		case "/network/members":
			return `{"members":[{"member_id":"` + sidecar.NewId().String() + `","role":"admin","email":"admin@example.com","reauth_deadline":"2026-12-31T09:00:00Z"}]}`
		case "/network/oauth-clients":
			if command.Method == "POST" {
				return `{"client_id":"ur-oauth-x","client_secret":"ur_sk_y","scopes":["auth_keys","logs:read"]}`
			}
			return `{"oauth_clients":[]}`
		}
		return `{}`
	})
	cli, stdout, _ := newTestUrCli("")
	oauthClientId := sidecar.NewId()
	cases := []struct {
		args   []string
		method string
		path   string
		body   map[string]any
		device bool
	}{
		{args: []string{"ur", "admin", "members"}, method: "GET", path: "/network/members"},
		{args: []string{"ur", "admin", "members", "list", "--device"}, method: "GET", path: "/network/members", device: true},
		{args: []string{"ur", "admin", "oauth-clients"}, method: "GET", path: "/network/oauth-clients"},
		{args: []string{"ur", "admin", "oauth-clients", "create", "--scopes=auth_keys,logs:read"}, method: "POST", path: "/network/oauth-clients",
			body: map[string]any{"scopes": []any{"auth_keys", "logs:read"}}},
		{args: []string{"ur", "admin", "oauth-clients", "revoke", oauthClientId.String()}, method: "POST", path: "/network/oauth-client-revoke",
			body: map[string]any{"oauth_client_id": oauthClientId.String()}},
		{args: []string{"ur", "admin", "scim-changes"}, method: "GET", path: "/network/scim-changes"},
	}
	for _, c := range cases {
		before := len(*runs)
		if code := cli.main(context.Background(), c.args); code != urExitOk {
			t.Errorf("%v: exit %d", c.args, code)
			continue
		}
		if len(*runs) != before+1 {
			t.Errorf("%v ran %d commands", c.args, len(*runs)-before)
			continue
		}
		run := (*runs)[len(*runs)-1]
		if run.command.Method != c.method || run.command.Path != c.path || run.device != c.device {
			t.Errorf("%v ran %s %s (device %v)", c.args, run.command.Method, run.command.Path, run.device)
		}
		if c.body == nil && len(run.command.Body) != 0 {
			t.Errorf("%v sent a body %s", c.args, run.command.Body)
		}
		if c.body != nil {
			body := map[string]any{}
			if err := json.Unmarshal(run.command.Body, &body); err != nil || len(body) != len(c.body) {
				t.Errorf("%v sent %s", c.args, run.command.Body)
			}
			for key, value := range c.body {
				if encoded, _ := json.Marshal(body[key]); string(encoded) != mustJson(t, value) {
					t.Errorf("%v sent %s = %s", c.args, key, encoded)
				}
			}
		}
		if urcliCommandScope(run.command) != "all" {
			t.Errorf("%v would ask %s", c.args, urcliCommandScope(run.command))
		}
	}
	if !strings.Contains(stdout.String(), "ur_sk_y") || !strings.Contains(stdout.String(), "admin@example.com signs in through the team's IdP by 2026-12-31T09:00:00Z\n") {
		t.Errorf("the output: %s", stdout.String())
	}
	login, err := urcliLoginCommand()
	if err != nil || urcliCommandScope(login) != "auth_keys" {
		t.Errorf("v0's key asks %s", urcliCommandScope(login))
	}
	// leaving a Team asks a scope that reaches nothing else
	if scope := urcliCommandScope(&sidecar.AdminCommand{Method: "POST", Path: "/network/member-leave"}); scope != "member_leave" {
		t.Errorf("leaving a Team asks %s", scope)
	}

	// a replay's answer carries no secret, which the server never keeps
	installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
		return `{"client_id":"ur-oauth-x","scopes":["auth_keys"]}`
	})
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "admin", "oauth-clients", "create", "--scopes=auth_keys"}); code != urExitOk || !strings.Contains(stdout.String(), "revoke this client and create another") {
		t.Errorf("a replayed creation: exit %d: %s", code, stdout.String())
	}

	refused := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
		return `{"error":{"message":"Only the team's Owners and Admins may manage its OAuth clients."}}`
	})
	if code := cli.main(context.Background(), []string{"ur", "admin", "oauth-clients", "create", "--scopes=all"}); code == urExitOk || len(*refused) != 1 {
		t.Errorf("a refusal: exit %d, %d runs", code, len(*refused))
	}
}

// Someone who waits for a paid seat is told from someone whose device waits to be let in, which an admin can do.
func TestAdminMembersTellsWhoWaitsForASeat(t *testing.T) {
	members := []map[string]any{}
	for _, member := range []map[string]any{
		{"email": "in@example.com"}, {"email": "device@example.com", "pending": true}, {"email": "seat@example.com", "pending": true, "waiting_for_seat": true},
		{"email": "out@example.com", "pending": true, "suspended": true},
		{"email": "idp@example.com", "pending": true, "suspended": true, "removal_waits": true},
	} {
		member["member_id"], member["role"] = sidecar.NewId(), "member"
		members = append(members, member)
	}
	installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return mustJson(t, map[string]any{"members": members}) })
	cli, stdout, stderr := newTestUrCli("")
	if code := cli.main(t.Context(), []string{"ur", "admin", "members"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 5 || !strings.HasSuffix(lines[0], " in@example.com") || !strings.HasSuffix(lines[1], " device@example.com (pending)") ||
		!strings.HasSuffix(lines[2], " seat@example.com (waits for a seat)") || !strings.HasSuffix(lines[3], " out@example.com (suspended)") ||
		!strings.HasSuffix(lines[4], " idp@example.com (suspended, and the removal waits for the admins)") {
		t.Errorf("ur admin members prints %q", lines)
	}
}

func mustJson(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// A daemon target whose member plan and signatures a test sets; pending answers a signed MemberRevoke whose post goes
// again.
type testUrAdminMembersTarget struct {
	testUrDaemonTarget
	plan    *sidecar.MemberRevokePlan
	signs   []sidecar.Id
	signed  []sidecar.Id
	loses   []bool
	pending bool
	// how long the person takes at the signature's presence prompt
	promptTime time.Duration
	// a change to the plan before its second read
	changePlan func(plan *sidecar.MemberRevokePlan)
	// what looking for the member answers, nil for plan, and how many looks answer so: 0 for every one
	planErr   error
	planErred int
	planned   int
	// what signing answers, nil for what looking does
	signErr error
	// how often the person was asked for their key: once by each hold, each act without one and each statement
	prompts int
	// the acts signed for the server alone, and what signing one answers
	acts   []*sidecar.MemberActSubject
	actErr error
	// the network each call named, by its method
	networks []string
}

func (self *testUrAdminMembersTarget) planMemberRevoke(ctx context.Context, network string, memberId sidecar.Id) (*sidecar.MemberRevokePlan, error) {
	self.networks = append(self.networks, urMethodAdminMemberPlan+" "+network)
	self.planned += 1
	if self.planErr != nil && (self.planErred == 0 || self.planned <= self.planErred) {
		return nil, self.planErr
	}
	if self.changePlan != nil && self.planned == 2 {
		self.changePlan(self.plan)
	}
	return self.planOf(memberId), nil
}

func (self *testUrAdminMembersTarget) planOf(memberId sidecar.Id) *sidecar.MemberRevokePlan {
	plan := *self.plan
	plan.MemberId = memberId
	return &plan
}

// Holds what signMemberRevoke signs, where the log can be read.
func (self *testUrAdminMembersTarget) holdMemberRemoval(ctx context.Context, network string, params *urMemberRevokeParams) (*urMemberHold, error) {
	self.networks = append(self.networks, urMethodAdminMemberHold+" "+network)
	if self.actErr != nil {
		return nil, self.actErr
	}
	self.prompts += 1
	time.Sleep(self.promptTime)
	hold := &urMemberHold{statement: []byte("removes " + params.MemberId.String()), notAfter: time.Now().Add(time.Minute)}
	if self.planErr == nil {
		hold.file = func(ctx context.Context) (*sidecar.MemberRevocation, error) {
			return self.fileMemberRevoke(params)
		}
	}
	return hold, nil
}

func (self *testUrAdminMembersTarget) signMemberAct(ctx context.Context, network string, subject *sidecar.MemberActSubject) ([]byte, error) {
	self.networks = append(self.networks, urMethodAdminMemberStatement+" "+network)
	if self.actErr != nil {
		return nil, self.actErr
	}
	self.prompts += 1
	self.acts = append(self.acts, subject)
	return []byte(subject.Kind.String() + " " + subject.MemberId.String()), nil
}

func (self *testUrAdminMembersTarget) signMemberRevoke(ctx context.Context, network string, params *urMemberRevokeParams) (*sidecar.MemberRevocation, error) {
	self.networks = append(self.networks, urMethodAdminMemberAct+" "+network)
	self.prompts += 1
	return self.fileMemberRevoke(params)
}

func (self *testUrAdminMembersTarget) fileMemberRevoke(params *urMemberRevokeParams) (*sidecar.MemberRevocation, error) {
	self.loses = append(self.loses, params.LoseInboxes)
	if self.signErr != nil {
		return nil, self.signErr
	}
	if self.planErr != nil && self.planErred == 0 {
		return nil, self.planErr
	}
	// a plan the person couldn't be shown is signed for only where they lose what may go with it
	if params.PlanId != self.planOf(params.MemberId).PlanId() && (params.PlanId != "" || !params.LoseInboxes) {
		return nil, sidecar.ErrMemberPlanChanged
	}
	self.signs = append(self.signs, params.MemberId)
	if self.pending {
		return &sidecar.MemberRevocation{Pending: true}, sidecar.ErrSidecarActPending
	}
	return &sidecar.MemberRevocation{Entry: &bridge.AuthPin{Version: 42}}, nil
}

func (self *testUrAdminMembersTarget) unsignedMemberRemovals(network string, serverMemberIds []sidecar.Id) ([]sidecar.Id, error) {
	owed := []sidecar.Id{}
	for _, memberId := range self.signed {
		if !slices.Contains(serverMemberIds, memberId) {
			owed = append(owed, memberId)
		}
	}
	return owed, nil
}

// An app hands the daemon the server's list, and hears whose removal nobody signed.
func TestAdminMembersOwedAnswersWhomTheServersListLacks(t *testing.T) {
	left, stays := sidecar.NewId(), sidecar.NewId()
	daemon := startTestControlDaemon(t, &testUrAdminMembersTarget{signed: []sidecar.Id{left, stays}}, nil)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	for _, listed := range []struct{ server, owed []sidecar.Id }{{[]sidecar.Id{stays}, []sidecar.Id{left}}, {[]sidecar.Id{stays, left}, []sidecar.Id{}}} {
		reply := &urMemberRemovalsOwed{}
		if err := cli.callDaemon(t.Context(), urMethodAdminMemberOwed, &urMemberRemovalsOwed{MemberIds: listed.server}, false, reply); err != nil ||
			!slices.Equal(reply.MemberIds, listed.owed) {
			t.Errorf("owed %v, not %v: %v", reply.MemberIds, listed.owed, err)
		}
	}
}

// The presence prompt may stand longer than a call takes: a removal whose person takes their time at it lands, and ur
// never says that it is still owed.
func TestAdminMembersRemoveWaitsForThePersonAtThePrompt(t *testing.T) {
	target := &testUrAdminMembersTarget{plan: &sidecar.MemberRevokePlan{Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, Signatures: 1}, promptTime: 2 * time.Second}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.settings.CallTimeout = time.Second
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return `{"member_id":"x","signature_owed":true}` })
	code := cli.main(t.Context(), []string{"ur", "admin", "members", "remove", sidecar.NewId().String()})
	if code != urExitOk || len(target.signs) != 1 || !strings.Contains(stdout.String(), "landed at 42") {
		t.Errorf("exit %d, signs %v: %q, %q", code, target.signs, stdout.String(), stderr.String())
	}
}

// ur admin members remove: the plan on the terminal; a no runs nothing; a yes runs the server's denial once, saying
// what it ended, a pre-approved key's still-admitting bundle among it, then the daemon signs the MemberRevoke; and a
// member the server denied already, as SCIM's active=false does, still gets its MemberRevoke.
func TestAdminMembersRemoveDeniesThenSigns(t *testing.T) {
	deviceId, agentId, repoId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	target := &testUrAdminMembersTarget{plan: &sidecar.MemberRevokePlan{
		Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, Signatures: 1,
		DeviceIds: []sidecar.Id{deviceId}, AgentIds: []sidecar.Id{agentId}, ReposRotating: []sidecar.Id{repoId},
	}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	answer := `{"member_id":"x","signature_owed":true,"deactivated_client_count":1}`
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return answer })
	memberId := sidecar.NewId()

	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "admin", "members", "remove", memberId.String()}); code != urExitOk || len(*runs) != 0 || len(target.signs) != 0 {
		t.Fatalf("a no: exit %d, %d runs, %d signs", code, len(*runs), len(target.signs))
	}
	shown := tty.written.String()
	for _, want := range []string{memberId.String(), deviceId.String(), agentId.String(), repoId.String(), "autogroup:admin", "the invites it made and the open invites to it end too", sidecar.MemberRemovalNotice, "the signed MemberRevoke is the removal"} {
		if !strings.Contains(shown, want) {
			t.Errorf("the plan does not show %q:\n%s", want, shown)
		}
	}

	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), []string{"ur", "admin", "members", "remove", memberId.String()}); code != urExitOk {
		t.Fatalf("a yes: exit %d: %s", code, stdout.String())
	}
	if len(*runs) != 1 || (*runs)[0].command.Path != "/network/member-remove" || len(target.signs) != 1 || target.signs[0] != memberId {
		t.Fatalf("a yes: %d runs, signs %v", len(*runs), target.signs)
	}
	// one check of the person's key for both, and the consent page shows the command without what the device signed
	if string((*runs)[0].statement) != "removes "+memberId.String() || string((*runs)[0].command.Body) != `{"member_id":"`+memberId.String()+`"}` || target.prompts != 1 {
		t.Errorf("the denial went out as %s with %q after %d checks", (*runs)[0].command.Body, (*runs)[0].statement, target.prompts)
	}
	if !strings.Contains(stdout.String(), "landed at 42") ||
		!strings.Contains(stdout.String(), "1 client(s) deactivated, 0 auth key(s) revoked, 0 API key(s) deleted") {
		t.Errorf("the output: %s", stdout.String())
	}
	if strings.Contains(stdout.String(), urAdminMemberRemoveBundleNote) {
		t.Errorf("a removal that revoked no pre-approved key says its bundle still admits: %s", stdout.String())
	}

	// a removal that revoked a pre-approved key says that its bundle still admits, in ur's own words, never the
	// server's note, and counts the API keys it deleted beside the auth keys (owner decision 717)
	answer = `{"member_id":"x","signature_owed":true,"revoked_auth_key_count":2,"deleted_api_key_count":1,"bundle_still_admits":true,"note":"synthetic server note"}`
	stdout.Reset()
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), []string{"ur", "admin", "members", "remove", memberId.String()}); code != urExitOk {
		t.Fatalf("a yes revoking a pre-approved key: exit %d: %s", code, stdout.String())
	}
	if !strings.Contains(stdout.String(), "2 auth key(s) revoked, 1 API key(s) deleted") ||
		!strings.Contains(stdout.String(), urAdminMemberRemoveBundleNote) ||
		strings.Contains(stdout.String(), "synthetic server note") {
		t.Errorf("the output of a removal revoking a pre-approved key: %s", stdout.String())
	}

	answer = `{"error":{"message":"` + urAdminNoSuchMember + `"}}`
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), []string{"ur", "admin", "members", "remove", memberId.String()}); code != urExitOk || len(target.signs) != 3 {
		t.Fatalf("a member denied already: exit %d, signs %v", code, target.signs)
	}

	// signed and kept, its post's answer lost: the decision is made, and ur says the post goes again
	target.pending = true
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), []string{"ur", "admin", "members", "remove", memberId.String()}); code != urExitOk || !strings.Contains(stdout.String(), "its post goes again") {
		t.Fatalf("a pending MemberRevoke: exit %d: %s", code, stdout.String())
	}
}

// A device that signs nothing, as one whose person says no to the key's check, asks the server for nothing.
func TestAdminMemberActsWithoutASignatureDoNothing(t *testing.T) {
	target := &testUrAdminMembersTarget{plan: &sidecar.MemberRevokePlan{Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, Signatures: 1}, actErr: errors.New("the person said no")}
	daemon := startTestControlDaemon(t, target, nil)
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return `{}` })
	// as ur prints every refusal of the daemon's
	refused := "nothing changed: " + (&sidecar.DaemonRpcError{Code: sidecar.DaemonRpcFailed, Message: target.actErr.Error()}).Error()
	for _, verb := range []string{"remove", "suspend", "restore"} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		code := cli.main(t.Context(), []string{"ur", "admin", "members", verb, sidecar.NewId().String()})
		if code == urExitOk || len(*runs) != 0 || len(target.signs) != 0 || !strings.Contains(stderr.String(), refused) {
			t.Errorf("%s: exit %d, %d runs, signs %v: %s", verb, code, len(*runs), target.signs, stderr)
		}
	}
}

// A hold is filed once, for the removal it was signed for, and not after the server's statement ended.
func TestAHeldRemovalIsFiledOnceAndForItself(t *testing.T) {
	memberId, holds := sidecar.NewId(), newUrMemberHolds()
	hold := func(notAfter time.Time) string {
		return holds.keep(&urMemberRevokeParams{Network: "alpha", MemberId: memberId}, &urMemberHold{notAfter: notAfter, file: func(ctx context.Context) (*sidecar.MemberRevocation, error) {
			return nil, nil
		}})
	}
	kept := hold(time.Now().Add(time.Minute))
	for name, params := range map[string]*urMemberRevokeParams{
		"no hold": {Network: "alpha", MemberId: memberId}, "another person's": {Network: "alpha", MemberId: sidecar.NewId(), HoldId: kept},
		"another network's": {Network: "beta", MemberId: memberId, HoldId: kept},
	} {
		if holds.take(params) != nil {
			t.Errorf("%s was filed", name)
		}
	}
	params := &urMemberRevokeParams{Network: "alpha", MemberId: memberId, HoldId: kept}
	if holds.take(params) == nil || holds.take(params) != nil {
		t.Error("a hold isn't filed exactly once")
	}
	if params.HoldId = hold(time.Now().Add(-time.Second)); holds.take(params) != nil {
		t.Error("a hold was filed after its time")
	}
}

// A plan that changed while the person read it denies and signs nothing, and says so.
func TestAdminMembersRemoveOfAChangedPlanDoesNothing(t *testing.T) {
	target := &testUrAdminMembersTarget{
		plan:       &sidecar.MemberRevokePlan{Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, Signatures: 1, DeviceIds: []sidecar.Id{sidecar.NewId()}},
		changePlan: func(plan *sidecar.MemberRevokePlan) { plan.DeviceIds = append(plan.DeviceIds, sidecar.NewId()) },
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return `{}` })
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	code := cli.main(context.Background(), []string{"ur", "admin", "members", "remove", sidecar.NewId().String()})
	if code == urExitOk || len(*runs) != 0 || len(target.signs) != 0 || !strings.Contains(stderr.String(), sidecar.ErrMemberPlanChanged.Error()) {
		t.Fatalf("exit %d, %d runs, signs %v: %s", code, len(*runs), target.signs, stderr.String())
	}
}

// A member the verified log does not hold, as an invited one no admin device admitted yet: a yes runs the server's denial,
// which is the whole removal, and nothing is signed. One the server does not hold either is refused in its words, and a
// plan that can't be read for any other cause asks the server for nothing.
func TestAdminMembersRemoveOfOneTheLogDoesNotHoldDeniesAlone(t *testing.T) {
	target := &testUrAdminMembersTarget{planErr: sidecar.ErrMemberPlanNoMember}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	answer := `{"member_id":"x","signature_owed":true,"deactivated_client_count":1}`
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return answer })
	remove := []string{"ur", "admin", "members", "remove", sidecar.NewId().String()}
	says := func(line string) *testTty {
		tty := &testTty{lines: []string{line}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		return tty
	}

	says("n")
	if code := cli.main(context.Background(), remove); code != urExitOk || len(*runs) != 0 {
		t.Fatalf("a no: exit %d, %d runs: %s", code, len(*runs), stderr.String())
	}
	tty := says("yes")
	if code := cli.main(context.Background(), remove); code != urExitOk || len(*runs) != 1 || (*runs)[0].command.Path != "/network/member-remove" {
		t.Fatalf("a yes: exit %d, %d runs: %s", code, len(*runs), stderr.String())
	}
	if !strings.Contains(tty.written.String(), "nothing is signed") || !strings.Contains(stdout.String(), "1 client(s) deactivated") {
		t.Errorf("the removal reads:\n%s\n%s", tty.written.String(), stdout.String())
	}

	answer = `{"error":{"message":"` + urAdminNoSuchMember + `"}}`
	says("yes")
	if code := cli.main(context.Background(), remove); code == urExitOk || !strings.Contains(stderr.String(), urAdminNoSuchMember) {
		t.Errorf("a member nobody holds: exit %d: %s", code, stderr.String())
	}
	target.planErr = sidecar.ErrMemberPlanNoState
	says("yes")
	if code := cli.main(context.Background(), remove); code == urExitOk || len(*runs) != 2 {
		t.Errorf("with no verified log: exit %d, %d runs", code, len(*runs))
	}

	// admitted while the person read: the yes was to no such removal, and nothing is asked of the server
	target.plan = &sidecar.MemberRevokePlan{Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, Signatures: 1, DeviceIds: []sidecar.Id{sidecar.NewId()}}
	target.planErr, target.planErred, target.planned, target.signs = sidecar.ErrMemberPlanNoMember, 1, 0, nil
	answer = `{"member_id":"x","signature_owed":true}`
	says("yes")
	if code := cli.main(context.Background(), remove); code == urExitOk || len(*runs) != 2 || len(target.signs) != 0 {
		t.Errorf("admitted before the denial: exit %d, %d runs, signs %v: %s", code, len(*runs), target.signs, stderr.String())
	}
	// admitted beside the denial: the MemberRevoke is owed, of devices the person was shown nothing of, so ur says that
	// they run this again, and then it is signed
	target.planErred, target.planned = 2, 0
	says("yes")
	if code := cli.main(context.Background(), remove); code == urExitOk || len(*runs) != 3 || len(target.signs) != 0 || !strings.Contains(stderr.String(), "may be owed") {
		t.Errorf("admitted beside the denial: exit %d, %d runs, signs %v: %s", code, len(*runs), target.signs, stderr.String())
	}
	target.planErr = nil
	says("yes")
	if code := cli.main(context.Background(), remove); code != urExitOk || len(*runs) != 4 || len(target.signs) != 1 || !strings.Contains(stdout.String(), "landed at 42") {
		t.Errorf("run again: exit %d, %d runs, signs %v: %s", code, len(*runs), target.signs, stderr.String())
	}
}

// A removal that would take a shared inbox's keys along: ur names the inbox and what to do first, and asks the server and
// the daemon for nothing; --lose-inboxes asks again, naming the loss, and the act carries that yes. An inbox only other
// people read is named and holds nothing.
func TestAdminMembersRemoveIsHeldForAnInboxsKeys(t *testing.T) {
	inboxId, othersId := sidecar.NewId(), sidecar.NewId()
	waiting := &sidecar.InboxKeys{RepoId: inboxId, Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN, Keys: sidecar.InboxKeysWaiting}
	others := &sidecar.InboxKeys{RepoId: othersId, Inbox: protocol.RepoInbox_REPO_INBOX_GROUP, Keys: sidecar.InboxKeysOthers}
	target := &testUrAdminMembersTarget{plan: &sidecar.MemberRevokePlan{
		Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, Signatures: 1, Inboxes: []*sidecar.InboxKeys{waiting, others},
	}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
		return `{"member_id":"x","signature_owed":true,"deactivated_client_count":1}`
	})
	remove := []string{"ur", "admin", "members", "remove", sidecar.NewId().String()}

	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), remove); code == urExitOk || len(*runs) != 0 || len(target.signs) != 0 {
		t.Fatalf("a held removal: exit %d, %d runs, signs %v", code, len(*runs), target.signs)
	}
	if shown := tty.written.String(); !strings.Contains(shown, waiting.Notice()) || !strings.Contains(shown, others.Notice()) {
		t.Errorf("the plan does not name the inboxes and what to do first:\n%s", shown)
	}
	if !strings.Contains(stderr.String(), "--lose-inboxes") {
		t.Errorf("the refusal: %s", stderr.String())
	}

	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), append(slices.Clone(remove), "--lose-inboxes")); code != urExitOk || len(*runs) != 1 || !slices.Equal(target.loses, []bool{true}) {
		t.Fatalf("a removal all the same: exit %d, %d runs, signed with %v: %s", code, len(*runs), target.loses, stdout.String())
	}
	if !strings.Contains(tty.written.String(), "lose") {
		t.Errorf("the question does not name the loss: %s", tty.written.String())
	}

	target.plan.Inboxes = []*sidecar.InboxKeys{others}
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), remove); code != urExitOk || !slices.Equal(target.loses, []bool{true, false}) {
		t.Fatalf("a removal with nothing to hold it: exit %d, signed with %v", code, target.loses)
	}

	// held for a repo alone: no word of an inbox that nobody named
	moved := &sidecar.InboxKeys{RepoId: sidecar.NewId(), Moved: true, Keys: sidecar.InboxKeysNobody}
	target.plan.Inboxes = []*sidecar.InboxKeys{moved}
	stderr.Reset()
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), remove); code == urExitOk || !slices.Equal(target.loses, []bool{true, false}) {
		t.Fatalf("a removal held for a repo: exit %d, signed with %v", code, target.loses)
	}
	if !strings.Contains(tty.written.String(), moved.Notice()) || !strings.Contains(stderr.String(), "a repo what they moved into it") {
		t.Errorf("a removal held for a repo says:\n%s\n%s", tty.written.String(), stderr.String())
	}
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), append(slices.Clone(remove), "--lose-inboxes")); code != urExitOk || strings.Contains(tty.written.String(), "these inboxes") {
		t.Errorf("a repo's loss confirmed: exit %d: %s", code, tty.written.String())
	}
}

// A device that can't read the team's log to its end, its store away or gone for good, can't say what a removal takes
// along: ur says why, that nothing changed and what goes on all the same. --lose-inboxes then asks, has the server deny the
// member, and says that a MemberRevoke may be owed while the log stays away (DESIGN 7).
func TestAdminMembersRemoveWhileTheLogCantBeRead(t *testing.T) {
	away := fmt.Errorf("%w: %w", sidecar.ErrMemberPlanBehind, errors.New("the store does not answer"))
	target := &testUrAdminMembersTarget{
		planErr: away,
		plan:    &sidecar.MemberRevokePlan{Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, Signatures: 1},
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
		return `{"member_id":"x","signature_owed":true,"deactivated_client_count":1}`
	})
	remove := []string{"ur", "admin", "members", "remove", sidecar.NewId().String()}
	says := func(line string) *testTty {
		tty := &testTty{lines: []string{line}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		return tty
	}

	says("yes")
	if code := cli.main(t.Context(), remove); code == urExitOk || len(*runs) != 0 || len(target.signs) != 0 {
		t.Fatalf("a log not read: exit %d, %d runs, signs %v", code, len(*runs), target.signs)
	}
	for _, words := range []string{"nothing changed", "a shared inbox or the Team's record would lose its keys", "a repo what they moved into it", "--lose-inboxes", away.Error()} {
		if !strings.Contains(stderr.String(), words) {
			t.Errorf("the refusal lacks %q: %s", words, stderr.String())
		}
	}

	remove = append(remove, "--lose-inboxes")
	says("n")
	if code := cli.main(t.Context(), remove); code != urExitOk || len(*runs) != 0 {
		t.Errorf("a no: exit %d, %d runs: %s", code, len(*runs), stderr.String())
	}
	stderr.Reset()
	tty := says("yes")
	if code := cli.main(t.Context(), remove); code == urExitOk || len(*runs) != 1 || !slices.Equal(target.loses, []bool{true}) {
		t.Errorf("a removal all the same: exit %d, %d runs, signed with %v: %s", code, len(*runs), target.loses, stderr.String())
	}
	for _, words := range []string{away.Error(), "a shared inbox may lose its keys", "a repo what they moved into it", "lose what may go with them?", sidecar.MemberRemovalNotice, "the server denies the member at once", "is owed until"} {
		if shown := tty.written.String(); !strings.Contains(shown, words) {
			t.Errorf("what the person reads before the question lacks %q: %s", words, shown)
		}
	}
	if !strings.Contains(stdout.String(), "1 client(s) deactivated") || !strings.Contains(stderr.String(), "may be owed") {
		t.Errorf("the removal reads:\n%s\n%s", stdout.String(), stderr.String())
	}

	// the log is there again once the server was asked, and holds the member: the MemberRevoke is signed
	target.planErred, target.planned = 1, 0
	says("yes")
	if code := cli.main(t.Context(), remove); code != urExitOk || len(*runs) != 2 || !strings.Contains(stdout.String(), "landed at 42") {
		t.Errorf("a log read since: exit %d, %d runs: %s", code, len(*runs), stderr.String())
	}
}

// While the log can't be read, a server that has no such member may have removed them before or been given a wrong id: ur
// says both, never that somebody was denied, and fails unless a MemberRevoke comes of it.
func TestAdminMembersRemoveOfOneNobodyKnowsWhileTheLogCantBeRead(t *testing.T) {
	away := fmt.Errorf("%w: %w", sidecar.ErrMemberPlanBehind, errors.New("the store does not answer"))
	target := &testUrAdminMembersTarget{
		planErr: away,
		plan:    &sidecar.MemberRevokePlan{Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, Signatures: 1},
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
		return `{"error":{"message":"` + urAdminNoSuchMember + `"}}`
	})
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	for _, step := range []struct {
		what    string
		signErr error
		ok      bool
		stdout  string
		stderr  string
	}{
		{"the log still away", away, false, "the id is wrong", "nothing changed now"},
		{"a log that holds nobody either", sidecar.ErrMemberPlanNoMember, false, "the id is wrong", urAdminNoSuchMember},
		{"a log that holds them", nil, true, "landed at 42", ""},
	} {
		stdout.Reset()
		stderr.Reset()
		target.signErr, target.planErred, target.planned = step.signErr, 1, 0
		code := cli.main(t.Context(), []string{"ur", "admin", "members", "remove", sidecar.NewId().String(), "--lose-inboxes"})
		if (code == urExitOk) != step.ok || !strings.Contains(stdout.String(), step.stdout) || !strings.Contains(stderr.String(), step.stderr) {
			t.Errorf("%s: exit %d:\n%s\n%s", step.what, code, stdout.String(), stderr.String())
		}
		if strings.Contains(stdout.String()+stderr.String(), "had denied") || strings.Contains(stderr.String(), "denial stands") {
			t.Errorf("%s: says that somebody was denied:\n%s\n%s", step.what, stdout.String(), stderr.String())
		}
	}
}

// The methods that sign are Confirm methods: only a confirmed control call runs one; the plan is not.
func TestAdminMemberMethodsAreConfirmOnly(t *testing.T) {
	methods := urAdminMemberMethods(&testUrAdminMembersTarget{})
	confirmed := map[string]bool{}
	for _, method := range methods {
		confirmed[method.Name] = method.Confirm
	}
	if !confirmed[urMethodAdminMemberAct] || !confirmed[urMethodAdminMemberHold] || !confirmed[urMethodAdminMemberStatement] ||
		confirmed[urMethodAdminMemberPlan] || confirmed[urMethodAdminMemberOwed] {
		t.Errorf("the methods' confirmations: %v", confirmed)
	}
	if methods := urAdminMemberMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Error("a target with no Sidecar serves the members methods")
	}
}

// The IdP, domain, audit webhook and admin event parts: each is one token's command, its method, path and body
// exactly the command run, under the all scope; --device takes the device grant.
func TestAdminIdpDomainAndAuditCommandsAreOneTokensCommand(t *testing.T) {
	webhookId := sidecar.NewId()
	idpId, nextIdpId := sidecar.NewId(), sidecar.NewId()
	idp := `{"sso_required":true,"providers":[{"idp_id":"` + idpId.String() + `","issuer":"https://idp.example","client_id":"synthetic-client","client_auth":"private_key_jwt","used":true},` +
		`{"idp_id":"` + nextIdpId.String() + `","issuer":"https://next.example","client_id":"next-client","client_auth":"private_key_jwt"}]}`
	freedMemberId, unlinkedMemberId := sidecar.NewId(), sidecar.NewId()
	freed := `{"member_id":"` + freedMemberId.String() + `","email":"riley@corp.example","role":"member","access":"open","reauth_deadline":"2026-12-26T08:00:00Z"}`
	unlinked := `{"member_id":"` + unlinkedMemberId.String() + `","role":"owner","access":"bounded","reauth_deadline":"2026-12-30T08:00:00Z"}`
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
		switch command.Path {
		case "/network/idp":
			return `{"idp_id":"` + sidecar.NewId().String() + `"}`
		case "/network/domains":
			return `{"domains":[{"domain":"corp.example","txt_name":"_urnetwork-challenge.corp.example","txt_value":"challenge-value","verified":true},` +
				`{"domain":"gone.example","txt_name":"_urnetwork-challenge.gone.example","txt_value":"gone-value","verified":true,"fail_time":"2026-11-15T09:00:00Z"},` +
				`{"domain":"waits.example","txt_name":"_urnetwork-challenge.waits.example","txt_value":"waits-value","verified":false,"fail_time":"2026-11-15T09:00:00Z"}]}`
		case "/network/team-settings":
			return `{"idp":` + idp + `}`
		case "/network/idp-remove":
			return `{"idp":` + idp + `,"plan":true,"scim_removed":true,"freed_member_count":2,"unlinked_member_count":3,"lapsed_member_count":2,` +
				`"members":[` + freed + `,` + unlinked + `],"more_members":true}`
		case "/network/sso-required":
			return `{"idp":` + strings.Replace(idp, `"sso_required":true`, `"sso_required":false`, 1) + `}`
		case "/network/domain-add":
			return `{"domain":{"domain":"corp.example","txt_name":"_urnetwork-challenge.corp.example","txt_value":"challenge-value","verified":false}}`
		case "/network/domain-verify":
			return `{"domain":{"domain":"corp.example","txt_name":"_urnetwork-challenge.corp.example","txt_value":"challenge-value","verified":true}}`
		case "/network/domain-remove":
			return `{"removed":true}`
		case "/network/audit-webhook":
			if strings.Contains(string(command.Body), `"url"`) {
				return `{"webhook_id":"` + webhookId.String() + `","signing_key":"synthetic-signing-key","webhooks":[]}`
			}
			return `{"webhooks":[{"webhook_id":"` + webhookId.String() + `","url":"https://siem.example/hook","delivered_seq":7}]}`
		case "/network/admin-events":
			return `{"events":[{"seq":1,"event_time":"2026-11-15T09:00:00Z","actor_kind":"user","actor_id":"a","action":"domain.add","target_kind":"domain","result":"ok","chain_sha256":"00ff"}],"more":true}`
		}
		return `{}`
	})
	cli, stdout, _ := newTestUrCli("")
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	cli.updateHost = &urUpdateHost{underHarness: func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return false, nil }}
	cases := []struct {
		args   []string
		method string
		path   string
		body   map[string]any
		device bool
	}{
		{args: []string{"ur", "admin", "idp", "add", "--issuer=https://idp.example", "--client-id=synthetic-client"}, method: "POST", path: "/network/idp",
			body: map[string]any{"issuer": "https://idp.example", "client_id": "synthetic-client", "client_auth": "private_key_jwt"}},
		{args: []string{"ur", "admin", "domains"}, method: "GET", path: "/network/domains"},
		{args: []string{"ur", "admin", "domains", "list", "--device"}, method: "GET", path: "/network/domains", device: true},
		{args: []string{"ur", "admin", "idp"}, method: "GET", path: "/network/team-settings"},
		{args: []string{"ur", "admin", "idp", "list", "--device"}, method: "GET", path: "/network/team-settings", device: true},
		{args: []string{"ur", "admin", "idp", "remove", idpId.String(), "--dry-run"}, method: "POST", path: "/network/idp-remove", body: map[string]any{"idp_id": idpId.String(), "plan": true}},
		{args: []string{"ur", "admin", "idp", "optional", "--device"}, method: "POST", path: "/network/sso-required", body: map[string]any{"required": false}, device: true},
		{args: []string{"ur", "admin", "domains", "add", "corp.example"}, method: "POST", path: "/network/domain-add", body: map[string]any{"domain": "corp.example"}},
		{args: []string{"ur", "admin", "domains", "verify", "corp.example", "--device"}, method: "POST", path: "/network/domain-verify", body: map[string]any{"domain": "corp.example"}, device: true},
		{args: []string{"ur", "admin", "domains", "remove", "corp.example"}, method: "POST", path: "/network/domain-remove", body: map[string]any{"domain": "corp.example"}},
		{args: []string{"ur", "admin", "audit-webhook"}, method: "POST", path: "/network/audit-webhook", body: map[string]any{}},
		{args: []string{"ur", "admin", "audit-webhook", "list"}, method: "POST", path: "/network/audit-webhook", body: map[string]any{}},
		{args: []string{"ur", "admin", "audit-webhook", "add", "https://siem.example/hook"}, method: "POST", path: "/network/audit-webhook", body: map[string]any{"url": "https://siem.example/hook"}},
		{args: []string{"ur", "admin", "audit-webhook", "remove", webhookId.String()}, method: "POST", path: "/network/audit-webhook", body: map[string]any{"remove_webhook_id": webhookId.String()}},
		{args: []string{"ur", "admin", "events"}, method: "GET", path: "/network/admin-events"},
	}
	for _, c := range cases {
		before := len(*runs)
		if code := cli.main(context.Background(), c.args); code != urExitOk {
			t.Errorf("%v: exit %d", c.args, code)
			continue
		}
		if len(*runs) != before+1 {
			t.Errorf("%v ran %d commands", c.args, len(*runs)-before)
			continue
		}
		run := (*runs)[len(*runs)-1]
		if run.command.Method != c.method || run.command.Path != c.path || run.device != c.device {
			t.Errorf("%v ran %s %s (device %v)", c.args, run.command.Method, run.command.Path, run.device)
		}
		if c.body == nil && len(run.command.Body) != 0 {
			t.Errorf("%v sent a body %s", c.args, run.command.Body)
		}
		if c.body != nil {
			body := map[string]any{}
			if err := json.Unmarshal(run.command.Body, &body); err != nil || len(body) != len(c.body) {
				t.Errorf("%v sent %s", c.args, run.command.Body)
			}
			for key, value := range c.body {
				if encoded, _ := json.Marshal(body[key]); string(encoded) != mustJson(t, value) {
					t.Errorf("%v sent %s = %s", c.args, key, encoded)
				}
			}
		}
		if urcliCommandScope(run.command) != "all" {
			t.Errorf("%v would ask %s", c.args, urcliCommandScope(run.command))
		}
	}
	for _, want := range []string{
		idpId.String() + "  https://idp.example  client synthetic-client  private_key_jwt  used to sign in\n",
		nextIdpId.String() + "  https://next.example  client next-client  private_key_jwt\n",
		"nothing is removed yet. Without " + idpId.String() + ":\nthe SCIM bearer goes with it",
		"unless they sign in through the next IdP: 3\n  " + unlinkedMemberId.String() + " owner, whose sign-in there held to 2026-12-30T08:00:00Z\n",
		"whose access no longer ends by itself: 2; ur admin members remove takes out whoever the IdP had ended\n  " +
			freedMemberId.String() + " riley@corp.example member, whose sign-in there held to 2026-12-26T08:00:00Z\n",
		"who stay out: 2",
		"more people than are named here: ur admin members reads everybody page by page, each with the day their sign-in there holds to",
		"people can sign in to the Team their own way again",
		"publish TXT _urnetwork-challenge.corp.example with the value challenge-value",
		"corp.example is verified",
		"gone.example is verified, but its TXT record has been missing since 2026-11-15T09:00:00Z",
		"waits.example isn't verified: publish TXT _urnetwork-challenge.waits.example with the value waits-value, then run ur admin domains verify waits.example",
		"removed corp.example",
		"https://siem.example/hook delivered through seq 7",
		"its signing key, shown once, for the receiver alone: synthetic-signing-key",
		"chain head 00ff at seq 1",
		"more events follow",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("the output does not say %q:\n%s", want, stdout.String())
		}
	}
}

// A removal that bears on more people than its answer names says where the rest of each kind is read: whoever it freed has
// no deadline any more and stands in the admin events, and whoever kept one is in no event and stands in the members' list.
func TestAdminIdpRemoveSaysWhereTheRestIsRead(t *testing.T) {
	const events, members = "more people than are named here: the team's admin events name each", "more people than are named here: ur admin members reads everybody"
	member := func(access string) string {
		return `{"member_id":"` + sidecar.NewId().String() + `","role":"member","access":"` + access + `","reauth_deadline":"2026-12-26T08:00:00Z"}`
	}
	for _, c := range []struct {
		answer string
		events bool
		listed bool
	}{
		{answer: `"freed_member_count":3,"members":[` + member("open") + `],"more_members":true`, events: true},
		{answer: `"freed_member_count":1,"unlinked_member_count":2,"members":[` + member("open") + `,` + member("bounded") + `],"more_members":true`, listed: true},
		{answer: `"unlinked_member_count":1,"lapsed_member_count":2,"members":[` + member("bounded") + `,` + member("over") + `],"more_members":true`, listed: true},
		{answer: `"freed_member_count":2,"lapsed_member_count":1,"members":[` + member("open") + `],"more_members":true`, events: true, listed: true},
		{answer: `"freed_member_count":1,"lapsed_member_count":1,"members":[` + member("open") + `,` + member("over") + `]`},
	} {
		installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return `{"idp":{"providers":[]},` + c.answer + `}` })
		cli, _, output := newTestUrIdpCli(false, "yes")
		if code := cli.main(context.Background(), []string{"ur", "admin", "idp", "remove", sidecar.NewId().String()}); code != urExitOk {
			t.Fatalf("%s: exit %d: %s", c.answer, code, output())
		}
		if text := output(); strings.Contains(text, events) != c.events || strings.Contains(text, members) != c.listed {
			t.Errorf("%s: the events named %t, want %t, the members' list %t, want %t:\n%s", c.answer,
				strings.Contains(text, events), c.events, strings.Contains(text, members), c.listed, text)
		}
	}
}

// ur admin idp add takes a client secret on the terminal alone (decision 1451, which ended its refusal): with no
// terminal, with nothing typed or with a secret on the command line there is no consent and no command.
func TestAdminIdpAddTakesAClientSecretOnTheTerminalAlone(t *testing.T) {
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return `{}` })
	secretRuns := 0
	previous := urAdminRunSecretCommand
	urAdminRunSecretCommand = func(context.Context, *urCli, *sidecar.AdminCommand, bool, *sidecar.AdminCommandSecret) ([]byte, error) {
		secretRuns += 1
		return []byte(`{}`), nil
	}
	t.Cleanup(func() { urAdminRunSecretCommand = previous })
	add := []string{"ur", "admin", "idp", "add", "--issuer=https://idp.example", "--client-id=c"}
	for name, c := range map[string]struct {
		arg string
		tty func() (urTty, error)
	}{
		"no terminal":                  {arg: "--client-auth=client_secret", tty: func() (urTty, error) { return nil, errors.New("no terminal") }},
		"nothing typed":                {arg: "--client-auth=client_secret", tty: func() (urTty, error) { return &testTty{lines: []string{""}}, nil }},
		"a secret on the command line": {arg: "--client-secret=synthetic", tty: func() (urTty, error) { return &testTty{lines: []string{"synthetic"}}, nil }},
	} {
		cli, _, _ := newTestUrCli("")
		cli.openTty = c.tty
		if code := cli.main(t.Context(), append(slices.Clone(add), c.arg)); code == urExitOk || len(*runs) != 0 || secretRuns != 0 {
			t.Errorf("%s: exit %d, %d and %d runs", name, code, len(*runs), secretRuns)
		}
	}
}

// ur admin idp add with a client secret, against a server of its own: the consented body holds the commitment alone,
// the secret and its salt come beside it after the consent and match it, a lost answer sends the same again, a person
// who does not agree sends nothing, and nothing ur prints or opens holds the secret or its salt.
func TestAdminIdpAddSendsItsClientSecretAfterTheConsentAlone(t *testing.T) {
	const clientSecret = "synthetic-idp-secret-4f1e"
	for _, approve := range []bool{true, false} {
		fake := newTestUrcliServer(t)
		fake.dropCommandCount = 1
		fake.commandPath, fake.scope = "/network/idp", "all"
		fake.answer = map[string]any{"idp_id": sidecar.NewId()}
		opened, sent, commitment := "", []string{}, ""
		fake.checkCommand = func(r *http.Request, body []byte) {
			sent = append(sent, r.Header.Values(sidecar.AdminCommandSecretHeader)...)
			args := map[string]string{}
			if err := json.Unmarshal(body, &args); err != nil {
				t.Error(err)
			}
			commitment = args["client_secret_commitment"]
			delete(args, "client_secret_commitment")
			if want := map[string]string{"issuer": "https://idp.example", "client_id": "c", "client_auth": "client_secret"}; !maps.Equal(args, want) {
				t.Errorf("the command's body holds %v beside the commitment", args)
			}
		}
		terminal := installTestUrcliEnv(t, fake, approve)
		newEnv := newUrcliEnv
		newUrcliEnv = func(cli *urCli) (*urcliEnv, error) {
			env, err := newEnv(cli)
			if err == nil {
				open := env.openBrowser
				env.openBrowser = func(authorizationUrl string) error {
					opened = authorizationUrl
					return open(authorizationUrl)
				}
			}
			return env, err
		}
		cli, stdout, stderr := newTestUrCli("")
		tty := &testTty{lines: []string{clientSecret}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		code := cli.main(t.Context(), []string{"ur", "admin", "idp", "add", "--issuer=https://idp.example", "--client-id=c", "--client-auth=client_secret"})
		if approve != (code == urExitOk) {
			t.Fatalf("agreed %t: exit %d: %s", approve, code, stderr)
		}
		if !approve {
			if len(sent) != 0 || fake.commandCount != 0 {
				t.Errorf("a person who did not agree: %d secrets sent, %d commands", len(sent), fake.commandCount)
			}
		} else if len(sent) != 2 || sent[0] != sent[1] {
			t.Errorf("%d secrets sent, want the same with each of two attempts", len(sent))
		} else if secret, err := sidecar.ParseAdminCommandSecret(sent[0]); err != nil || string(secret.Secret()) != clientSecret || !secret.Matches(commitment) {
			t.Errorf("the secret sent is not the one the command commits to: %v", err)
		}
		if !strings.Contains(opened, "client_secret_commitment") {
			t.Error("the authorization URL commits to no secret")
		}
		shown := opened + stdout.String() + stderr.String() + terminal.String() + tty.written.String()
		hidden := []string{clientSecret, base64.RawURLEncoding.EncodeToString([]byte(clientSecret))}
		for _, header := range sent {
			hidden = append(hidden, header, header[:40])
		}
		for _, text := range hidden {
			if strings.Contains(shown, text) {
				t.Error("ur shows the client secret or its salt")
			}
		}
	}
}

// A replay's answer carries no invite bearer and no webhook signing key, which the server never keeps, and the part
// says how to make another; a domain the server could not verify shows the record to publish and fails the run.
func TestAdminAnswersWithoutTheirCredentialSayWhatToDo(t *testing.T) {
	installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
		switch command.Path {
		case "/network/member-invite":
			return `{"invite_id":"` + sidecar.NewId().String() + `","expire_time":"2026-11-22T09:00:00Z"}`
		case "/network/audit-webhook":
			return `{"webhook_id":"` + sidecar.NewId().String() + `","webhooks":[]}`
		case "/network/domain-verify":
			return `{"domain":{"domain":"corp.example","txt_name":"_urnetwork-challenge.corp.example","txt_value":"challenge-value","verified":false},"error":{"message":"The TXT record was not found. DNS changes can take a while to appear."}}`
		}
		return `{}`
	})
	// an invite is made for a link, which the daemon's device vouches for
	members := &testUrMembers{replies: map[string]any{sidecar.DaemonMethodMembersInviter: newTestUrInviter()}}
	inviting, _, stderr := newTestUrCli(startTestUrMembersDaemon(t, &testUrDaemonTarget{}, members).socketPath)
	if code := inviting.main(context.Background(), []string{"ur", "admin", "members", "invite", "new.person@example.com"}); code == urExitOk || !strings.Contains(stderr.String(), "Invite new.person@example.com again") {
		t.Errorf("a replayed invite: exit %d: %s", code, stderr.String())
	}
	cli, stdout, _ := newTestUrCli("")
	if code := cli.main(context.Background(), []string{"ur", "admin", "audit-webhook", "add", "https://siem.example/hook"}); code != urExitOk || !strings.Contains(stdout.String(), "remove this webhook and add another") {
		t.Errorf("a replayed webhook: exit %d: %s", code, stdout.String())
	}
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "admin", "domains", "verify", "corp.example"}); code == urExitOk || !strings.Contains(stdout.String(), "publish TXT _urnetwork-challenge.corp.example") {
		t.Errorf("a domain not verified: exit %d: %s", code, stdout.String())
	}
}
