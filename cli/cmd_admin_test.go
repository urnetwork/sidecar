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
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One command a test's ur-cli ran, and whether by the device grant.
type testUrAdminRun struct {
	command *sidecar.AdminCommand
	device  bool
}

// Replaces ur-cli's run for a test: each command is recorded, and answered by answer.
func installTestUrAdminRun(t *testing.T, answer func(command *sidecar.AdminCommand) string) *[]testUrAdminRun {
	t.Helper()
	runs := &[]testUrAdminRun{}
	previous := urAdminRunCommand
	urAdminRunCommand = func(ctx context.Context, cli *urCli, command *sidecar.AdminCommand, device bool) ([]byte, error) {
		*runs = append(*runs, testUrAdminRun{command: command, device: device})
		return []byte(answer(command)), nil
	}
	t.Cleanup(func() { urAdminRunCommand = previous })
	return runs
}

// Each Team command runs as exactly one token's command, its method, path and body the command; --device takes the
// device grant; ur-cli asks the all scope for each and auth_keys for v0's key alone; a model's refusal fails the run.
func TestEachAdminTeamCommandIsOneTokensCommand(t *testing.T) {
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
		switch command.Path {
		case "/network/members":
			return `{"members":[{"member_id":"` + sidecar.NewId().String() + `","role":"admin","email":"admin@example.com"}]}`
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
	if !strings.Contains(stdout.String(), "ur_sk_y") || !strings.Contains(stdout.String(), "admin@example.com") {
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
	pending bool
	// how long the person takes at the signature's presence prompt
	promptTime time.Duration
	// how often a plan was read, and a change to it before its second read
	planCount  int
	changePlan func(plan *sidecar.MemberRevokePlan)
}

func (self *testUrAdminMembersTarget) planMemberRevoke(memberId sidecar.Id) (*sidecar.MemberRevokePlan, error) {
	self.planCount += 1
	if self.changePlan != nil && self.planCount == 2 {
		self.changePlan(self.plan)
	}
	return self.planOf(memberId), nil
}

func (self *testUrAdminMembersTarget) planOf(memberId sidecar.Id) *sidecar.MemberRevokePlan {
	plan := *self.plan
	plan.MemberId = memberId
	return &plan
}

func (self *testUrAdminMembersTarget) signMemberRevoke(ctx context.Context, memberId sidecar.Id, planId string) (*sidecar.MemberRevocation, error) {
	if planId != self.planOf(memberId).PlanId() {
		return nil, sidecar.ErrMemberPlanChanged
	}
	self.signs = append(self.signs, memberId)
	time.Sleep(self.promptTime)
	if self.pending {
		return &sidecar.MemberRevocation{Pending: true}, sidecar.ErrSidecarActPending
	}
	return &sidecar.MemberRevocation{Entry: &bridge.AuthPin{Version: 42}}, nil
}

func (self *testUrAdminMembersTarget) unsignedMemberRemovals(serverMemberIds []sidecar.Id) ([]sidecar.Id, error) {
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
	for _, want := range []string{memberId.String(), deviceId.String(), agentId.String(), repoId.String(), "autogroup:admin", "the invites it made and the open invites to it end too", "the signed MemberRevoke is the removal"} {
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

// The act method is a Confirm method: only a confirmed control call runs it; the plan is not.
func TestAdminMemberMethodsAreConfirmOnly(t *testing.T) {
	methods := urAdminMemberMethods(&testUrAdminMembersTarget{})
	confirmed := map[string]bool{}
	for _, method := range methods {
		confirmed[method.Name] = method.Confirm
	}
	if !confirmed[urMethodAdminMemberAct] || confirmed[urMethodAdminMemberPlan] || confirmed[urMethodAdminMemberOwed] {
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
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
		switch command.Path {
		case "/network/idp":
			return `{"idp_id":"` + sidecar.NewId().String() + `"}`
		case "/network/domains":
			return `{"domains":[{"domain":"corp.example","txt_name":"_urnetwork-challenge.corp.example","txt_value":"challenge-value","verified":true},` +
				`{"domain":"gone.example","txt_name":"_urnetwork-challenge.gone.example","txt_value":"gone-value","verified":true,"fail_time":"2026-11-15T09:00:00Z"},` +
				`{"domain":"waits.example","txt_name":"_urnetwork-challenge.waits.example","txt_value":"waits-value","verified":false,"fail_time":"2026-11-15T09:00:00Z"}]}`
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
