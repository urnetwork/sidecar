// ur acl: test runs in the daemon when one answers and over the document alone when none does, with no network either
// way; push is refused with no terminal and from a non-writer, saves only on a yes and names the preview's digest, and
// its save method is a Confirm one; log lists the change audit.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A daemon target that answers the acl methods as a test sets them.
type testUrAclTarget struct {
	testUrDaemonTarget
	report       *sidecar.AclPolicyTestReport
	plan         *sidecar.AclSavePlan
	planErr      error
	tested       []string
	planned      []string
	saved        []string
	digests      [][32]byte
	logEntry     []sidecar.AclLogEntry
	needMembers  []string
	savedMembers map[string]sidecar.Id
	leftOut      []*sidecar.ConfigLeftOutRecord
	source       string
	document     *sidecar.AclPolicyDocument
	// the network each call named, by its method
	networks []string
}

func (self *testUrAclTarget) aclPolicyDocument(ctx context.Context, hello *sidecar.DaemonHello, network string) (*sidecar.AclPolicyDocument, error) {
	self.networks = append(self.networks, urMethodAclShow+" "+network)
	return self.document, nil
}

func (self *testUrAclTarget) testAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte) (*sidecar.AclPolicyTestReport, error) {
	self.networks = append(self.networks, urMethodAclTest+" "+network)
	self.tested = append(self.tested, string(source))
	return self.report, nil
}

func (self *testUrAclTarget) planAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte, members map[string]sidecar.Id) (*sidecar.AclSavePlan, error) {
	self.networks = append(self.networks, urMethodAclPushPlan+" "+network)
	self.planned = append(self.planned, string(source))
	if members == nil && len(self.needMembers) > 0 {
		return nil, &sidecar.AclMemberLookupRequired{Emails: self.needMembers}
	}
	if self.planErr != nil {
		return nil, self.planErr
	}
	return self.plan, nil
}

func (self *testUrAclTarget) saveAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte, digest [32]byte, members map[string]sidecar.Id) (*bridge.AuthPin, []*sidecar.ConfigLeftOutRecord, error) {
	self.networks = append(self.networks, urMethodAclPush+" "+network)
	self.saved = append(self.saved, string(source))
	self.digests = append(self.digests, digest)
	self.savedMembers = maps.Clone(members)
	return &bridge.AuthPin{Version: 42}, self.leftOut, nil
}

func (self *testUrAclTarget) aclLog(hello *sidecar.DaemonHello, network string) ([]sidecar.AclLogEntry, error) {
	return self.logEntry, nil
}

// The config version of the target's source.
const testUrAclSourceVersion = 41

func (self *testUrAclTarget) aclSource(ctx context.Context, hello *sidecar.DaemonHello, network string) (*sidecar.AclPolicyDocument, error) {
	if self.source == "" {
		return nil, sidecar.ErrAclPolicyEditNoDocument
	}
	return &sidecar.AclPolicyDocument{Source: self.source, Saved: true, ConfigVersion: testUrAclSourceVersion}, nil
}

// A policy file whose one test fails on its own world: dana dials no one.
const testUrAclPolicy = `{
  "grants": [ { "src": ["user:amir@cli.example"], "dst": ["user:dana@cli.example"], "allow": ["dial"] } ],
  "tests": [
    { "src": "amir@cli.example", "accept": ["user:dana@cli.example#dial"] },
    { "src": "dana@cli.example", "accept": ["user:amir@cli.example#dial"] },
  ],
}`

// The policy written to a file of the test's.
func testUrAclPolicyFile(t *testing.T, source string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.hujson")
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// With a daemon, ur acl test runs its tests there and prints each failure with the document's text; with none, the
// document alone, which it says, and no network either way.
func TestAclTestRunsWithNoNetwork(t *testing.T) {
	path := testUrAclPolicyFile(t, testUrAclPolicy)
	target := &testUrAclTarget{report: &sidecar.AclPolicyTestReport{TestCount: 2, CheckCount: 2,
		Failures: []sidecar.AclPolicyTestFailure{{Test: 1, List: "accept", Check: 0, Reason: "refused: no_grant"}}}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "acl", "test", path}); code != urExitFailed {
		t.Fatalf("a failing test: exit %d", code)
	}
	if len(target.tested) != 1 || target.tested[0] != testUrAclPolicy ||
		!strings.Contains(stdout.String(), "FAIL tests[1].accept[0] user:dana@cli.example user:amir@cli.example#dial: refused: no_grant") {
		t.Errorf("the daemon's run: %q", stdout.String())
	}
	target.report = &sidecar.AclPolicyTestReport{TestCount: 2, CheckCount: 2}
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "acl", "test", path}); code != urExitOk || !strings.Contains(stdout.String(), "2 tests, 2 checks passed") {
		t.Errorf("a passing run: exit %d, %q", code, stdout.String())
	}

	// no daemon answers: the document's own world, and nothing spawns
	alone, aloneOut, _ := newTestUrCli(filepath.Join(t.TempDir(), "no-daemon.sock"))
	alone.spawnDaemon = func(args []string) error {
		t.Error("ur acl test spawned a daemon")
		return errors.New("no spawn")
	}
	if code := alone.main(context.Background(), []string{"ur", "acl", "test", path}); code != urExitFailed {
		t.Fatalf("alone: exit %d", code)
	}
	if !strings.Contains(aloneOut.String(), "document's own world") || !strings.Contains(aloneOut.String(), "FAIL tests[1].accept[0]") ||
		strings.Contains(aloneOut.String(), "tests[0]") {
		t.Errorf("alone: %q", aloneOut.String())
	}

	// a document that does not parse reaches no daemon
	bad := testUrAclPolicyFile(t, `{ "grants": [ { "src": ["user:x"] } ] }`)
	if code := cli.main(context.Background(), []string{"ur", "acl", "test", bad}); code != urExitFailed || len(target.tested) != 2 {
		t.Errorf("a bad document: exit %d, %d runs", code, len(target.tested))
	}
}

// ur acl push: refused before anything is planned with no terminal, refused from a non-writer, nothing saved on a no,
// and on a yes the save of the preview's own digest.
func TestAclPushNeedsATerminalAndAWriter(t *testing.T) {
	path := testUrAclPolicyFile(t, testUrAclPolicy)
	plan := &sidecar.AclSavePlan{Tests: &sidecar.AclPolicyTestReport{TestCount: 1, CheckCount: 1}, Preview: &sidecar.AclSavePreview{}, Digest: [32]byte{7, 7, 7}}
	target := &testUrAclTarget{plan: plan}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)

	if code := cli.main(context.Background(), []string{"ur", "acl", "push", path}); code != urExitFailed || len(target.planned) != 0 {
		t.Fatalf("no terminal: exit %d, %d plans", code, len(target.planned))
	}
	if !strings.Contains(stderr.String(), "terminal") {
		t.Errorf("no terminal: %q", stderr.String())
	}

	// a document that does not parse asks nothing, and says which file to correct
	bad := testUrAclPolicyFile(t, `{ "grants": [ { "src": ["user:x"] } ] }`)
	if code := cli.main(context.Background(), []string{"ur", "acl", "push", bad}); code != urExitFailed || len(target.planned) != 0 ||
		!strings.Contains(stderr.String(), "nothing saved: ") || !strings.Contains(stderr.String(), "correct "+bad+" and push it again") {
		t.Errorf("a bad document: exit %d, %d plans: %q", code, len(target.planned), stderr.String())
	}

	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "acl", "push", path}); code != urExitOk || len(target.saved) != 0 || !strings.Contains(stdout.String(), "nothing changed") {
		t.Fatalf("a no: exit %d, %d saves", code, len(target.saved))
	}

	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "acl", "push", path}); code != urExitOk || len(target.saved) != 1 ||
		target.digests[0] != plan.Digest || target.saved[0] != testUrAclPolicy || !strings.Contains(stdout.String(), "in force from the base at 42") {
		t.Fatalf("a yes: exit %d, saves %d", code, len(target.saved))
	}

	if strings.Contains(stdout.String(), "programs.share") {
		t.Errorf("a save that changes no programs.share names it: %q", stdout.String())
	}

	// what a changed programs.share does to the links already out stands above the question
	target.plan = &sidecar.AclSavePlan{Tests: plan.Tests, Preview: &sidecar.AclSavePreview{ProgramsShare: "synthetic change"}, Digest: plan.Digest}
	stdout.Reset()
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "acl", "push", path}); code != urExitOk || len(target.saved) != 1 ||
		!strings.Contains(stdout.String(), "programs.share: synthetic change\n") {
		t.Errorf("a changed programs.share: exit %d, %q", code, stdout.String())
	}
	target.plan = plan
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }

	target.planErr = sidecar.ErrConfigWriterNotWriter
	stderr.Reset()
	if code := cli.main(context.Background(), []string{"ur", "acl", "push", path}); code != urExitFailed || len(target.saved) != 1 ||
		!strings.Contains(stderr.String(), "not a config writer") {
		t.Errorf("a non-writer: exit %d, %q", code, stderr.String())
	}

	// a preview whose tests fail saves nothing and asks nothing
	target.planErr = nil
	target.plan = &sidecar.AclSavePlan{Tests: &sidecar.AclPolicyTestReport{TestCount: 1, CheckCount: 1,
		Failures: []sidecar.AclPolicyTestFailure{{Test: 0, List: "accept", Check: 0, Reason: "refused: no_grant"}}}, Preview: &sidecar.AclSavePreview{}}
	if code := cli.main(context.Background(), []string{"ur", "acl", "push", path}); code != urExitFailed || len(target.saved) != 1 {
		t.Errorf("failing tests: exit %d, %d saves", code, len(target.saved))
	}
}

// acl.push is a Confirm method: only a confirmed control call saves, never MCP or an unconfirmed call.
func TestAclPushIsConfirmOnly(t *testing.T) {
	methods := urAclMethods(&testUrAclTarget{})
	if len(methods) != 6 {
		t.Fatalf("%d methods", len(methods))
	}
	for _, method := range methods {
		if (method.Name == urMethodAclPush) != method.Confirm {
			t.Errorf("%s: confirm %v", method.Name, method.Confirm)
		}
	}
	if methods := urAclMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Error("a target with no Sidecar serves the acl methods")
	}
}

// An app sits in no folder with a .ur, so over a daemon that hosts several networks it names its own: the policy it
// reads, tests, plans and saves is that network's, and a call that names none there is refused rather than guessed.
func TestAclMethodsActOnTheNetworkNamed(t *testing.T) {
	target := &testUrAclTarget{
		document: &sidecar.AclPolicyDocument{Source: testUrAclPolicy, Saved: true}, report: &sidecar.AclPolicyTestReport{},
		plan: &sidecar.AclSavePlan{Tests: &sidecar.AclPolicyTestReport{}, Preview: &sidecar.AclSavePreview{}},
	}
	client := dialTestUrMailDaemon(t, startTestControlDaemon(t, target, nil), sidecar.DaemonModeControl)
	named := sidecar.NewId().String()
	want := []string{}
	for _, method := range []string{urMethodAclShow, urMethodAclTest, urMethodAclPushPlan, urMethodAclPush} {
		for _, network := range []string{named, ""} {
			request := &sidecar.AclPolicyRequest{Network: network, Source: testUrAclPolicy, Digest: strings.Repeat("ab", 32)}
			if err := client.Call(t.Context(), method, request, method == urMethodAclPush, &json.RawMessage{}); err != nil {
				t.Fatalf("%s of network %q: %v", method, network, err)
			}
			want = append(want, method+" "+network)
		}
	}
	if !slices.Equal(target.networks, want) {
		t.Errorf("the networks the calls reached: %q, want %q", target.networks, want)
	}

	hosted := map[sidecar.Id]*sidecar.Sidecar{sidecar.NewId(): {}, sidecar.NewId(): {}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), nil).daemon
	for networkId, running := range hosted {
		if err := daemon.AddSidecar(networkId, running); err != nil {
			t.Fatal(err)
		}
	}
	network, hello := &urDaemonNetwork{daemon: daemon}, &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}
	for networkId, want := range hosted {
		if running, err := network.aclNetwork(hello, networkId.String()); err != nil || running != want {
			t.Errorf("network %s: %p, %v, want %p", networkId, running, err, want)
		}
	}
	var refusal *sidecar.DaemonNetworkError
	if running, err := network.aclNetwork(hello, ""); !errors.As(err, &refusal) || refusal.Reason != "ambiguous" {
		t.Errorf("no network named among several: %p, %v", running, err)
	}
	if running, err := network.aclNetwork(hello, sidecar.NewId().String()); !errors.As(err, &refusal) || refusal.Reason != "unknown" {
		t.Errorf("a network the daemon does not host: %p, %v", running, err)
	}
	// the two hold nothing a daemon's close could close
	for networkId := range hosted {
		daemon.RemoveSidecar(networkId)
	}
}

// ur acl push's preview says which ssh rule opens no enclave, before the person's yes.
func TestAclPushShowsARuleThatOpensNoEnclave(t *testing.T) {
	plan := &sidecar.AclSavePlan{Tests: &sidecar.AclPolicyTestReport{}, Digest: [32]byte{18}, Preview: &sidecar.AclSavePreview{
		EnclaveChecks: []sidecar.AclEnclaveCheck{{Dst: []string{"tag:enclave", "autogroup:self"}, Users: []string{"agent"}, Check: 12 * time.Hour}}}}
	target := &testUrAclTarget{plan: plan}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	code := cli.main(context.Background(), []string{"ur", "acl", "push", testUrAclPolicyFile(t, testUrAclPolicy)})
	if want := `the ssh rule to tag:enclave, autogroup:self as agent with "check": "12h0m0s" lets nobody into an enclave yet`; code != urExitOk ||
		len(target.saved) != 0 || !strings.Contains(stdout.String(), want) {
		t.Errorf("exit %d, %d saves: %q", code, len(target.saved), stdout.String())
	}
}

// A real push command reviews the signed-state identity and sends only the named
// directory candidate back with the digest the writer previewed.
func TestAclPushLooksUpAndConfirmsNamedMembers(t *testing.T) {
	const email = "amir@cli.example"
	member, device := sidecar.NewId(), sidecar.NewId()
	plan := &sidecar.AclSavePlan{Tests: &sidecar.AclPolicyTestReport{}, Digest: [32]byte{91},
		Preview: &sidecar.AclSavePreview{Resolutions: []sidecar.AclSaveResolution{
			{Kind: "user", Text: email, Id: member, Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, SidecarIds: []sidecar.Id{device}},
		}}}
	target := &testUrAclTarget{needMembers: []string{email}, plan: plan}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	path := testUrAclPolicyFile(t, testUrAclPolicy)
	old := urAdminRunCommand
	t.Cleanup(func() { urAdminRunCommand = old })
	reads := 0
	urAdminRunCommand = func(ctx context.Context, cli *urCli, command *sidecar.AdminCommand, network *urAdminNetwork, deviceGrant bool) ([]byte, error) {
		reads++
		if command.Method != "GET" || command.Path != "/network/members" || len(command.Body) != 0 {
			t.Fatalf("directory read: %+v", command)
		}
		return json.Marshal(map[string]any{"members": []map[string]any{
			{"email": "AMIR@cli.example", "member_id": member},
			{"email": "another@cli.example", "member_id": sidecar.NewId()},
		}})
	}
	if code := cli.main(context.Background(), []string{"ur", "acl", "push", path}); code != urExitOk ||
		reads != 1 || len(target.planned) != 2 || len(target.saved) != 1 || !maps.Equal(target.savedMembers, map[string]sidecar.Id{email: member}) ||
		!strings.Contains(stdout.String(), member.String()) || !strings.Contains(stdout.String(), device.String()) {
		t.Fatalf("exit %d, reads %d, saved %v, stdout %s, stderr %s", code, reads, target.savedMembers, stdout, stderr)
	}
}

// Pending, absent, and ambiguous members give the writer no proposal.
func TestAclPushRefusesUnresolvedDirectoryRows(t *testing.T) {
	const email = "person@example.test"
	first, second := sidecar.NewId(), sidecar.NewId()
	old := urAdminRunCommand
	t.Cleanup(func() { urAdminRunCommand = old })
	cases := []struct {
		members []map[string]any
		more    bool
	}{
		{members: []map[string]any{{"member_id": first, "email": email, "pending": true}}},
		{members: []map[string]any{{"member_id": first, "email": email}, {"member_id": second, "email": email}}},
		{members: []map[string]any{{"member_id": first, "email": "someone@example.test"}}, more: true},
	}
	for _, test := range cases {
		urAdminRunCommand = func(context.Context, *urCli, *sidecar.AdminCommand, *urAdminNetwork, bool) ([]byte, error) {
			return json.Marshal(map[string]any{"members": test.members, "more": test.more})
		}
		cli, _, _ := newTestUrCli(filepath.Join(t.TempDir(), "none.sock"))
		if proposals, err := cli.aclMemberProposals(context.Background(), nil, []string{email}); err == nil || len(proposals) != 0 {
			t.Fatalf("unauthorized proposal: %v, %v", proposals, err)
		}
	}
}

// ur acl show --file prints the document and nothing else on stdout, so it can be edited and pushed as it came; what it
// is goes to stderr, and says so where the network has none or its plan could not be read.
func TestAclShowPrintsTheDocumentAlone(t *testing.T) {
	target := &testUrAclTarget{plan: &sidecar.AclSavePlan{Tests: &sidecar.AclPolicyTestReport{}, Preview: &sidecar.AclSavePreview{}}}
	daemon := startTestControlDaemon(t, target, nil)
	for _, show := range []struct {
		document sidecar.AclPolicyDocument
		said     string
	}{
		{sidecar.AclPolicyDocument{Source: testUrAclPolicy, Saved: true, ConfigVersion: 7}, "config version 7"},
		{sidecar.AclPolicyDocument{Source: string(sidecar.AclImplicitPolicySource())}, "no policy of its own yet"},
		{sidecar.AclPolicyDocument{Source: "{ \"grants\": [] } // 100%d\n", PlanUnknown: true}, "your plan could not be read"},
	} {
		target.document = &show.document
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		if code := cli.main(context.Background(), []string{"ur", "acl", "show", "--file"}); code != urExitOk {
			t.Fatalf("exit %d, %s", code, stderr)
		}
		if stdout.String() != show.document.Source {
			t.Errorf("stdout is not the document as it stands: %q", stdout)
		}
		if !strings.Contains(stderr.String(), show.said) {
			t.Errorf("stderr lacks %q: %q", show.said, stderr)
		}
	}
	// the document as shown is what a push takes
	target.source = testUrAclPolicy
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "acl", "show", "--file"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "acl", "push", testUrAclPolicyFile(t, stdout.String())}); code != urExitOk ||
		!slices.Equal(target.saved, []string{testUrAclPolicy}) {
		t.Fatalf("exit %d, saved %q", code, target.saved)
	}
}

// ur acl log prints each head of the change audit.
func TestAclLogPrintsTheChangeAudit(t *testing.T) {
	signer := sidecar.NewId()
	target := &testUrAclTarget{logEntry: []sidecar.AclLogEntry{{ConfigVersion: 3, N: 17, TimeMs: 1_800_000_000_000, SignerSidecarId: signer}}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "acl", "log"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(stdout.String(), "config version 3  base 17  signer "+signer.String()) {
		t.Errorf("%q", stdout.String())
	}
}

// A save that left another device's record or access rules out of the head names each and the device to the person, with
// its preview and beside its result, and the change audit names them under the head that left them out. The preview also
// names what another device pushed that the save publishes with its own change.
func TestAclPushAndLogNameARecordLeftOut(t *testing.T) {
	signerId, memberId := sidecar.NewId(), sidecar.NewId()
	leftOut := []*sidecar.ConfigLeftOutRecord{{Record: sidecar.ConfigHeadServiceSettingsPath, ConfigVersion: 4, SignerId: signerId, MemberId: &memberId},
		{Record: sidecar.ConfigHeadPolicyPath, ConfigVersion: 4, SignerId: signerId, MemberId: &memberId}}
	pending := []*sidecar.ConfigLeftOutRecord{{Record: sidecar.ConfigHeadVersioningRulesPath, ConfigVersion: 3, SignerId: signerId, MemberId: &memberId}}
	by := signerId.String() + " of member " + memberId.String()
	wants := []string{"left out: service_settings in config version 4, signed by " + by + ", which may not sign it",
		"left out: policy.hujson in config version 4, pushed by " + by + ", which may not change it"}
	const source = `{"grants": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"]}]}`
	target := &testUrAclTarget{
		leftOut:  leftOut,
		plan:     &sidecar.AclSavePlan{Tests: &sidecar.AclPolicyTestReport{}, Preview: &sidecar.AclSavePreview{}, Digest: [32]byte{1}, LeftOut: leftOut, Pending: pending},
		logEntry: []sidecar.AclLogEntry{{ConfigVersion: 3, N: 17}, {ConfigVersion: 5, N: 42, LeftOut: leftOut}},
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "acl", "push", testUrAclPolicyFile(t, source)}); code != urExitOk || len(target.saved) != 1 {
		t.Fatalf("exit %d, saved %d: %s", code, len(target.saved), stderr)
	}
	for _, want := range wants {
		if strings.Count(stderr.String(), want) != 2 {
			t.Errorf("the preview's and the save's stderr, without %q: %q", want, stderr)
		}
	}
	if want := "saved with it: versioning_rules in config version 3, pushed by " + by + " and not published yet\n"; strings.Count(stderr.String(), want) != 1 {
		t.Errorf("the preview doesn't name what it publishes too: %q", stderr)
	}
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "acl", "log"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	for _, want := range wants {
		if _, after, found := strings.Cut(stdout.String(), "config version 5"); !found || !strings.Contains(after, want) || strings.Count(stdout.String(), want) != 1 {
			t.Errorf("the change audit, without %q:\n%s", want, stdout)
		}
	}
}

// What this device took from a saved version alone stands under that version in the change audit, with the device and the
// person it is about, and ur doctor points there.
func TestAclLogAndDoctorNameWhatAVersionDecided(t *testing.T) {
	signerId, sidecarId, memberId, baseSignerId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	target := &testUrAclTarget{logEntry: []sidecar.AclLogEntry{{ConfigVersion: 3, N: 17}, {ConfigVersion: 5, N: 42, Decided: []*sidecar.ConfigBaseDecided{
		{SignedType: uint32(bridge.SignedType_SIGNED_SIDECAR_REVOKE), N: 21, SignerId: &signerId, SidecarId: &sidecarId, MemberId: &memberId, BaseN: 42, BaseSignerId: baseSignerId},
		{SignedType: uint32(bridge.SignedType_SIGNED_MEMBER_REVOKE), N: 22, MemberId: &memberId, BaseN: 42, BaseSignerId: baseSignerId},
		{SignedType: uint32(bridge.SignedType_SIGNED_SIDECAR_ADMIT), N: 23, SignerId: &signerId, SidecarId: &sidecarId, MemberId: &memberId, Took: true, BaseN: 42, BaseSignerId: baseSignerId},
	}}}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "acl", "log"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	version := "; this version, signed by " + baseSignerId.String() + ", "
	_, after, _ := strings.Cut(stdout.String(), "config version 5")
	for _, want := range []string{
		"removing device " + sidecarId.String() + " of person " + memberId.String() + ", signed by " + signerId.String() + " at 21" + version + "says it did not take effect\n",
		"removing person " + memberId.String() + ", signed by a recovery key at 22" + version + "says it did not take effect\n",
		"letting in device " + sidecarId.String() + " of person " + memberId.String() + ", signed by " + signerId.String() + " at 23" + version + "counts it, ",
	} {
		if !strings.Contains(after, want) {
			t.Errorf("no %q in\n%s", want, stdout)
		}
	}
	doctor := &urDoctor{cli: cli}
	notes := func() bool {
		return slices.ContainsFunc(doctor.identity(t.Context()), func(finding urDoctorFinding) bool {
			return finding.note && strings.Contains(finding.message, "ur acl log")
		})
	}
	if !notes() {
		t.Error("ur doctor says nothing of it")
	}
	target.logEntry[1].Decided = nil
	if notes() {
		t.Error("ur doctor points at an audit with nothing in it")
	}
}

// A target that files ur evs lock's RepoVersioning as a test records it.
type testUrEvsLockTarget struct {
	testUrDaemonTarget
	filed []string
}

func (self *testUrEvsLockTarget) fileRepoLock(ctx context.Context, network string, repoId sidecar.Id, lock bool) error {
	self.filed = append(self.filed, fmt.Sprintf("%s %v", repoId, lock))
	return nil
}

// ur evs lock and unlock (ACL-M10-01): refused with no terminal, nothing filed on a no, the lock and the unlock each on
// a yes, through a Confirm method alone.
func TestEvsLockFilesOnlyOnAYes(t *testing.T) {
	repoId := sidecar.NewId()
	target := &testUrEvsLockTarget{}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "evs", "lock", repoId.String()}); code != urExitFailed || len(target.filed) != 0 {
		t.Fatalf("no terminal: exit %d, %v", code, target.filed)
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "evs", "lock", repoId.String()}); code != urExitOk || len(target.filed) != 0 {
		t.Fatalf("a no: exit %d, %v", code, target.filed)
	}
	if !strings.Contains(stdout.String(), "voided by the lock") {
		t.Errorf("no word of pending drops: %q", stdout.String())
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	for _, word := range []string{"lock", "unlock"} {
		if code := cli.main(context.Background(), []string{"ur", "evs", word, repoId.String()}); code != urExitOk {
			t.Fatalf("%s: exit %d", word, code)
		}
	}
	if !slices.Equal(target.filed, []string{repoId.String() + " true", repoId.String() + " false"}) {
		t.Errorf("filed %v", target.filed)
	}
	methods := urEvsLockMethods(target)
	if len(methods) != 1 || !methods[0].Confirm {
		t.Error("evs.lock runs unconfirmed")
	}
}
