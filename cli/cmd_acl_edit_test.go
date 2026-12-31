// ur acl rule, group, start and push: each sends what its words mean, shows whom the change lets in and shuts out, and
// saves only after a yes on the terminal and by the digest of what was shown. Synthetic values only.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const testUrAclRuleText = `{ "id": "db", "src": ["group:ops"], "dst": ["ip:office"], "allow": ["dial"], "ip": ["5432"] }`

// A daemon's answers for the access rules, and what it was sent.
type testUrAclEditStand struct {
	stateLock sync.Mutex
	access    *sidecar.TeamAccess
	// answered in turn, the last one again and again
	plans   []*sidecar.AclPolicyEditPlan
	planErr error

	planned []*sidecar.DaemonTeamRulesParams
	saved   []*sidecar.DaemonTeamRulesParams
}

func (self *testUrAclEditStand) method(name string, confirm bool, handler func(call *sidecar.DaemonCall) (any, error)) *sidecar.DaemonMethod {
	return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return handler(call)
	}}
}

func (self *testUrAclEditStand) sync() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
}

func (self *testUrAclEditStand) methods() []*sidecar.DaemonMethod {
	rules := func(call *sidecar.DaemonCall) (*sidecar.DaemonTeamRulesParams, error) {
		params := &sidecar.DaemonTeamRulesParams{}
		return params, decodeUrParams(call, params)
	}
	return []*sidecar.DaemonMethod{
		self.method(sidecar.DaemonMethodTeamAccess, false, func(call *sidecar.DaemonCall) (any, error) { return self.access, nil }),
		self.method(sidecar.DaemonMethodTeamRulesPlan, false, func(call *sidecar.DaemonCall) (any, error) {
			params, err := rules(call)
			if err != nil || self.planErr != nil {
				return nil, errors.Join(err, self.planErr)
			}
			self.planned = append(self.planned, params)
			return self.plans[min(len(self.planned), len(self.plans))-1], nil
		}),
		self.method(sidecar.DaemonMethodTeamRulesSave, true, func(call *sidecar.DaemonCall) (any, error) {
			params, err := rules(call)
			self.saved = append(self.saved, params)
			return &sidecar.DaemonTeamRulesSaveReply{N: 42}, err
		}),
	}
}

// The people, roles and rules that every test here starts from.
type testUrAclWorld struct {
	stand *testUrAclEditStand
	cli   *urCli
	out   *bytes.Buffer
	errs  *bytes.Buffer
	ana   sidecar.Id
	kim   sidecar.Id
	rule  sidecar.Id
	// the daemon's one network, whose member list a sign-in must be for
	networkId sidecar.Id
	// what the last run wrote on the terminal
	asked string
}

func newTestUrAclWorld(t *testing.T, more ...func(stand *testUrAclEditStand) []*sidecar.DaemonMethod) *testUrAclWorld {
	t.Helper()
	world := &testUrAclWorld{ana: sidecar.NewId(), kim: sidecar.NewId(), rule: sidecar.NewId(), networkId: sidecar.NewId()}
	person := func(id sidecar.Id, email string) *sidecar.TeamAccessPerson {
		return &sidecar.TeamAccessPerson{MemberId: &id, Email: email, Member: true, InForce: true}
	}
	ana, kim := person(world.ana, "ana@team.example"), person(world.kim, "kim@team.example")
	world.stand = &testUrAclEditStand{
		access: &sidecar.TeamAccess{
			HasDocument: true,
			Roles: []*sidecar.TeamAccessRole{
				{Key: "built_in:admin", Kind: sidecar.TeamAccessRoleBuiltIn, Name: "admin", People: []*sidecar.TeamAccessPerson{ana}},
				{Key: "built_in:network_admin", Kind: sidecar.TeamAccessRoleBuiltIn, Name: "network_admin"},
				{Key: "built_in:member", Kind: sidecar.TeamAccessRoleBuiltIn, Name: "member", People: []*sidecar.TeamAccessPerson{kim}},
				{Key: "group:ops", Kind: sidecar.TeamAccessRoleGroup, Name: "ops", People: []*sidecar.TeamAccessPerson{ana}},
			},
			Rules: []*sidecar.TeamAccessRule{
				{RuleId: world.rule, Kind: sidecar.TeamAccessRuleGrant, Index: 0, DocumentId: "db", Src: []string{"group:ops"}, Dst: []string{"ip:10.1.0.0/16"},
					Allow: []string{"dial"}, Ports: []string{"5432"}, Text: testUrAclRuleText},
				{RuleId: sidecar.NewId(), Kind: sidecar.TeamAccessRuleRequest, Index: 0, DocumentId: "twice", Text: `{}`},
				{RuleId: sidecar.NewId(), Kind: sidecar.TeamAccessRuleRequest, Index: 1, DocumentId: "twice", Text: `{}`},
			},
			Devices: []*sidecar.TeamAccessDevice{{SidecarId: sidecar.NewId(), MemberId: &world.kim, Name: "kims-laptop"}},
		},
		plans: []*sidecar.AclPolicyEditPlan{{Digest: "d1", EffectCount: 1, Effects: []*sidecar.AclPolicyEffect{
			{Gains: true, Kind: sidecar.AclPolicyEffectReach, Members: []sidecar.Id{world.kim}, ToMembers: []sidecar.Id{world.ana}, Ports: []string{"22"}},
		}}},
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		methods := append(world.stand.methods(), world.stand.method(urMethodAdminNetwork, false, func(call *sidecar.DaemonCall) (any, error) {
			return &urAdminNetworkReply{NetworkId: &world.networkId}, nil
		}))
		for _, add := range more {
			methods = append(methods, add(world.stand)...)
		}
		for _, method := range methods {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	world.cli, world.out, world.errs = newTestUrCli(daemon.socketPath)
	return world
}

// Runs ur acl words with the terminal answering lines, none for no terminal.
func (self *testUrAclWorld) run(lines []string, words ...string) int {
	return self.ur(lines, append([]string{"acl"}, words...)...)
}

func (self *testUrAclWorld) ur(lines []string, words ...string) int {
	tty := &testTty{lines: lines}
	self.cli.openTty = func() (urTty, error) {
		if lines == nil {
			return nil, errors.New("no terminal in this step")
		}
		return tty, nil
	}
	self.out.Reset()
	self.errs.Reset()
	// the test's own writes to the stand come before the daemon's reads, and the daemon's before what the test reads next
	self.stand.sync()
	defer self.stand.sync()
	code := self.cli.main(context.Background(), append([]string{"ur"}, words...))
	self.asked = tty.written.String()
	return code
}

// Serves the member list from rows, and answers how often it was read.
func (self *testUrAclWorld) directory(t *testing.T, rows map[string]sidecar.Id) *int {
	t.Helper()
	old := urAdminRunCommand
	t.Cleanup(func() { urAdminRunCommand = old })
	reads := 0
	urAdminRunCommand = func(ctx context.Context, cli *urCli, command *sidecar.AdminCommand, network *urAdminNetwork, device bool) ([]byte, error) {
		if network == nil || network.networkId != self.networkId {
			t.Errorf("the member list was asked for %v, and the change is of %s", network, self.networkId)
		}
		if command.Method != "GET" || command.Path != "/network/members" || len(command.Body) != 0 {
			t.Errorf("it ran %s %s with %s", command.Method, command.Path, command.Body)
		}
		reads += 1
		members := []map[string]any{}
		for _, email := range slices.SortedFunc(maps.Keys(rows), func(a string, b string) int { return rows[a].Cmp(rows[b]) }) {
			members = append(members, map[string]any{"member_id": rows[email], "email": email})
		}
		return json.Marshal(map[string]any{"members": members})
	}
	return &reads
}

// A new rule goes out as its words say, nothing is planned without a terminal or saved on a no, and a yes saves by the
// digest of what was shown.
func TestUrAclRuleAddSavesWhatWasShown(t *testing.T) {
	world := newTestUrAclWorld(t)
	words := []string{"rule", "add", "--src=group:ops", "--src=kim@team.example", "--dst=tag:db", "--allow=dial,ssh", "--ports=22", "--note=until the move"}
	if code := world.run(nil, words...); code != urExitFailed || len(world.stand.planned) != 0 || !strings.Contains(world.errs.String(), "terminal") {
		t.Fatalf("no terminal: exit %d, %d plans, %s", code, len(world.stand.planned), world.errs)
	}
	if code := world.run([]string{"n"}, words...); code != urExitOk || len(world.stand.planned) != 1 || len(world.stand.saved) != 0 {
		t.Fatalf("a no: exit %d, %d plans, %d saves", code, len(world.stand.planned), len(world.stand.saved))
	}
	edit := world.stand.planned[0].Editing.Edits[0]
	if edit.Act != sidecar.AclPolicyEditRuleAdd || edit.Kind != sidecar.TeamAccessRuleGrant || edit.At != nil ||
		!slices.Equal(edit.Rule.Src, []string{"group:ops", "kim@team.example"}) || !slices.Equal(edit.Rule.Dst, []string{"tag:db"}) ||
		!slices.Equal(edit.Rule.Allow, []string{"dial", "ssh"}) || !slices.Equal(edit.Rule.Ports, []string{"22"}) || edit.Rule.Note != "until the move" {
		t.Fatalf("it planned %+v, %+v", edit, edit.Rule)
	}
	if text := world.out.String(); !strings.Contains(text, "Lets in:\n  + kim@team.example: reach ana@team.example on ports 22\n") {
		t.Errorf("it shows:\n%s", text)
	}
	if code := world.run([]string{"y"}, words...); code != urExitOk || len(world.stand.saved) != 1 || world.stand.saved[0].Digest != "d1" ||
		len(world.stand.saved[0].Editing.Edits) != 1 || !strings.Contains(world.out.String(), "In force from the base at 42") {
		t.Fatalf("a yes: exit %d, %d saves, %s%s", code, len(world.stand.saved), world.out, world.errs)
	}
}

// A changed rule keeps what the options don't name as its text writes it, a host's name too, and is named by its exact
// text; one that is there no more, or whose id two rules have, is no rule.
func TestUrAclRuleSetKeepsTheRest(t *testing.T) {
	world := newTestUrAclWorld(t)
	for _, name := range []string{"db", world.rule.String()} {
		world.stand.planned = nil
		if code := world.run([]string{"n"}, "rule", "set", name, "--src=group:design", "--ports=none"); code != urExitOk || len(world.stand.planned) != 1 {
			t.Fatalf("%s: exit %d, %s", name, code, world.errs)
		}
		edit := world.stand.planned[0].Editing.Edits[0]
		if edit.Act != sidecar.AclPolicyEditRuleSet || edit.At == nil || edit.At.Text != testUrAclRuleText || edit.Rule.Id != "db" ||
			!slices.Equal(edit.Rule.Src, []string{"group:design"}) || !slices.Equal(edit.Rule.Dst, []string{"ip:office"}) || len(edit.Rule.Ports) != 0 {
			t.Errorf("%s: it planned %+v, %+v", name, edit, edit.Rule)
		}
	}
	world.stand.planned = nil
	for name, want := range map[string]string{"twice": "more than one rule", "gone": "no rule gone", sidecar.NewId().String(): "no rule"} {
		if code := world.run([]string{"y"}, "rule", "remove", name); code != urExitFailed || !strings.Contains(world.errs.String(), want) {
			t.Errorf("%s: exit %d, %s", name, code, world.errs)
		}
	}
	// a part that a rule for asking doesn't have
	if code := world.run([]string{"y"}, "rule", "set", "db", "--approver=group:ops"); code != urExitFailed || !strings.Contains(world.errs.String(), "ur acl rule ask") {
		t.Errorf("an approver on a rule: exit %d, %s", code, world.errs)
	}
	if len(world.stand.planned) != 0 {
		t.Errorf("%d of these reached the daemon", len(world.stand.planned))
	}
}

// A warning that takes a yes of its own is asked first, and its no ends it.
func TestUrAclAHardWarningTakesItsOwnYes(t *testing.T) {
	world := newTestUrAclWorld(t)
	world.stand.plans[0].Warnings = []*sidecar.AclPolicyWarning{{Id: sidecar.AclPolicyWarnYou, Hard: true}, {Id: sidecar.AclPolicyWarnEveryone}}
	for _, test := range []struct {
		lines []string
		saves int
	}{{lines: []string{"n", "y"}}, {lines: []string{"y", "n"}}, {lines: []string{"y", "y"}, saves: 1}} {
		world.stand.saved = nil
		if code := world.run(test.lines, "rule", "remove", "db"); code != urExitOk || len(world.stand.saved) != test.saves {
			t.Errorf("%v: exit %d, %d saves", test.lines, code, len(world.stand.saved))
		}
		if !strings.Contains(world.out.String(), "Warning: Everybody in this network reaches every device.") {
			t.Errorf("%v: it shows\n%s", test.lines, world.out)
		}
	}
}

// Somebody whom the rules don't name yet is looked up once, and somebody who left comes out on a yes.
func TestUrAclPeopleWhoAreNewAndWhoLeft(t *testing.T) {
	world := newTestUrAclWorld(t)
	reads := world.directory(t, map[string]sidecar.Id{"kim@team.example": world.kim, "lee@team.example": sidecar.NewId()})
	whole := world.stand.plans[0]
	world.stand.plans = []*sidecar.AclPolicyEditPlan{
		{Refusals: []*sidecar.AclPolicyEditRefusal{{Edit: 1, Field: "email", Reason: sidecar.AclPolicyRefusedPerson, Value: "kim@team.example"}}},
		{Departed: []string{"old@team.example"}},
		whole,
	}
	if code := world.run([]string{"y", "y"}, "group", "add", "ops", "kim@team.example"); code != urExitOk || *reads != 1 || len(world.stand.saved) != 1 {
		t.Fatalf("exit %d, %d reads, %d saves, %s", code, *reads, len(world.stand.saved), world.errs)
	}
	saved := world.stand.saved[0].Editing
	if !maps.Equal(saved.Members, map[string]sidecar.Id{"kim@team.example": world.kim}) || len(saved.Edits) != 3 ||
		saved.Edits[0].Act != sidecar.AclPolicyEditGroupAdd || saved.Edits[0].Group != "group:ops" ||
		saved.Edits[1].Act != sidecar.AclPolicyEditPersonAdd || saved.Edits[1].Email != "kim@team.example" ||
		saved.Edits[2].Act != sidecar.AclPolicyEditPersonDrop || saved.Edits[2].Email != "old@team.example" {
		t.Errorf("it saved %+v", saved)
	}
	// somebody whom the core still doesn't know after the lookup is of the network that the browser signed in to
	world.stand.planned, world.stand.saved = nil, nil
	world.stand.plans = world.stand.plans[:1]
	if code := world.run([]string{"y"}, "group", "add", "ops", "kim@team.example"); code != urExitFailed || len(world.stand.planned) != 2 || len(world.stand.saved) != 0 ||
		!strings.Contains(world.errs.String(), "signed in to in the browser") {
		t.Errorf("another network's member: exit %d, %d plans, %s", code, len(world.stand.planned), world.errs)
	}
	// a no leaves them in, and nothing can be saved
	world.stand.planned, world.stand.saved = nil, nil
	world.stand.plans = []*sidecar.AclPolicyEditPlan{{Departed: []string{"old@team.example"}}}
	if code := world.run([]string{"n"}, "group", "remove", "ops", "ana@team.example"); code != urExitFailed || len(world.stand.saved) != 0 ||
		!strings.Contains(world.errs.String(), "old@team.example") {
		t.Errorf("a no: exit %d, %s", code, world.errs)
	}
}

// What the policy doesn't take is said with the option that brought it, and saves nothing; so are a rule that moved, a
// failing test and a computer that can't save.
func TestUrAclSaysWhyNothingIsSaved(t *testing.T) {
	world := newTestUrAclWorld(t)
	for want, plan := range map[string]*sidecar.AclPolicyEditPlan{
		"--dst tag:db: there is no such tag": {Refusals: []*sidecar.AclPolicyEditRefusal{{Field: "dst", Value: "tag:db", Reason: sidecar.AclPolicyRefusedTag}}},
		"changed meanwhile":                  {Conflicts: []int{0}},
		"a test of the policy fails":         {Failed: []*sidecar.AclPolicyEditFailedCheck{{List: "accept", Src: "ana@team.example", Check: "tag:db#dial"}}},
		"can't save it":                      {PreviewOnly: true, Digest: "d1"},
		"no complete plan":                   {},
	} {
		world.stand.plans = []*sidecar.AclPolicyEditPlan{plan}
		if code := world.run([]string{"y", "y"}, "rule", "remove", "db"); code != urExitFailed || len(world.stand.saved) != 0 || !strings.Contains(world.errs.String(), want) {
			t.Errorf("%s: exit %d, %d saves, %s", want, code, len(world.stand.saved), world.errs)
		}
	}
	world.stand.planErr = sidecar.ErrAclPolicyEditNoDocument
	if code := world.run([]string{"y"}, "rule", "remove", "db"); code != urExitFailed || !strings.Contains(world.errs.String(), "ur acl start") {
		t.Errorf("no document: exit %d, %s", code, world.errs)
	}
	world.stand.planErr = nil
	if code := world.run([]string{"y"}, "start"); code != urExitFailed || !strings.Contains(world.errs.String(), "has access rules already") {
		t.Errorf("start over rules: exit %d, %s", code, world.errs)
	}
}

// Every form of ur acl's usage parses to its own part.
func TestUrAclUsageForms(t *testing.T) {
	testUrAclForms(t, [][]string{
		{"show"}, {"show", "--file"}, {"log"}, {"start"}, {"test", "policy.hujson"}, {"push", "policy.hujson"},
		{"rule", "add", "--src=a@team.example", "--dst=tag:db", "--allow=dial"},
		{"rule", "ask", "--src=a@team.example", "--dst=tag:db", "--allow=dial", "--approver=group:ops", "--approvers=2", "--max-expiry=7d"},
		{"rule", "set", "db", "--expires=none"}, {"rule", "remove", "db"},
		{"group", "add", "ops"}, {"group", "add", "ops", "a@team.example", "b@team.example"}, {"group", "remove", "ops"},
	})
	usage := "Usage:\n" + urCommands["acl"].usage + "\n"
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler}
	if _, err := parser.ParseArgs(usage, []string{"acl", "rule", "add", "--src=a@team.example"}, ""); err == nil {
		t.Error("a rule with no what and no act parses")
	}
}

func testUrAclForms(t *testing.T, forms [][]string) {
	t.Helper()
	usage := "Usage:\n" + urCommands["acl"].usage + "\n"
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler}
	for _, words := range forms {
		options, err := parser.ParseArgs(usage, append([]string{"acl"}, words...), "")
		if err != nil {
			t.Errorf("%v: %v", words, err)
			continue
		}
		if !urOptionBool(options, words[0]) {
			t.Errorf("%v isn't its own part: %v", words, options)
		}
	}
}

// ur acl push shows whom the document lets in and shuts out before it asks, a warning that takes its own yes is asked
// first, and a comparison that failed is said and takes a yes of its own.
func TestUrAclPushShowsWhomItLetsIn(t *testing.T) {
	path := testUrAclPolicyFile(t, testUrAclPolicy)
	member := sidecar.NewId()
	plan := &sidecar.AclSavePlan{Tests: &sidecar.AclPolicyTestReport{TestCount: 1, CheckCount: 1}, Preview: &sidecar.AclSavePreview{}, Digest: [32]byte{7}, EffectCount: 1,
		Effects: []*sidecar.AclPolicyEffect{{Kind: sidecar.AclPolicyEffectOwn, Members: []sidecar.Id{member}}}}
	target := &testUrAclTarget{plan: plan}
	cli, stdout, _ := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
	push := func(lines ...string) {
		t.Helper()
		tty := &testTty{lines: lines}
		cli.openTty = func() (urTty, error) { return tty, nil }
		target.saved = nil
		stdout.Reset()
		if code := cli.main(context.Background(), []string{"ur", "acl", "push", path}); code != urExitOk {
			t.Fatalf("exit %d", code)
		}
	}
	// the stand-in has no team.access, so the person is named by id
	if push("y"); len(target.saved) != 1 || !strings.Contains(stdout.String(), "Shuts out:\n  - member "+member.String()+": reach their own devices\n") {
		t.Errorf("%d saves, it shows\n%s", len(target.saved), stdout)
	}
	// an own approval has its own words, and a kind that this ur doesn't know keeps all that its effect says
	plan.EffectCount, plan.Effects = 2, []*sidecar.AclPolicyEffect{
		{Gains: true, Kind: sidecar.AclPolicyEffectApproveOwn, Members: []sidecar.Id{member}, Actions: []string{"dial"}, To: "tag:db"},
		{Gains: true, Kind: "later", Members: []sidecar.Id{member}, Actions: []string{"ssh"}, To: "tag:db"},
	}
	if push("n"); !strings.Contains(stdout.String(), ": approve their own requests for dial on tag:db, with nobody else's yes\n") ||
		!strings.Contains(stdout.String(), ": later ssh tag:db\n") {
		t.Errorf("it shows\n%s", stdout)
	}
	plan.Warnings = []*sidecar.AclPolicyWarning{{Id: sidecar.AclPolicyWarnYou, Hard: true}}
	if push("n", "y"); len(target.saved) != 0 || !strings.Contains(stdout.String(), "Warning: You lose access that you have now.") {
		t.Errorf("a no to the warning: %d saves, it shows\n%s", len(target.saved), stdout)
	}
	if push("y", "y"); len(target.saved) != 1 {
		t.Errorf("both yes: %d saves", len(target.saved))
	}
	// model rules move nobody's access, and are told all the same
	plan.Effects, plan.Warnings, plan.EffectCount, plan.Preview.ComputeChanges = nil, nil, 0, []string{"tiers", "budgets"}
	if push("n"); !strings.Contains(stdout.String(), "0 rules added, 0 removed\nRules for models and compute change: tiers, budgets\n") ||
		!strings.Contains(stdout.String(), "Nobody gains or loses access to devices, files or services now.\n") {
		t.Errorf("a save of model rules shows\n%s", stdout)
	}
	plan.EffectCount, plan.Preview.ComputeChanges = -1, nil
	if push("n", "y"); len(target.saved) != 0 || strings.Contains(stdout.String(), "Nobody gains or loses") {
		t.Errorf("no comparison: %d saves, it shows\n%s", len(target.saved), stdout)
	}
	if push("y", "y"); len(target.saved) != 1 {
		t.Errorf("no comparison and both yes: %d saves", len(target.saved))
	}
}
