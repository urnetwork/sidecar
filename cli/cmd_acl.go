// ur acl (ACL-M2-11; §8.8's Saving, D-ACL-9, R-ACL-10, QD-555): a person's commands on the network's access policy.
// None is an MCP tool, and nothing here takes policy text from anywhere but the file named.
//
//	ur acl test <file>   the document's tests (§8.5) over this device's last verified state, run by the daemon when
//	                     one answers, which reads no network for it; with no daemon, over the document's own world,
//	                     every user it names a member, which the output says. A failing test exits 1
//	ur acl push <file>   on a config writer: validate, compile, test and preview, then sign and save once the person
//	                     confirms on /dev/tty; a caller with no terminal is refused before anything is planned, and the
//	                     save names the preview's digest, so the head signed is the one shown. A rollback is a push of
//	                     an older source, a new head at the next config_version (I-16)
//	ur acl show          who may do what (cmd_acl_show.go). With --file it's the policy the network saved, as text to
//	                     edit and push again; a network with none gets the document that says what holds without one,
//	                     so a first policy starts from the rules in force and not from an empty file
//	                     (sidecar.AclPolicyDocument). The document alone goes to stdout, for
//	                     ur acl show --file > policy.hujson, and what is said of it to stderr
//	ur acl log           the change audit: each config version the verified log put in force, the config writer that
//	                     signed its base and when
//
// Spellings follow plan-ACL-small-readings #13 until cli/UI.md is copied in (QD-024).

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The control methods ur acl calls.
const (
	urMethodAclShow     = "acl.show"
	urMethodAclTest     = "acl.test"
	urMethodAclPushPlan = "acl.push.plan"
	urMethodAclPush     = "acl.push"
	urMethodAclLog      = "acl.log"
)

// One part of ur acl: the word after acl that selects it, its docopt usage lines, and its run.
type urAclPart struct {
	word  string
	usage []string
	run   func(ctx context.Context, cli *urCli, options docopt.Opts) error
}

// Every part, in registration order. Written only by registerUrAclPart, during package initialization.
var urAclParts = []*urAclPart{}

// Adds a part. Called from a package variable's initializer, so every part is in before init registers the command;
// a word registered twice is a programming error, found at start.
func registerUrAclPart(part *urAclPart) bool {
	if part == nil || part.word == "" || part.run == nil || slices.ContainsFunc(urAclParts, func(other *urAclPart) bool { return other.word == part.word }) {
		panic(fmt.Sprintf("ur acl part %q registered twice or without a run", part.word))
	}
	urAclParts = append(urAclParts, part)
	return true
}

var (
	_ = registerUrAclPart(&urAclPart{word: "test", usage: []string{"  ur acl test <file> [--network=<network>]"}, run: func(ctx context.Context, cli *urCli, options docopt.Opts) error {
		return runUrAclTest(ctx, cli, urOptionString(options, "--network"), urOptionString(options, "<file>"))
	}})
	_ = registerUrAclPart(&urAclPart{word: "push", usage: []string{"  ur acl push <file> [--network=<network>]"}, run: func(ctx context.Context, cli *urCli, options docopt.Opts) error {
		return runUrAclPush(ctx, cli, urOptionString(options, "--network"), urOptionString(options, "<file>"))
	}})
	_ = registerUrAclPart(&urAclPart{word: "log", usage: []string{"  ur acl log [--network=<network>]"}, run: func(ctx context.Context, cli *urCli, options docopt.Opts) error {
		return runUrAclLog(ctx, cli, urOptionString(options, "--network"))
	}})
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urAclMethods)
	usage := []string{}
	for _, part := range urAclParts {
		usage = append(usage, part.usage...)
	}
	registerUrCommand(&urCommand{
		name:    "acl",
		usage:   strings.Join(usage, "\n"),
		summary: "the network's access rules: read, change and test them, a team's own roles, and who changed what",
		run:     runUrAcl,
	})
}

// What the acl methods act on: the network a call names, "" as aclNetwork says.
type urAclTarget interface {
	aclPolicyDocument(ctx context.Context, hello *sidecar.DaemonHello, network string) (*sidecar.AclPolicyDocument, error)
	testAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte) (*sidecar.AclPolicyTestReport, error)
	planAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte, members map[string]sidecar.Id) (*sidecar.AclSavePlan, error)
	// Answers the saved base's pin and the records the save left out of the head.
	saveAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte, digest [32]byte, members map[string]sidecar.Id) (*bridge.AuthPin, []*sidecar.ConfigLeftOutRecord, error)
	aclLog(hello *sidecar.DaemonHello, network string) ([]sidecar.AclLogEntry, error)
	aclSource(ctx context.Context, hello *sidecar.DaemonHello, network string) (*sidecar.AclPolicyDocument, error)
}

func (self *urDaemonNetwork) aclPolicyDocument(ctx context.Context, hello *sidecar.DaemonHello, network string) (*sidecar.AclPolicyDocument, error) {
	running, err := self.aclNetwork(hello, network)
	if err != nil {
		return nil, err
	}
	return running.AclPolicyDocument(ctx)
}

func (self *urDaemonNetwork) testAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte) (*sidecar.AclPolicyTestReport, error) {
	running, err := self.aclNetwork(hello, network)
	if err != nil {
		return nil, err
	}
	return running.TestAclPolicy(ctx, source)
}

// The hosted network a call names, else that of the .ur at its caller's folder, else the only one hosted (§5.8).
func (self *urDaemonNetwork) aclNetwork(hello *sidecar.DaemonHello, network string) (*sidecar.Sidecar, error) {
	if self.daemon == nil {
		return nil, fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	id, err := self.daemon.ResolveNetwork(hello, network)
	if err != nil {
		return nil, err
	}
	running, ok := self.daemon.SidecarForNetwork(id)
	if !ok {
		return nil, errors.New("the selected network is no longer hosted")
	}
	return running, nil
}

func (self *urDaemonNetwork) aclSubjects(members map[string]sidecar.Id) *sidecar.AclWriterSubjects {
	subjects := &sidecar.AclWriterSubjects{Members: members}
	for _, hosted := range self.hosted() {
		subjects.Networks = append(subjects.Networks, hosted.Sidecar)
	}
	return subjects
}

func (self *urDaemonNetwork) planAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte, members map[string]sidecar.Id) (*sidecar.AclSavePlan, error) {
	running, err := self.aclNetwork(hello, network)
	if err != nil {
		return nil, err
	}
	plan, err := running.PlanAclPolicyWithSubjects(ctx, source, self.aclSubjects(members))
	if err != nil {
		return nil, err
	}
	if err := running.AddAclSaveEffects(plan); err != nil {
		// the document can still be saved: the person is told that this part is missing
		self.log.Warningf("[ur]whom a policy lets in and shuts out couldn't be worked out: %s", err)
		plan.Effects, plan.EffectCount, plan.Warnings = nil, -1, nil
	}
	return plan, nil
}

// A confirmed control call.
func (self *urDaemonNetwork) saveAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte, digest [32]byte, members map[string]sidecar.Id) (*bridge.AuthPin, []*sidecar.ConfigLeftOutRecord, error) {
	running, err := self.aclNetwork(hello, network)
	if err != nil {
		return nil, nil, err
	}
	var pin *bridge.AuthPin
	leftOut, err := running.ConfigSaveLeftOut(func() error {
		var err error
		pin, err = running.SaveAclPolicyWithSubjects(ctx, source, digest, sidecar.SidecarActConfirmed, self.aclSubjects(members))
		return err
	})
	return pin, leftOut, err
}

func (self *urDaemonNetwork) aclLog(hello *sidecar.DaemonHello, network string) ([]sidecar.AclLogEntry, error) {
	running, err := self.aclNetwork(hello, network)
	if err != nil {
		return nil, err
	}
	return running.AclLog()
}

// The acl methods' bodies, which the sdk calls for an app over the daemon (sidecar's acl_save_wire.go).
type (
	urAclParams    = sidecar.AclPolicyRequest
	urAclTestReply = sidecar.AclPolicyTestAnswer
	urAclPlanReply = sidecar.AclPolicyPlanAnswer
	urAclPushReply = sidecar.AclPolicySaveAnswer
)

// One head of the change audit.
type urAclLogEntry struct {
	ConfigVersion uint64 `json:"config_version"`
	N             uint64 `json:"n"`
	TimeMs        int64  `json:"time_ms"`
	Signer        string `json:"signer"`
	// The records of heads pushed before it that this device's writer left out.
	LeftOut []*sidecar.ConfigLeftOutRecord `json:"left_out,omitempty"`
	// The statements this device took from the base's rows, where they don't agree with the log.
	Decided []*sidecar.ConfigBaseDecided `json:"decided,omitempty"`
}

type urAclLogReply struct {
	Entries []*urAclLogEntry `json:"entries"`
}

// The acl methods over target, when it hosts a Sidecar.
func urAclMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	acl, ok := target.(urAclTarget)
	if !ok {
		return nil
	}
	source := func(call *sidecar.DaemonCall) (*urAclParams, error) {
		params := &urAclParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, err
		}
		if params.Source == "" {
			return nil, errors.New("no policy source")
		}
		return params, nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodAclShow,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urAclParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				return acl.aclPolicyDocument(ctx, call.Hello, params.Network)
			},
		},
		{
			Name: urMethodAclTest,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, err := source(call)
				if err != nil {
					return nil, err
				}
				report, err := acl.testAclPolicy(ctx, call.Hello, params.Network, []byte(params.Source))
				if err != nil {
					return nil, err
				}
				return report.Answer(), nil
			},
		},
		{
			Name: urMethodAclSource,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urAclSourceParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				document, err := acl.aclSource(ctx, call.Hello, params.Network)
				if err != nil {
					return nil, err
				}
				return document, nil
			},
		},
		{
			Name: urMethodAclPushPlan,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, err := source(call)
				if err != nil {
					return nil, err
				}
				return sidecar.AclPolicyPlanAnswerOf(acl.planAclPolicy(ctx, call.Hello, params.Network, []byte(params.Source), params.Members))
			},
		},
		{
			Name:    urMethodAclPush,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, err := source(call)
				if err != nil {
					return nil, err
				}
				digest, err := params.PlanDigest()
				if err != nil {
					return nil, err
				}
				pin, leftOut, err := acl.saveAclPolicy(ctx, call.Hello, params.Network, []byte(params.Source), digest, params.Members)
				if err != nil {
					return nil, err
				}
				return &urAclPushReply{EntryVersion: pin.GetVersion(), LeftOut: leftOut}, nil
			},
		},
		{
			Name: urMethodAclLog,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urNetworkParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				entries, err := acl.aclLog(call.Hello, params.Network)
				if err != nil {
					return nil, err
				}
				reply := &urAclLogReply{Entries: []*urAclLogEntry{}}
				for _, entry := range entries {
					reply.Entries = append(reply.Entries, &urAclLogEntry{ConfigVersion: entry.ConfigVersion, N: entry.N, TimeMs: entry.TimeMs, Signer: entry.SignerSidecarId.String(), LeftOut: entry.LeftOut, Decided: entry.Decided})
				}
				return reply, nil
			},
		},
	}
}

// Runs the part of ur acl its first word names. A part's second word can be another's first.
func runUrAcl(ctx context.Context, cli *urCli, options docopt.Opts) error {
	words := []string{}
	var named *urAclPart
	for _, part := range urAclParts {
		words = append(words, part.word)
		if urOptionBool(options, part.word) && (named == nil || named.word == "show") {
			named = part
		}
	}
	if named == nil {
		return fmt.Errorf("ur acl takes %s", strings.Join(words, ", "))
	}
	return named.run(ctx, cli, options)
}

// The policy file's bytes, held to the source bound, and parsed here so a document that does not parse reaches no
// daemon.
func (self *urCli) readAclPolicy(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	source, err := io.ReadAll(io.LimitReader(file, self.settings.AclSourceMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	if int64(len(source)) > self.settings.AclSourceMaxByteCount {
		return nil, errors.New("the policy source exceeds the ACL source bound")
	}
	if _, err := sidecar.ParseAclPolicy(source); err != nil {
		return nil, err
	}
	return source, nil
}

// The instance's running daemon, or nil when none answers: nothing spawns one.
func (self *urCli) runningDaemon(ctx context.Context) *sidecar.DaemonClient {
	socketPath, err := self.socketPath(self.instance)
	if err != nil {
		return nil
	}
	client, err := self.dialDaemon(ctx, socketPath, self.hello(sidecar.DaemonModeControl))
	if err != nil {
		return nil
	}
	return client
}

// Prints a test run's answer, the failing checks' text from the document beside each, and fails on any failure.
func (self *urCli) printAclTests(source []byte, reply *urAclTestReply) error {
	policy, _ := sidecar.ParseAclPolicy(source)
	if reply.DocumentAlone {
		self.printf("no daemon state: the tests ran over the document's own world, every user it names a member, not over the network's state\n")
	}
	for _, failure := range reply.Failures {
		text := ""
		if policy != nil && 0 <= failure.Test && failure.Test < len(policy.Tests) {
			test := policy.Tests[failure.Test]
			checks := test.Accept
			if failure.List == "deny" {
				checks = test.Deny
			}
			text = test.Src.String()
			if 0 <= failure.Check && failure.Check < len(checks) {
				text += " " + checks[failure.Check].Resource.String() + "#" + strings.ToLower(strings.TrimPrefix(checks[failure.Check].Action.String(), "ACL_ACTION_"))
			}
		}
		where := fmt.Sprintf("tests[%d].%s[%d]", failure.Test, failure.List, failure.Check)
		if failure.List == "src" {
			where = fmt.Sprintf("tests[%d].src", failure.Test)
		}
		self.printf("FAIL %s %s: %s\n", where, text, failure.Reason)
	}
	if 0 < len(reply.Failures) {
		return fmt.Errorf("%d of %s in %s failed", len(reply.Failures), urCountText(reply.CheckCount, "check"), urCountText(reply.TestCount, "test"))
	}
	self.printf("%s, %s passed\n", urCountText(reply.TestCount, "test"), urCountText(reply.CheckCount, "check"))
	return nil
}

// ur acl test: the daemon's run where one answers, else the document's own.
func runUrAclTest(ctx context.Context, cli *urCli, network string, path string) error {
	source, err := cli.readAclPolicy(path)
	if err != nil {
		return err
	}
	if client := cli.runningDaemon(ctx); client != nil {
		defer client.Close()
		callCtx, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
		defer cancel()
		reply := &urAclTestReply{}
		if err := client.Call(callCtx, urMethodAclTest, &urAclParams{Network: network, Source: string(source)}, false, reply); err != nil {
			return err
		}
		return cli.printAclTests(source, reply)
	}
	report, err := sidecar.AclPolicyTestOver(source, nil, nil, time.Now())
	if err != nil {
		return err
	}
	return cli.printAclTests(source, report.Answer())
}

// Prints the records of the config that a save leaves out, and those of others that it publishes too.
func (self *urCli) printAclPlanRecords(plan *urAclPlanReply) {
	self.printConfigLeftOut(plan.LeftOut)
	for _, record := range plan.Pending {
		if record != nil {
			fmt.Fprintf(self.stderr, "saved with it: %s in config version %d, pushed by %s and not published yet\n",
				record.Record, record.ConfigVersion, urConfigRecordSigner(record))
		}
	}
}

// Prints a save's preview for the person.
func (self *urCli) printAclPlan(reply *sidecar.AclSavePreviewAnswer) {
	for _, change := range reply.Readers {
		self.printf("readers of %s: +%d -%d\n", change.RepoId, len(change.Added), len(change.Removed))
		for _, added := range change.Added {
			self.printf("  + %s\n", added)
		}
		for _, removed := range change.Removed {
			self.printf("  - %s\n", removed)
		}
	}
	for _, check := range reply.EnclaveChecks {
		self.printf("the ssh rule to %s as %s with \"check\": \"%s\" lets nobody into an enclave yet, as this release cannot make that check; leave check out to let them in\n",
			strings.Join(check.Dst, ", "), strings.Join(check.Users, ", "), check.Check)
	}
	for _, resolution := range reply.Resolutions {
		switch {
		case resolution.MemberUnknown:
			self.printf("%s %s resolves to %s, which the network holds no member of\n", resolution.Kind, resolution.Text, resolution.Id)
		case resolution.Kind == "user":
			self.printf("user %s is member %s (%s) with %d devices\n", resolution.Text, resolution.Id, resolution.Role, len(resolution.SidecarIds))
			for _, device := range resolution.SidecarIds {
				self.printf("  %s\n", device)
			}
		case resolution.Kind == "client" && resolution.Id == "":
			self.printf("client %s has no binding and stays a literal client id\n", resolution.Text)
		case resolution.Kind == "member_scope":
			self.printf("scope %s belongs to member %s\n", resolution.Text, resolution.Id)
		case resolution.Kind == "tag_scope":
			self.printf("scope %s belongs to tag %s\n", resolution.Text, resolution.Id)
		default:
			self.printf("%s %s resolves to %s\n", resolution.Kind, resolution.Text, resolution.Id)
		}
		if resolution.PreviousId != "" {
			self.printf("  previously %s\n", resolution.PreviousId)
		}
	}
	self.printf("%s added, %d removed\n", urCountText(len(reply.RulesAdded), "rule"), len(reply.RulesRemoved))
	if len(reply.ComputeChanges) != 0 {
		self.printf("Rules for models and compute change: %s\n", sidecar.HarnessSanitizeLine(strings.Join(reply.ComputeChanges, ", ")))
	}
	if reply.ProgramsShare != "" {
		self.printf("programs.share: %s\n", reply.ProgramsShare)
	}
}

// ur acl push: a person on a terminal, a config writer's preview, a yes, then the save of exactly that preview.
func runUrAclPush(ctx context.Context, cli *urCli, network string, path string) error {
	source, err := cli.readAclPolicy(path)
	if errors.Is(err, sidecar.ErrAclPolicyInvalid) {
		return fmt.Errorf("nothing saved: %w; correct %s and push it again", err, path)
	}
	if err != nil {
		return err
	}
	// a caller with no terminal is refused before anything is planned (§22.7's actions suite)
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: ur acl push needs a person on a terminal: %w", errUrNoTty, err)
	}
	tty.Close()
	plan := &urAclPlanReply{}
	params := &urAclParams{Network: network, Source: string(source)}
	if err := cli.callDaemon(ctx, urMethodAclPushPlan, params, false, plan); err != nil {
		return err
	}
	if len(plan.NeedMembers) != 0 {
		policy, err := sidecar.ParseAclPolicy(source)
		if err != nil {
			return err
		}
		named := policy.MemberEmails()
		for _, email := range plan.NeedMembers {
			if _, found := slices.BinarySearch(named, email); !found {
				return errors.New("the daemon requested a member the policy does not name")
			}
		}
		// a directory read from another network would put its people's ids in this one's policy
		directory, err := cli.adminNetwork(ctx, network, true)
		if err != nil {
			return fmt.Errorf("nothing saved: %w", err)
		}
		params.Network = directory.networkId.String()
		params.Members, err = cli.aclMemberProposals(ctx, directory, plan.NeedMembers)
		if err != nil {
			return err
		}
		plan = &urAclPlanReply{}
		if err := cli.callDaemon(ctx, urMethodAclPushPlan, params, false, plan); err != nil {
			return err
		}
	}
	if plan.Tests == nil || plan.Digest == "" {
		return errors.New("the daemon returned no complete access policy preview")
	}
	cli.printAclPlanRecords(plan)
	cli.printAclPlan(&plan.AclSavePreviewAnswer)
	if err := cli.printAclTests(source, plan.Tests); err != nil {
		return fmt.Errorf("nothing saved: %w", err)
	}
	if plan.PreviewOnly {
		return errors.New("saving this preview requires a writable config ref that supports signed exact-head commits")
	}
	confirmed, err := cli.confirmAclPush(ctx, params.Network, plan)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urAclPushReply{}
	params.Digest = plan.Digest
	if err := cli.callDaemon(ctx, urMethodAclPush, params, true, reply); err != nil {
		return err
	}
	cli.printConfigLeftOut(reply.LeftOut)
	cli.printf("the policy is saved, in force from the base at %d\n", reply.EntryVersion)
	return nil
}

// Shows whom plan lets in and shuts out and whose address it moves, and asks: a yes for each warning that takes its own, then one for the save.
func (self *urCli) confirmAclPush(ctx context.Context, network string, plan *urAclPlanReply) (bool, error) {
	names := newUrTeamNames(nil, nil)
	if len(plan.Effects) != 0 || len(plan.Warnings) != 0 || plan.AddressMoves != nil {
		// without the team's names the lines still say the ids
		if access, err := self.teamAccess(ctx, network); err == nil {
			names = newUrTeamNames(access, nil)
		}
	}
	self.printAclAddressMoves(names, plan.AddressMoves, true)
	if plan.EffectCount < 0 {
		if confirmed, err := confirmOnTty(self, "Whom this lets in or shuts out couldn't be worked out. Go on?"); err != nil || !confirmed {
			return false, err
		}
	} else {
		self.printAclEffects(names, plan.Effects, plan.EffectCount, plan.Warnings)
		if confirmed, err := self.confirmAclWarnings(names, plan.Warnings); err != nil || !confirmed {
			return false, err
		}
	}
	return confirmOnTty(self, "sign and save this policy as the network's?")
}

// The already-authorized Owner/Admin directory read, a page a command (QD-1162; urAdminMembersPageCommand, whose body
// names nothing of the policy, so no email leaves this device in a directory request): each page past the first is a
// command of its own, which the person authorizes as they did the first, read while some email the policy names is on
// no page read yet and api says more follow, up to the settings' AclMemberPageCount. A page must hold only members past
// the one it reads after, in member_id order, so a directory that answers a page again or out of order is refused
// rather than read forever. Only the policy's named, admitted candidates cross the local control socket. The writer
// independently checks each id against the signed state. Each sign-in must be for network, the one the policy is of.
func (self *urCli) aclMemberProposals(ctx context.Context, network *urAdminNetwork, emails []string) (map[string]sidecar.Id, error) {
	wanted := make(map[string]bool, len(emails))
	for _, email := range emails {
		wanted[email] = true
	}
	members := make(map[string]sidecar.Id, len(emails))
	missing := func() []string {
		left := []string{}
		for _, email := range emails {
			if _, ok := members[email]; !ok {
				left = append(left, email)
			}
		}
		return left
	}
	more, err := self.readTeamMembers(ctx, nil, network, func(member *urTeamMember) error {
		if member.Pending || !wanted[member.Email] {
			return nil
		}
		if previous, ok := members[member.Email]; ok && previous != member.MemberId {
			return fmt.Errorf("the member directory returned an ambiguous identity for %s", member.Email)
		}
		members[member.Email] = member.MemberId
		return nil
	}, func() bool { return len(missing()) == 0 }, func(pages int, after sidecar.Id) {
		self.printf("%d of the policy's emails are on none of the first %d member pages: the next page, after member %s, "+
			"needs its own authorization\n", len(missing()), pages, after)
	})
	if err != nil {
		return nil, err
	}
	for _, email := range missing() {
		if more {
			return nil, fmt.Errorf("%s is on none of the %d member pages ur acl push reads", email, self.settings.AclMemberPageCount)
		}
		return nil, fmt.Errorf("the member directory holds no active member for %s", email)
	}
	return members, nil
}

// ur acl show --file where the network has no policy of its own: the document to begin with, alone on stdout, and on
// stderr what it is.
func runUrAclShowDocument(ctx context.Context, cli *urCli, network string) error {
	document := &sidecar.AclPolicyDocument{}
	if err := cli.callDaemon(ctx, urMethodAclShow, &urAclParams{Network: network}, false, document); err != nil {
		return err
	}
	switch {
	case document.Saved:
		// saved since the caller asked for it
		cli.sayAclPolicySaved(document)
	case document.PlanUnknown:
		fmt.Fprintf(cli.stderr, "ur acl show: the network has no policy of its own yet; this says what holds without one, in the words every plan takes, as your plan could not be read\n")
	default:
		fmt.Fprintf(cli.stderr, "ur acl show: the network has no policy of its own yet; this says what holds without one, to edit and save with ur acl push <file>\n")
	}
	cli.printAclSource(document.Source)
	return nil
}

// Says on stderr which policy ur acl show --file prints.
func (self *urCli) sayAclPolicySaved(document *sidecar.AclPolicyDocument) {
	fmt.Fprintf(self.stderr, "ur acl show: the network's policy, config version %d; edit it and save it with ur acl push <file>\n", document.ConfigVersion)
}

// Prints a policy document: exact to a file or a pipe, and cleaned of what a terminal would act on where it goes to one,
// since its comments are other people's text.
func (self *urCli) printAclSource(source string) {
	if !self.stdoutIsTerminal() {
		self.printf("%s", source)
		return
	}
	for _, line := range strings.Split(strings.TrimRight(source, "\n"), "\n") {
		self.printf("%s\n", sidecar.ApprovalPrintable(strings.ReplaceAll(line, "\t", "  ")))
	}
}

// ur acl log: the change audit.
func runUrAclLog(ctx context.Context, cli *urCli, network string) error {
	reply := &urAclLogReply{}
	if err := cli.callDaemon(ctx, urMethodAclLog, &urNetworkParams{Network: network}, false, reply); err != nil {
		return err
	}
	if len(reply.Entries) == 0 {
		cli.printf("no config head in the log this device keeps\n")
		return nil
	}
	for _, entry := range reply.Entries {
		cli.printf("config version %d  base %d  signer %s  %s\n", entry.ConfigVersion, entry.N, entry.Signer,
			time.UnixMilli(entry.TimeMs).UTC().Format(time.RFC3339))
		for _, record := range entry.LeftOut {
			if record != nil {
				cli.printf("  %s\n", urConfigLeftOutLine(record))
			}
		}
		for _, decided := range entry.Decided {
			if decided != nil {
				cli.printf("  %s\n", urConfigDecidedLine(decided))
			}
		}
	}
	return nil
}

// One statement whose outcome this device has from the saved version alone, as ur prints it.
func urConfigDecidedLine(decided *sidecar.ConfigBaseDecided) string {
	what := urConfigDecidedWhat(bridge.SignedType(decided.SignedType))
	switch {
	case decided.SidecarId != nil && decided.MemberId != nil:
		what += " " + decided.SidecarId.String() + " of person " + decided.MemberId.String()
	case decided.SidecarId != nil:
		what += " " + decided.SidecarId.String()
	case decided.MemberId != nil:
		what += " " + decided.MemberId.String()
	}
	signer := "a recovery key"
	if decided.SignerId != nil {
		signer = decided.SignerId.String()
	}
	outcome := "says it did not take effect"
	if decided.Took {
		outcome = "counts it, which the settings and the policy it names don't allow"
	}
	return fmt.Sprintf("to check: %s, signed by %s at %d; this version, signed by %s, %s", what, signer, decided.N, decided.BaseSignerId, outcome)
}

// The act a statement of signedType is, before the id it names.
func urConfigDecidedWhat(signedType bridge.SignedType) string {
	switch signedType {
	case bridge.SignedType_SIGNED_SIDECAR_ADMIT:
		return "letting in device"
	case bridge.SignedType_SIGNED_ADMISSION_CONFIRM:
		return "confirming device"
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
		return "removing device"
	case bridge.SignedType_SIGNED_MEMBER_REVOKE:
		return "removing person"
	}
	return strings.ToLower(strings.TrimPrefix(signedType.String(), "SIGNED_"))
}
