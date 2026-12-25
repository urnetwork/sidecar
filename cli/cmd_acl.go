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
//	ur acl show          the policy the network saved, as text to edit and push again; a network with none gets the
//	                     document that says what holds without one, so a first policy starts from the rules in force
//	                     and not from an empty file (sidecar.AclPolicyDocument). The document alone goes to stdout, for
//	                     ur acl show > policy.hujson, and what is said of it to stderr
//	ur acl log           the change audit: each config version the verified log put in force, the config writer that
//	                     signed its base and when
//
// Spellings follow plan-ACL-small-readings #13 until cli/UI.md is copied in (QD-024).

package main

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

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urAclMethods)
	registerUrCommand(&urCommand{
		name: "acl",
		usage: strings.Join([]string{
			"  ur acl show [--network=<network>]",
			"  ur acl test <file> [--network=<network>]",
			"  ur acl push <file> [--network=<network>]",
			"  ur acl log [--network=<network>]",
		}, "\n"),
		summary: "the network's access policy: show it to edit, run its tests, save it on a config writer, and its change audit",
		run:     runUrAcl,
	})
}

// What the acl methods act on: the network a call names, "" as aclNetwork says.
type urAclTarget interface {
	aclPolicyDocument(ctx context.Context, hello *sidecar.DaemonHello, network string) (*sidecar.AclPolicyDocument, error)
	testAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte) (*sidecar.AclPolicyTestReport, error)
	planAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte, members map[string]sidecar.Id) (*sidecar.AclSavePlan, error)
	saveAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte, digest [32]byte, members map[string]sidecar.Id) (*bridge.AuthPin, error)
	aclLog(hello *sidecar.DaemonHello, network string) ([]sidecar.AclLogEntry, error)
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
	return running.PlanAclPolicyWithSubjects(ctx, source, self.aclSubjects(members))
}

// A confirmed control call.
func (self *urDaemonNetwork) saveAclPolicy(ctx context.Context, hello *sidecar.DaemonHello, network string, source []byte, digest [32]byte, members map[string]sidecar.Id) (*bridge.AuthPin, error) {
	running, err := self.aclNetwork(hello, network)
	if err != nil {
		return nil, err
	}
	return running.SaveAclPolicyWithSubjects(ctx, source, digest, sidecar.SidecarActConfirmed, self.aclSubjects(members))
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
				pin, err := acl.saveAclPolicy(ctx, call.Hello, params.Network, []byte(params.Source), digest, params.Members)
				if err != nil {
					return nil, err
				}
				return &urAclPushReply{EntryVersion: pin.GetVersion()}, nil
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
					reply.Entries = append(reply.Entries, &urAclLogEntry{ConfigVersion: entry.ConfigVersion, N: entry.N, TimeMs: entry.TimeMs, Signer: entry.SignerSidecarId.String()})
				}
				return reply, nil
			},
		},
	}
}

// Runs the part the first word names.
func runUrAcl(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	switch {
	case urOptionBool(options, "show"):
		return runUrAclShow(ctx, cli, network)
	case urOptionBool(options, "test"):
		return runUrAclTest(ctx, cli, network, urOptionString(options, "<file>"))
	case urOptionBool(options, "push"):
		return runUrAclPush(ctx, cli, network, urOptionString(options, "<file>"))
	case urOptionBool(options, "log"):
		return runUrAclLog(ctx, cli, network)
	}
	return errors.New("ur acl takes show, test, push or log")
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
		return fmt.Errorf("%d of %d checks in %d tests failed", len(reply.Failures), reply.CheckCount, reply.TestCount)
	}
	self.printf("%d tests, %d checks passed\n", reply.TestCount, reply.CheckCount)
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
	for _, unseated := range reply.Unseated {
		self.printf("%s cannot seat %d of its %d reading devices, which wait keyless (§8.12)\n", unseated.RepoId, len(unseated.SidecarIds), unseated.ReaderCount)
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
	self.printf("%d rules added, %d removed\n", len(reply.RulesAdded), len(reply.RulesRemoved))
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
	cli.printAclPlan(&plan.AclSavePreviewAnswer)
	if err := cli.printAclTests(source, plan.Tests); err != nil {
		return fmt.Errorf("nothing saved: %w", err)
	}
	if plan.PreviewOnly {
		return errors.New("saving this preview requires a writable config ref that supports signed exact-head commits")
	}
	confirmed, err := confirmOnTty(cli, "sign and save this policy as the network's?")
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
	cli.printf("the policy is saved, in force from the base at %d\n", reply.EntryVersion)
	return nil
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
	after := sidecar.Id{}
	more := false
	for page := 0; page < self.settings.AclMemberPageCount; page += 1 {
		if 0 < page {
			self.printf("%d of the policy's emails are on none of the first %d member pages: the next page, after member %s, "+
				"needs its own authorization\n", len(missing()), page, after)
		}
		command, err := urAdminMembersPageCommand(after)
		if err != nil {
			return nil, err
		}
		var roster struct {
			Members []struct {
				MemberId sidecar.Id `json:"member_id"`
				Email    string     `json:"email"`
				Pending  bool       `json:"pending"`
			} `json:"members"`
			More bool `json:"more"`
		}
		if err := urAdminRunOn(ctx, self, nil, command, network, &roster); err != nil {
			return nil, err
		}
		for _, row := range roster.Members {
			// a zero id included: none sorts after the cursor, and a page read again holds the cursor's own
			if row.MemberId.Cmp(after) <= 0 {
				return nil, errors.New("the member directory answered a page out of member_id order")
			}
			after = row.MemberId
			email := strings.ToLower(row.Email)
			if row.Pending || !wanted[email] {
				continue
			}
			if previous, ok := members[email]; ok && previous != row.MemberId {
				return nil, fmt.Errorf("the member directory returned an ambiguous identity for %s", email)
			}
			members[email] = row.MemberId
		}
		more = roster.More
		if len(missing()) == 0 || !more {
			break
		}
		if len(roster.Members) == 0 {
			return nil, errors.New("the member directory said more members follow a page that held none")
		}
	}
	for _, email := range missing() {
		if more {
			return nil, fmt.Errorf("%s is on none of the %d member pages ur acl push reads", email, self.settings.AclMemberPageCount)
		}
		return nil, fmt.Errorf("the member directory holds no active member for %s", email)
	}
	return members, nil
}

// ur acl show: the document a person edits, alone on stdout, and on stderr what it is.
func runUrAclShow(ctx context.Context, cli *urCli, network string) error {
	document := &sidecar.AclPolicyDocument{}
	if err := cli.callDaemon(ctx, urMethodAclShow, &urAclParams{Network: network}, false, document); err != nil {
		return err
	}
	switch {
	case document.Saved:
		fmt.Fprintf(cli.stderr, "ur acl show: the network's policy, config version %d; edit it and save it with ur acl push <file>\n", document.ConfigVersion)
	case document.PlanUnknown:
		fmt.Fprintf(cli.stderr, "ur acl show: the network has no policy of its own yet; this says what holds without one, in the words every plan takes, as your plan could not be read\n")
	default:
		fmt.Fprintf(cli.stderr, "ur acl show: the network has no policy of its own yet; this says what holds without one, to edit and save with ur acl push <file>\n")
	}
	cli.printf("%s", document.Source)
	return nil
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
	}
	return nil
}
