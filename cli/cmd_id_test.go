// ur id and ur mail against a fake daemon: create, ls and rm through the id methods, an action waiting on a person
// printing ur approve and exiting 1, group-create and group-add only after a yes on the terminal and only through a
// confirmed call, enable and status with §15.6's prompt, and the methods served only by a target that runs mail.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A MailClient as the id and mail methods reach it, as a test sets it.
type testUrMailClient struct {
	stateLock sync.Mutex
	addresses []*sidecar.MailAddressLookup
	created   []string
	removed   []string
	groups    []string
	// each group's display name, in creation order
	displayNames []string
	members      []string
	enables      int
	// what turning mail on answers, while set
	enableErr error
	// what the person had replaced, each with a repo's id. It ends enableErr, or answers overErrs, one each
	overs    []sidecar.Id
	overErrs []error
	// how often this device was chosen to receive, and what that answers, which ends enableErr where it is nil
	chosen    int
	chosenErr error
	// what filed the last enable's statements
	filed sidecar.EvsFileStatementFunction
	// an approval every create and remove waits on, while set
	pending *sidecar.Id
	// that approval is given, and this many calls more don't see it yet
	unseen int
	// what Status answers once Enable ran, one after another and then the last; none leaves it empty
	enabledStatuses []*sidecar.MailClientStatus
	nextStatuses    []*sidecar.MailClientStatus
	status          *sidecar.MailClientStatus
}

func (self *testUrMailClient) EnableFiledBy(ctx context.Context, fileStatement sidecar.EvsFileStatementFunction) (*sidecar.MailEnabled, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.enableErr != nil {
		return nil, self.enableErr
	}
	self.enables += 1
	self.nextStatuses = self.enabledStatuses
	self.filed = fileStatement
	return &sidecar.MailEnabled{EnabledTime: time.Date(2026, time.November, 14, 9, 0, 0, 0, time.UTC)}, nil
}

func (self *testUrMailClient) ChooseReceiverFiledBy(ctx context.Context, origin sidecar.SidecarActOrigin, fileStatement sidecar.EvsFileStatementFunction) (*sidecar.MailEnabled, error) {
	if origin != sidecar.SidecarActConfirmed {
		return nil, sidecar.ErrMailReceiverChoice
	}
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.chosen += 1
		self.enableErr = self.chosenErr
		return self.chosenErr
	}()
	if err != nil {
		return nil, err
	}
	return self.EnableFiledBy(ctx, fileStatement)
}

func (self *testUrMailClient) EnableOverFiledBy(ctx context.Context, repoId sidecar.Id, origin sidecar.SidecarActOrigin, fileStatement sidecar.EvsFileStatementFunction) (*sidecar.MailEnabled, error) {
	if origin != sidecar.SidecarActConfirmed {
		return nil, sidecar.ErrSidecarActMode
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.overs = append(self.overs, repoId)
		self.enableErr = nil
		if 0 < len(self.overErrs) {
			self.enableErr = self.overErrs[0]
			self.overErrs = self.overErrs[1:]
		}
	}()
	return self.EnableFiledBy(ctx, fileStatement)
}
func (self *testUrMailClient) Status(ctx context.Context) (*sidecar.MailClientStatus, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < len(self.nextStatuses) {
		self.status, self.nextStatuses = self.nextStatuses[0], self.nextStatuses[1:]
	}
	if self.status == nil {
		return &sidecar.MailClientStatus{}, nil
	}
	copied := *self.status
	return &copied, nil
}

func (self *testUrMailClient) Aliases(ctx context.Context) ([]*sidecar.MailAddressLookup, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.addresses, nil
}

func (self *testUrMailClient) CreateAlias(ctx context.Context, args *sidecar.MailAliasCreateArgs) (*sidecar.MailAddressLookup, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if approvalId := self.pending; approvalId != nil {
		if self.unseen == 1 {
			self.pending = nil
		}
		self.unseen = max(0, self.unseen-1)
		return nil, &sidecar.ApprovalPendingError{ApprovalId: *approvalId}
	}
	self.created = append(self.created, args.LocalPart)
	lookup := &sidecar.MailAddressLookup{Known: true, Kind: protocol.MailAddressKind_MAIL_ADDRESS_ID, Address: args.LocalPart + "@acme.root.example"}
	if args.Agent {
		lookup.Kind = protocol.MailAddressKind_MAIL_ADDRESS_AGENT
	}
	self.addresses = append(self.addresses, lookup)
	return lookup, nil
}

func (self *testUrMailClient) DeleteAlias(ctx context.Context, localPart string, action sidecar.MailConfigActionArgs) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pending != nil {
		return &sidecar.ApprovalPendingError{ApprovalId: *self.pending}
	}
	self.removed = append(self.removed, localPart)
	return nil
}

func (self *testUrMailClient) CreateGroup(ctx context.Context, args *sidecar.MailCreateGroupArgs) (*sidecar.EvsRepo, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !args.Confirmed {
		return nil, errors.New("an unconfirmed group")
	}
	self.groups = append(self.groups, args.LocalPart)
	self.displayNames = append(self.displayNames, args.DisplayName)
	return nil, nil
}

func (self *testUrMailClient) AddGroupMember(ctx context.Context, group string, memberId sidecar.Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.members = append(self.members, group+" "+memberId.String())
	return nil
}

// A daemon target whose hosted network runs mail.
type testUrMailTarget struct {
	testUrDaemonTarget
	client   *testUrMailClient
	networks []string
}

func (self *testUrMailTarget) mailClient(network string) (urMailClient, error) {
	self.networks = append(self.networks, network)
	return self.client, nil
}

// create, ls and rm, each through its method, and --network reaching the target.
func TestUrIdCreateListAndRemove(t *testing.T) {
	target := &testUrMailTarget{client: &testUrMailClient{}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	ctx := context.Background()
	if code := cli.main(ctx, []string{"ur", "id", "create", "bo", "--network=acme"}); code != urExitOk || !strings.Contains(stdout.String(), "bo@acme.root.example") {
		t.Fatalf("create: exit %d: %s", code, stdout.String())
	}
	stdout.Reset()
	if code := cli.main(ctx, []string{"ur", "id", "ls"}); code != urExitOk || !strings.Contains(stdout.String(), "id      bo@acme.root.example") {
		t.Fatalf("ls: exit %d: %q", code, stdout.String())
	}
	if code := cli.main(ctx, []string{"ur", "id", "rm", "bo"}); code != urExitOk {
		t.Fatalf("rm: exit %d", code)
	}
	if strings.Join(target.client.created, ",") != "bo" || strings.Join(target.client.removed, ",") != "bo" {
		t.Fatalf("created %v, removed %v", target.client.created, target.client.removed)
	}
	if len(target.networks) != 3 || target.networks[0] != "acme" || target.networks[1] != "" {
		t.Fatalf("networks %v", target.networks)
	}
}

// With --agent the address is an agent's, and lists as one.
func TestUrIdCreateAgentAddress(t *testing.T) {
	target := &testUrMailTarget{client: &testUrMailClient{}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	if code := testUrRun(cli, "id", "create", "fixer", "--agent"); code != urExitOk || !strings.Contains(stdout.String(), "fixer@acme.root.example") {
		t.Fatalf("create: exit %d: %s", code, stdout.String())
	}
	stdout.Reset()
	if code := testUrRun(cli, "id", "ls"); code != urExitOk || !strings.Contains(stdout.String(), "agent   fixer@acme.root.example") {
		t.Fatalf("ls: exit %d: %q", code, stdout.String())
	}
}

// An address action waiting on a person prints ur approve <id> and exits 1, and runs nothing.
func TestUrIdCreateWaitingOnApprovalPrintsUrApprove(t *testing.T) {
	approvalId := sidecar.NewId()
	target := &testUrMailTarget{client: &testUrMailClient{pending: &approvalId}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	for _, args := range [][]string{{"ur", "id", "create", "bo"}, {"ur", "id", "rm", "bo"}} {
		stdout.Reset()
		if code := cli.main(context.Background(), args); code != urExitFailed || !strings.Contains(stdout.String(), "ur approve "+approvalId.String()) {
			t.Fatalf("%v: exit %d: %s", args, code, stdout.String())
		}
	}
	if 0 < len(target.client.created) || 0 < len(target.client.removed) {
		t.Fatal("an action that waits on approval ran")
	}
}

// group-create and group-add run only after a yes on the terminal, through Confirm methods that no unconfirmed call
// reaches.
func TestUrIdGroupCommandsAreConfirmedOnTheTerminal(t *testing.T) {
	target := &testUrMailTarget{client: &testUrMailClient{}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	ctx := context.Background()
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(ctx, []string{"ur", "id", "group-create", "team", "--private"}); code != urExitOk || len(target.client.groups) != 0 {
		t.Fatalf("a no created a group: exit %d", code)
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(ctx, []string{"ur", "id", "group-create", "team", "--private"}); code != urExitOk || strings.Join(target.client.groups, ",") != "team" {
		t.Fatalf("a yes: exit %d: %s", code, stdout.String())
	}
	member := sidecar.NewId()
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(ctx, []string{"ur", "id", "group-add", "team", member.String()}); code != urExitOk || strings.Join(target.client.members, ",") != "team "+member.String() {
		t.Fatalf("group-add: exit %d, %v", code, target.client.members)
	}
	for _, method := range urIdMethods(target) {
		switch method.Name {
		case urMethodIdGroupCreate, urMethodIdGroupAdd, urMethodIdGroupRemove, urMethodIdRemove:
			if !method.Confirm {
				t.Errorf("%s runs unconfirmed", method.Name)
			}
		default:
			if method.Confirm {
				t.Errorf("%s asks a confirmation it does not need", method.Name)
			}
		}
	}
}

// Each group command brings the poster of its person's yes on the network it names, which the daemon's own mail client
// then files by; a daemon's evs client files nothing.
func TestUrIdGroupCommandsFileByThePersonsYes(t *testing.T) {
	target := &testUrMailStatementTarget{testUrMailTarget: testUrMailTarget{client: &testUrMailClient{}}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	member := sidecar.NewId().String()
	for index, command := range [][]string{{"group-create", "team"}, {"group-add", "team", member}, {"group-rm", "team", member}} {
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		network := fmt.Sprintf("acme%d", index)
		// the plain fake client has no group-rm, which refuses after the poster is asked for
		if code := cli.main(t.Context(), append(append([]string{"ur", "id"}, command...), "--network="+network)); code != urExitOk && command[0] != "group-rm" {
			t.Fatalf("%s: exit %d: %s", command[0], code, stdout.String())
		}
		if len(target.confirmedOn) != index+1 || target.confirmedOn[index] != network {
			t.Fatalf("%s brought its yes for %q", command[0], target.confirmedOn)
		}
	}
	mail := &sidecar.MailClient{}
	statements, err := target.mailStatements(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	if filed, ok := urMailClientFiledBy(mail, statements).(*sidecar.MailClientFiledBy); !ok || filed.MailClient != mail {
		t.Error("the daemon's mail client is not filed by the yes")
	}
	if urMailClientFiledBy(mail, nil) != urMailClient(mail) || urMailClientFiledBy(target.client, statements) != urMailClient(target.client) {
		t.Error("a client with nothing to file by was changed")
	}
}

// enable turns mail on through its method, and status prints the receiver's state and §15.6's prompt while it holds.
func TestUrMailEnableAndStatus(t *testing.T) {
	approvalId := sidecar.NewId()
	client := &testUrMailClient{status: &sidecar.MailClientStatus{
		Enabled:  true,
		Network:  &sidecar.MailNetworkStatus{Enabled: true},
		Receiver: sidecar.MailClientReceiverStatus{Running: true, ApprovalId: &approvalId, OlderTlsSessionCount: 3},
		Prompt:   sidecar.MailIndexerPrompt,
	}}
	target, outbox := &testUrMailTarget{client: client}, &testUrMailOutbox{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
		for _, method := range outbox.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	ctx := context.Background()
	if code := cli.main(ctx, []string{"ur", "mail", "enable"}); code == urExitOk || client.enables != 0 {
		t.Fatalf("enable with no terminal to ask on: exit %d", code)
	}
	for _, answer := range []string{"no", "yes"} {
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{answer}}, nil }
		if code := cli.main(ctx, []string{"ur", "mail", "enable"}); code != urExitOk || (client.enables == 1) != (answer == "yes") {
			t.Fatalf("enable answered %s: exit %d, %d enables", answer, code, client.enables)
		}
	}
	for _, answer := range []string{"no", "yes"} {
		stdout.Reset()
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{answer}}, nil }
		if code := cli.main(ctx, []string{"ur", "mail", "disable"}); code != urExitOk || client.enables != 1 ||
			slices.Equal(outbox.took(), []string{"disable"}) != (answer == "yes") || strings.Contains(stdout.String(), "mail is off") != (answer == "yes") {
			t.Fatalf("disable answered %s: exit %d, took %q, printed %q", answer, code, outbox.took(), stdout.String())
		}
	}
	stdout.Reset()
	if code := cli.main(ctx, []string{"ur", "mail", "status"}); code != urExitOk {
		t.Fatalf("status: exit %d", code)
	}
	out := stdout.String()
	if !strings.Contains(out, "mail:       on") || !strings.Contains(out, "ur approve "+approvalId.String()) || !strings.Contains(out, sidecar.MailIndexerPrompt) ||
		!strings.Contains(out, "older TLS:  3 deliveries") {
		t.Fatalf("status printed %q", out)
	}
	if lines := strings.Join(formatUrMailStatus(nil, &urMailStatusReply{Enabled: true}, ""), "\n"); strings.Contains(lines, "older TLS") {
		t.Fatalf("a receiver that took no such delivery printed %q", lines)
	}
}

// A target whose daemon files a confirmed command's statements, for the network it names.
type testUrMailStatementTarget struct {
	testUrMailTarget
	filedOn []string
	// the network of each command that brought its person's yes
	confirmedOn []string
}

func (self *testUrMailStatementTarget) mailStatements(ctx context.Context, network string) (sidecar.EvsFileStatementFunction, error) {
	self.confirmedOn = append(self.confirmedOn, network)
	return func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		self.filedOn = append(self.filedOn, network)
		return nil
	}, nil
}

// mail.enable is a Confirm method, and an enable brings the poster of its person's yes, since a daemon's
// evs client files nothing.
func TestUrMailEnableFilesByThePersonsYes(t *testing.T) {
	client := &testUrMailClient{}
	target := &testUrMailStatementTarget{testUrMailTarget: testUrMailTarget{client: client}}
	for _, method := range urMailMethods(target) {
		if method.Confirm != (method.Name != urMethodMailStatus) {
			t.Errorf("%s: confirm %t", method.Name, method.Confirm)
		}
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	ctx := context.Background()
	if code := cli.main(ctx, []string{"ur", "mail", "enable", "--network=acme"}); code != urExitOk || client.enables != 1 || client.filed == nil || client.chosen != 0 {
		t.Fatalf("enable: exit %d, %d enables", code, client.enables)
	}
	if err := client.filed(ctx, bridge.SignedType_SIGNED_REPO_CREATE, nil); err != nil || !slices.Equal(target.filedOn, []string{"acme"}) {
		t.Fatalf("the statements went to %q: %v", target.filedOn, err)
	}
	// --here chooses this device as the receiver, by the same yes and under its own question
	client.filed = nil
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(ctx, []string{"ur", "mail", "enable", "--here", "--network=acme"}); code != urExitOk || client.chosen != 1 || client.filed == nil {
		t.Fatalf("enable --here: exit %d, %d choices", code, client.chosen)
	}
}

// A target that runs no mail serves none of the id or mail methods.
func TestUrIdMethodsNeedATargetWithMail(t *testing.T) {
	if methods := urIdMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Errorf("%d id methods on a target with no mail", len(methods))
	}
	if methods := urMailMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Errorf("%d mail methods on a target with no mail", len(methods))
	}
	if methods := urMailAppMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Errorf("%d Burner methods on a target with no mail", len(methods))
	}
	if methods := urIdMethods(&testUrMailTarget{client: &testUrMailClient{}}); len(methods) != 7 {
		t.Errorf("%d id methods", len(methods))
	}
}
