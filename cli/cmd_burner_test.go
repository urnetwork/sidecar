// ur burner against a fake daemon: create printing the address and the first burner's copy, a creation waiting on a
// person printing ur approve and exiting 1, ls, pause and resume, and burn only after a yes on the terminal through a
// confirmed call; and burner.rotate, a remote-mode app's too, answering the rotation or its hold on the same yes, with
// burner.ls carrying the chain.

package cli

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A MailClient that makes burners, as a test sets it.
type testUrBurnerClient struct {
	testUrMailClient
	burnerLock sync.Mutex
	sites      []string
	burned     []string
	paused     map[string]bool
	burnerWait *sidecar.Id
	rotations  []*sidecar.MailBurnerRotateArgs
}

func (self *testUrBurnerClient) RotateBurner(ctx context.Context, args *sidecar.MailBurnerRotateArgs) (*sidecar.MailBurnerRotated, error) {
	self.burnerLock.Lock()
	defer self.burnerLock.Unlock()
	if self.burnerWait != nil {
		return nil, &sidecar.ApprovalPendingError{ApprovalId: *self.burnerWait}
	}
	self.rotations = append(self.rotations, args)
	return &sidecar.MailBurnerRotated{
		Address: "example@kite-0042.acme.root.example", Label: "kite-0042", PreviousAddress: "example@otter-4821.acme.root.example",
		PreviousLabel: "otter-4821", EndsMillis: 1794312000000,
	}, nil
}

func (self *testUrBurnerClient) CreateBurner(ctx context.Context, args *sidecar.MailBurnerCreateArgs) (*sidecar.MailBurnerCreated, error) {
	self.burnerLock.Lock()
	defer self.burnerLock.Unlock()
	if self.burnerWait != nil {
		return nil, &sidecar.ApprovalPendingError{ApprovalId: *self.burnerWait}
	}
	self.sites = append(self.sites, args.Site)
	created := &sidecar.MailBurnerCreated{Address: "example@otter-4821.acme.root.example", Label: "otter-4821", EntryId: sidecar.Id{0x61}}
	if len(self.sites) == 1 {
		created.CoverageCopy = sidecar.MailIndexerPrompt
	}
	return created, nil
}

func (self *testUrBurnerClient) Burn(ctx context.Context, addressOrLabel string) error {
	self.burnerLock.Lock()
	defer self.burnerLock.Unlock()
	self.burned = append(self.burned, addressOrLabel)
	return nil
}

func (self *testUrBurnerClient) PauseBurner(ctx context.Context, addressOrLabel string, paused bool) error {
	self.burnerLock.Lock()
	defer self.burnerLock.Unlock()
	self.paused[addressOrLabel] = paused
	return nil
}

func (self *testUrBurnerClient) Burners(ctx context.Context) ([]*sidecar.MailBurnerInfo, error) {
	return []*sidecar.MailBurnerInfo{{
		Label: "otter-4821", State: protocol.MailBurnerState_MAIL_BURNER_PAUSED, CreatedMillis: 1794312000000, Name: "example",
		Successor: "kite-0042", RotatedMillis: 1794312000000, EndsMillis: 1796904000000,
	}}, nil
}

// A daemon target whose network's mail makes burners.
type testUrBurnerTarget struct {
	testUrDaemonTarget
	client *testUrBurnerClient
}

func (self *testUrBurnerTarget) mailClient(network string) (urMailClient, error) {
	return self.client, nil
}

// create prints the address and the first burner's copy; a creation waiting on a person prints ur approve and exits
// 1; ls lists; pause and resume reach the client.
func TestUrBurnerCreateListPauseAndResume(t *testing.T) {
	target := &testUrBurnerTarget{client: &testUrBurnerClient{paused: map[string]bool{}}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	ctx := context.Background()
	if code := cli.main(ctx, []string{"ur", "burner", "create", "shop.example.org"}); code != urExitOk ||
		!strings.Contains(stdout.String(), "example@otter-4821.acme.root.example") || !strings.Contains(stdout.String(), sidecar.MailIndexerPrompt) {
		t.Fatalf("create: exit %d: %s", code, stdout.String())
	}
	stdout.Reset()
	if code := cli.main(ctx, []string{"ur", "burner", "create", "news.example.org"}); code != urExitOk || strings.Contains(stdout.String(), "note:") {
		t.Fatalf("a second create: exit %d: %s", code, stdout.String())
	}
	approvalId := sidecar.NewId()
	target.client.burnerWait = &approvalId
	stdout.Reset()
	if code := cli.main(ctx, []string{"ur", "burner", "create", "third.example.org"}); code != urExitFailed || !strings.Contains(stdout.String(), "ur approve "+approvalId.String()) {
		t.Fatalf("a create waiting on a person: exit %d: %s", code, stdout.String())
	}
	stdout.Reset()
	if code := cli.main(ctx, []string{"ur", "burner", "ls"}); code != urExitOk || !strings.Contains(stdout.String(), "paused  otter-4821") {
		t.Fatalf("ls: exit %d: %q", code, stdout.String())
	}
	if code := cli.main(ctx, []string{"ur", "burner", "pause", "otter-4821"}); code != urExitOk || !target.client.paused["otter-4821"] {
		t.Fatalf("pause: exit %d", code)
	}
	if code := cli.main(ctx, []string{"ur", "burner", "resume", "otter-4821"}); code != urExitOk || target.client.paused["otter-4821"] {
		t.Fatalf("resume: exit %d", code)
	}
}

// burn runs only after a yes on the terminal, through a Confirm method no unconfirmed call reaches.
func TestUrBurnerBurnIsConfirmedOnTheTerminal(t *testing.T) {
	target := &testUrBurnerTarget{client: &testUrBurnerClient{paused: map[string]bool{}}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	ctx := context.Background()
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(ctx, []string{"ur", "burner", "burn", "otter-4821"}); code != urExitOk || len(target.client.burned) != 0 {
		t.Fatalf("a no burned: exit %d", code)
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(ctx, []string{"ur", "burner", "burn", "otter-4821"}); code != urExitOk || strings.Join(target.client.burned, ",") != "otter-4821" {
		t.Fatalf("a yes: exit %d", code)
	}
	for _, method := range urBurnerMethods(target) {
		if method.Name == urMethodBurnerBurn && !method.Confirm {
			t.Error("burn is not a Confirm method")
		}
	}
}

// rotate asks on the terminal first, then prints the new address and what becomes of the old one, stops the old one now
// only where asked, and prints ur approve and exits 1 while a person's decision is awaited.
func TestUrBurnerRotate(t *testing.T) {
	target := &testUrBurnerTarget{client: &testUrBurnerClient{paused: map[string]bool{}}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	const address = "example@otter-4821.acme.root.example"
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(t.Context(), []string{"ur", "burner", "rotate", address}); code != urExitOk || len(target.client.rotations) != 0 {
		t.Fatalf("a no rotated: exit %d, %+v", code, target.client.rotations)
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	for _, c := range []struct {
		args    []string
		stopNow bool
		said    string
	}{
		{args: []string{"ur", "burner", "rotate", address}, said: address + " receives until 2026-11-10, then is burned"},
		{args: []string{"ur", "burner", "rotate", address, "--stop-now"}, stopNow: true, said: address + " is burned: its mail is refused from now on"},
	} {
		stdout.Reset()
		target.client.rotations = nil
		if code := cli.main(t.Context(), c.args); code != urExitOk || stdout.String() != "example@kite-0042.acme.root.example\n"+c.said+"\n" {
			t.Errorf("%v: exit %d: %q", c.args, code, stdout.String())
		}
		if len(target.client.rotations) != 1 || target.client.rotations[0].Address != address || target.client.rotations[0].StopNow != c.stopNow {
			t.Errorf("%v rotated %+v", c.args, target.client.rotations)
		}
	}
	target.client.burnerWait = &sidecar.Id{0x62}
	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "burner", "rotate", address}); code != urExitFailed || !strings.Contains(stderr.String(), "ur approve "+target.client.burnerWait.String()) {
		t.Errorf("a held rotation: exit %d: %q", code, stderr.String())
	}
}

// burner.rotate takes the person's yes, unlike burner.create, since it ends an address (owner decision 1171), and the
// daemon's gate may still hold it (I-8): it answers the new address, the old one and its end, or the approval it waits
// on; burner.ls carries each burner's chain.
func TestUrBurnerRotateAnswersTheRotationOrItsHold(t *testing.T) {
	target := &testUrBurnerTarget{client: &testUrBurnerClient{paused: map[string]bool{}}}
	daemon := startTestControlDaemon(t, target, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	ctx := context.Background()
	reply := &urBurnerReply{}
	if err := control.Call(ctx, urMethodBurnerRotate, &urBurnerParams{Burner: "example@otter-4821.acme.root.example", StopNow: true}, true, reply); err != nil {
		t.Fatal(err)
	}
	if reply.Address != "example@kite-0042.acme.root.example" || reply.Label != "kite-0042" || reply.PreviousLabel != "otter-4821" ||
		reply.PreviousAddress != "example@otter-4821.acme.root.example" || reply.EndsMs != 1794312000000 || reply.ApprovalId != nil {
		t.Fatalf("the rotation %+v", reply)
	}
	if len(target.client.rotations) != 1 || target.client.rotations[0].Address != "example@otter-4821.acme.root.example" || !target.client.rotations[0].StopNow {
		t.Fatalf("the core's rotation %+v", target.client.rotations)
	}
	approvalId := sidecar.NewId()
	target.client.burnerWait = &approvalId
	held := &urBurnerReply{}
	if err := control.Call(ctx, urMethodBurnerRotate, &urBurnerParams{Burner: "kite-0042"}, true, held); err != nil {
		t.Fatal(err)
	}
	if held.ApprovalId == nil || *held.ApprovalId != approvalId || held.Address != "" {
		t.Fatalf("a held rotation %+v", held)
	}
	list := &urBurnerListReply{}
	if err := control.Call(ctx, urMethodBurnerList, &urBurnerParams{}, false, list); err != nil {
		t.Fatal(err)
	}
	if len(list.Burners) != 1 || list.Burners[0].Successor != "kite-0042" || list.Burners[0].Name != "example" || list.Burners[0].EndsMs != 1796904000000 {
		t.Fatalf("burner.ls %+v", list.Burners)
	}
	for _, method := range urBurnerMethods(target) {
		if (method.Name == urMethodBurnerRotate || method.Name == urMethodBurnerPause) != method.Confirm && method.Name != urMethodBurnerBurn {
			t.Errorf("%s: Confirm is %t", method.Name, method.Confirm)
		}
	}
}
