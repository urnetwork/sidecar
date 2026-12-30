// ur approve for requests: the list, a request's render on /dev/tty with the daemon-built action apart from the
// agent's untrusted text and every control character dropped, a decision only on a yes, a template approved for the
// uses its request names or the person's smaller count and refused a larger one (QD-1010), a request shown refused
// never prompted, no terminal refused, a cancel, and the deciding methods Confirm ones.

package cli

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A daemon target serving the authority approvals and the requests, as a test sets them.
type testUrRequestsTarget struct {
	testUrApprovalsTarget
	requests         []*sidecar.SidecarRequestItem
	requestDecisions []string
	shown            []string
	cancels          []sidecar.Id
}

func (self *testUrRequestsTarget) pendingRequests(ctx context.Context, network string) ([]*sidecar.SidecarRequestItem, error) {
	self.networks = append(self.networks, urMethodApprovalsRequests+" "+network)
	return self.requests, nil
}

func (self *testUrRequestsTarget) decideRequest(ctx context.Context, network string, approvalId sidecar.Id, decision *sidecar.SidecarRequestDecision) error {
	self.networks = append(self.networks, urMethodApprovalsRequest+" "+network)
	self.requestDecisions = append(self.requestDecisions, approvalId.String()+" "+decision.Decision+" "+strings.Repeat("+", int(decision.Uses)))
	self.shown = append(self.shown, decision.RequestSha256)
	return nil
}

func (self *testUrRequestsTarget) cancelApproval(ctx context.Context, network string, approvalId sidecar.Id) error {
	self.networks = append(self.networks, urMethodApprovalsCancel+" "+network)
	self.cancels = append(self.cancels, approvalId)
	return nil
}

func (self *testUrRequestsTarget) requestFile(ctx context.Context, network string, approvalId sidecar.Id, index int) (*sidecar.SupportFileShown, error) {
	self.networks = append(self.networks, urMethodApprovalsFile+" "+network)
	return nil, sidecar.ErrApprovalFileUnknown
}

func (self *testUrRequestsTarget) requestUnderHarness(ctx context.Context, call *sidecar.DaemonCall) bool {
	return false
}

// A dns_set request whose agent text claims other rdata than its action carries, as the approver's device renders it.
func testUrDnsRequestItem(t *testing.T, summary string) *sidecar.SidecarRequestItem {
	t.Helper()
	action, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(sidecar.SidecarActionDnsSet), DnsName: "app.example", DnsType: "A", DnsValue: "198.51.100.7",
	})
	if err != nil {
		t.Fatal(err)
	}
	approvalId := sidecar.NewId()
	actionId := action.ActionId(approvalId)
	payloadSha256 := action.PayloadSha256()
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), ActionId: actionId[:], CanonicalAction: action.Bytes, PayloadSha256: payloadSha256[:],
		Summary: summary, Risk: uint32(sidecar.SidecarRiskNormal), RequesterSidecarId: sidecar.NewId().Bytes(),
		Approvers: [][]byte{sidecar.NewId().Bytes()}, NotAfterMillis: time.Now().Add(time.Hour).UnixMilli(), Version: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, err := sidecar.ParseStoredApprovalRequest(stored)
	if err != nil {
		t.Fatal(err)
	}
	return &sidecar.SidecarRequestItem{
		ApprovalId: approvalId,
		EntryId:    sidecar.NewId(),
		Render:     sidecar.RenderApprovalRequest(request),
		Decisions:  []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny},
	}
}

// A request answered here whose answer has not gone out: the list says so, and ur approve asks nothing about it.
func TestApproveSaysAnAnswerHasNotGoneOut(t *testing.T) {
	item := testUrDnsRequestItem(t, "set app.example")
	item.Decisions, item.AnswerUnsent = []string{}, true
	target := &testUrRequestsTarget{requests: []*sidecar.SidecarRequestItem{item}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "approve"}); code != urExitOk || !strings.Contains(stdout.String(), "answered here, not sent yet") {
		t.Fatalf("the list: exit %d: %s", code, stdout)
	}
	cli.openTty = func() (urTty, error) {
		t.Error("asked about a request that is answered")
		return &testTty{}, nil
	}
	if code := cli.main(t.Context(), []string{"ur", "approve", item.ApprovalId.String()}); code != urExitFailed || len(target.requestDecisions) != 0 ||
		!strings.Contains(stderr.String(), sidecar.ErrSidecarApprovalAnswered.Error()) {
		t.Fatalf("a second answer: exit %d, %v: %s", code, target.requestDecisions, stderr)
	}
}

// This device's own request whose approval takes a presence key, and the person has none here (owner decision 1151): the
// list offers a denial alone, and ur approve says where to approve it before it asks for a yes that nothing could sign.
func TestApproveAsksNoYesThatAMissingPresenceKeySigns(t *testing.T) {
	item := testUrDnsRequestItem(t, "")
	item.Channel, item.KeyMissing, item.Elsewhere = protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, true, []string{"sam-phone"}
	target := &testUrRequestsTarget{requests: []*sidecar.SidecarRequestItem{item}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "approve"}); code != urExitOk || !strings.Contains(stdout.String(), item.ApprovalId.String()+"  request dns_set  deny\n") {
		t.Errorf("the list: exit %d: %s", code, stdout)
	}
	tty := &testTty{lines: []string{"y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "approve", item.ApprovalId.String()}); code != urExitFailed || len(target.requestDecisions) != 0 || tty.written.String() != "" ||
		!strings.Contains(stderr.String(), "takes a presence key") || !strings.Contains(stderr.String(), "Approve it on sam-phone.") {
		t.Errorf("an approval: exit %d, decided %v, the terminal showed %q: %s", code, target.requestDecisions, tty.written.String(), stderr)
	}
	target.requestDecisions = nil
	tty = &testTty{lines: []string{"y"}}
	if code := cli.main(t.Context(), []string{"ur", "approve", item.ApprovalId.String(), "--deny"}); code != urExitOk || !slices.Equal(target.requestDecisions, []string{item.ApprovalId.String() + " deny "}) {
		t.Errorf("a denial: exit %d, decided %v: %s", code, target.requestDecisions, stderr)
	}
}

// A target whose device lacks the line of a request's disclosure until it was asked for its requests lineAfter times.
type testUrUndisclosedTarget struct {
	testUrRequestsTarget
	waiting   *sidecar.SidecarRequestItem
	whole     *sidecar.SidecarRequestItem
	lineAfter int
	askCount  int
}

func (self *testUrUndisclosedTarget) pendingRequests(ctx context.Context, network string) ([]*sidecar.SidecarRequestItem, error) {
	self.askCount++
	if self.askCount <= self.lineAfter {
		return []*sidecar.SidecarRequestItem{self.waiting}, nil
	}
	return []*sidecar.SidecarRequestItem{self.whole}, nil
}

// item as a device lists it that lacks the line of its disclosure alone: it takes a no.
func testUrUndisclosedItem(item *sidecar.SidecarRequestItem) *sidecar.SidecarRequestItem {
	waiting, render := *item, *item.Render
	render.Compute = &sidecar.ApprovalComputeRender{Withheld: []*sidecar.ApprovalNote{{Id: sidecar.ApprovalNoteDisclosureMissing, Text: "This device has no text of the disclosure."}}}
	waiting.Render, waiting.Decisions = &render, []string{sidecar.SidecarDecisionDeny}
	return &waiting
}

// A request that a disclosure opens waits for the disclosure's line, which the device asks for as it reads the request:
// ur approve asks once the line is here, signs nothing where it did not come in time, and a no waits for nothing.
func TestApproveWaitsForTheDisclosureThatOpensARequest(t *testing.T) {
	const never = 1 << 30
	for _, test := range []struct {
		name      string
		lineAfter int
		wait      time.Duration
		deny      bool
		decided   string
	}{
		{name: "the line comes", lineAfter: 3, wait: time.Minute, decided: sidecar.SidecarDecisionApprove},
		{name: "the line never comes", lineAfter: never, wait: 100 * time.Millisecond},
		{name: "a no", lineAfter: never, wait: time.Minute, deny: true, decided: sidecar.SidecarDecisionDeny},
	} {
		func() {
			t.Log(test.name)
			whole := testUrDnsRequestItem(t, "set app.example")
			target := &testUrUndisclosedTarget{waiting: testUrUndisclosedItem(whole), whole: whole, lineAfter: test.lineAfter}
			daemon := startTestControlDaemon(t, target, nil)
			cli, _, stderr := newTestUrCli(daemon.socketPath)
			cli.settings.ApprovalSeenWait = test.wait
			asked := false
			cli.openTty = func() (urTty, error) {
				asked = true
				return &testTty{lines: []string{"yes"}}, nil
			}
			args := []string{"ur", "approve", whole.ApprovalId.String()}
			if test.deny {
				args = append(args, "--deny")
			}
			code := cli.main(t.Context(), args)
			if test.decided == "" {
				if code != urExitFailed || asked || len(target.requestDecisions) != 0 || !strings.Contains(stderr.String(), errUrRequestUndisclosed.Error()) {
					t.Fatalf("a request without its line: exit %d, asked %t, %v: %s", code, asked, target.requestDecisions, stderr)
				}
				return
			}
			if code != urExitOk || !asked || !slices.Equal(target.requestDecisions, []string{whole.ApprovalId.String() + " " + test.decided + " "}) {
				t.Fatalf("exit %d, asked %t, %v: %s", code, asked, target.requestDecisions, stderr)
			}
			if test.deny && target.askCount != 1 {
				t.Fatalf("a no looked for the request %d times", target.askCount)
			}
		}()
	}
}

// §22.7's actions row on the printed text: ur approve <id> shows the action's own dns_value as the action and the
// agent's claim only as untrusted text, every control character dropped, and decides only on a yes.
func TestPreviewClaimingOtherRdataShowsDnsValue(t *testing.T) {
	item := testUrDnsRequestItem(t, "set app.example A 192.0.2.10\x1b[2J‮")
	target := &testUrRequestsTarget{requests: []*sidecar.SidecarRequestItem{item}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "approve"}); code != urExitOk || !strings.Contains(stdout.String(), item.ApprovalId.String()+"  request dns_set") {
		t.Fatalf("the list: exit %d: %s", code, stdout.String())
	}
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "approve", item.ApprovalId.String()}); code != urExitOk || len(target.requestDecisions) != 0 {
		t.Fatalf("a no decided: exit %d, %v", code, target.requestDecisions)
	}
	printed := tty.written.String()
	action, untrusted, found := strings.Cut(printed, "untrusted text")
	if !found || !strings.Contains(action, "dns_value: 198.51.100.7") || strings.Contains(action, "192.0.2.10") ||
		!strings.Contains(untrusted, "192.0.2.10") {
		t.Errorf("the terminal showed:\n%s", printed)
	}
	if strings.ContainsAny(printed, "\x1b‮") {
		t.Errorf("a control character reached the terminal: %q", printed)
	}
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), []string{"ur", "approve", item.ApprovalId.String(), "--deny"}); code != urExitOk ||
		len(target.requestDecisions) != 1 || target.requestDecisions[0] != item.ApprovalId.String()+" deny " {
		t.Errorf("a yes to deny: exit %d, %v", code, target.requestDecisions)
	}
}

// Control characters a daemon's answer carries never reach the terminal, whatever the daemon sent.
func TestControlCharactersDroppedFromPrintedText(t *testing.T) {
	item := testUrDnsRequestItem(t, "")
	target := &testUrRequestsTarget{requests: []*sidecar.SidecarRequestItem{item}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	item.Render.KindName = "dns_set\x1b]0;title\x07"
	item.Render.Summary = "line\rover⁦write\u0085"
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "approve", item.ApprovalId.String()}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	for _, control := range []string{"\x1b", "\x07", "\r", "⁦", "\u0085"} {
		if strings.Contains(tty.written.String(), control) {
			t.Errorf("%q reached the terminal", control)
		}
	}
}

// §22.5's M3 row at the command: a request whose action version this build does not know lists refused, and ur approve
// asks nothing of the person about it; one this device may not decide is refused before any prompt.
func TestApproverRefusesUnknownActionVersion(t *testing.T) {
	refused := &sidecar.SidecarRequestItem{EntryId: sidecar.NewId(), Refused: "approval version unknown: canonical action version 9", Decisions: []string{}}
	notOurs := testUrDnsRequestItem(t, "")
	notOurs.Decisions = []string{}
	target := &testUrRequestsTarget{requests: []*sidecar.SidecarRequestItem{refused, notOurs}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "approve"}); code != urExitOk ||
		!strings.Contains(stdout.String(), "refused  entry "+refused.EntryId.String()) {
		t.Fatalf("the list: exit %d: %s", code, stdout.String())
	}
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "approve", refused.EntryId.String()}); code != urExitFailed {
		t.Errorf("approving a refused request's entry: exit %d", code)
	}
	if code := cli.main(context.Background(), []string{"ur", "approve", notOurs.ApprovalId.String()}); code != urExitFailed {
		t.Errorf("approving another member's request: exit %d", code)
	}
	if tty.written.Len() != 0 || len(target.requestDecisions) != 0 {
		t.Errorf("the person was asked, or something decided: %q, %v", tty.written.String(), target.requestDecisions)
	}
}

// With no terminal, ur approve <id> and ur approve cancel <id> refuse and decide nothing, never reading stdin.
func TestApproveRequestNeedsATerminal(t *testing.T) {
	item := testUrDnsRequestItem(t, "")
	target := &testUrRequestsTarget{requests: []*sidecar.SidecarRequestItem{item}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	cli.stdin = strings.NewReader("yes\n")
	if code := cli.main(context.Background(), []string{"ur", "approve", item.ApprovalId.String()}); code != urExitFailed {
		t.Errorf("no terminal: exit %d", code)
	}
	if code := cli.main(context.Background(), []string{"ur", "approve", "cancel", item.ApprovalId.String()}); code != urExitFailed {
		t.Errorf("no terminal for a cancel: exit %d", code)
	}
	if !strings.Contains(stderr.String(), "terminal") || len(target.requestDecisions) != 0 || len(target.cancels) != 0 {
		t.Errorf("%q, %v, %v", stderr.String(), target.requestDecisions, target.cancels)
	}
}

// A dns_set template's request as the approver's device renders it: at version 2 for uses, or at version 1, naming no
// count, for 0.
func testUrTemplateRequestItem(t *testing.T, uses uint32) *sidecar.SidecarRequestItem {
	t.Helper()
	action, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(sidecar.SidecarActionDnsSet), Scope: true, DnsName: "app.example", DnsType: "A",
	})
	if err != nil {
		t.Fatal(err)
	}
	approvalId := sidecar.NewId()
	actionId := action.ActionId(approvalId)
	payloadSha256 := action.PayloadSha256()
	version := uint32(2)
	if uses == 0 {
		version = 1
	}
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), ActionId: actionId[:], CanonicalAction: action.Bytes, PayloadSha256: payloadSha256[:],
		Risk: uint32(sidecar.SidecarRiskNormal), RequesterSidecarId: sidecar.NewId().Bytes(), Approvers: [][]byte{sidecar.NewId().Bytes()},
		NotAfterMillis: time.Now().Add(time.Hour).UnixMilli(), Version: version, Uses: uses,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, err := sidecar.ParseStoredApprovalRequest(stored)
	if err != nil {
		t.Fatal(err)
	}
	return &sidecar.SidecarRequestItem{
		ApprovalId:    approvalId,
		RequestSha256: request.Sha256Hex(),
		EntryId:       sidecar.NewId(),
		Render:        sidecar.RenderApprovalRequest(request),
		Decisions:     []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny},
	}
}

// A template whose request names 3 uses (QD-1010): the list names the count; ur approve <id> with no --uses shows it and
// approves as shown, passing no count, which the daemon signs as the request's 3; --uses=2 narrows it; --uses=4 is
// refused before the person is asked. A version-1 template, whose request names none, takes --uses and is refused
// without; one action takes no count above 1. A cancel goes on a yes.
func TestApproveRequestUsesAndCancel(t *testing.T) {
	item := testUrTemplateRequestItem(t, 3)
	unnamed := testUrTemplateRequestItem(t, 0)
	single := testUrDnsRequestItem(t, "")
	target := &testUrRequestsTarget{requests: []*sidecar.SidecarRequestItem{item, unnamed, single}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "approve"}); code != urExitOk ||
		!strings.Contains(stdout.String(), item.ApprovalId.String()+"  request dns_set, template for 3 uses  approve|deny") ||
		!strings.Contains(stdout.String(), unnamed.ApprovalId.String()+"  request dns_set, template  approve|deny") {
		t.Fatalf("the list: exit %d: %s", code, stdout.String())
	}
	var tty *testTty
	cli.openTty = func() (urTty, error) { return tty, nil }
	approve := func(approvalId sidecar.Id, arguments ...string) int {
		tty = &testTty{lines: []string{"y"}}
		return cli.main(context.Background(), append([]string{"ur", "approve", approvalId.String()}, arguments...))
	}

	if code := approve(item.ApprovalId); code != urExitOk || len(target.requestDecisions) != 1 || target.requestDecisions[0] != item.ApprovalId.String()+" approve " {
		t.Fatalf("no --uses: exit %d, %v", code, target.requestDecisions)
	}
	if !slices.Equal(target.shown, []string{item.RequestSha256}) || item.RequestSha256 == "" {
		t.Errorf("the decision names %q, the terminal showed %q", target.shown, item.RequestSha256)
	}
	if printed := tty.written.String(); !strings.Contains(printed, "  uses: 3") || !strings.Contains(printed, "covers up to 3 actions") {
		t.Errorf("the terminal showed:\n%s", printed)
	}
	if code := approve(item.ApprovalId, "--uses=2"); code != urExitOk || len(target.requestDecisions) != 2 || target.requestDecisions[1] != item.ApprovalId.String()+" approve ++" {
		t.Fatalf("--uses=2: exit %d, %v", code, target.requestDecisions)
	}
	if printed := tty.written.String(); !strings.Contains(printed, "covers up to 2 actions") {
		t.Errorf("the terminal showed:\n%s", printed)
	}
	for _, refused := range []struct {
		approvalId sidecar.Id
		arguments  []string
	}{
		{approvalId: item.ApprovalId, arguments: []string{"--uses=4"}},
		{approvalId: unnamed.ApprovalId},
		{approvalId: single.ApprovalId, arguments: []string{"--uses=2"}},
	} {
		if code := approve(refused.approvalId, refused.arguments...); code != urExitFailed || tty.written.Len() != 0 {
			t.Errorf("%s %v: exit %d, asked %q", refused.approvalId, refused.arguments, code, tty.written.String())
		}
	}
	if len(target.requestDecisions) != 2 {
		t.Fatalf("a refused count decided: %v", target.requestDecisions)
	}
	if code := approve(unnamed.ApprovalId, "--uses=3"); code != urExitOk || len(target.requestDecisions) != 3 || target.requestDecisions[2] != unnamed.ApprovalId.String()+" approve +++" {
		t.Errorf("a version-1 template with --uses=3: exit %d, %v", code, target.requestDecisions)
	}

	tty = &testTty{lines: []string{"y"}}
	if code := cli.main(context.Background(), []string{"ur", "approve", "cancel", item.ApprovalId.String()}); code != urExitOk ||
		len(target.cancels) != 1 || target.cancels[0] != item.ApprovalId {
		t.Errorf("cancel: exit %d, %v", code, target.cancels)
	}
}

// approvals.request and approvals.cancel are Confirm methods, so no mcp or hook session and no unconfirmed call reaches
// them. The list is not, nor is approvals.file, which ur reads before it asks: it refuses those sessions itself
// (TestDaemonApprovalFileGoesToNoAgentsSession).
func TestRequestMethodsAreConfirmOnly(t *testing.T) {
	methods := urApproveRequestMethods(&testUrRequestsTarget{})
	if len(methods) != 4 {
		t.Fatalf("%d methods", len(methods))
	}
	for _, method := range methods {
		wantConfirm := method.Name != urMethodApprovalsRequests && method.Name != urMethodApprovalsFile
		if method.Confirm != wantConfirm {
			t.Errorf("%s: Confirm %v", method.Name, method.Confirm)
		}
	}
	if methods := urApproveRequestMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Error("a target with no Sidecar serves the request methods")
	}
}

// A message to support that waits with files, as the device that holds them lists it.
type testUrFilesTarget struct {
	testUrRequestsTarget
	files   []*sidecar.SupportFileShown
	reads   int
	harness bool
	shown   [][]string
}

func (self *testUrFilesTarget) requestFile(ctx context.Context, network string, approvalId sidecar.Id, index int) (*sidecar.SupportFileShown, error) {
	self.reads += 1
	return self.files[index], nil
}

func (self *testUrFilesTarget) requestUnderHarness(ctx context.Context, call *sidecar.DaemonCall) bool {
	return self.harness
}

func (self *testUrFilesTarget) decideRequest(ctx context.Context, network string, approvalId sidecar.Id, decision *sidecar.SidecarRequestDecision) error {
	self.shown = append(self.shown, decision.FilesShown)
	return self.testUrRequestsTarget.decideRequest(ctx, network, approvalId, decision)
}

// ur approve prints each text file of a message whole before it asks and names what it printed; an image, which a
// terminal cannot show, is approved by no yes there; a deny shows no file; and an agent's shell reads none.
func TestApproveShowsAMessagesFilesFirst(t *testing.T) {
	item := testUrDnsRequestItem(t, "")
	card := func(index int, kind string) *sidecar.SupportFileCard {
		return &sidecar.SupportFileCard{Index: index, Name: "notes.txt", Type: kind, Bytes: 9, Sha256: strings.Repeat(strconv.Itoa(index+1), 64)}
	}
	target := &testUrFilesTarget{testUrRequestsTarget: testUrRequestsTarget{requests: []*sidecar.SidecarRequestItem{item}}}
	target.files = []*sidecar.SupportFileShown{
		{SupportFileCard: *card(0, sidecar.ApprovalFileText), Lines: []string{"step 3", `failed \u{001B}`}},
		{SupportFileCard: *card(1, sidecar.ApprovalFileText), Lines: []string{"second"}},
	}
	item.Files = &sidecar.SupportFileCards{Files: []*sidecar.SupportFileCard{card(0, sidecar.ApprovalFileText), card(1, sidecar.ApprovalFileText)}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	run := func(answer string, args ...string) (int, string) {
		tty := &testTty{lines: []string{answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		return cli.main(context.Background(), append([]string{"ur", "approve", item.ApprovalId.String()}, args...)), tty.written.String()
	}
	code, printed := run("yes")
	if code != urExitOk || len(target.shown) != 1 || !slices.Equal(target.shown[0], []string{strings.Repeat("1", 64), strings.Repeat("2", 64)}) {
		t.Fatalf("exit %d, %v: %s", code, target.shown, stderr.String())
	}
	before, _, _ := strings.Cut(printed, "approve it?")
	for _, line := range []string{"file 1 of 2, notes.txt, 9 bytes", "  | step 3\n  | failed \\u{001B}\n", "  | second\n"} {
		if !strings.Contains(before, line) {
			t.Errorf("%q was not shown before the question:\n%s", line, printed)
		}
	}
	reads := target.reads
	if code, _ := run("yes", "--deny"); code != urExitOk || target.reads != reads || len(target.shown) != 2 || target.shown[1] != nil {
		t.Errorf("a deny: exit %d, %d reads, %v", code, target.reads, target.shown)
	}
	target.harness = true
	if code, printed := run("yes"); code != urExitFailed || len(target.shown) != 2 || strings.Contains(printed, "step 3") {
		t.Errorf("under a harness: exit %d, %v", code, target.shown)
	}
	target.harness = false
	item.Files.Files[1].Type = sidecar.ApprovalFilePng
	if code, printed := run("yes"); code != urExitFailed || printed != "" || len(target.shown) != 2 || !strings.Contains(stderr.String(), "file 2 is an image") {
		t.Errorf("an image: exit %d, %q: %s", code, printed, stderr.String())
	}
}
