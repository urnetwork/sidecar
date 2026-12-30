package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An approval that waits counts in the console's Needs you pill and takes no key from the prompt. Its takeover shows the
// whole action; Enter answers there where this device may, and otherwise the takeover says where to.
func TestUrHarnessConsoleApprovals(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	approvalId := sidecar.NewId()
	item := &urRequestItem{ApprovalId: &approvalId, Kind: "evs_write", Uses: 1, Channel: "presence",
		Decisions: []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny}, Elsewhere: []string{"sam-phone"}}
	var refused error
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		fake.register(daemon)
		for name, answer := range map[string]func() any{
			urMethodApprovalsRequests: func() any {
				return &urRequestsReply{Items: []*urRequestItem{item}}
			},
			urMethodApprovalsRequest: func() any { return nil },
		} {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				fake.record(name, call)
				if name == urMethodApprovalsRequests && refused != nil {
					return nil, refused
				}
				return answer(), nil
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	view := &urHarnessView{cli: cli, person: true, agent: fake.agent}
	view.renderer = sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Out: &strings.Builder{}})
	screen := &urHarnessLiveScreen{view: view, settings: defaultUrHarnessConsoleSettings(), shortGuide: true, transcript: &urHarnessConsoleTranscript{}}
	decoder := newUrHarnessConsoleDecoder(screen.settings.draftBytes)
	defer decoder.close()
	screen.input.lifetime = decoder.lifetime
	press := func(keys string) {
		decoder.feed([]byte(keys), func(event *urHarnessConsoleInputEvent) { screen.receive(t.Context(), event) })
	}
	show := func(event *sidecar.HarnessEvent) string {
		if event != nil {
			encoded, err := event.Json()
			if err != nil {
				t.Fatal(err)
			}
			view.show(t.Context(), encoded)
		}
		screen.refreshPills(t.Context())
		return strings.Join(screen.layout(urHarnessConsoleSize{rows: 24, columns: 100}).rows, "\n")
	}
	pending := func() string {
		return show(sidecar.NewHarnessApprovalPendingEvent(&sidecar.HarnessApprovalPending{ApprovalId: approvalId, Kind: "evs_write",
			Text: "Write notes/plan.md\nin the Team's repo " + strings.Repeat("long ", 30) + "end", Evidence: []string{"device"}}))
	}

	press("half a pro")
	if text := pending(); !strings.Contains(text, "[Needs you 1]") || !strings.Contains(text, "> half a pro") {
		t.Fatalf("a waiting approval shows\n%s", text)
	}
	press("mpt")
	if screen.input.frame.draft != "half a prompt" || len(fake.callsOf(urMethodApprovalsRequest)) != 0 {
		t.Fatalf("the approval took keys of the prompt %q", screen.input.frame.draft)
	}
	open := "\x1b[B" + strings.Repeat("\x1b[C", 5) + "\r"
	press(open)
	if text := show(nil); !strings.Contains(text, "Approval · evs_write") || !strings.Contains(text, "Write notes/plan.md") || !strings.Contains(text, "long end") ||
		!strings.Contains(text, "your presence key signs the answer") || !strings.Contains(text, "Also waiting on sam-phone.") ||
		!strings.Contains(text, "› Deny") || !strings.Contains(text, "  Approve") {
		t.Fatalf("the takeover shows\n%s", text)
	}
	press("\x1b[B\r")
	calls := fake.callsOf(urMethodApprovalsRequest)
	var answer urRequestDecideParams
	if len(calls) != 1 || !calls[0].confirmed || json.Unmarshal(calls[0].params, &answer) != nil || answer.ApprovalId != approvalId || answer.Decision != sidecar.SidecarDecisionApprove {
		t.Fatalf("Enter on Approve sent %+v", calls)
	}
	resolved := sidecar.NewHarnessApprovalResolvedEvent(&sidecar.HarnessApprovalResolved{ApprovalId: approvalId, State: "approved"})
	if text := show(resolved); strings.Contains(text, "Needs you") || !strings.Contains(text, "> half a prompt") {
		t.Fatalf("an answered approval leaves\n%s", text)
	}

	// the network's rules count an approval from the phone and none from here: only a denial is offered
	item.Uncounted, item.Decisions = true, []string{sidecar.SidecarDecisionDeny}
	pending()
	press(open)
	if text := show(nil); !strings.Contains(text, "Approve it on sam-phone.") || !strings.Contains(text, "› Deny") || strings.Contains(text, "  Approve\n") {
		t.Fatalf("an approval that counts on the phone alone shows\n%s", text)
	}
	press("\r")
	calls = fake.callsOf(urMethodApprovalsRequest)
	if len(calls) != 2 || json.Unmarshal(calls[1].params, &answer) != nil || answer.Decision != sidecar.SidecarDecisionDeny {
		t.Fatalf("Enter on Deny sent %+v", calls)
	}
	show(resolved)

	// a request of this device's own whose approval takes a presence key, and the person has none here (owner decision 1151)
	item.Uncounted, item.KeyMissing, item.Decisions = false, true, []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny}
	pending()
	press(open)
	// the line is as wide as the screen, so its last word goes on in the next row
	if text := show(nil); strings.Contains(text, "your presence key signs the answer") || !strings.Contains(text, "you have none here") ||
		!strings.Contains(strings.ReplaceAll(text, "\n  ", ""), "Approve it on sam-phone.") || !strings.Contains(text, "› Deny") || strings.Contains(text, "  Approve\n") {
		t.Errorf("an approval that takes a missing presence key shows\n%s", text)
	}
	show(resolved)

	item.KeyMissing, item.Decisions = false, nil
	pending()
	press(open)
	if text := show(nil); !strings.Contains(text, "another of your devices") || strings.Contains(text, "Approve") {
		t.Fatalf("an approval for another device shows\n%s", text)
	}
	press("\r")
	if len(fake.callsOf(urMethodApprovalsRequest)) != 2 {
		t.Fatal("this device answered an approval that isn't its to decide")
	}
	if screen.approvalWaits() {
		t.Fatal("a request that was read is asked for again")
	}
	show(resolved)

	// a request that a disclosure opens takes a no alone until the disclosure's line is here: the takeover asks for the
	// request again, and then shows it as this device does, which the run's event can't
	item.Text, item.AwaitsDisclosure, item.Decisions = "Make a cloud computer. No disclosure yet.", true, []string{sidecar.SidecarDecisionDeny}
	pending()
	press(open)
	if text := show(nil); !strings.Contains(text, "No disclosure yet.") || strings.Contains(text, "  Approve\n") || !screen.approvalWaits() {
		t.Fatalf("a request without its disclosure shows\n%s", text)
	}
	item.Text, item.AwaitsDisclosure = "Make a cloud computer. What it lets others see.", false
	item.Decisions = []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny}
	// as the live view does each approvalRetry while approvalWaits
	screen.open(t.Context(), screen.input.activePill)
	if text := show(nil); !strings.Contains(text, "What it lets others see.") || !strings.Contains(text, "  Approve") || screen.approvalWaits() {
		t.Fatalf("a request with its disclosure shows\n%s", text)
	}
	item.Text, item.Decisions = "", nil
	show(resolved)

	// a daemon that can't read its requests says why, and the takeover asks it again
	refused = errors.New("the vault is locked")
	pending()
	press(open)
	if text := show(nil); !strings.Contains(text, "This device can't read the request now") || !strings.Contains(text, "the vault is locked") || !screen.approvalWaits() {
		t.Fatalf("a request that can't be read shows\n%s", text)
	}
	if show(resolved); screen.approvalWaits() {
		t.Fatal("a request that no longer waits is asked for again")
	}
}
