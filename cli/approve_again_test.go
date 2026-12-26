// The commands that a daemon's gate holds and that ask for the approval on their own terminal, against a fake daemon:
// one yes there and the act is done, a no ends it, and with no terminal the command names where to approve it.

package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func TestUrCommandsAskForTheirApprovalHere(t *testing.T) {
	setTestUrBridgeWait(t, &urBridgeSettings{ApprovalPollInterval: time.Second, ApprovalWaitTimeout: time.Minute})
	approvalId := sidecar.Id{0x5a, 21}
	command := "ur approve " + approvalId.String()
	target := sidecar.NewId()
	for _, test := range []struct {
		args   []string
		method string
		lines  []string
		reply  func(waits *sidecar.Id) any
		done   string
	}{
		{
			args: []string{"id", "create", "bo"}, method: urMethodIdCreate, done: "bo@acme.root.example",
			reply: func(waits *sidecar.Id) any {
				if waits != nil {
					return &urIdReply{ApprovalId: waits}
				}
				return &urIdReply{Address: &urIdAddress{Address: "bo@acme.root.example"}}
			},
		},
		{
			args: []string{"id", "group-create", "sales", "--private"}, method: urMethodIdGroupCreate, lines: []string{"y"}, done: "the group sales is created",
			reply: func(waits *sidecar.Id) any { return &urIdReply{ApprovalId: waits} },
		},
		{
			args: []string{"id", "rm", "bo"}, method: urMethodIdRemove, done: "bo is removed",
			reply: func(waits *sidecar.Id) any { return &urIdReply{ApprovalId: waits} },
		},
		{
			args: []string{"burner", "create", "shop.example"}, method: urMethodBurnerCreate, done: "shop@otter-4821.acme.root.example",
			reply: func(waits *sidecar.Id) any {
				if waits != nil {
					return &urBurnerReply{ApprovalId: waits}
				}
				return &urBurnerReply{Address: "shop@otter-4821.acme.root.example"}
			},
		},
		{
			args: []string{"socket", "listen", "acme:tls/443/blog", "127.0.0.1:8443"}, method: sidecar.DaemonMethodSocketListen, done: "ur socket drain acme:tls/443/blog",
			reply: func(waits *sidecar.Id) any { return &sidecar.DaemonSocketListenReply{ApprovalId: waits} },
		},
		{
			args: []string{"bridge", "forward", "peer:5432:15432", "--network=acme"}, method: sidecar.DaemonMethodBridgeForward, done: "127.0.0.1:15432",
			reply: func(waits *sidecar.Id) any {
				if waits != nil {
					return &sidecar.DaemonBridgeFilingReply{ApprovalPendingId: waits}
				}
				return &sidecar.DaemonBridgeFilingReply{GrantId: "0a0b", Forward: &sidecar.DaemonBridgeForwardStatus{
					ForwardId: "f00d", Target: target, Protocol: "tcp", Port: 5432, LocalPort: 15432, LocalAddresses: []string{"127.0.0.1:15432"},
				}}
			},
		},
	} {
		for _, way := range []string{"approved", "declined", "no terminal"} {
			// these ask a question of their own first, so they need a terminal anyway
			if way == "no terminal" && test.lines != nil {
				continue
			}
			name := strings.Join(test.args[:2], " ") + " " + way
			waits := &approvalId
			calls, unlocks := 0, 0
			refused := sidecar.PersonUnlockReason("")
			if way == "declined" {
				refused = sidecar.PersonUnlockDeclined
			}
			requests := &testUrApproveHereTarget{requests: []*sidecar.SidecarRequestItem{testUrOwnRequestItem(t, approvalId, sidecar.ApprovalChannelUnlock)}}
			methods := append(urApproveRequestMethods(requests), testUrUnlockMethod(refused, &unlocks, func() { waits = nil }), &sidecar.DaemonMethod{
				Name: test.method,
				// a method that needs no confirmation is called plain
				Confirm: slices.Contains([]string{urMethodIdGroupCreate, urMethodIdRemove, sidecar.DaemonMethodSocketListen}, test.method),
				Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					calls += 1
					return test.reply(waits), nil
				},
			})
			cli, stdout, stderr := startTestUrSocketCli(t, methods...)
			tty := &testTty{lines: slices.Clone(test.lines)}
			cli.openTty = func() (urTty, error) {
				if way == "no terminal" {
					return nil, errors.New("no terminal")
				}
				return tty, nil
			}
			code := cli.main(t.Context(), append([]string{"ur"}, test.args...))
			made := way == "approved"
			if made != (code == urExitOk) || made != strings.Contains(stdout.String(), test.done) {
				t.Errorf("%s: exit %d, %d calls: %q %q", name, code, calls, stdout, stderr)
			}
			if asked := way != "no terminal"; asked != (unlocks == 1) || asked != strings.Contains(tty.written.String(), "code 7F3KQM") || asked == strings.Contains(stdout.String(), command) {
				t.Errorf("%s: %d unlocks, the terminal showed %q: %q %q", name, unlocks, tty.written.String(), stdout, stderr)
			}
			if want := map[string]int{"approved": 2, "declined": 1}[way]; want != 0 && calls != want {
				t.Errorf("%s: %d calls", name, calls)
			}
		}
	}
}
