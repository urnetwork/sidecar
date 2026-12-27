// ur mail forwarding against a fake mailbox: mail goes nowhere outside without a yes on the terminal, and the daemon's
// method takes forwarding from the person alone.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A fake of the core's forwarding, whose code is 123456.
type testUrMailForwarding struct {
	status   sidecar.MailForwardStatus
	requests []*sidecar.MailForwardRequest
	err      error
}

func newTestUrMailForwarding() *testUrMailForwarding {
	return &testUrMailForwarding{status: sidecar.MailForwardStatus{DayMaxCount: 100, Sources: []*sidecar.MailForwardSource{
		{Kind: sidecar.MailForwardSourceAddress, Address: "ann@net.example"},
		{Kind: sidecar.MailForwardSourceCategory, Address: "shop@otter-4821.net.example", Label: "otter-4821"},
	}}}
}

func (self *testUrMailForwarding) request(request *sidecar.MailForwardRequest) (*sidecar.MailForwardResult, error) {
	self.requests = append(self.requests, request)
	if self.err != nil {
		return nil, self.err
	}
	switch request.Action {
	case sidecar.MailForwardActionSet:
		self.status.Code = &sidecar.MailForwardCode{Address: request.Address, Addresses: request.Sources, ExpiresMillis: time.Now().Add(time.Hour).UnixMilli(), TriesLeft: 5}
	case sidecar.MailForwardActionConfirm:
		if request.Code != "123456" {
			return nil, sidecar.ErrMailForwardCodeWrong
		}
		self.status.Address, self.status.Code = self.status.Code.Address, nil
		self.status.Sources[0].On = true
	case sidecar.MailForwardActionEnd:
		self.status.Address, self.status.Code = "", nil
		self.status.Sources[0].On = false
	}
	status := self.status
	return &sidecar.MailForwardResult{Forward: &status}, nil
}

func (self *testUrMailTerminalClient) ForwardRequest(ctx context.Context, request *sidecar.MailForwardRequest) (*sidecar.MailForwardResult, error) {
	self.blockLock.Lock()
	defer self.blockLock.Unlock()
	if self.forwarding == nil {
		return nil, sidecar.ErrMailClientInvalid
	}
	return self.forwarding.request(request)
}

// The method takes forwarding from the confirmed person alone, and no agent reaches the inbox with it.
func TestUrMailForwardingOnlyConfirmedOwner(t *testing.T) {
	client := newTestUrMailTerminalClient()
	client.forwarding = newTestUrMailForwarding()
	target := &testUrMailRuleTarget{testUrMailTerminalTarget: testUrMailTerminalTarget{client: client}}
	methods := urMailForwardMethods(target)
	if len(methods) != 1 || !methods[0].Confirm || methods[0].Name != "mail.forward" {
		t.Fatalf("methods %+v", methods)
	}
	for _, request := range []*sidecar.MailForwardRequest{
		{Action: sidecar.MailForwardActionRead}, {Action: sidecar.MailForwardActionSet, Address: "me@personal.example", Sources: []string{"ann@net.example"}},
		{Action: sidecar.MailForwardActionConfirm, Code: "123456"}, {Action: sidecar.MailForwardActionEnd},
	} {
		params, _ := json.Marshal(request)
		call := &sidecar.DaemonCall{Params: params, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())}}
		if _, err := methods[0].Handler(t.Context(), call); !errors.Is(err, errUrMailFlagsPersonOnly) || target.asked != 0 {
			t.Errorf("%s unconfirmed: %v", request.Action, err)
		}
		call.Confirmed = true
		target.callerErr = errUrMailFlagsPersonOnly
		if _, err := methods[0].Handler(t.Context(), call); !errors.Is(err, errUrMailFlagsPersonOnly) || len(client.forwarding.requests) != 0 {
			t.Errorf("%s from an agent: %v", request.Action, err)
		}
		target.asked, target.callerErr = 0, nil
	}
	call := &sidecar.DaemonCall{Params: []byte(`{"action":"set","address":"me@personal.example","sources":["ann@net.example"]}`), Confirmed: true, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())}}
	approvalId := sidecar.NewId()
	client.forwarding.err = &sidecar.ApprovalPendingError{ApprovalId: approvalId}
	answer, err := methods[0].Handler(t.Context(), call)
	if result, ok := answer.(*sidecar.MailForwardResult); err != nil || !ok || result.ApprovalId == nil || *result.ApprovalId != approvalId {
		t.Errorf("a code that waits for an approval answers %+v: %v", answer, err)
	}
}

// A code goes out after a yes alone, a wrong one is said in words, the right one turns it on, and off ends it.
func TestUrMailForwardingFromATerminal(t *testing.T) {
	client := newTestUrMailTerminalClient()
	client.forwarding = newTestUrMailForwarding()
	cli, terminal := startTestUrMailTerminal(t, client, nil, "n", "y")
	forwarding := client.forwarding
	if code := testUrRun(cli, "mail", "forwarding", "to", "me@personal.example", "--of=ann@net.example"); code != urExitOk || len(forwarding.requests) != 0 {
		t.Fatalf("a no: exit %d, asked %d", code, len(forwarding.requests))
	}
	if code := testUrRun(cli, "mail", "forwarding", "to", "me@personal.example", "--of=ann@net.example"); code != urExitOk || len(forwarding.requests) != 1 ||
		forwarding.requests[0].Address != "me@personal.example" || !slices.Equal(forwarding.requests[0].Sources, []string{"ann@net.example"}) {
		t.Fatalf("a yes: exit %d, asked %+v", code, forwarding.requests)
	}
	if asked := terminal.tty.written.String(); !strings.Contains(asked, "ann@net.example") || !strings.Contains(asked, "me@personal.example") || !strings.Contains(asked, "leave your network") {
		t.Errorf("the question %q", asked)
	}
	terminal.output()
	if code := testUrRun(cli, "mail", "forwarding", "code", "000000"); code != urExitFailed {
		t.Errorf("a wrong code: exit %d", code)
	}
	if _, stderr := terminal.output(); !strings.Contains(stderr, "isn't the code") {
		t.Errorf("a wrong code says %q", stderr)
	}
	if code := testUrRun(cli, "mail", "forwarding", "code", "123456"); code != urExitOk {
		t.Errorf("the code: exit %d", code)
	}
	if stdout, _ := terminal.output(); !strings.Contains(stdout, "forwarding to: me@personal.example") || !strings.Contains(stdout, "on   ann@net.example") {
		t.Errorf("on, it shows %q", stdout)
	}
	forwarding.status.Pause = sidecar.MailForwardPausedStopped
	if code := testUrRun(cli, "mail", "forwarding"); code != urExitOk {
		t.Errorf("shown: exit %d", code)
	}
	if stdout, _ := terminal.output(); !strings.Contains(stdout, "asked to stop") {
		t.Errorf("paused, it shows %q", stdout)
	}
	if code := testUrRun(cli, "mail", "forwarding", "off"); code != urExitOk || forwarding.status.Address != "" {
		t.Errorf("off: exit %d", code)
	}
	forwarding.err = sidecar.ErrMailForwardAddressRefused
	if code := testUrRun(cli, "mail", "forwarding"); code != urExitFailed {
		t.Errorf("a refusal: exit %d", code)
	}
}
