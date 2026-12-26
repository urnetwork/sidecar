// ur mail tls (cmd_mail_tls.go) through a daemon over a fake MailClient: the question, the approval and the same command
// again, the list, and the calls that are no person's.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A MailClient whose person allows domains, as a test sets it: what it answers, what holds, and what it was asked.
type testUrMailTlsClient struct {
	testUrMailInboxClient
	stateLock  sync.Mutex
	err        error
	allowances []*sidecar.SmtpTlsAllowance
	asked      []string
}

func (self *testUrMailTlsClient) AllowUnauthenticated(ctx context.Context, recipientDomain string, expireTime time.Time, origin sidecar.SidecarActOrigin) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, fmt.Sprintf("%s %s %d", recipientDomain, expireTime.UTC().Format(time.RFC3339), origin))
	if self.err != nil {
		return self.err
	}
	self.allowances = append(self.allowances, &sidecar.SmtpTlsAllowance{RecipientDomain: recipientDomain, ExpireTime: expireTime})
	return nil
}

func (self *testUrMailTlsClient) EndUnauthenticated(ctx context.Context, recipientDomain string, origin sidecar.SidecarActOrigin) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, fmt.Sprintf("end %s %d", recipientDomain, origin))
	self.allowances = slices.DeleteFunc(self.allowances, func(allowance *sidecar.SmtpTlsAllowance) bool { return allowance.RecipientDomain == recipientDomain })
	return self.err
}

func (self *testUrMailTlsClient) UnauthenticatedAllowances() ([]*sidecar.SmtpTlsAllowance, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.allowances), nil
}

func (self *testUrMailTlsClient) answer(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = err
}

func (self *testUrMailTlsClient) calls() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.asked)
}

// A daemon target whose person check answers callerErr, else the client.
type testUrMailTlsTarget struct {
	testUrDaemonTarget
	client    *testUrMailTlsClient
	callerErr error
}

func (self *testUrMailTlsTarget) mailFlagsClient(_ context.Context, network string, pid int) (urMailInboxClient, error) {
	if self.callerErr != nil {
		return nil, self.callerErr
	}
	return self.client, nil
}

// A yes on the terminal asks the core for the domain until the date's first moment. While that waits for the approval ur
// names it, and the same command afterwards asks for the same domain and time.
func TestUrMailTlsAllowsOneDomainUntilADate(t *testing.T) {
	client := &testUrMailTlsClient{err: &sidecar.ApprovalPendingError{ApprovalId: sidecar.Id{0xa7}}}
	daemon := startTestControlDaemon(t, &testUrMailTlsTarget{client: client}, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"y", "y", "n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	command := []string{"ur", "mail", "tls", "allow", "outside.example", "--until=2099-02-01"}
	if code := cli.main(t.Context(), command); code != urExitFailed || !strings.Contains(stdout.String(), sidecar.Id{0xa7}.String()) {
		t.Fatalf("while it waits: exit %d: %q %q", code, stdout.String(), stderr.String())
	}
	if question := tty.written.String(); !strings.Contains(question, "outside.example") || !strings.Contains(question, "2099-02-01 00:00 UTC") {
		t.Errorf("the question: %q", question)
	}
	client.answer(nil)
	stdout.Reset()
	if code := cli.main(t.Context(), command); code != urExitOk || !strings.Contains(stdout.String(), "allowed until 2099-02-01 00:00 UTC") {
		t.Fatalf("after the approval: exit %d: %q %q", code, stdout.String(), stderr.String())
	}
	want := fmt.Sprintf("outside.example 2099-02-01T00:00:00Z %d", sidecar.SidecarActConfirmed)
	if asked := client.calls(); !slices.Equal(asked, []string{want, want}) {
		t.Errorf("the core was asked %q", asked)
	}
	if code := cli.main(t.Context(), command); code != urExitOk || len(client.calls()) != 2 {
		t.Errorf("a no: exit %d, the core was asked %q", code, client.calls())
	}
	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "mail", "tls"}); code != urExitOk || !strings.Contains(stdout.String(), "outside.example  until 2099-02-01 00:00 UTC") {
		t.Errorf("the list: exit %d: %q %q", code, stdout.String(), stderr.String())
	}
}

// A yes on the terminal ends one before its time, and ur says that a message already waiting keeps its domains. A no and
// no terminal end nothing.
func TestUrMailTlsEndsADomain(t *testing.T) {
	client := &testUrMailTlsClient{allowances: []*sidecar.SmtpTlsAllowance{{RecipientDomain: "outside.example"}}}
	daemon := startTestControlDaemon(t, &testUrMailTlsTarget{client: client}, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	command := []string{"ur", "mail", "tls", "end", "outside.example"}
	if code := cli.main(t.Context(), command); code == urExitOk {
		t.Error("no terminal, and it went through")
	}
	tty := &testTty{lines: []string{"n", "y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), command); code != urExitOk || len(client.calls()) != 0 || !strings.Contains(stdout.String(), "nothing changed") {
		t.Errorf("a no: exit %d, the core was asked %q", code, client.calls())
	}
	stdout.Reset()
	if code := cli.main(t.Context(), command); code != urExitOk || !strings.Contains(stdout.String(), "keeps the domains it was written with") {
		t.Errorf("a yes: exit %d: %q %q", code, stdout.String(), stderr.String())
	}
	if asked := client.calls(); !slices.Equal(asked, []string{fmt.Sprintf("end outside.example %d", sidecar.SidecarActConfirmed)}) {
		t.Errorf("the core was asked %q", asked)
	}
	if err := cli.callDaemon(t.Context(), urMethodMailTlsEnd, &urMailTlsParams{Domain: "outside.example"}, false, nil); err == nil || len(client.calls()) != 1 {
		t.Errorf("an unconfirmed call: %v, the core was asked %q", err, client.calls())
	}
}

// No terminal, no end and a time out of shape ask the core for nothing.
func TestUrMailTlsAllowsNothingWithoutAPersonAndAnEnd(t *testing.T) {
	client := &testUrMailTlsClient{}
	daemon := startTestControlDaemon(t, &testUrMailTlsTarget{client: client}, nil)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	for _, arguments := range [][]string{
		{"ur", "mail", "tls", "allow", "outside.example", "--until=2099-02-01"},
		{"ur", "mail", "tls", "allow", "outside.example", "--until=soon"},
		{"ur", "mail", "tls", "allow", "outside.example"},
	} {
		if code := cli.main(t.Context(), arguments); code == urExitOk {
			t.Errorf("%q went through", arguments)
		}
	}
	if err := cli.callDaemon(t.Context(), urMethodMailTlsAllow, &urMailTlsParams{Domain: "outside.example", UntilMillis: 4073587200000}, false, nil); err == nil {
		t.Error("an unconfirmed call went through")
	}
	if err := cli.callDaemon(t.Context(), urMethodMailTlsAllowed, &urMailTlsParams{}, false, nil); err == nil {
		t.Error("an unconfirmed list went through")
	}
	if err := cli.callDaemon(t.Context(), urMethodMailTlsAllow, &urMailTlsParams{Domain: "outside.example"}, true, nil); err == nil {
		t.Error("a call with no end went through")
	}
	if asked := client.calls(); len(asked) != 0 {
		t.Errorf("the core was asked %q", asked)
	}
	// a used approval is said with the core's own text, which an app goes by
	client.err = sidecar.ErrSmtpTlsAllowanceNotKept
	if err := cli.callDaemon(t.Context(), urMethodMailTlsAllow, &urMailTlsParams{Domain: "outside.example", UntilMillis: 4073587200000}, true, nil); err == nil ||
		!strings.Contains(err.Error(), sidecar.ErrSmtpTlsAllowanceNotKept.Error()) || !strings.Contains(err.Error(), "name another --until") {
		t.Errorf("a used approval: %v", err)
	}
}

// A caller with no pid, one under a hosted network's Harness run, and one that no person confirmed reach no method,
// and the table that the daemon's dispatch reads refuses agents them all.
func TestUrMailTlsIsNoAgents(t *testing.T) {
	client := &testUrMailTlsClient{}
	target := &testUrMailTlsTarget{client: client}
	params, err := json.Marshal(&urMailTlsParams{Domain: "outside.example", UntilMillis: 4073587200000})
	if err != nil {
		t.Fatal(err)
	}
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())}
	methods := urMailTlsMethods(target)
	if len(methods) != 3 {
		t.Fatalf("%d methods", len(methods))
	}
	for _, method := range methods {
		if !method.Confirm || !sidecar.DaemonMethodRefusesAgents(method.Name) {
			t.Errorf("%s: an agent's call is not refused", method.Name)
		}
		target.callerErr = nil
		for name, call := range map[string]*sidecar.DaemonCall{
			"unconfirmed": {Params: params, Hello: hello},
			"no hello":    {Params: params, Confirmed: true},
		} {
			if reply, err := method.Handler(t.Context(), call); reply != nil || !errors.Is(err, errUrMailTlsPersonOnly) {
				t.Errorf("%s, %s: %+v, %v", method.Name, name, reply, err)
			}
		}
		target.callerErr = errUrMailFlagsPersonOnly
		if reply, err := method.Handler(t.Context(), &sidecar.DaemonCall{Params: params, Confirmed: true, Hello: hello}); reply != nil || !errors.Is(err, errUrMailTlsPersonOnly) {
			t.Errorf("%s under a harness: %+v, %v", method.Name, reply, err)
		}
	}
	if asked := client.calls(); len(asked) != 0 {
		t.Errorf("the core was asked %q", asked)
	}
}
