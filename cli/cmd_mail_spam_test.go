// ur mail spam against a fake mailbox (cmd_mail_spam.go), and mail.spam's callers.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A mailbox that keeps what is asked of it, and does it.
type testUrMailSpamClient struct {
	*testUrMailInboxClient
	result   sidecar.MailSpamResult
	refused  string
	requests []*sidecar.MailSpamRequest
}

func (self *testUrMailSpamClient) SpamRequest(ctx context.Context, request *sidecar.MailSpamRequest) (*sidecar.MailSpamResult, error) {
	self.requests = append(self.requests, request)
	result := self.result
	switch {
	case request.Action == "choose" && self.refused != "":
		result.Refused = self.refused
		return &result, nil
	case request.Model != nil:
		self.result.Model = *request.Model
	case request.Reports != nil:
		self.result.Reports, self.result.ReportsRead = *request.Reports, true
	case request.Providers != nil:
		self.result.Providers = *request.Providers
	}
	result = self.result
	result.Asks = request.Action == "asks" && !self.result.ReportsRead
	return &result, nil
}

func (self *testUrMailSpamClient) taken(action string) int {
	count := 0
	for _, request := range self.requests {
		if request.Action == action {
			count += 1
		}
	}
	return count
}

type testUrMailSpamTarget struct {
	testUrMailTerminalTarget
	spam      *testUrMailSpamClient
	callerErr error
}

func (self *testUrMailSpamTarget) mailFlagsClient(ctx context.Context, network string, pid int) (urMailInboxClient, error) {
	if self.callerErr != nil {
		return nil, self.callerErr
	}
	return self.spam, nil
}

func newTestUrMailSpamTarget() *testUrMailSpamTarget {
	client := newTestUrMailTerminalClient()
	return &testUrMailSpamTarget{testUrMailTerminalTarget: testUrMailTerminalTarget{client: client}, spam: &testUrMailSpamClient{
		testUrMailInboxClient: &client.inbox, result: sidecar.MailSpamResult{
			DeviceNotHere: sidecar.MailSpamNoModel, Reports: true, Models: []*sidecar.InferModelsEntry{
				{Alias: "acme-reader", Provider: "acme", Kind: sidecar.InferCatalogKindDirect},
				{Alias: "sealed-reader", Provider: "vault", Kind: sidecar.InferCatalogKindTee},
			},
		},
	}}
}

// A model that isn't on the device says who reads the mail and is chosen after a yes; what a report sends is said before reports turn on.
// Turning anything off asks nothing.
func TestUrMailSpamSaysWhoReads(t *testing.T) {
	for _, test := range []struct {
		name    string
		args    string
		yes     string
		refused string
		exit    int
		says    []string
		asks    []string
		action  string
		taken   int
	}{
		{name: "status", says: []string{"spam model: off", "this device can't run a model", "acme-reader  acme can read it", "sealed-reader  sealed: nobody else", "waits for you to read"}},
		{name: "off", args: "model off", action: "choose", taken: 1, says: []string{"spam model: off"}},
		{name: "the device's", args: "model device", action: "choose", taken: 1, says: []string{"spam model: device"}},
		{name: "a company's", args: "model acme-reader", yes: "y", action: "choose", taken: 1, says: []string{"spam model: acme-reader"}, asks: []string{"the start of new mail (acme can read it)"}},
		{name: "a company's, no", args: "model acme-reader", yes: "n", action: "choose", says: []string{"nothing changed"}},
		{name: "one that isn't offered", args: "model other-reader", yes: "y", action: "choose", exit: urExitFailed, says: []string{"no model that can read mail"}},
		{name: "refused", args: "model sealed-reader", yes: "y", refused: sidecar.MailSpamNoBalance, action: "choose", taken: 1, exit: urExitFailed, says: []string{"not chosen: the balance"}},
		{name: "reports", args: "report on", yes: "y", action: "reports", taken: 1, says: []string{"reports to URnetwork: on"}, asks: []string{"headers, never its text", "your address included"}},
		{name: "reports, no", args: "report on", yes: "n", action: "reports", says: []string{"nothing changed"}},
		{name: "no reports", args: "report off", action: "reports", taken: 1, says: []string{"reports to URnetwork: off"}},
		{name: "the provider", args: "report on --provider", yes: "y", action: "reports", taken: 1, says: []string{"a sender's provider: on"}, asks: []string{"the whole message and from your address"}},
	} {
		target := newTestUrMailSpamTarget()
		target.spam.refused = test.refused
		cli, terminal := startTestUrMailTerminalOn(t, target, nil, test.yes)
		exit := testUrRun(cli, append([]string{"mail", "spam"}, strings.Fields(test.args)...)...)
		stdout, stderr := terminal.output()
		if exit != test.exit || test.action != "" && target.spam.taken(test.action) != test.taken {
			t.Errorf("%s: exit %d, %d taken: %q %q", test.name, exit, target.spam.taken(test.action), stdout, stderr)
		}
		checkTestUrAdminTeamText(t, test.name, stdout+stderr, test.says, nil)
		checkTestUrAdminTeamText(t, test.name, terminal.tty.written.String(), test.asks, nil)
		if test.yes == "" && terminal.tty.written.Len() != 0 {
			t.Errorf("%s asked %q", test.name, terminal.tty.written.String())
		}
	}
}

// Marking spam says once that a report waits for the person's word, and sends none by itself.
func TestUrMailMarkSaysThatAReportWaits(t *testing.T) {
	target := newTestUrMailSpamTarget()
	cli, terminal := startTestUrMailTerminalOn(t, target, nil)
	first, second := testUrMailInboxMessage(1, "").Id, testUrMailInboxMessage(2, "").Id
	exit := testUrRun(cli, "mail", "mark", first, second, "--spam")
	_, stderr := terminal.output()
	if exit != urExitOk || strings.Count(stderr, "ur mail spam report on") != 1 || target.spam.taken("reports") != 0 || target.spam.result.ReportsRead {
		t.Fatalf("exit %d, asked %+v: %q", exit, target.spam.requests, stderr)
	}
	target.spam.result.ReportsRead = true
	if exit := testUrRun(cli, "mail", "mark", first, "--spam"); exit != urExitOk {
		t.Fatalf("exit %d", exit)
	}
	if _, stderr := terminal.output(); strings.Contains(stderr, "report on") {
		t.Errorf("it says it again: %q", stderr)
	}
}

// Only the person's own confirmed call reaches the mailbox.
func TestUrMailSpamOnlyConfirmedOwner(t *testing.T) {
	target := newTestUrMailSpamTarget()
	methods := urMailSpamMethods(target)
	if len(methods) != 1 || !methods[0].Confirm || methods[0].Name != "mail.spam" {
		t.Fatalf("methods %+v", methods)
	}
	params, _ := json.Marshal(&sidecar.MailSpamRequest{Action: "status"})
	call := &sidecar.DaemonCall{Params: params, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())}}
	refusals := []error{}
	_, err := methods[0].Handler(t.Context(), call)
	refusals = append(refusals, err)
	call.Confirmed, target.callerErr = true, errUrMailFlagsPersonOnly
	_, err = methods[0].Handler(t.Context(), call)
	refusals = append(refusals, err)
	if slices.ContainsFunc(refusals, func(err error) bool { return !errors.Is(err, errUrMailFlagsPersonOnly) }) || len(target.spam.requests) != 0 {
		t.Fatalf("refused with %v, asked %d", refusals, len(target.spam.requests))
	}
	target.callerErr = nil
	if _, err := methods[0].Handler(t.Context(), call); err != nil || len(target.spam.requests) != 1 {
		t.Fatalf("the owner: %v", err)
	}
}
