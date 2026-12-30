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
	testUrMailSpamReportClient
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
	}
	result = self.result
	return &result, nil
}

// Keeps the change, and makes it.
func (self *testUrMailSpamClient) SetSpamReportPreference(ctx context.Context, update *sidecar.MailSpamReportPreferenceUpdate) error {
	if update.ToNetwork != nil {
		self.preference.ToNetwork = *update.ToNetwork
	}
	if update.ToProvider != nil {
		self.preference.ToProvider = *update.ToProvider
	}
	self.preference.NoticeSeen = self.preference.NoticeSeen || update.NoticeSeen
	return self.testUrMailSpamReportClient.SetSpamReportPreference(ctx, update)
}

func (self *testUrMailSpamClient) taken(action string) int {
	if action == "reports" {
		return len(self.updates)
	}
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
			DeviceNotHere: sidecar.MailSpamNoModel, Models: []*sidecar.InferModelsEntry{
				{Alias: "acme-reader", Provider: "acme", Kind: sidecar.InferCatalogKindDirect},
				{Alias: "sealed-reader", Provider: "vault", Kind: sidecar.InferCatalogKindTee, Tier: sidecar.ModelTierEnterprise},
				{Alias: "miner-reader", Provider: "chutes", Kind: sidecar.InferCatalogKindTee, Tier: sidecar.ModelTierLight},
			},
		},
		testUrMailSpamReportClient: testUrMailSpamReportClient{preference: &sidecar.MailSpamReportPreference{ToNetwork: true, Notice: sidecar.MailSpamReportNotice}},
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
		notice  bool
	}{
		{name: "status", says: []string{"spam model: off", "this device can't run a model", "acme-reader  acme can read it", "sealed-reader  sealed: nobody else", "miner-reader  chutes can read it", "waits for you to read", "never by itself"}},
		{name: "off", args: "model off", action: "choose", taken: 1, says: []string{"spam model: off"}},
		{name: "the device's", args: "model device", action: "choose", taken: 1, says: []string{"spam model: device"}},
		{name: "a company's", args: "model acme-reader", yes: "y", action: "choose", taken: 1, says: []string{"spam model: acme-reader"}, asks: []string{"the start of new mail (acme can read it)"}},
		{name: "a protected one's whose provider is trusted", args: "model miner-reader", yes: "y", action: "choose", taken: 1, says: []string{"spam model: miner-reader"}, asks: []string{"the start of new mail (chutes can read it)"}},
		{name: "a company's, no", args: "model acme-reader", yes: "n", action: "choose", says: []string{"nothing changed"}},
		{name: "one that isn't offered", args: "model other-reader", yes: "y", action: "choose", exit: urExitFailed, says: []string{"no model that can read mail"}},
		{name: "refused", args: "model sealed-reader", yes: "y", refused: sidecar.MailSpamNoBalance, action: "choose", taken: 1, exit: urExitFailed, says: []string{"not chosen: the balance"}},
		{name: "reports", args: "report on", yes: "y", action: "reports", taken: 1, says: []string{"reports to URnetwork: on"}, asks: []string{"headers, never its text", "your address included"}, notice: true},
		{name: "reports, no", args: "report on", yes: "n", action: "reports", says: []string{"nothing changed"}},
		{name: "no reports", args: "report off", action: "reports", taken: 1, says: []string{"reports to URnetwork: off"}},
		{name: "the provider", args: "report on --provider", yes: "y", action: "reports", taken: 1, says: []string{"a sender's provider: on"}, asks: []string{"the whole message and your address", "You approve each"}, notice: true},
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
		if target.spam.preference.NoticeSeen != test.notice || len(target.spam.args) != 0 {
			t.Errorf("%s: the notice read %t, %d reported", test.name, target.spam.preference.NoticeSeen, len(target.spam.args))
		}
		if test.yes == "" && terminal.tty.written.Len() != 0 {
			t.Errorf("%s asked %q", test.name, terminal.tty.written.String())
		}
	}
}

// A device that reads its mail through another still shows the model, and says where the switches are.
func TestUrMailSpamOnAPairedDevice(t *testing.T) {
	target := newTestUrMailSpamTarget()
	target.spam.err = sidecar.ErrMailSpamReportPaired
	cli, terminal := startTestUrMailTerminalOn(t, target, nil)
	exit := testUrRun(cli, "mail", "spam")
	stdout, stderr := terminal.output()
	if exit != urExitOk || !strings.Contains(stdout, "spam model: off") || !strings.Contains(stdout, "set on the device that receives your mail") {
		t.Fatalf("exit %d: %q %q", exit, stdout, stderr)
	}
}

// Marking spam marks alone: no command reports a message.
func TestUrMailMarkReportsNothing(t *testing.T) {
	target := newTestUrMailSpamTarget()
	target.spam.preference.NoticeSeen = true
	cli, terminal := startTestUrMailTerminalOn(t, target, nil)
	exit := testUrRun(cli, "mail", "mark", testUrMailInboxMessage(1, "").Id, "--spam")
	stdout, stderr := terminal.output()
	if exit != urExitOk || len(target.spam.args) != 0 || len(target.spam.requests) != 0 || strings.Contains(stdout+stderr, "report") {
		t.Fatalf("exit %d, %d reported, asked %+v: %q %q", exit, len(target.spam.args), target.spam.requests, stdout, stderr)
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
