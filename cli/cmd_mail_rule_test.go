// ur mail rule and ur mail keep against a fake mailbox: nothing is turned on without the lists shown and a yes on the
// terminal, over exactly that preview, and the daemon's method takes the rule from the person alone.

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

// A fake of the core's rule, over a preview of two lists, one a call.
type testUrMailRules struct {
	rule    sidecar.MailListRule
	checked int32
	actions []string
	// what turn_on kept
	keep []string
	// every list has been left or kept already
	none bool
	err  error
}

func newTestUrMailRules() *testUrMailRules {
	return &testUrMailRules{rule: sidecar.MailListRule{Id: sidecar.MailListRuleUnopened, MessageMinCount: 4, WindowDays: 60, DayMaxCount: 10}}
}

func (self *testUrMailRules) request(request *sidecar.MailListRuleRequest) (*sidecar.MailListRuleResult, error) {
	action := request.Action
	if request.Kept != nil {
		action += " " + request.Key
		if !*request.Kept {
			action += " undone"
		}
	}
	self.actions = append(self.actions, action)
	if self.err != nil {
		return nil, self.err
	}
	lists := []*sidecar.MailListRulePreviewList{
		{Key: "list:letters.example", Name: "Letters " + testUrMailHostile, Address: "news@letters.example", Verified: true, MessageCount: 7, LastMillis: 1794312000000},
		{Key: "address:shop@offers.example", Name: "Offers", Address: "shop@offers.example", Verified: true, MessageCount: 4, LastMillis: 1794312000000},
	}
	if self.none {
		lists = nil
	}
	switch request.Action {
	case "preview":
		self.checked = 0
	case "preview_next":
		self.checked += 1
	case "turn_on":
		if request.Review != "a synthetic review" || int(self.checked) != len(lists) {
			return nil, sidecar.ErrMailListRuleChanged
		}
		self.rule.On, self.keep = true, request.Keep
	case "turn_off":
		self.rule.On = false
	}
	if request.Action == "preview" || request.Action == "preview_next" {
		return &sidecar.MailListRuleResult{Preview: &sidecar.MailListRulePreview{
			Review: "a synthetic review", RuleId: sidecar.MailListRuleUnopened, Lists: lists[:self.checked],
			CheckedCount: self.checked, ToCheckCount: int32(len(lists)), Done: int(self.checked) == len(lists),
		}}, nil
	}
	rule := self.rule
	return &sidecar.MailListRuleResult{Rules: []*sidecar.MailListRule{&rule}}, nil
}

func (self *testUrMailTerminalClient) ListRuleRequest(ctx context.Context, request *sidecar.MailListRuleRequest) (*sidecar.MailListRuleResult, error) {
	self.blockLock.Lock()
	defer self.blockLock.Unlock()
	if self.rules == nil {
		return nil, sidecar.ErrMailListRuleInvalid
	}
	return self.rules.request(request)
}

// The method takes a rule from the confirmed person alone, and no agent reaches the inbox with one.
func TestUrMailRuleOnlyConfirmedOwner(t *testing.T) {
	rules := newTestUrMailRules()
	client := newTestUrMailTerminalClient()
	client.rules = rules
	target := &testUrMailRuleTarget{testUrMailTerminalTarget: testUrMailTerminalTarget{client: client}}
	methods := urMailRuleMethods(target)
	if len(methods) != 1 || !methods[0].Confirm || methods[0].Name != "mail.rule" {
		t.Fatalf("methods %+v", methods)
	}
	kept := true
	for _, request := range []*sidecar.MailListRuleRequest{
		{Action: "list"}, {Action: "turn_on", Review: "a synthetic review"}, {Action: "turn_off", RuleId: sidecar.MailListRuleUnopened}, {Action: "keep", Key: "x", Kept: &kept},
	} {
		params, _ := json.Marshal(request)
		call := &sidecar.DaemonCall{Params: params, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())}}
		if _, err := methods[0].Handler(t.Context(), call); !errors.Is(err, errUrMailFlagsPersonOnly) || target.asked != 0 {
			t.Errorf("%s unconfirmed: %v", request.Action, err)
		}
		call.Confirmed = true
		target.callerErr = errUrMailFlagsPersonOnly
		if _, err := methods[0].Handler(t.Context(), call); !errors.Is(err, errUrMailFlagsPersonOnly) || len(rules.actions) != 0 {
			t.Errorf("%s from an agent: %v", request.Action, err)
		}
		target.asked, target.callerErr = 0, nil
	}
	call := &sidecar.DaemonCall{Params: []byte(`{"action":"list"}`), Confirmed: true, Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, PeerPid: int64(os.Getpid())}}
	if answer, err := methods[0].Handler(t.Context(), call); err != nil || len(answer.(*sidecar.MailListRuleResult).Rules) != 1 {
		t.Errorf("the person: %v", err)
	}
	call.Params = []byte(`{"action":"list","unsubscribe_url":"https://letters.example/"}`)
	if _, err := methods[0].Handler(t.Context(), call); err == nil {
		t.Error("a field the method doesn't know passed")
	}
}

// The terminal's target, counting each inbox asked for and refusing a caller where callerErr says so.
type testUrMailRuleTarget struct {
	testUrMailTerminalTarget
	callerErr error
	asked     int
}

func (self *testUrMailRuleTarget) mailFlagsClient(ctx context.Context, network string, pid int) (urMailInboxClient, error) {
	self.asked += 1
	if self.callerErr != nil {
		return nil, self.callerErr
	}
	return self.client, nil
}

// The rule is turned on over the preview that was shown, once a person says yes: with no terminal, no yes, or a list to
// keep that isn't in it, nothing is turned on.
func TestUrMailRuleTurnsOnWhatWasShown(t *testing.T) {
	client := newTestUrMailTerminalClient()
	client.rules = newTestUrMailRules()
	cli, terminal := startTestUrMailTerminal(t, client, nil, "n", "y")
	openTty := cli.openTty
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal in this test") }
	if code := testUrRun(cli, "mail", "rule", "on"); code != urExitFailed || client.rules.rule.On {
		t.Fatalf("with no terminal: exit %d", code)
	}
	cli.openTty = openTty
	terminal.output()
	for _, keep := range []string{"another.example", "s"} {
		if code := testUrRun(cli, "mail", "rule", "on", "--keep="+keep); code != urExitFailed || slices.Contains(client.rules.actions, "turn_on") {
			t.Errorf("keeping %q: exit %d, %v", keep, code, client.rules.actions)
		}
	}
	terminal.output()
	if code := testUrRun(cli, "mail", "rule", "on"); code != urExitOk || client.rules.rule.On {
		t.Fatalf("a no: exit %d", code)
	}
	stdout, _ := terminal.output()
	if strings.ContainsAny(stdout, "\x1b\r\u202e\u2066\u009b") || !strings.Contains(stdout, "news@letters.example") || !strings.Contains(stdout, "7 messages") ||
		!strings.Contains(stdout, "nothing changed") {
		t.Errorf("a no shows %q", stdout)
	}
	client.rules.actions = nil
	if code := testUrRun(cli, "mail", "rule", "on", "--keep=Shop@offers.example"); code != urExitOk || !client.rules.rule.On ||
		!slices.Equal(client.rules.keep, []string{"address:shop@offers.example"}) ||
		!slices.Equal(client.rules.actions, []string{"list", "preview", "preview_next", "preview_next", "turn_on"}) {
		_, stderr := terminal.output()
		t.Fatalf("a yes: exit %d, %v, kept %v, %q", code, client.rules.actions, client.rules.keep, stderr)
	}
	if asked := terminal.tty.written.String(); !strings.Contains(asked, "unsubscribes from 1 now") || !strings.Contains(asked, "at most 10 a day") {
		t.Errorf("the question %q", asked)
	}
	terminal.output()
	if code := testUrRun(cli, "mail", "rule", "on"); code != urExitOk || client.rules.actions[len(client.rules.actions)-1] != "list" {
		t.Errorf("on already: exit %d, %v", code, client.rules.actions)
	}
	if code := testUrRun(cli, "mail", "rule", "off"); code != urExitOk || client.rules.rule.On {
		t.Errorf("off: exit %d", code)
	}
}

// Where no model runs, ur says why and turns nothing on; the rule as it stands shows on every device.
func TestUrMailRuleSaysWhyItDoesNotRunHere(t *testing.T) {
	client := newTestUrMailTerminalClient()
	client.rules = newTestUrMailRules()
	client.rules.rule.NotHere = sidecar.MailListRuleModelNotReady
	cli, terminal := startTestUrMailTerminal(t, client, nil, "y")
	if code := testUrRun(cli, "mail", "rule", "on"); code != urExitFailed || !slices.Equal(client.rules.actions, []string{"list"}) {
		t.Fatalf("exit %d, %v", code, client.rules.actions)
	}
	if _, stderr := terminal.output(); !strings.Contains(stderr, "ur models pull") {
		t.Errorf("it says %q", stderr)
	}
	client.rules.rule.On, client.rules.rule.DoneCount = true, 12
	if code := testUrRun(cli, "mail", "rule"); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if stdout, _ := terminal.output(); !strings.Contains(stdout, ": on") || !strings.Contains(stdout, "unsubscribed: 12") || !strings.Contains(stdout, "isn't downloaded") {
		t.Errorf("the rule shows %q", stdout)
	}
	if code := testUrRun(cli, "mail", "rule", "--json"); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	shown := &sidecar.MailListRule{}
	if stdout, _ := terminal.output(); json.Unmarshal([]byte(stdout), shown) != nil || !shown.On || shown.DoneCount != 12 {
		t.Errorf("as json %q", stdout)
	}
}

// ur mail blocked tells a list the rule left from a sender that is blocked, and ur mail keep names the first alone.
func TestUrMailKeepNamesAListOfTheRule(t *testing.T) {
	client := newTestUrMailTerminalClient()
	client.rules = newTestUrMailRules()
	client.entries = []*sidecar.MailBlockEntry{
		{Card: &sidecar.MailBlockCard{Key: "rule_list:list:letters.example", Name: "Letters", Decision: "unsubscribe"}, RuleId: sidecar.MailListRuleUnopened, State: "unsubscribed", Time: 1794312000000},
		{Card: &sidecar.MailBlockCard{Key: "address:shop@offers.example", Name: "Offers", Decision: "block"}, State: "blocked", Time: 1794312000000},
	}
	cli, terminal := startTestUrMailTerminal(t, client, nil)
	if code := testUrRun(cli, "mail", "blocked"); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if stdout, _ := terminal.output(); !strings.Contains(stdout, "unsubscribed, by your rule") || strings.Count(stdout, "by your rule") != 1 {
		t.Errorf("the history shows %q", stdout)
	}
	for _, sender := range []string{"letters.example", "Letters", "list:letters.example", "rule_list:list:letters.example"} {
		client.rules.actions = nil
		if code := testUrRun(cli, "mail", "keep", sender); code != urExitOk || !slices.Equal(client.rules.actions, []string{"keep rule_list:list:letters.example"}) {
			t.Errorf("%s: exit %d, %v", sender, code, client.rules.actions)
		}
	}
	client.rules.actions = nil
	if code := testUrRun(cli, "mail", "keep", "letters.example", "--undo"); code != urExitOk || !slices.Equal(client.rules.actions, []string{"keep rule_list:list:letters.example undone"}) {
		t.Errorf("undone: exit %d, %v", code, client.rules.actions)
	}
	client.rules.actions = nil
	if code := testUrRun(cli, "mail", "keep", "shop@offers.example"); code != urExitFailed || len(client.rules.actions) != 0 {
		t.Errorf("a blocked sender: exit %d, %v", code, client.rules.actions)
	}
}
