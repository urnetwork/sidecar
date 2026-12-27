// ur provider-key through its registered command, over a local daemon whose methods record what they are asked. Every key
// here is a canary, and no provider is called.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The typed key of these tests.
const testUrProviderKeyCanary = "canary-own-key-typed-0123456789"

// A device the person removed.
var testUrProviderKeyFormer = sidecar.NewId()

// A daemon's provider keys as a test sets them, and what was asked of them.
type testUrProviderKeyStand struct {
	stateLock sync.Mutex
	views     []*sidecar.ProviderKeyView
	accepted  bool
	// what a connect answers in place of the key while it isn't asked to save it unchecked
	unanswered string
	refused    string
	calls      []string
	params     []json.RawMessage
}

// A connected key with one model whose price nobody knows.
func testUrProviderKeyView() *sidecar.ProviderKeyView {
	spent := int64(1_840_000_000)
	return &sidecar.ProviderKeyView{
		Slug: "anthropickey", Provider: sidecar.ProviderKeyAnthropic, Company: "Anthropic", State: sidecar.ProviderKeyViewActive, Check: sidecar.ProviderKeyCheckPassed,
		ProviderKeyLimitView: sidecar.ProviderKeyLimitView{LimitNanoUsd: 20_000_000_000}, Month: "2026-12", SpentNanoUsd: &spent, DisclosureAcknowledged: true,
		Models:     []*sidecar.ProviderKeyModelView{{Id: "claude-opus-5-5", Name: "anthropickey-claude-opus-5-5", Window: 1_000_000}, {Id: "claude-next", Name: "anthropickey-claude-next", Window: 32_768}},
		KeyPageUrl: "https://keys.example.com/page",
	}
}

// The daemon's answers.
func (self *testUrProviderKeyStand) answer(call *sidecar.DaemonCall, name string) (any, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, name)
	self.params = append(self.params, bytes.Clone(call.Params))
	switch name {
	case sidecar.DaemonMethodProviderKeyList:
		return self.views, nil
	case sidecar.DaemonMethodProviderKeyText:
		return &sidecar.ComputeDisclosureView{Id: "key:anthropic", Version: 3, Revision: 2, Locale: "en", Asks: true, Summary: "Anthropic reads everything.", Covered: self.accepted}, nil
	case sidecar.DaemonMethodComputeDisclosureAckShown:
		self.accepted = true
		return &sidecar.DaemonComputeDisclosureActReply{}, nil
	case sidecar.DaemonMethodProviderKeyConnect:
		if !call.Confirmed || !self.accepted {
			return nil, errors.New("not confirmed")
		}
		params := &sidecar.DaemonProviderKeyDraftParams{}
		if json.Unmarshal(call.Params, params) != nil || string(params.Key) != testUrProviderKeyCanary {
			return nil, errors.New("not the typed key")
		}
		if self.unanswered != "" && !params.Unchecked {
			return &sidecar.ProviderKeyConnected{ProviderKeyAnswer: sidecar.ProviderKeyAnswer{Unanswered: self.unanswered}}, nil
		}
		if self.refused != "" {
			return &sidecar.ProviderKeyConnected{ProviderKeyAnswer: sidecar.ProviderKeyAnswer{Refused: self.refused, Fault: sidecar.ProviderKeyFaultRefused, ProviderText: sidecar.NewProviderWords("invalid \x1b[31mkey")}}, nil
		}
		return &sidecar.ProviderKeyConnected{Key: testUrProviderKeyView()}, nil
	case sidecar.DaemonMethodProviderKeyUsage:
		return &sidecar.ProviderKeyUsages{Month: "2026-12", Rows: []*sidecar.ProviderKeyUsage{
			{Slug: "anthropickey", Model: "anthropickey-claude-opus-5-5", Month: sidecar.ProviderKeyUsageCount{Calls: 2, InputTokens: 10, OutputTokens: 4, CostNanoUsd: 1_500_000_000, NotReported: 1}},
			{Slug: "workkey", Model: "workkey-one", AllTime: sidecar.ProviderKeyUsageCount{Calls: 1, InputTokens: 7}},
		}}, nil
	case sidecar.DaemonMethodProviderKeyRecheck:
		return &sidecar.ProviderKeyCheckView{Check: sidecar.ProviderKeyCheckPassed, Models: []*sidecar.ProviderKeyListed{
			{Id: "claude-opus-5-5", Fit: sidecar.ProviderKeyFitYes}, {Id: "claude-other", Fit: sidecar.ProviderKeyFitUnknown}, {Id: "claude-speech", Fit: sidecar.ProviderKeyFitNo},
		}}, nil
	case sidecar.DaemonMethodProviderKeyRemove:
		if !call.Confirmed {
			return nil, errors.New("not confirmed")
		}
		return struct{}{}, nil
	}
	if !call.Confirmed {
		return nil, errors.New("not confirmed")
	}
	return testUrProviderKeyView(), nil
}

// What was asked, without the reads before it.
func (self *testUrProviderKeyStand) acts() ([]string, []json.RawMessage) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names, params := []string{}, []json.RawMessage{}
	for i, name := range self.calls {
		if name != sidecar.DaemonMethodProviderKeyList && name != sidecar.DaemonMethodProviderKeyText {
			names, params = append(names, name), append(params, self.params[i])
		}
	}
	return names, params
}

// Runs one command with these answers typed on the terminal. The last answers what was printed and what the terminal
// showed.
func (self *testUrProviderKeyStand) run(t *testing.T, answers []string, args ...string) (int, string, string) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		confirms := map[string]bool{
			sidecar.DaemonMethodProviderKeyList: false, sidecar.DaemonMethodProviderKeyUsage: false, sidecar.DaemonMethodProviderKeyText: false, sidecar.DaemonMethodProviderKeyRecheck: false,
			sidecar.DaemonMethodProviderKeyConnect: true, sidecar.DaemonMethodProviderKeyChoose: true, sidecar.DaemonMethodProviderKeyAnswer: true,
			sidecar.DaemonMethodProviderKeyGateway: true, sidecar.DaemonMethodProviderKeyRemove: true, sidecar.DaemonMethodProviderKeyKeep: true, sidecar.DaemonMethodComputeDisclosureAckShown: true,
		}
		for name, confirm := range confirms {
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return self.answer(call, name)
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testUrRedactTty{testTty: &testTty{lines: answers}, secret: []byte(testUrProviderKeyCanary)}
	if answers != nil {
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	cli.stdin = strings.NewReader("yes\nyes\nyes\n")
	code := cli.main(t.Context(), append([]string{"ur", "provider-key"}, args...))
	shown := tty.written.String()
	if strings.Contains(stdout.String()+stderr.String()+shown, testUrProviderKeyCanary) {
		t.Errorf("ur %v showed the key", args)
	}
	if 0 < tty.reads && len(bytes.Trim(tty.secret, "\x00")) != 0 {
		t.Errorf("ur %v left the key in its buffer", args)
	}
	return code, stdout.String() + stderr.String(), shown
}

// The list is one JSON document with no word around it, and in words it says what waits for the person.
func TestUrProviderKeyList(t *testing.T) {
	stand := &testUrProviderKeyStand{views: []*sidecar.ProviderKeyView{testUrProviderKeyView()}}
	code, out, _ := stand.run(t, nil, "ls", "--json")
	views := []*sidecar.ProviderKeyView{}
	if code != urExitOk || json.Unmarshal([]byte(out), &views) != nil || len(views) != 1 || views[0].Slug != "anthropickey" || views[0].LimitNanoUsd != 20_000_000_000 {
		t.Errorf("exit %d: %s", code, out)
	}
	stand.views[0].UnsettledNanoUsd = 40_000_000
	stand.views[0].Apps = []*sidecar.ProviderKeyAppView{{Harness: "codex", Allowed: true, Here: true}, {Harness: "claude", Here: true}, {Harness: "claude", Allowed: true}}
	code, out, _ = stand.run(t, nil)
	for _, words := range []string{"about $1.84 used, $0.04 of it not confirmed yet", "\n  codex on this computer can spend from it\n  claude on another of your computers can spend from it\n"} {
		if code != urExitOk || !strings.Contains(out, words) {
			t.Errorf("exit %d, without %q: %s", code, words, out)
		}
	}
	stand.views[0].SpentNanoUsd = nil
	stand.views[0].State = sidecar.ProviderKeyViewTypeAgain
	stand.views[0].Unconfirmed = &sidecar.ProviderKeyUnconfirmedView{ProviderKeyLimitView: sidecar.ProviderKeyLimitView{NoLimit: true}, SavedMs: 7}
	stand.views[0].FormerSidecarIds = []sidecar.Id{testUrProviderKeyFormer, sidecar.NewId()}
	code, out, _ = stand.run(t, nil)
	for _, words := range []string{"anthropickey", "use unknown", "up to $20.00 a month", "a device you removed typed it", "without a limit", "answer anthropickey (keep | drop)"} {
		if code != urExitOk || !strings.Contains(out, words) {
			t.Errorf("exit %d, without %q: %s", code, words, out)
		}
	}
	// a key that waits to be typed again has no use to go on with
	if strings.Contains(out, "had this key") {
		t.Errorf("a key to type again is offered to keep: %s", out)
	}
	stand.views[0].State = sidecar.ProviderKeyViewActive
	code, out, _ = stand.run(t, nil)
	for _, words := range []string{"2 devices you removed had this key", "https://keys.example.com/page", "ur provider-key keep anthropickey"} {
		if code != urExitOk || !strings.Contains(out, words) {
			t.Errorf("exit %d, without %q: %s", code, words, out)
		}
	}
}

// The provider's text and the person's yes come before the key is read, and the key before the daemon is asked to save
// it, with the limit they typed.
func TestUrProviderKeyAdd(t *testing.T) {
	stand := &testUrProviderKeyStand{}
	code, out, shown := stand.run(t, []string{"I understand", "12.50", "yes"}, "add", "anthropic")
	names, params := stand.acts()
	if code != urExitOk || !slices.Equal(names, []string{sidecar.DaemonMethodComputeDisclosureAckShown, sidecar.DaemonMethodProviderKeyConnect}) {
		t.Fatalf("exit %d, %q: %s", code, names, out)
	}
	accepted, draft := &sidecar.DaemonComputeDisclosureShownParams{}, &sidecar.DaemonProviderKeyDraftParams{}
	if json.Unmarshal(params[0], accepted) != nil || accepted.Id != "key:anthropic" || accepted.Version != 3 || accepted.Revision == nil || *accepted.Revision != 2 {
		t.Errorf("accepted %s", params[0])
	}
	if json.Unmarshal(params[1], draft) != nil || draft.Unchecked || draft.Choice == nil || draft.Choice.LimitNanoUsd != 12_500_000_000 || draft.Choice.Models != nil {
		t.Errorf("asked to save another choice")
	}
	text, key := strings.Index(shown, "Anthropic reads everything."), strings.Index(shown, "key (not shown)")
	if text < 0 || key < text || strings.Index(shown, "Save your Anthropic key on all your devices, to run up to $12.50 a month?") < key {
		t.Errorf("shown in another order: %q", shown)
	}
	if !strings.Contains(out, "Set a limit at Anthropic too. That one is exact.") {
		t.Errorf("printed %q", out)
	}
}

// Not now, no terminal and no: each leaves everything as it was, and a yes on stdin is none.
func TestUrProviderKeyAddRefused(t *testing.T) {
	for name, test := range map[string]struct {
		answers []string
		args    []string
		acts    int
	}{
		"not now":               {answers: []string{"later"}, args: []string{"add", "anthropic"}},
		"no terminal":           {args: []string{"add", "anthropic"}},
		"no":                    {answers: []string{"I understand", "20", "no"}, args: []string{"add", "anthropic"}, acts: 1},
		"a limit of nothing":    {answers: []string{"I understand", "0", "yes"}, args: []string{"add", "anthropic"}, acts: 1},
		"another provider":      {answers: []string{"yes"}, args: []string{"add", "nobody"}},
		"an address, no name":   {answers: []string{"yes"}, args: []string{"add", "custom"}},
		"a limit that is a no":  {answers: []string{"yes"}, args: []string{"add", "anthropic", "--limit=-1"}},
		"a key in its argument": {answers: []string{"yes"}, args: []string{"add", "anthropic", testUrProviderKeyCanary + "x"}},
	} {
		t.Log(name)
		stand := &testUrProviderKeyStand{}
		daemonCode, out, _ := stand.run(t, test.answers, test.args...)
		if names, _ := stand.acts(); daemonCode == urExitOk || len(names) != test.acts || slices.Contains(names, sidecar.DaemonMethodProviderKeyConnect) {
			t.Errorf("exit %d, %q: %s", daemonCode, names, out)
		}
	}
}

// A provider that gives no word on the key: the person is told why, and saves it unchecked only by another yes.
func TestUrProviderKeyAddUnchecked(t *testing.T) {
	for answer, tries := range map[string]int{"yes": 2, "no": 1} {
		stand := &testUrProviderKeyStand{accepted: true, unanswered: "the provider could not be reached"}
		code, out, shown := stand.run(t, []string{"yes", answer}, "add", "anthropic", "--no-limit")
		names, params := stand.acts()
		if len(names) != tries || (code == urExitOk) != (tries == 2) || !strings.Contains(shown, "The key wasn't checked: the provider could not be reached. Save it unchecked?") {
			t.Fatalf("%s: exit %d, %q: %s", answer, code, names, out)
		}
		last := &sidecar.DaemonProviderKeyDraftParams{}
		if json.Unmarshal(params[len(params)-1], last) != nil || last.Unchecked != (tries == 2) || !last.Choice.NoLimit {
			t.Errorf("%s: the last try isn't what the person said", answer)
		}
	}
}

// A key the provider refuses isn't saved and nothing asks to save it unchecked: the person reads our words and, beside
// them, the provider's, without what could move their terminal.
func TestUrProviderKeyAddRefusedByProvider(t *testing.T) {
	stand := &testUrProviderKeyStand{accepted: true, refused: "the provider doesn't take your Anthropic key"}
	code, out, shown := stand.run(t, []string{"yes", "yes"}, "add", "anthropic", "--no-limit")
	names, _ := stand.acts()
	if code == urExitOk || !slices.Equal(names, []string{sidecar.DaemonMethodProviderKeyConnect}) || strings.Contains(shown, "unchecked") {
		t.Errorf("exit %d, %q: %s", code, names, shown)
	}
	if !strings.Contains(out, "the provider doesn't take your Anthropic key") || !strings.Contains(out, "The provider says: invalid") || strings.Contains(out, "\x1b") {
		t.Errorf("the person reads %q", out)
	}
}

// A new key for the same provider leaves the person's limit and models alone.
func TestUrProviderKeyReplaced(t *testing.T) {
	stand := &testUrProviderKeyStand{accepted: true, views: []*sidecar.ProviderKeyView{testUrProviderKeyView()}}
	code, out, shown := stand.run(t, []string{"yes"}, "add", "anthropic", "--json")
	_, params := stand.acts()
	draft, view := &sidecar.DaemonProviderKeyDraftParams{}, &sidecar.ProviderKeyView{}
	if code != urExitOk || len(params) != 1 || json.Unmarshal(params[0], draft) != nil || draft.Choice != nil || !strings.Contains(shown, "Replace your Anthropic key on all your devices?") {
		t.Fatalf("exit %d: %s %s", code, out, shown)
	}
	if json.Unmarshal([]byte(out), view) != nil || view.Slug != "anthropickey" {
		t.Errorf("not one JSON document: %s", out)
	}
}

// What each change sends, once the person says yes to its own question.
func TestUrProviderKeyChanged(t *testing.T) {
	for name, test := range map[string]struct {
		args     []string
		method   string
		question string
		params   string
	}{
		"models": {
			args: []string{"choose", "anthropickey", "claude-next", "claude-other"}, method: sidecar.DaemonMethodProviderKeyChoose,
			question: "Give your agents claude-next, claude-other of anthropickey, and no other?",
			params:   `{"slug":"anthropickey","choice":{"models":[{"id":"claude-next"},{"id":"claude-other"}]}}`,
		},
		"no models": {
			args: []string{"choose", "anthropickey"}, method: sidecar.DaemonMethodProviderKeyChoose, question: "Give your agents no model of anthropickey?",
			params: `{"slug":"anthropickey","choice":{"models":[]}}`,
		},
		"a limit": {
			args: []string{"limit", "anthropickey", "7"}, method: sidecar.DaemonMethodProviderKeyChoose, question: "Let anthropickey cost up to $7.00 a month?",
			params: `{"slug":"anthropickey","choice":{"limit_nano_usd":7000000000,"models":null}}`,
		},
		"no limit": {
			args: []string{"limit", "anthropickey", "--no-limit"}, method: sidecar.DaemonMethodProviderKeyChoose, question: "Let anthropickey cost without a limit?",
			params: `{"slug":"anthropickey","choice":{"no_limit":true,"models":null}}`,
		},
		"a price": {
			args: []string{"price", "anthropickey", "claude-next", "0.5", "2", "--cache-read=0.05", "--window=200000"}, method: sidecar.DaemonMethodProviderKeyChoose,
			question: "Count claude-next at $0.50 in and $2.00 out for a million tokens?",
			params: `{"slug":"anthropickey","choice":{"models":[{"id":"claude-opus-5-5"},{"id":"claude-next","window":200000,` +
				`"price":{"input_nano_usd_per_million":500000000,"output_nano_usd_per_million":2000000000,"cache_read_nano_usd_per_million":50000000}}]}}`,
		},
		"kept": {
			args: []string{"answer", "anthropickey", "keep"}, method: sidecar.DaemonMethodProviderKeyAnswer,
			question: "Keep what a device you removed wrote on 1970-01-01: without a limit, with 0 models?", params: `{"slug":"anthropickey","saved_ms":7,"keep":true}`,
		},
		"dropped": {
			args: []string{"answer", "anthropickey", "drop"}, method: sidecar.DaemonMethodProviderKeyAnswer,
			question: "Drop what a device you removed wrote on 1970-01-01: without a limit, with 0 models?", params: `{"slug":"anthropickey","saved_ms":7,"keep":false}`,
		},
		"used on": {
			args: []string{"keep", "anthropickey"}, method: sidecar.DaemonMethodProviderKeyKeep,
			question: "Go on with this key, though 1 device you removed had it and may still use it?",
			params:   `{"slug":"anthropickey","sidecar_ids":["` + testUrProviderKeyFormer.String() + `"]}`,
		},
		"removed": {
			args: []string{"rm", "anthropickey"}, method: sidecar.DaemonMethodProviderKeyRemove, question: "Remove your key for Anthropic from all your devices?", params: `{"slug":"anthropickey"}`,
		},
	} {
		t.Log(name)
		for _, answer := range []string{"no", "yes"} {
			view := testUrProviderKeyView()
			view.Unconfirmed = &sidecar.ProviderKeyUnconfirmedView{ProviderKeyLimitView: sidecar.ProviderKeyLimitView{NoLimit: true}, SavedMs: 7}
			view.FormerSidecarIds = []sidecar.Id{testUrProviderKeyFormer}
			stand := &testUrProviderKeyStand{accepted: true, views: []*sidecar.ProviderKeyView{view}}
			code, out, shown := stand.run(t, []string{answer}, test.args...)
			names, params := stand.acts()
			if !strings.Contains(shown, test.question) {
				t.Errorf("asked %q", shown)
			}
			if answer == "no" {
				if code == urExitOk || len(names) != 0 {
					t.Errorf("no: exit %d, %q", code, names)
				}
				continue
			}
			if code != urExitOk || !slices.Equal(names, []string{test.method}) || string(params[0]) != test.params {
				t.Errorf("exit %d, %q %s: %s", code, names, params, out)
			}
			if name == "removed" && !strings.Contains(out, "It still works until you delete it at Anthropic: https://keys.example.com/page") {
				t.Errorf("printed %q", out)
			}
		}
	}
}

// Another program is turned on by the person's yes to the whole text, and by nothing else; a key without a limit, and a
// program that has no switch, are refused before anything is asked. Off needs no text.
func TestUrProviderKeyGateway(t *testing.T) {
	warning, err := sidecar.ProviderKeyGatewayWarning("your Anthropic key", "codex")
	if err != nil {
		t.Fatal(err)
	}
	limitless := testUrProviderKeyView()
	limitless.LimitNanoUsd, limitless.NoLimit = 0, true
	for name, test := range map[string]struct {
		view    *sidecar.ProviderKeyView
		answers []string
		args    []string
		sent    *sidecar.DaemonProviderKeyGatewayParams
		says    string
	}{
		"on":                 {testUrProviderKeyView(), []string{"yes"}, []string{"anthropickey", "--harness=codex", "on"}, &sidecar.DaemonProviderKeyGatewayParams{Slug: "anthropickey", Harness: "codex", On: true, Warning: warning}, "codex on this computer is on for anthropickey."},
		"off":                {testUrProviderKeyView(), []string{"yes"}, []string{"anthropickey", "--harness=claude", "off"}, &sidecar.DaemonProviderKeyGatewayParams{Slug: "anthropickey", Harness: "claude"}, "claude on this computer is off for anthropickey."},
		"off for a gone key": {testUrProviderKeyView(), []string{"yes"}, []string{"openaikey", "--harness=claude", "off"}, &sidecar.DaemonProviderKeyGatewayParams{Slug: "openaikey", Harness: "claude"}, "is off for openaikey"},
		"no":                 {testUrProviderKeyView(), []string{"no"}, []string{"anthropickey", "--harness=codex", "on"}, nil, "nothing was changed"},
		"no terminal":        {testUrProviderKeyView(), nil, []string{"anthropickey", "--harness=codex", "on"}, nil, ""},
		"no limit":           {limitless, []string{"yes"}, []string{"anthropickey", "--harness=codex", "on"}, nil, "ur provider-key limit anthropickey"},
		"another program":    {testUrProviderKeyView(), []string{"yes"}, []string{"anthropickey", "--harness=opencode", "on"}, nil, ""},
		"another key":        {testUrProviderKeyView(), []string{"yes"}, []string{"openaikey", "--harness=codex", "on"}, nil, "you have no key called openaikey"},
	} {
		stand := &testUrProviderKeyStand{accepted: true, views: []*sidecar.ProviderKeyView{test.view}}
		code, out, shown := stand.run(t, test.answers, append([]string{"gateway"}, test.args...)...)
		names, params := stand.acts()
		if !strings.Contains(out, test.says) || (code == urExitOk) != (test.sent != nil) || (len(names) != 0) != (test.sent != nil) {
			t.Errorf("%s: exit %d, %q: %s", name, code, names, out)
			continue
		}
		if test.sent == nil {
			continue
		}
		sent := &sidecar.DaemonProviderKeyGatewayParams{}
		if !slices.Equal(names, []string{sidecar.DaemonMethodProviderKeyGateway}) || json.Unmarshal(params[0], sent) != nil || *sent != *test.sent || !strings.Contains(shown, test.sent.Warning) {
			t.Errorf("%s: %q %+v, shown %s", name, names, sent, shown)
		}
	}
}

// The provider's list, the chosen models first and marked, and none that can't run an agent.
func TestUrProviderKeyModels(t *testing.T) {
	stand := &testUrProviderKeyStand{accepted: true, views: []*sidecar.ProviderKeyView{testUrProviderKeyView()}}
	code, out, _ := stand.run(t, nil, "models", "anthropickey")
	if code != urExitOk || !strings.HasPrefix(out, "* claude-opus-5-5  1000000 tokens  price unknown\n* claude-next") || !strings.Contains(out, "\n  claude-other  window unknown  price unknown\n") ||
		strings.Contains(out, "claude-speech") {
		t.Errorf("exit %d: %s", code, out)
	}
	code, out, _ = stand.run(t, nil, "models", "anthropickey", "--json")
	listed := struct {
		Key    *sidecar.ProviderKeyView     `json:"key"`
		Models []*sidecar.ProviderKeyListed `json:"models"`
	}{}
	if code != urExitOk || json.Unmarshal([]byte(out), &listed) != nil || listed.Key == nil || len(listed.Key.Models) != 2 || len(listed.Models) != 3 {
		t.Errorf("exit %d: %s", code, out)
	}
	if code, out, _ := stand.run(t, nil, "models", "openaikey"); code == urExitOk || !strings.Contains(out, "you have no key called openaikey") {
		t.Errorf("exit %d: %s", code, out)
	}
}

// By model, a price nobody said left out rather than shown as nothing, and one key's alone where it is named.
func TestUrProviderKeyUsage(t *testing.T) {
	stand := &testUrProviderKeyStand{}
	code, out, _ := stand.run(t, nil, "usage")
	if code != urExitOk || !strings.Contains(out, "  2026-12: 2 calls, 10 tokens in, 4 out, about $1.50, 1 not reported\n") || !strings.Contains(out, "  all time: 1 call, 7 tokens in, 0 out\n") {
		t.Errorf("exit %d: %s", code, out)
	}
	code, out, _ = stand.run(t, nil, "usage", "workkey", "--json")
	usages := &sidecar.ProviderKeyUsages{}
	if code != urExitOk || json.Unmarshal([]byte(out), usages) != nil || len(usages.Rows) != 1 || usages.Rows[0].Slug != "workkey" {
		t.Errorf("exit %d: %s", code, out)
	}
}

// Every method is there for a daemon that hosts networks, and for no other.
func TestUrProviderKeyMethodsHosted(t *testing.T) {
	if methods := urProviderKeyMethods(&urDaemonNetwork{}); len(methods) != 13 {
		t.Errorf("%d methods", len(methods))
	}
	if methods := urProviderKeyMethods(nil); methods != nil {
		t.Errorf("%d methods without a network", len(methods))
	}
}
