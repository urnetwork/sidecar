//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A scripted router that binds a call to its selection, as a Sidecar's does.
type testTrialModels struct {
	*harnessScriptedRouter
}

// See harnessSelectionRouter.
func (self *testTrialModels) inferObserved(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, observed *inferDispatchedCall) (<-chan *InferEvent, error) {
	return self.Infer(ctx, request)
}

// What Admit was asked and what each call settled at.
type testTrialAdmits struct {
	stateLock sync.Mutex
	worst     []uint64
	settled   []*InferUsage
	// the calls admitted before the refusal, negative for no limit
	limit int
}

// See HarnessTrialArgs.
func (self *testTrialAdmits) admit(ctx context.Context, worstNanoUsd uint64) (func(usage *InferUsage), error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.worst) == self.limit {
		return nil, errors.New("no more")
	}
	self.worst = append(self.worst, worstNanoUsd)
	return func(usage *InferUsage) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.settled = append(self.settled, usage)
	}, nil
}

// Runs one trial on scripted calls, and checks that nothing of it is left on the disk.
func runTestTrial(t *testing.T, models *testTrialModels, admits *testTrialAdmits, change func(args *HarnessTrialArgs)) *HarnessTrialResult {
	t.Helper()
	parent := t.TempDir()
	args := &HarnessTrialArgs{Model: harnessTestModel, Prompt: "Rename port to listen.", Files: map[string][]byte{"conf/a.txt": []byte("port 1\n"), "note.md": []byte("keep\n")},
		Parent: parent, ByteCount: 1 << 20, MaxTurnCount: 40, Timeout: time.Minute, Admit: admits.admit}
	if change != nil {
		change(args)
	}
	result, err := runHarnessTrial(t.Context(), models, DefaultHarnessSettings(), nil, NewNoopLogger(), args)
	if err != nil {
		t.Fatal(err)
	}
	if left, err := os.ReadDir(parent); err != nil || len(left) != 0 {
		t.Fatalf("the trial left %v, %v", left, err)
	}
	if len(admits.worst) != len(admits.settled) {
		t.Fatalf("%d calls admitted and %d settled", len(admits.worst), len(admits.settled))
	}
	return result
}

// TUNE-4. A trial has six tools and one folder. A path out of it, an absolute path and every other tool of the product
// fail inside the loop, and the run ends with the folder's files.
func TestHarnessTrialIsAlone(t *testing.T) {
	models := &testTrialModels{harnessScriptedRouter: newHarnessScriptedRouter(t)}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	calls := [][3]string{
		{"1", "write", `{"path":"conf/a.txt","content":"listen 1\n"}`},
		{"2", "write", `{"path":"../escape.txt","content":"x"}`},
		{"3", "write", `{"path":"` + filepath.ToSlash(outside) + `","content":"x"}`},
		{"4", "read", `{"path":"../../../../../../etc/hostname"}`},
	}
	for i, name := range slices.Sorted(maps.Keys(harnessToolSpecs)) {
		if !slices.Contains(harnessTrialToolNames, name) {
			calls = append(calls, [3]string{"other-" + string(rune('a'+i%26)) + name, name, `{}`})
		}
	}
	models.script(harnessToolsCall(calls...), harnessTextCall("Done."))
	admits := &testTrialAdmits{limit: -1}
	result := runTestTrial(t, models, admits, nil)
	if result.End != HarnessTrialDone || result.Failure != nil || result.Turns != 2 || result.Usage.Calls != 2 || result.Elapsed <= 0 {
		t.Fatalf("%+v", result)
	}
	if len(result.Files) != 2 || string(result.Files["conf/a.txt"]) != "listen 1\n" || string(result.Files["note.md"]) != "keep\n" {
		t.Fatalf("files %q", result.Files)
	}
	if _, err := os.Stat(outside); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file outside the folder: %v", err)
	}
	made := models.made()
	names := []string{}
	for _, tool := range made[0].Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	if want := slices.Sorted(slices.Values(harnessTrialToolNames)); !slices.Equal(names, want) {
		t.Fatalf("the model was offered %v", names)
	}
	last := made[1].Messages[len(made[1].Messages)-1]
	if len(made) != 2 || !made[0].trial || !made[1].trial || last == nil {
		t.Fatalf("%d requests, the last after %+v", len(made), last)
	}
}

// TUNE-4. A link in the trial's folder leads nowhere out of it: a read, a write, an edit and each look through one say
// nothing of what lies behind it and change nothing there, and the result names the link without its content.
func TestHarnessTrialFollowsNoLinkOut(t *testing.T) {
	const secret = "canary-behind-the-link"
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "theirs.txt"), []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	models := &testTrialModels{harnessScriptedRouter: newHarnessScriptedRouter(t)}
	models.script(harnessToolsCall([3]string{"1", "ls", `{}`}), harnessToolsCall(
		[3]string{"2", "read", `{"path":"out/theirs.txt"}`},
		[3]string{"3", "write", `{"path":"out/made.txt","content":"x"}`},
		[3]string{"4", "edit", `{"path":"out/theirs.txt","edits":[{"oldText":"canary","newText":"x"}]}`},
		[3]string{"5", "ls", `{"path":"out"}`},
		[3]string{"6", "find", `{"pattern":"**/*.txt"}`},
		[3]string{"7", "grep", `{"pattern":"behind-the"}`},
	), harnessTextCall("Done."))
	admits, parent, linked := &testTrialAdmits{limit: -1}, "", 0
	result := runTestTrial(t, models, admits, func(args *HarnessTrialArgs) {
		parent = args.Parent
		args.Admit = func(ctx context.Context, worstNanoUsd uint64) (func(usage *InferUsage), error) {
			// no tool makes a link, so it is laid beside the trial's own file before the second call
			if len(admits.worst) == 1 {
				err := filepath.WalkDir(parent, func(path string, entry os.DirEntry, err error) error {
					if err != nil || entry.Name() != "note.md" {
						return err
					}
					linked++
					return os.Symlink(outside, filepath.Join(filepath.Dir(path), "out"))
				})
				if err != nil {
					return nil, err
				}
			}
			return admits.admit(ctx, worstNanoUsd)
		}
	})
	if linked != 1 || result.End != HarnessTrialDone || result.Failure != nil || result.Turns != 3 {
		t.Fatalf("%d links, %+v", linked, result)
	}
	if data, there := result.Files["out"]; !there || data != nil || len(result.Files) != 3 {
		t.Fatalf("files %q", result.Files)
	}
	entries, err := os.ReadDir(outside)
	if err != nil || len(entries) != 1 {
		t.Fatalf("behind the link are %v, %v", entries, err)
	}
	if data, err := os.ReadFile(filepath.Join(outside, "theirs.txt")); err != nil || string(data) != secret+"\n" {
		t.Fatalf("behind the link stands %q, %v", data, err)
	}
	made := models.made()
	answers := 0
	for _, message := range made[len(made)-1].Messages {
		if message.Role == InferRoleTool {
			answers++
		}
		data, err := json.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		// the model's own calls name the file; only an answer can tell what is in it
		if bytes.Contains(data, []byte(secret)) || message.Role == InferRoleTool && bytes.Contains(data, []byte("theirs.txt:")) {
			t.Errorf("the model was told of what lies behind the link: %s", data)
		}
	}
	if answers != 7 {
		t.Errorf("%d answers of the tools", answers)
	}
}

// TUNE-5. Only the model on trial can be named, and a plan's limit ends the trial at once with its time, without a retry
// and without another model.
func TestHarnessTrialAsksNoOtherModel(t *testing.T) {
	models := &testTrialModels{harnessScriptedRouter: newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh),
		testInferRemoteEntry("chutes", "kimi-3", ComputeLabelA1, InferEffortHigh))}
	models.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorPlanLimit, Message: "limit", RetryAtMs: 1234}}, harnessTextCall("Never."))
	result := runTestTrial(t, models, &testTrialAdmits{limit: -1}, nil)
	if result.End != HarnessTrialModel || result.Failure == nil || result.Failure.Code != InferErrorPlanLimit || result.Failure.RetryAtMs != 1234 {
		t.Fatalf("%+v", result)
	}
	if made := models.made(); len(made) != 1 {
		t.Fatalf("%d calls after a plan's limit", len(made))
	}
	args := &HarnessTrialArgs{Model: harnessTestModel, Admit: (&testTrialAdmits{limit: -1}).admit}
	router, err := newHarnessTrialRouter(t.Context(), func() {}, models, clockOrReal(nil), args)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := router.Catalog(t.Context())
	if err != nil || len(catalog.Entries()) != 1 {
		t.Fatalf("the trial sees %d models, %v", len(catalog.Entries()), err)
	}
	other := &InferRequest{Model: "chutes-kimi-3-high"}
	if err := router.Check(t.Context(), other); InferErrorCodeOf(err) != InferErrorModelRefused {
		t.Fatalf("another model checks as %v", err)
	}
	if _, err := router.inferObserved(t.Context(), other, &InferCatalogResolution{}, nil); InferErrorCodeOf(err) != InferErrorModelRefused {
		t.Fatalf("another model is called: %v", err)
	}
	if _, err := newHarnessTrialRouter(t.Context(), func() {}, models, clockOrReal(nil), &HarnessTrialArgs{Model: "engy-glm-5.2"}); err == nil {
		t.Fatal("a model without its effort was taken")
	}
}

// TUNE-6. The gate is asked before each call with a cost no call can pass, and a refusal sends nothing more.
func TestHarnessTrialStopsAtTheLimit(t *testing.T) {
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	models := &testTrialModels{harnessScriptedRouter: newHarnessScriptedRouter(t, entry)}
	models.script(harnessToolsCall([3]string{"1", "ls", `{}`}), harnessTextCall("Never."))
	admits := &testTrialAdmits{limit: 1}
	result := runTestTrial(t, models, admits, nil)
	if result.End != HarnessTrialLimit || result.Usage.Calls != 1 || len(models.made()) != 1 {
		t.Fatalf("%+v after %d calls", result, len(models.made()))
	}
	whole, _ := computeBudgetWorstCase(entry)
	if admits.worst[0] == 0 || whole < admits.worst[0] {
		t.Fatalf("the call was admitted at %d of at most %d", admits.worst[0], whole)
	}
	request := &InferRequest{Model: harnessTestModel, Messages: []*InferMessage{{Role: "user", Parts: []*InferPart{{Kind: InferPartText, Text: strings.Repeat("word ", 1000)}}}}}
	bound, ok := harnessTrialWorstCase(entry, request)
	written := uint64(entry.Remote.InputNanoUsdPerMillion)*2*5000/1_000_000 + uint64(entry.Remote.OutputNanoUsdPerMillion)*uint64(entry.MaxOutput)/1_000_000
	if !ok || bound < written {
		t.Fatalf("5,000 bytes written to the cache cost up to %d, and the bound is %d", written, bound)
	}
}

// A person's own key is tried at the price they entered. Each call is admitted at the most it can cost there. A key that
// stops ends the trial at once, and a call its provider refused unpaid is settled at nothing. A call whose amount came
// without its tokens can't be compared. Without a price nothing is called.
func TestHarnessTrialOfAnOwnKey(t *testing.T) {
	try := func(model string, calls ...*harnessScriptedCall) (*HarnessTrialResult, *testTrialAdmits, int) {
		models, admits := &testTrialModels{harnessScriptedRouter: newHarnessScriptedRouter(t, testProviderKeyHarnessEntries()...)}, &testTrialAdmits{limit: -1}
		models.script(calls...)
		result := runTestTrial(t, models, admits, func(args *HarnessTrialArgs) { args.Model = model })
		return result, admits, len(models.made())
	}
	price, entry := testProviderKeyTwoPrices(), testProviderKeyHarnessEntries()[0]
	result, admits, _ := try(testProviderKeyOpus, harnessTextCall("Done."))
	if result.End != HarnessTrialDone || result.Usage.ChargeNanoUsd != 1000 || result.Usage.UnknownCalls != 0 || len(admits.worst) != 1 || admits.settled[0].ChargeNanoUsd != 1000 {
		t.Fatalf("%+v, admitted %d", result, admits.worst)
	}
	if most := uint64(price.worst(entry.ContextWindow, entry.MaxOutput)); admits.worst[0] < uint64(price.worst(4096, entry.MaxOutput)) || most < admits.worst[0] {
		t.Fatalf("the call was admitted at %d of at most %d", admits.worst[0], most)
	}
	request := &InferRequest{Model: testProviderKeyOpus, Messages: []*InferMessage{{Role: "user", Parts: []*InferPart{{Kind: InferPartText, Text: strings.Repeat("word ", 1000)}}}}}
	if bound, ok := harnessTrialWorstCase(entry, request); !ok || bound < uint64(price.worst(5000, entry.MaxOutput)) {
		t.Fatalf("5,000 bytes are bound at %d, %t", bound, ok)
	}
	stopped := &InferError{Code: InferErrorKeyLimit, Reason: InferKeyLimitReasonProvider, unspent: true}
	result, admits, made := try(testProviderKeyOpus, &harnessScriptedCall{events: []*InferEvent{{Kind: InferEventError, Error: stopped}}}, harnessTextCall("Never."))
	if result.End != HarnessTrialModel || result.Failure == nil || result.Failure.Code != InferErrorKeyLimit || made != 1 || result.Usage.UnknownCalls != 0 ||
		admits.settled[0] == nil || admits.settled[0].ChargeNanoUsd != 0 {
		t.Fatalf("%+v after %d calls", result, made)
	}
	// an answer that may be charged is made once, and counts at its most even where the key's month counts nothing for it
	lost := &InferError{Code: InferErrorEngineFailed, unspent: true, taken: true}
	result, admits, made = try(testProviderKeyOpus, &harnessScriptedCall{events: []*InferEvent{{Kind: InferEventError, Error: lost}}}, harnessTextCall("Never."))
	if result.End != HarnessTrialModel || !result.Failure.MaybeCharged() || made != 1 || result.Usage.UnknownCalls != 1 || len(admits.settled) != 1 || admits.settled[0] != nil {
		t.Fatalf("%+v after %d calls", result, made)
	}
	result, admits, _ = try(testProviderKeyOpus, &harnessScriptedCall{events: []*InferEvent{{Kind: InferEventStart}, {Kind: InferEventText, Text: "Done."},
		{Kind: InferEventUsage, Usage: &InferUsage{ChargeNanoUsd: 7000}}, {Kind: InferEventEnd}}})
	if result.Usage.UnknownCalls != 1 || admits.settled[0] == nil || admits.settled[0].ChargeNanoUsd != 7000 {
		t.Fatalf("%+v", result)
	}
	result, admits, made = try("anthropickey-claude-haiku-5-5-high", harnessTextCall("Never."))
	if result.End != HarnessTrialModel || result.Failure == nil || result.Failure.Code != InferErrorModelRefused || made != 0 || len(admits.worst) != 0 {
		t.Fatalf("without a price %+v after %d calls", result, made)
	}
}

// A provider that is busy has taken nothing, whoever pays: the loop asks again, and the run it then ends has every call's
// cost. One that broke off in its answer may have.
func TestHarnessTrialAsksABusyModelAgain(t *testing.T) {
	try := func(calls ...*harnessScriptedCall) (*HarnessTrialResult, *testTrialAdmits) {
		models, admits := &testTrialModels{harnessScriptedRouter: newHarnessScriptedRouter(t)}, &testTrialAdmits{limit: -1}
		models.script(calls...)
		return runTestTrial(t, models, admits, nil), admits
	}
	busy := &InferEvent{Kind: InferEventError, Error: &InferError{Code: InferErrorCapacity, Model: harnessTestModel, Message: "no room"}}
	result, admits := try(&harnessScriptedCall{events: []*InferEvent{busy}}, harnessTextCall("Done."))
	if result.End != HarnessTrialDone || result.Usage.UnknownCalls != 0 || result.Usage.Calls != 2 || len(admits.settled) != 2 ||
		admits.settled[0] == nil || *admits.settled[0] != (InferUsage{}) || admits.settled[1] == nil {
		t.Fatalf("%+v, settled %+v", result, admits.settled)
	}
	result, admits = try(&harnessScriptedCall{events: []*InferEvent{{Kind: InferEventStart}, {Kind: InferEventText, Text: "Do"}, busy}}, harnessTextCall("Done."))
	if result.Usage.UnknownCalls != 1 || admits.settled[0] != nil {
		t.Fatalf("%+v, settled %+v", result, admits.settled)
	}
}

// A selection that changed before the call was sent is built again once, as in a person's run, and a refusal that stays ends
// the trial at its first call.
func TestHarnessTrialBuildsAChangedSelectionAgain(t *testing.T) {
	changed := &InferError{Code: InferErrorModelRefused, Reason: inferRefusedRuleSelectionChanged, Model: harnessTestModel, Message: "changed"}
	for _, row := range []struct {
		first *InferError
		end   HarnessTrialEnd
		made  int
	}{
		{first: changed, end: HarnessTrialDone, made: 2},
		{first: &InferError{Code: InferErrorModelRefused, Reason: InferRefusedRulePolicy, Model: harnessTestModel, Message: "not covered"}, end: HarnessTrialModel, made: 1},
	} {
		models := &testTrialModels{harnessScriptedRouter: newHarnessScriptedRouter(t)}
		models.script(&harnessScriptedCall{refuse: row.first}, harnessTextCall("Done."))
		result := runTestTrial(t, models, &testTrialAdmits{limit: -1}, nil)
		if made := models.made(); result.End != row.end || len(made) != row.made {
			t.Fatalf("after %s: %d calls, %+v", row.first.Reason, len(made), result)
		}
	}
}

// The turns and the time end a trial as a failed task, with what it used.
func TestHarnessTrialEnds(t *testing.T) {
	models := &testTrialModels{harnessScriptedRouter: newHarnessScriptedRouter(t)}
	models.script(harnessToolsCall([3]string{"1", "ls", `{}`}), harnessToolsCall([3]string{"2", "read", `{"path":"note.md"}`}), harnessTextCall("Never."))
	result := runTestTrial(t, models, &testTrialAdmits{limit: -1}, func(args *HarnessTrialArgs) { args.MaxTurnCount = 2 })
	if result.End != HarnessTrialTurns || result.Turns != 2 {
		t.Fatalf("%+v", result)
	}
	held := &testTrialModels{harnessScriptedRouter: newHarnessScriptedRouter(t)}
	release := make(chan struct{})
	defer close(release)
	held.script(&harnessScriptedCall{events: harnessTextCall("Late.").events, release: release})
	result = runTestTrial(t, held, &testTrialAdmits{limit: -1}, func(args *HarnessTrialArgs) { args.Timeout = 50 * time.Millisecond })
	if result.End != HarnessTrialTime || result.Failure != nil {
		t.Fatalf("%+v", result)
	}
}

// The settings on trial lie over the release's as a person's row does, and aren't shown as the person's.
func TestHarnessTrialSettings(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	world.harness.trialSettings = &HarnessTunedSettings{ParseGates: HarnessSwitchOn, BatchReminders: HarnessSwitchOff}
	agent := world.agent(t, harnessStrengthTestWeakModel)
	if agent.controls.ParseGates != HarnessSwitchOn || agent.controls.BatchReminders != HarnessSwitchOff || agent.personal != nil {
		t.Fatalf("%+v", agent.controls)
	}
}

// A person who leaves a phone's app ends the trial's call on the device's own model. The trial is stopped, which its
// tuning makes again, and isn't the model's failure.
func TestHarnessTrialStopsWhereTheAppIsLeft(t *testing.T) {
	models := &testTrialModels{harnessScriptedRouter: newHarnessScriptedRouter(t)}
	left := &InferError{Code: InferErrorCanceled, Reason: InferCanceledReasonBackgrounded, Message: "the app left the foreground"}
	models.script(&harnessScriptedCall{events: []*InferEvent{{Kind: InferEventStart}, {Kind: InferEventError, Error: left}}})
	result := runTestTrial(t, models, &testTrialAdmits{limit: -1}, nil)
	if result.End != HarnessTrialStopped || result.Failure != nil || len(models.made()) != 1 {
		t.Fatalf("%+v, %d calls", result, len(models.made()))
	}
}
