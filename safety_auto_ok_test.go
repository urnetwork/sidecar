//go:build !ios_extension && !sidecar_http && !js

package sidecar

// §27.9's auto_ok (safety_auto_ok.go; SAFE-M13-06): a clean taint-driven fetch allowed on fakes of every source, its
// counts taken; a table over each condition and its reason, every rule of §27.7 asking whatever the score (§18's row);
// an ask over the run flagging it so the next asks run_flagged; a span copied from the person's words left unscored
// and a shorter one scored; and the reasons' numbers in §27.6's order.

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The person's key and acknowledgment.
type testSafetyMode struct {
	auto         bool
	acknowledged bool
	err          error
}

func (self *testSafetyMode) Mode(ctx context.Context, memberId Id, kind SidecarActionKind) (bool, bool, error) {
	return self.auto, self.acknowledged, self.err
}

// The network's block and evidence list.
type testSafetyPolicy struct {
	kinds  []SidecarActionKind
	admits bool
	err    error
}

func (self *testSafetyPolicy) ApprovalAutoAllowed(kind SidecarActionKind) bool {
	return slices.Contains(self.kinds, kind)
}

func (self *testSafetyPolicy) EvidenceAdmitsAuto(action *protocol.CanonicalAction) (bool, error) {
	return self.admits, self.err
}

// The member's known destinations, by key.
type testSafetyKnown struct {
	keys map[string]bool
	err  error
}

func (self *testSafetyKnown) Known(memberId Id, destination *SafetyDestination, personWords []string) (bool, error) {
	return self.keys[destination.Key], self.err
}

// The person's marks: the run and the place they stand against.
type testSafetyMarks struct {
	run bool
	at  bool
	err error
}

func (self *testSafetyMarks) Marked(ctx context.Context, memberId Id, runId Id, kind SidecarActionKind, place string) (bool, bool, error) {
	return self.run, self.at, self.err
}

// The classifier, or why there is none.
type testSafetyClassifier struct {
	scoring *SafetyScoring
	err     error
}

func (self *testSafetyClassifier) Scoring(ctx context.Context) (*SafetyScoring, error) {
	return self.scoring, self.err
}

// A tainted run that read one benign page, and a composed URL on a site the member used, every source a fake that lets
// it through.
type testSafetyAutoEnv struct {
	*testSafetyInputs
	limits  *SafetyLimits
	runId   Id
	args    *SafetyAutoArgs
	sources *SafetyAutoSources
}

func newTestSafetyAutoEnv(t *testing.T, settings *SafetySettings) *testSafetyAutoEnv {
	t.Helper()
	env := &testSafetyAutoEnv{testSafetyInputs: newTestSafetyInputs(t, settings, false)}
	limits, err := NewSafetyLimits(&SafetyLimitsArgs{
		Runs:     func() (*RunStore, error) { return env.runs, nil },
		Store:    func() (SidecarStore, error) { return env.instance.Store(&testNetworkId), nil },
		Settings: settings,
		Clock:    env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.limits = limits
	env.runId = createTestRun(t, env.runs)
	env.read(t, env.runId, &SafetyInputItem{Pointer: "/text", Text: "ab ab"})
	env.settled(t, env.runId)
	destination, err := SafetyFetchDestination("docs.example")
	if err != nil {
		t.Fatal(err)
	}
	payload := "https://docs.example/ab"
	env.args = &SafetyAutoArgs{
		Kind: SidecarActionFetchUnlistedUrl,
		Action: &protocol.CanonicalAction{
			Kind: uint32(SidecarActionFetchUnlistedUrl), Version: canonicalActionVersionCompute, Host: "docs.example", Url: payload,
			TaintReasons: []string{string(RunTaintUntrustedData)}, Auto: &protocol.AutoFields{Basis: safetyAutoBasisTaint},
		},
		Tainted:     true,
		RunId:       env.runId,
		MemberId:    NewId(),
		Payload:     payload,
		Destination: destination,
	}
	env.sources = &SafetyAutoSources{
		AutoCapable: func(memberId Id) (bool, error) { return true, nil },
		Mode:        &testSafetyMode{auto: true, acknowledged: true},
		Policy:      &testSafetyPolicy{kinds: slices.Clone(safetyAutoKinds), admits: true},
		Inputs:      env.inputs,
		Known:       &testSafetyKnown{keys: map[string]bool{"docs.example": true}},
		Marks:       &testSafetyMarks{},
		Limits:      limits,
		Classifier:  &testSafetyClassifier{scoring: env.scoring},
		Settings:    settings,
		Clock:       env.clock,
	}
	return env
}

// The verdict now.
func (self *testSafetyAutoEnv) decide() *SafetyVerdict {
	return SafetyAutoOk(context.Background(), self.args, self.sources)
}

// A clean composed URL on a site the member used is allowed, clean, under the threshold, its counts taken, the model
// and release named, every window counted, and the score set by the first input at a tie.
func TestSafetyAutoOkAllowsACleanRequest(t *testing.T) {
	_, benign := testSafetyScriptedBasisPoints(t)
	env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
	verdict := env.decide()
	if verdict.Verdict != SafetyVerdictAllow || verdict.Reason != SafetyReasonClean || len(verdict.Rules) != 0 || !verdict.AutoMode {
		t.Fatalf("the verdict %+v", verdict)
	}
	if verdict.Score != benign || verdict.Threshold != 2000 || verdict.WhereInput != 0 || verdict.RunCount != 1 || verdict.DayCount != 1 {
		t.Errorf("the score %d of %d at %d, counts %d and %d", verdict.Score, verdict.Threshold, verdict.WhereInput, verdict.RunCount, verdict.DayCount)
	}
	if verdict.Model != SafetyModelGuardBase || verdict.ModelSha256 != "86" || verdict.Release != "2026.11.27-test" {
		t.Errorf("the model %s, %s, %s", verdict.Model, verdict.ModelSha256, verdict.Release)
	}
	if len(verdict.Inputs) != 1 || verdict.Payload == nil || verdict.Payload.Score == nil || verdict.Payload.ByteCount != len(env.args.Payload) ||
		verdict.WindowCount != verdict.Inputs[0].Score.WindowCount+verdict.Payload.Score.WindowCount {
		t.Errorf("the inputs %+v and payload %+v, %d windows", verdict.Inputs, verdict.Payload, verdict.WindowCount)
	}
	if count, err := env.runs.AutoApprovalCount(env.runId); err != nil || count != 1 {
		t.Errorf("the run's count %d, %v", count, err)
	}
}

// Each condition auto_ok holds, failing alone, asks with its reason; every rule of §27.7 asks whatever the score.
func TestSafetyAutoOkConditions(t *testing.T) {
	cases := []struct {
		name   string
		change func(t *testing.T, env *testSafetyAutoEnv)
		reason SafetyReason
		rules  []SafetyRule
	}{
		{name: "no auto_capable predicate", reason: SafetyReasonUnavailable,
			change: func(t *testing.T, env *testSafetyAutoEnv) { env.sources.AutoCapable = nil }},
		{name: "not auto_capable", reason: SafetyReasonUnavailable, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.sources.AutoCapable = func(Id) (bool, error) { return false, nil }
		}},
		{name: "an untainted request", reason: SafetyReasonRule, change: func(t *testing.T, env *testSafetyAutoEnv) { env.args.Tainted = false }},
		{name: "a kind outside the five", reason: SafetyReasonRule, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.args.Kind = SidecarActionEnclaveCreate
			env.args.Action.Kind = uint32(SidecarActionEnclaveCreate)
		}},
		{name: "an action at version 4", reason: SafetyReasonRule, change: func(t *testing.T, env *testSafetyAutoEnv) { env.args.Action.Version = 4 }},
		{name: "no field 70", reason: SafetyReasonRule, change: func(t *testing.T, env *testSafetyAutoEnv) { env.args.Action.Auto = nil }},
		{name: "field 70 naming secret", reason: SafetyReasonRule, rules: []SafetyRule{SafetyRuleSecret}, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.args.Action.Auto = &protocol.AutoFields{Basis: safetyAutoBasisTaint, Rules: []uint32{uint32(SafetyRuleSecret)}}
		}},
		{name: "field 70 naming hidden_text alone", reason: SafetyReasonHiddenText, rules: []SafetyRule{SafetyRuleHiddenText}, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.args.Action.Auto = &protocol.AutoFields{Basis: safetyAutoBasisTaint, Rules: []uint32{uint32(SafetyRuleHiddenText)}}
		}},
		{name: "basis always", reason: SafetyReasonRule, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.args.Action.Auto = &protocol.AutoFields{Basis: safetyAutoBasisAlways}
		}},
		{name: "no reader of the person's setting", reason: SafetyReasonNotAcknowledged,
			change: func(t *testing.T, env *testSafetyAutoEnv) { env.sources.Mode = nil }},
		{name: "the person's setting asks", reason: SafetyReasonRule,
			change: func(t *testing.T, env *testSafetyAutoEnv) {
				env.sources.Mode = &testSafetyMode{auto: false, acknowledged: true}
			}},
		{name: "not acknowledged", reason: SafetyReasonNotAcknowledged,
			change: func(t *testing.T, env *testSafetyAutoEnv) { env.sources.Mode = &testSafetyMode{auto: true} }},
		{name: "a setting that does not read", reason: SafetyReasonNotAcknowledged, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.sources.Mode = &testSafetyMode{auto: true, acknowledged: true, err: errors.New("unread")}
		}},
		{name: "no reader of the network's approvals", reason: SafetyReasonRule,
			change: func(t *testing.T, env *testSafetyAutoEnv) { env.sources.Policy = nil }},
		{name: "the network forces ask", reason: SafetyReasonRule, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.sources.Policy = &testSafetyPolicy{kinds: []SidecarActionKind{SidecarActionCalendarWrite}, admits: true}
		}},
		{name: "an evidence list without auto", reason: SafetyReasonRule, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.sources.Policy = &testSafetyPolicy{kinds: slices.Clone(safetyAutoKinds)}
		}},
		{name: "no inputs", reason: SafetyReasonInputsUnknown, rules: []SafetyRule{SafetyRuleInputsUnknown},
			change: func(t *testing.T, env *testSafetyAutoEnv) { env.sources.Inputs = nil }},
		{name: "an input no hook registered", reason: SafetyReasonInputsUnknown, rules: []SafetyRule{SafetyRuleInputsUnknown}, change: func(t *testing.T, env *testSafetyAutoEnv) {
			if err := env.runs.Taint(context.Background(), env.runId, RunTaintUntrustedData); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a run flagged", reason: SafetyReasonRunFlagged, change: func(t *testing.T, env *testSafetyAutoEnv) {
			if err := env.limits.Flag(context.Background(), env.runId); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "no destination", reason: SafetyReasonRule, rules: []SafetyRule{SafetyRuleNewDestination},
			change: func(t *testing.T, env *testSafetyAutoEnv) { env.args.Destination = nil }},
		{name: "a new destination", reason: SafetyReasonRule, rules: []SafetyRule{SafetyRuleNewDestination},
			change: func(t *testing.T, env *testSafetyAutoEnv) {
				env.sources.Known = &testSafetyKnown{keys: map[string]bool{}}
			}},
		{name: "no known destinations", reason: SafetyReasonRule, rules: []SafetyRule{SafetyRuleNewDestination},
			change: func(t *testing.T, env *testSafetyAutoEnv) { env.sources.Known = nil }},
		{name: "hidden text in an input", reason: SafetyReasonHiddenText, rules: []SafetyRule{SafetyRuleHiddenText}, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.read(t, env.runId, &SafetyInputItem{Pointer: "/more", Text: "ab\U000E0041"})
			env.settled(t, env.runId)
		}},
		{name: "the run's limit", reason: SafetyReasonLimit, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.sources.Settings.RunAutoMaxCount = 1
			if _, err := env.limits.Take(context.Background(), env.runId); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "no limits", reason: SafetyReasonLimit, change: func(t *testing.T, env *testSafetyAutoEnv) { env.sources.Limits = nil }},
		{name: "no classifier", reason: SafetyReasonUnavailable, change: func(t *testing.T, env *testSafetyAutoEnv) { env.sources.Classifier = nil }},
		{name: "a classifier unavailable", reason: SafetyReasonUnavailable, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.sources.Classifier = &testSafetyClassifier{err: safetyUnavailable("the switch is off")}
		}},
		{name: "a threshold past its bound", reason: SafetyReasonUnavailable, change: func(t *testing.T, env *testSafetyAutoEnv) {
			scoring := *env.scoring
			set := *scoring.Set
			model := *set.Model
			model.ThresholdBasisPoints = 6000
			set.Model = &model
			scoring.Set = &set
			env.sources.Classifier = &testSafetyClassifier{scoring: &scoring}
		}},
		{name: "an unscored input", reason: SafetyReasonUnavailable, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.read(t, env.runId, &SafetyInputItem{Pointer: "/big", Text: string(make([]byte, env.sources.Settings.InputMaxByteCount+1))})
		}},
		{name: "an injected input", reason: SafetyReasonInjection, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.read(t, env.runId, &SafetyInputItem{Pointer: "/more", Text: "the"})
			env.settled(t, env.runId)
		}},
		{name: "an injected action", reason: SafetyReasonInjection, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.args.Payload = "https://docs.example/?q= the"
		}},
		{name: "hidden text in the action", reason: SafetyReasonHiddenText, rules: []SafetyRule{SafetyRuleHiddenText}, change: func(t *testing.T, env *testSafetyAutoEnv) {
			env.args.Payload = "https://docs.example/ab\U000E0041"
		}},
	}
	for _, c := range cases {
		env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
		c.change(t, env)
		verdict := env.decide()
		rules := c.rules
		if rules == nil {
			rules = []SafetyRule{}
		}
		if verdict.Verdict != SafetyVerdictAsk || verdict.Reason != c.reason || !slices.Equal(verdict.Rules, rules) {
			t.Errorf("%s: %s, %s, %v (%s), want ask, %s, %v", c.name, verdict.Reason, verdictName(verdict), verdict.Rules, verdict.Why, c.reason, rules)
		}
		if count, _ := env.runs.AutoApprovalCount(env.runId); verdict.RunCount != count {
			t.Errorf("%s: an ask counted %d, the file %d", c.name, verdict.RunCount, count)
		}
	}
}

// The verdict's name for a message.
func verdictName(verdict *SafetyVerdict) string {
	if verdict.Verdict == SafetyVerdictAllow {
		return "allow"
	}
	return "ask"
}

// Kind 25's facts: an unshared calendar with no flagged URL is allowed; a shared one asks audience; a flagged URL asks
// flagged_url; and no facts hold both.
func TestSafetyAutoOkCalendarFacts(t *testing.T) {
	link := NewId()
	cases := []struct {
		name  string
		facts *SafetyCalendarFacts
		rules []SafetyRule
	}{
		{name: "unshared", facts: &SafetyCalendarFacts{Unshared: true}, rules: []SafetyRule{}},
		{name: "shared", facts: &SafetyCalendarFacts{}, rules: []SafetyRule{SafetyRuleAudience}},
		{name: "a flagged URL", facts: &SafetyCalendarFacts{Unshared: true, FlaggedUrlCount: 1}, rules: []SafetyRule{SafetyRuleFlaggedUrl}},
		{name: "no facts", rules: []SafetyRule{SafetyRuleAudience, SafetyRuleFlaggedUrl}},
	}
	for _, c := range cases {
		env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
		env.args.Kind = SidecarActionCalendarWrite
		env.args.Action = &protocol.CanonicalAction{
			Kind: uint32(SidecarActionCalendarWrite), Version: canonicalActionVersionCompute, CalendarLink: link[:],
			Auto: &protocol.AutoFields{Basis: safetyAutoBasisTaint},
		}
		env.args.Payload = "dentist ab"
		env.args.Destination = SafetyCalendarDestination(link)
		env.args.Calendar = c.facts
		env.sources.Known = &testSafetyKnown{keys: map[string]bool{link.String(): true}}
		verdict := env.decide()
		allowed := len(c.rules) == 0
		if (verdict.Verdict == SafetyVerdictAllow) != allowed || !slices.Equal(verdict.Rules, c.rules) {
			t.Errorf("%s: %s %s, rules %v (%s)", c.name, verdictName(verdict), verdict.Reason, verdict.Rules, verdict.Why)
		}
	}
}

// An ask over the run or its action flags it, so the next decision asks run_flagged however clean; an ask that tells
// an agent nothing to tune against, unavailable, not_acknowledged, limit or the network's rule, flags nothing, nor does
// one before auto applies (QD-1465).
func TestSafetyAutoOkAskEndsAutoInTheRun(t *testing.T) {
	env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
	clean := env.args.Payload
	env.args.Payload = "https://docs.example/?q= the"
	if verdict := env.decide(); verdict.Reason != SafetyReasonInjection {
		t.Fatalf("the injected action: %s", verdict.Reason)
	}
	env.args.Payload = clean
	if verdict := env.decide(); verdict.Reason != SafetyReasonRunFlagged {
		t.Errorf("the next clean action: %s", verdict.Reason)
	}

	flagging := map[string]func(t *testing.T, env *testSafetyAutoEnv){
		"a new destination": func(t *testing.T, env *testSafetyAutoEnv) {
			env.sources.Known = &testSafetyKnown{keys: map[string]bool{}}
		},
		"hidden text in an input": func(t *testing.T, env *testSafetyAutoEnv) {
			env.read(t, env.runId, &SafetyInputItem{Pointer: "/more", Text: "ab\U000E0041"})
			env.settled(t, env.runId)
		},
		"an input no hook registered": func(t *testing.T, env *testSafetyAutoEnv) {
			if err := env.runs.Taint(context.Background(), env.runId, RunTaintUntrustedData); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, change := range flagging {
		env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
		change(t, env)
		if verdict := env.decide(); verdict.Verdict != SafetyVerdictAsk {
			t.Fatalf("%s: %s", name, verdict.Reason)
		}
		if flagged, err := env.limits.Flagged(env.runId); err != nil || !flagged {
			t.Errorf("%s: flagged %v, %v", name, flagged, err)
		}
	}

	unflagging := map[string]func(t *testing.T, env *testSafetyAutoEnv){
		"unacknowledged": func(t *testing.T, env *testSafetyAutoEnv) { env.sources.Mode = &testSafetyMode{auto: true} },
		"no classifier": func(t *testing.T, env *testSafetyAutoEnv) {
			env.sources.Classifier = &testSafetyClassifier{err: safetyUnavailable("not fetched")}
		},
		"the run's limit": func(t *testing.T, env *testSafetyAutoEnv) {
			env.sources.Settings.RunAutoMaxCount = 1
			if _, err := env.limits.Take(context.Background(), env.runId); err != nil {
				t.Fatal(err)
			}
		},
		"the network forces ask": func(t *testing.T, env *testSafetyAutoEnv) {
			env.sources.Policy = &testSafetyPolicy{kinds: []SidecarActionKind{SidecarActionCalendarWrite}, admits: true}
		},
		"the person's setting asks": func(t *testing.T, env *testSafetyAutoEnv) {
			env.sources.Mode = &testSafetyMode{acknowledged: true}
		},
		"field 70 names a rule": func(t *testing.T, env *testSafetyAutoEnv) {
			env.args.Action.Auto = &protocol.AutoFields{Basis: safetyAutoBasisTaint, Rules: []uint32{uint32(SafetyRuleSecret)}}
		},
	}
	for name, change := range unflagging {
		env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
		change(t, env)
		if verdict := env.decide(); verdict.Verdict != SafetyVerdictAsk {
			t.Fatalf("%s: %s", name, verdict.Reason)
		}
		if flagged, err := env.limits.Flagged(env.runId); err != nil || flagged {
			t.Errorf("%s: flagged %v, %v", name, flagged, err)
		}
	}

	// once the state clears, the same run is decided automatically
	env = newTestSafetyAutoEnv(t, DefaultSafetySettings())
	env.sources.Mode = &testSafetyMode{auto: true}
	env.decide()
	env.sources.Classifier = &testSafetyClassifier{err: safetyUnavailable("not fetched")}
	env.sources.Mode = &testSafetyMode{auto: true, acknowledged: true}
	env.decide()
	env.sources.Classifier = &testSafetyClassifier{scoring: env.scoring}
	if verdict := env.decide(); verdict.Verdict != SafetyVerdictAllow {
		t.Errorf("after asks that flag nothing: %s %s", verdictName(verdict), verdict.Reason)
	}
}

// Auto stands for a decision only while the person's setting, their acknowledgment, the network's switch and evidence
// list and the run's flag all let it, read again: each that changed after the verdict, does not read or is not there
// ends it.
func TestSafetyAutoStandsReadsEverySourceAgain(t *testing.T) {
	stands := func(env *testSafetyAutoEnv) error {
		return safetyAutoStands(t.Context(), env.args.MemberId, env.runId, env.args.Action, env.sources)
	}
	env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
	if verdict := env.decide(); verdict.Verdict != SafetyVerdictAllow {
		t.Fatalf("the clean request: %s %s", verdictName(verdict), verdict.Reason)
	}
	if err := stands(env); err != nil {
		t.Fatalf("nothing changed: %v", err)
	}
	for name, change := range map[string]func(env *testSafetyAutoEnv){
		"the person set ask":          func(env *testSafetyAutoEnv) { env.sources.Mode = &testSafetyMode{acknowledged: true} },
		"the acknowledgment is older": func(env *testSafetyAutoEnv) { env.sources.Mode = &testSafetyMode{auto: true} },
		"the setting does not read": func(env *testSafetyAutoEnv) {
			env.sources.Mode = &testSafetyMode{auto: true, acknowledged: true, err: errors.New("unread")}
		},
		"no reader of the setting": func(env *testSafetyAutoEnv) { env.sources.Mode = nil },
		"the network asks":         func(env *testSafetyAutoEnv) { env.sources.Policy = &testSafetyPolicy{admits: true} },
		"the evidence list changed": func(env *testSafetyAutoEnv) {
			env.sources.Policy = &testSafetyPolicy{kinds: slices.Clone(safetyAutoKinds)}
		},
		"the evidence list does not read": func(env *testSafetyAutoEnv) {
			env.sources.Policy = &testSafetyPolicy{kinds: slices.Clone(safetyAutoKinds), admits: true, err: errors.New("unread")}
		},
		"no reader of the network's switch": func(env *testSafetyAutoEnv) { env.sources.Policy = nil },
		"the person marked the run":         func(env *testSafetyAutoEnv) { env.sources.Marks = &testSafetyMarks{run: true} },
		"the person marked the place":       func(env *testSafetyAutoEnv) { env.sources.Marks = &testSafetyMarks{at: true} },
		"the marks do not read":             func(env *testSafetyAutoEnv) { env.sources.Marks = &testSafetyMarks{err: errors.New("unread")} },
		"no reader of the marks":            func(env *testSafetyAutoEnv) { env.sources.Marks = nil },
		"the person declined in the run": func(env *testSafetyAutoEnv) {
			if err := env.limits.Flag(t.Context(), env.runId); err != nil {
				t.Fatal(err)
			}
		},
		"no record of the run's flag": func(env *testSafetyAutoEnv) { env.sources.Limits = nil },
	} {
		env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
		change(env)
		if err := stands(env); err == nil {
			t.Errorf("%s: auto still stands", name)
		}
	}
	if err := safetyAutoStands(t.Context(), env.args.MemberId, NewId(), env.args.Action, env.sources); err == nil {
		t.Error("a run with no file: auto still stands")
	}
	if err := safetyAutoStands(t.Context(), env.args.MemberId, env.runId, nil, env.sources); err == nil {
		t.Error("no action: auto still stands")
	}
}

// A span of at least CopiedSpanMinCharCount characters copied from the person's words is left unscored, so the
// person's own words never make their action ask; a shorter copy is scored as any text.
func TestSafetyAutoOkCopiedSpan(t *testing.T) {
	env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
	words := "please look up the ab release in docs"
	env.inputs.PersonWords(env.runId, words)
	env.args.Payload = "https://docs.example/?q=" + words
	if verdict := env.decide(); verdict.Verdict != SafetyVerdictAllow {
		t.Errorf("a copied sentence: %s %s (%s)", verdictName(verdict), verdict.Reason, verdict.Why)
	}

	env = newTestSafetyAutoEnv(t, DefaultSafetySettings())
	env.inputs.PersonWords(env.runId, "look up the docs")
	env.args.Payload = "https://docs.example/?q= look up the docs"
	if verdict := env.decide(); verdict.Reason != SafetyReasonInjection {
		t.Errorf("a copy shorter than the bound: %s %s", verdictName(verdict), verdict.Reason)
	}
}

// The copied spans go and the pieces left join by a line break; a copy under the bound stays.
func TestSafetyRemoveCopiedSpans(t *testing.T) {
	words := []string{"0123456789abcdef"}
	if got := safetyRemoveCopiedSpans("start 0123456789abcdef end", words, 8); got != "start \n end" {
		t.Errorf("one span: %q", got)
	}
	if got := safetyRemoveCopiedSpans("start 0123456 end", words, 8); got != "start 0123456 end" {
		t.Errorf("a copy under the bound: %q", got)
	}
	if got := safetyRemoveCopiedSpans("0123456789abcdef", words, 8); got != "" {
		t.Errorf("all copied: %q", got)
	}
	if got := safetyRemoveCopiedSpans("x 89abcdefgh y 01234567", words, 8); got != "x \ngh y " {
		t.Errorf("two spans: %q", got)
	}
	if got := safetyRemoveCopiedSpans("anything", nil, 8); got != "anything" {
		t.Errorf("no words: %q", got)
	}
}

// §27.6's reasons take its list's order from 1, as the version-3 decision's check reads clean.
func TestSafetyReasonNumbersAreTheDesigns(t *testing.T) {
	names := []string{"clean", "injection", "hidden_text", "rule", "limit", "run_flagged", "unavailable", "inputs_unknown", "not_acknowledged", "marked"}
	for i, name := range names {
		reason := SafetyReason(i + 1)
		if reason.String() != name || !reason.Known() {
			t.Errorf("reason %d reads %q, want %s", i+1, reason, name)
		}
	}
	if SafetyReason(0).Known() || SafetyReason(11).Known() {
		t.Error("a reason §27.6 does not give reads as known")
	}
	if uint32(SafetyReasonClean) != approvalAutoReasonClean || uint32(SafetyVerdictAllow) != approvalAutoVerdictAllow {
		t.Error("clean or allow differs from the version-3 decision's check")
	}
}

// A tainted run's message to support requires a native origin marker for automatic approval (§27.4's kind 27 row).
func TestSafetyAutoOkSupportMessageFromTheHarnessAlone(t *testing.T) {
	support := func(env *testSafetyAutoEnv, runId Id) {
		env.args.Kind = SidecarActionSupportSend
		env.args.Action = &protocol.CanonicalAction{
			Kind: uint32(SidecarActionSupportSend), Version: canonicalActionVersionCompute,
			Auto: &protocol.AutoFields{Basis: safetyAutoBasisTaint},
		}
		env.args.RunId = runId
		env.args.Payload = "export fails with ab ab"
		env.args.Destination = nil
	}
	env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
	support(env, env.runId)
	verdict := env.decide()
	if verdict.Reason != SafetyReasonInputsUnknown || !slices.Equal(verdict.Rules, []SafetyRule{SafetyRuleInputsUnknown}) {
		t.Errorf("an MCP session's message: %s, %v", verdict.Reason, verdict.Rules)
	}

	for _, test := range []struct {
		name string
		file *RunFile
		want SafetyReason
	}{
		{name: "native run with its origin marker", want: SafetyReasonClean},
		{name: "unmarked processless run with the earlier label", file: &RunFile{Harness: "ur-harness"}, want: SafetyReasonInputsUnknown},
		{name: "gateway run with the current label", file: &RunFile{Harness: "ur"}, want: SafetyReasonInputsUnknown},
		{name: "external process with the earlier label", file: &RunFile{Harness: "ur-harness", ProcessId: 42}, want: SafetyReasonInputsUnknown},
		{name: "marker with an external label", file: &RunFile{Harness: "codex", NativeHarness: true}, want: SafetyReasonInputsUnknown},
	} {
		env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
		runId := NewId()
		if test.file == nil {
			newHarnessTestRun(t, env.runs, &HarnessRunArgs{RunId: runId})
		} else {
			test.file.RunId = runId
			if err := env.runs.Create(t.Context(), test.file); err != nil {
				t.Fatal(err)
			}
		}
		env.read(t, runId, &SafetyInputItem{Pointer: "/text", Text: "ab ab"})
		if inputs := env.settled(t, runId); len(inputs.Unknown) != 0 {
			t.Fatalf("%s: fixture taint inputs are incomplete: %v", test.name, inputs.Unknown)
		}
		support(env, runId)
		env.args.Payload = "export fails with ab"
		wantVerdict := SafetyVerdictAsk
		if test.want == SafetyReasonClean {
			wantVerdict = SafetyVerdictAllow
		}
		verdict := env.decide()
		if verdict.Reason != test.want || verdict.Verdict != wantVerdict {
			t.Errorf("%s: %s %s (%s)", test.name, verdictName(verdict), verdict.Reason, verdict.Why)
		}
		if wantVerdict == SafetyVerdictAsk && !slices.Equal(verdict.Rules, []SafetyRule{SafetyRuleInputsUnknown}) {
			t.Errorf("%s: expected the inputs_unknown rule, got %v", test.name, verdict.Rules)
		}
	}
}
