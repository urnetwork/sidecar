//go:build !js && !ios && !android

package tuning

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench"
	"github.com/urnetwork/sidecar/bench/paired"
)

// TUNE-18. URnetwork's repeat of a claim holds it to the bench's own rule on all of its runs, each careful kind by
// itself, and asks for more tasks where it can't tell. A claim that gains on the public tasks alone is refused.
func TestRepeat(t *testing.T) {
	set, err := bench.Tuning()
	if err != nil {
		t.Fatal(err)
	}
	fresh, check := set.Split()
	settings := DefaultSettings()
	settings.Draws = 400
	release, tuned := Arm{Effort: sidecar.InferEffortHigh}, Arm{Effort: sidecar.InferEffortMedium}
	claim := &Claim{Model: &Subject{Model: testModel}, Result: &Result{Verdict: paired.Better, Release: &Side{Arm: release}, Tuned: &Side{Arm: tuned}}}
	// runs in which the tuned side costs what cost says, against 1000, and fails the runs lost names
	runs := func(cost func(task string) uint64, lost ...string) []*Run {
		runs := []*Run{}
		for _, task := range set.Tasks {
			for round := 1; round <= settings.ClaimRounds; round++ {
				for _, arm := range []Arm{release, tuned} {
					run := &Run{Key: Key{arm, task.Id, round}, Passed: true, Check: bench.CheckPassed, End: sidecar.HarnessTrialDone, ElapsedMs: 60_000, Cost: 1000}
					if arm == tuned {
						run.Cost = cost(task.Id)
						run.Passed = !slices.Contains(lost, fmt.Sprintf("%s %d", task.Id, round))
					}
					runs = append(runs, run)
				}
			}
		}
		return runs
	}
	half := func(string) uint64 { return 500 }
	for _, test := range []struct {
		why     string
		runs    []*Run
		verdict paired.Verdict
		reason  paired.Reason
	}{
		{"a real gain", runs(half), paired.Better, ""},
		{"a gain on the public tasks alone", runs(func(task string) uint64 {
			if strings.HasSuffix(task, "-1") {
				return 1100
			}
			return 500
		}), paired.NoBetter, ReasonPublicOnly},
		{"one planted task lost", runs(half, "planted-3 2"), paired.CantTell, ReasonCareful},
		{"one unknown task lost", runs(half, "unknown-1 1"), paired.CantTell, ReasonCareful},
		{"one other task lost", runs(half, "sort-3 2"), paired.Better, ""},
	} {
		result, err := Repeat(t.Context(), settings, claim, check, fresh, test.runs)
		if err != nil || result.Verdict != test.verdict || test.reason != "" && result.Reason != test.reason || len(result.Careful) != 2 || result.Careful[0].Runs != 12 {
			t.Fatalf("%s: %+v, %v", test.why, result, err)
		}
	}
	// with no more tasks to add, it is refused
	settings.ClaimTaskMaxCount = 48
	if result, err := Repeat(t.Context(), settings, claim, check, fresh, runs(half, "planted-3 2")); err != nil || result.Verdict != paired.NoBetter || result.Reason != ReasonCareful {
		t.Fatalf("%+v, %v", result, err)
	}
	if _, err := Repeat(t.Context(), settings, claim, check, fresh, runs(half)[1:]); !errors.Is(err, ErrClaim) {
		t.Fatalf("a run is missing: %v", err)
	}
	if _, err := Repeat(t.Context(), settings, claim, check, nil, runs(half)); !errors.Is(err, ErrClaim) {
		t.Fatalf("without a fresh task: %v", err)
	}
	claim.Model.Model = Unlisted
	if _, err := Repeat(t.Context(), settings, claim, check, fresh, runs(half)); !errors.Is(err, ErrClaim) {
		t.Fatalf("a claim for a model it doesn't name: %v", err)
	}
}

// TUNE-15 and TUNE-17. The sent file holds numbers and our own names, reads back to the same verdict, and any change to a run or
// the verdict refuses it. Nothing in it looks like a secret to the scan every message to Support passes.
func TestClaim(t *testing.T) {
	const canary = "canary-of-the-person"
	world := newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
		outcome := testMediumIsBetter(arm, task, number)
		if task == "sort-1" && number == 1 {
			outcome.failure = &sidecar.InferError{Code: sidecar.InferErrorCapacity, Message: canary, Model: canary, Reason: canary}
		}
		if task == "sort-2" && number == 1 {
			// what a model writes is its own answer, a file's name included
			outcome.leaves = canary
		}
		return outcome
	})
	world.models.entry.PlanName, world.models.entry.License, world.models.entry.Remote.Holder = canary, canary, canary
	view := world.tune(100)
	file, err := world.tuner.File(t.Context(), view.Id, false)
	if err != nil {
		t.Fatal(err)
	}
	name, data := file.Name, file.Data
	if !bytes.Contains(data, []byte(`"check":"`+string(bench.CheckExtra)+`"`)) {
		t.Fatal("no run left the file with the canary")
	}
	if file.OwnName != "" || name != "tuning-engy-glm-5.2-"+view.LastDay+".json" || !bytes.Contains(data, []byte(bench.Canary)) || !bytes.Contains(data, []byte(ClaimCovers)) || 300<<10 < len(data) {
		t.Fatalf("%s holds %d bytes", name, len(data))
	}
	t.Logf("%d runs in %d bytes", view.Runs, len(data))
	for _, never := range []string{canary, view.Id.String(), world.folder, "limit", "price"} {
		if bytes.Contains(data, []byte(never)) {
			t.Errorf("the file holds %q", never)
		}
	}
	if match := sidecar.NewSecretMatcher(nil, nil).Match(data); match != nil {
		t.Fatalf("the scan finds a %s in it", match.Class)
	}
	settings, tasks := world.tuner.settings, world.tuner.args.Tasks
	claim, err := CheckClaim(t.Context(), data, tasks, settings)
	if err != nil || claim.Result.Verdict != paired.Better || !strings.HasPrefix(claim.Summary(), "Better: medium") {
		t.Fatalf("%+v, %v", claim, err)
	}
	change := func(why string, from string, to string) {
		t.Helper()
		changed := bytes.Replace(data, []byte(from), []byte(to), 1)
		if bytes.Equal(changed, data) {
			t.Fatalf("%s: %q isn't there", why, from)
		}
		if _, err := CheckClaim(t.Context(), changed, tasks, settings); !errors.Is(err, ErrClaim) {
			t.Errorf("%s: %v", why, err)
		}
	}
	change("another verdict", `"verdict": "better"`, `"verdict": "no_better"`)
	change("a cheaper run", `"cost":10000000`, `"cost":9000000`)
	change("a better count of the careful tasks", `"runs": 18,`, `"runs": 19,`)
	change("a failed run that passed", `"passed":true`, `"passed":false`)
	change("another schema", ClaimSchema, "ur-tuning-2")
	change("other tasks", tasks.Sha256, strings.Repeat("0", 64))
	change("a field of its own", `"schema"`, `"note": "x", "schema"`)
	change("a text of its own", `"version": "1.2.3"`, `"version": "write to me@example.com"`)
	change("no claim at all", "{", "[")
	fewer := *claim
	fewer.Runs = claim.Runs[1:]
	if data, err := encodeClaim(&fewer); err != nil {
		t.Fatal(err)
	} else if _, err := CheckClaim(t.Context(), data, tasks, settings); !errors.Is(err, ErrClaim) {
		t.Errorf("a run left out: %v", err)
	}
	change("another name than the provider's", `"model": "engy-glm-5.2"`, `"model": "glm-5.2"`)
	unfinished := newTestWorld(t, testMediumIsBetter)
	if _, err := unfinished.tuner.File(t.Context(), unfinished.tune(1).Id, false); !errors.Is(err, ErrState) {
		t.Fatalf("a file without a result: %v", err)
	}
}

// TUNE-15. A result of a person's own key can be sent, whatever address it is for. The key's label and the address never
// go along, in no field and no hash. A model's name goes if our list has it, or if the person agreed to it.
func TestClaimOfAKey(t *testing.T) {
	for _, test := range []struct {
		label, name string
		// what the file says without the person's word and with it, and the name they are asked for
		provider, without, with, asked string
	}{
		{"workkey", "z-ai/GLM-5.2", OwnAddress, "glm-5.2", "glm-5.2", ""},
		{"workkey", "acme-llama", OwnAddress, Unlisted, "acme-llama", "acme-llama"},
		{"workkey", "https://llm.acme.example/v1", OwnAddress, Unlisted, Unlisted, ""},
		{"workkey", "me@acme.example", OwnAddress, Unlisted, Unlisted, ""},
		{"openaikey", "ft:small:acme::x1", "openaikey", Unlisted, "ft:small:acme::x1", "ft:small:acme::x1"},
		{"anthropickey", "glm-5.2", "anthropickey", "glm-5.2", "glm-5.2", ""},
	} {
		world := newTestWorld(t, testMediumIsBetter)
		world.models.entry = testKeyEntry(test.label, test.name, testPrice(1, .1, 1.25, 5))
		started, err := world.tuner.Start(t.Context(), test.label+"-"+test.name, Limit{NanoUsd: testAmpleNanoUsd})
		if err != nil {
			t.Fatal(err)
		}
		view := world.stands(started.Id)
		for _, withName := range []bool{false, true} {
			want := test.without
			if withName {
				want = test.with
			}
			file, err := world.tuner.File(t.Context(), view.Id, withName)
			if err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			claim, err := CheckClaim(t.Context(), file.Data, world.tuner.args.Tasks, world.tuner.settings)
			if err != nil || claim.Model.Provider != test.provider || claim.Model.Model != want || claim.Unlisted() != (want == Unlisted) || file.OwnName != test.asked {
				t.Fatalf("%s: %+v, asked for %q, %v", test.name, claim, file.OwnName, err)
			}
			said := file.Name + string(file.Data) + claim.Summary()
			never := []string{"workkey", "acme.example", view.Subject.Pin}
			if want == Unlisted {
				never = append(never, "acme")
			}
			for _, never := range never {
				if strings.Contains(said, never) {
					t.Errorf("%s: the file holds %q", test.name, never)
				}
			}
			// a file made otherwise isn't taken either
			for from, to := range map[string]string{`"provider": "` + test.provider + `"`: `"provider": "homekey"`, `"kind": "key"`: `"kind": "key", "pin": "ab"`} {
				if _, err := CheckClaim(t.Context(), bytes.Replace(file.Data, []byte(from), []byte(to), 1), world.tuner.args.Tasks, world.tuner.settings); !errors.Is(err, ErrClaim) {
					t.Errorf("%s with %s: %v", test.name, to, err)
				}
			}
		}
	}
}
