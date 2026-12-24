//go:build !ios_extension && !sidecar_http

// What a template's run leaves in its schedule's record, and what a reader refuses of it (DESIGN-COMPUTE §41.8).
package sidecar

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The words come from the checks and the guard. Both refusals of a run that ended on the second are kept.
func TestProgramTemplateRunOutcomeWords(t *testing.T) {
	for _, test := range []struct {
		mode, state, words string
		refusals, failures int
		check              ProgramTemplateRunCheck
	}{
		{mode: "clean", state: ProgramTemplateRunPassed, words: "Guardrails: 1 fixed, 0 left; checks pass", check: ProgramTemplateRunCheck{Name: "errcheck", State: "passed", Fixed: 1}},
		{mode: "retry", state: ProgramTemplateRunPassed, words: "Guardrails: 1 fixed, 0 left; checks pass", failures: 1, check: ProgramTemplateRunCheck{Name: "errcheck", State: "passed", Fixed: 1}},
		{mode: "broken-fix", state: ProgramTemplateRunFailed, words: "Check failed: F841 1", failures: 3, check: ProgramTemplateRunCheck{Name: "F841", State: "findings", Left: 1}},
		{mode: "two refusals", state: ProgramTemplateRunRefused, words: "Guardrails: two changes refused; nothing was pushed", refusals: 2, check: ProgramTemplateRunCheck{Name: "errcheck", State: "findings", Left: 1}},
		{mode: "broken", state: ProgramTemplateRunBroken, words: "Check broken: lint's output can't be read"},
		{mode: "no uv", state: ProgramTemplateRunBroken, words: "Tests can't run: uv isn't installed in build1"},
		{mode: "tampered", state: ProgramTemplateRunBroken, words: "suite 1: checksum doesn't match the lockfile"},
		{mode: "revoke", state: ProgramTemplateRunStopped, words: "Guardrails: stopped before its checks finished", check: ProgramTemplateRunCheck{Name: "errcheck", State: "findings", Left: 1}},
	} {
		run, _ := testTemplateRepair(test.mode)
		run.approval.Schedule.RunnerName = "build1"
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		found, err := run.run(ctx)
		cancel()
		result := templateRunOutcome("Guardrails", found, err)
		if result.State != test.state || result.Words != test.words || len(result.Refusals) != test.refusals || len(result.Failures) != test.failures {
			t.Errorf("%s: %+v, error %v", test.mode, result, err)
		}
		if test.check != (ProgramTemplateRunCheck{}) && !slices.Contains(result.Checks, test.check) {
			t.Errorf("%s: checks %+v lack %+v", test.mode, result.Checks, test.check)
		}
		if test.mode == "two refusals" && (!strings.Contains(result.Refusals[0], "`//nolint:errcheck` at api/user.go:1") || !strings.Contains(result.Refusals[1], ".github/workflows/ur-guardrails.yml")) {
			t.Errorf("the refusals read %q", result.Refusals)
		}
	}
}

// A run without a finding of its own says that the repository's own suite still fails, and names a paused check.
func TestProgramTemplateRunOutcomeQuiet(t *testing.T) {
	checks := []ProgramTemplateCheck{{Language: "Go", Tool: "lint", Reader: "golangci"}, {Language: "Go", Tool: "pytest", Reader: "junit", Whole: true}}
	clean := []*templateMachineReport{{}, {tests: map[string]bool{"a": true}}}
	result := templateRunOutcome("Guardrails", &templateRunResult{checks: templateRunChecks(checks, clean, nil, map[string]bool{"Go/lint/gocritic": true})}, nil)
	if result.State != ProgramTemplateRunQuiet || result.Words != "Guardrails: nothing to fix; checks pass; paused: gocritic" {
		t.Fatalf("a quiet run reads %+v", result)
	}
	red := []*templateMachineReport{{}, {tests: map[string]bool{"a": false}, findings: []string{"a", "b"}}}
	result = templateRunOutcome("Guardrails", &templateRunResult{checks: templateRunChecks(checks, red, nil, nil)}, nil)
	if result.Words != "Guardrails: nothing of its own to fix; still failing: pytest 2" {
		t.Fatalf("a red suite reads %+v", result)
	}
}

// What is written reads back whole. A result past its limits is cut, its refusals last, and one a runner could not
// have written reads as none.
func TestProgramTemplateRunResultRecord(t *testing.T) {
	settings := DefaultProgramSettings()
	result := &ProgramTemplateRunResult{State: ProgramTemplateRunRefused, Words: "Guardrails: two changes refused; nothing was pushed", Attempts: 2,
		Refusals: []string{"first\n\x1b[31mline", strings.Repeat("ä", 2000)}, Notes: []ProgramTemplateRunNote{{Kind: ProgramTemplateNoteQuestion, Text: "Suppress SA4006 at api/user.go:42?", Reason: "read by reflection"}},
		Score: &ProgramTemplateMutationScore{Killed: 71, Covered: 100}, Millis: 7, NanoUsd: 5}
	raw, err := result.encode(settings)
	if err != nil {
		t.Fatal(err)
	}
	read := programTemplateRunResult(raw, settings)
	if read == nil || read.Refusals[0] != "first [31mline" || len([]rune(read.Refusals[1])) != settings.TemplateResultTextMaxCharCount ||
		!strings.HasSuffix(read.Refusals[1], "…") || !reflect.DeepEqual(read.Notes, result.Notes) || *read.Score != *result.Score {
		t.Fatalf("read back %+v", read)
	}
	small := *settings
	small.TemplateResultMaxByteCount = 420
	many := *result
	many.Refusals = []string{"one", "two"}
	for range 40 {
		many.Failures = append(many.Failures, "a failed attempt")
		many.Notes = append(many.Notes, ProgramTemplateRunNote{Kind: ProgramTemplateNoteOwner, Text: "ask the owner"})
	}
	raw, err = many.encode(&small)
	if err != nil || len(raw) > small.TemplateResultMaxByteCount {
		t.Fatal(len(raw), err)
	}
	if read := programTemplateRunResult(raw, &small); read == nil || !slices.Equal(read.Refusals, many.Refusals) || len(read.Notes) != 0 || len(read.Failures) >= 40 {
		t.Fatalf("the cut result reads %+v", read)
	}
	// the findings that stand are kept whole or not at all, and none is not the same as unknown
	for _, standing := range [][]string{nil, {}, {"0011223344556677"}} {
		some := *result
		some.Standing = standing
		if raw, err := some.encode(settings); err != nil {
			t.Fatal(err)
		} else if read := programTemplateRunResult(raw, settings); read == nil || !reflect.DeepEqual(read.Standing, standing) {
			t.Fatalf("%#v reads back as %+v", standing, read)
		}
	}
	many.Standing = slices.Repeat([]string{"0011223344556677"}, 40)
	if raw, err = many.encode(&small); err != nil {
		t.Fatal(err)
	}
	if read := programTemplateRunResult(raw, &small); read == nil || read.Standing != nil || !slices.Equal(read.Refusals, many.Refusals) {
		t.Fatalf("a part of what stands is kept: %+v", read)
	}
	if none, err := result.encode(&ProgramSettings{}); err != nil || none != nil {
		t.Fatal("a limit of zero kept a result")
	}
	good, err := result.encode(settings)
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"space": " " + string(good), "unknown": strings.Replace(string(good), `{"attempts"`, `{"approve":true,"attempts"`, 1),
		"state": strings.Replace(string(good), `"refused"`, `"merged"`, 1), "note": strings.Replace(string(good), `"question"`, `"approved"`, 1),
		"count": strings.Replace(string(good), `"attempts":2`, `"attempts":-2`, 1),
	} {
		if bad == string(good) || programTemplateRunResult([]byte(bad), settings) != nil {
			t.Errorf("%s was read", name)
		}
	}
	if programTemplateRunResult(good, &ProgramSettings{TemplateResultMaxByteCount: len(good) - 1}) != nil {
		t.Error("a result past the limit was read")
	}
}

// Only a claimed run's end adds a result. A claim, a skip and a person's edit can't, and none may change one.
func TestProgramScheduleResultHistory(t *testing.T) {
	raw := []byte(`{"words":"kept"}`)
	catalog, _, _, done := testProgramRunnerChain()
	done.body.LastResultJson = raw
	person := &programScheduleVersion{entryId: NewId(), writer: NewId(), writtenMillis: 300, body: proto.Clone(done.body).(*protocol.ProgramScheduleBody)}
	person.body.Replaces = done.entryId.Bytes()
	person.body.State = programScheduleStateOff
	catalog.versions = append(catalog.versions, person)
	if _, err := catalog.history(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(base, claim, done, person *programScheduleVersion){
		"activation":     func(base, claim, done, person *programScheduleVersion) { base.body.LastResultJson = raw },
		"claim":          func(base, claim, done, person *programScheduleVersion) { claim.body.LastResultJson = raw },
		"edit drops it":  func(base, claim, done, person *programScheduleVersion) { person.body.LastResultJson = nil },
		"edit writes it": func(base, claim, done, person *programScheduleVersion) { done.body.LastResultJson = nil },
		"edit changes it": func(base, claim, done, person *programScheduleVersion) {
			person.body.LastResultJson = []byte(`{"words":"other"}`)
		},
	} {
		catalog, base, claim, done := testProgramRunnerChain()
		done.body.LastResultJson = raw
		person := &programScheduleVersion{entryId: NewId(), writer: NewId(), writtenMillis: 300, body: proto.Clone(done.body).(*protocol.ProgramScheduleBody)}
		person.body.Replaces = done.entryId.Bytes()
		person.body.State = programScheduleStateOff
		catalog.versions = append(catalog.versions, person)
		change(base, claim, done, person)
		if _, err := catalog.history(); !errors.Is(err, ErrProgramStandingHistoryUnproved) {
			t.Errorf("%s: accepted, error %v", name, err)
		}
	}
}
