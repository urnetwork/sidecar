//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
)

// A skill's import has no ordinary run on any place: the refusal names what it is talked to by, nothing starts, no
// enclave is asked, and its page offers neither Run nor Trust nor a schedule.
func TestProgramImportHasNoOrdinaryRun(t *testing.T) {
	program, _ := testProgramImportDefinition(t)
	world := newTestProgramRunWorld(t, program, nil)
	opened := 0
	world.run.sources.enclave = testProgramPlace(func(args *ProgramRunArgs) (*ProgramRunResult, error) {
		opened += 1
		return nil, ErrHarnessRpcRefused
	})
	for _, enclave := range []string{"", "build-box"} {
		_, err := world.run.Start(t.Context(), &ProgramRunArgs{Program: program.Id, Enclave: enclave, Confirmed: true})
		refused := &ProgramRunRefusedError{}
		if !errors.As(err, &refused) || refused.Code != ProgramRunRefusedImport || refused.Import != program.Import.Name || refused.Import == "" {
			t.Fatalf("a run of an import in %q: %v", enclave, err)
		}
	}
	world.nothingStarted(t, "an import")
	if opened != 0 {
		t.Fatal("an import's program was sent to an enclave")
	}
	listed := newTestProgramListWorld()
	listed.versions = append(listed.versions, &ProgramVersion{Program: program, EntryId: NewId()})
	page, err := listed.list(t).Show(t.Context(), program.Id)
	if err != nil || page.Import != program.Import.Name || !slices.Equal(page.Actions, []string{"favorite", "export", "share"}) {
		t.Fatalf("the import's page: %+v, %v", page, err)
	}
	if other := listed.program("Weekly digest", "lead"); programImportName(other) != "" {
		t.Fatal("an ordinary program is taken for an import")
	}
}

// A launcher that answers a named enclave's runs.
type testProgramPlace func(args *ProgramRunArgs) (*ProgramRunResult, error)

func (self testProgramPlace) runProgramInEnclave(ctx context.Context, version *ProgramVersion, args *ProgramRunArgs) (*ProgramRunResult, error) {
	return self(args)
}

// A template of the release goes the same way.
func (self testProgramPlace) runTemplateInEnclave(ctx context.Context, version *ProgramVersion, args *ProgramRunArgs) (*ProgramRunResult, error) {
	return self(args)
}

// What a start in an enclave ends with says by its code whether nothing started or whether nobody knows, and crosses ur
// daemon whole.
func TestProgramRunPlaceRefusals(t *testing.T) {
	disclosure := &DisclosureRequiredError{Id: "models:tiers", Version: 3}
	for _, c := range []struct {
		err  error
		code string
	}{
		{err: fmt.Errorf("roster: %w", ErrRemoteHarnessUnavailable), code: ProgramRunRefusedPlace},
		{err: ErrEnclaveNameMissing, code: ProgramRunRefusedPlace},
		{err: ErrProgramVersionConflict, code: ProgramRunRefusedChanged},
		{err: &ComputeModelRefusedError{Rule: ComputeModelRuleTier, Reason: "off"}, code: ProgramRunRefusedTier},
		{err: disclosure, code: ProgramRunRefusedDisclosure},
		{err: ErrHarnessRpcRefused, code: ProgramRunRefusedUnsure},
		{err: ErrHarnessRpcClosed, code: ProgramRunRefusedUnsure},
		{err: context.DeadlineExceeded, code: ProgramRunRefusedUnsure},
		{err: ErrProgramConfirmationRequired},
		{err: context.Canceled},
	} {
		err := programRunPlaceRefusal("build-box", c.err)
		refused := &ProgramRunRefusedError{}
		if c.code == "" {
			if errors.As(err, &refused) || err != c.err {
				t.Errorf("%v became %v", c.err, err)
			}
			continue
		}
		if !errors.As(err, &refused) || refused.Code != c.code || refused.Place != "build-box" || !errors.Is(err, c.err) {
			t.Errorf("%v became %v", c.err, err)
			continue
		}
		encoded, encodeErr := json.Marshal(&DaemonRpcError{Code: DaemonRpcFailed, Message: err.Error(), Data: newDaemonRpcErrorData(err)})
		answer := &DaemonRpcError{}
		if encodeErr != nil || json.Unmarshal(encoded, answer) != nil {
			t.Fatal(encodeErr)
		}
		again := &ProgramRunRefusedError{}
		if !errors.As(error(answer), &again) || again.Code != c.code || again.Place != "build-box" {
			t.Errorf("%v crossed as %s", err, encoded)
		}
		if c.err == error(disclosure) && (again.DisclosureId != disclosure.Id || again.DisclosureVersion != disclosure.Version) {
			t.Errorf("the disclosure crossed as %s", encoded)
		}
	}
	if err := programRunPlaceRefusal("build-box", nil); err != nil {
		t.Fatal("a run that started is refused", err)
	}
}

// The enclave that a skill was installed in takes no other program, under whatever name it is asked for.
func TestProgramPlaceOfASkillTakesNothingElse(t *testing.T) {
	program, _ := testProgramImportDefinition(t)
	id := NewId()
	installed := program.clone()
	installed.Import.Enclave = id.String()
	versions := []*ProgramVersion{nil, {Program: testRunProgram(true)}, {Program: installed}}
	refused := &ProgramRunRefusedError{}
	if err := programPlaceFree(versions, "folding-2", id); !errors.As(err, &refused) || refused.Code != ProgramRunRefusedSkillPlace || refused.Place != "folding-2" {
		t.Fatal(err)
	}
	if err := programPlaceFree(versions, "build-box", NewId()); err != nil {
		t.Fatal(err)
	}
}
