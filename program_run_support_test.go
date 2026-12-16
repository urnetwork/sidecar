//go:build !ios_extension && !sidecar_http && !js

// The programs component's run codes (DESIGN-COMPUTE §28.7; QD-1644): the canary corpus driven through ProgramRun's
// refusals, so no program's text, input, input name, enclave name or id reaches a ring or a bundle. run_started names
// the entry agent's run by the ring's token alone, which the run's own tests drive (program_run_test.go).

package sidecar_test

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerProgramsSupportLogCanaryPart("run", testProgramRunSupportLogCanary)
}

// Refuses runs of programs named by the corpus's ids, their instructions and prompts its text: an input of a canary
// name, a missing input whose prompt is canary text, and an enclave of a canary name, each writing run_refused.
func testProgramRunSupportLogCanary(t *testing.T, log *sidecar.SupportLog) {
	t.Helper()
	texts, ids := sidecar.SupportLogCanaryStringsForTest(), sidecar.SupportLogCanaryIdsForTest()
	versions := map[sidecar.Id]*sidecar.ProgramVersion{}
	programIds := []sidecar.Id{}
	for i, id := range ids {
		programId, err := sidecar.IdFromBytes(id)
		if err != nil {
			t.Fatal(err)
		}
		programIds = append(programIds, programId)
		versions[programId] = &sidecar.ProgramVersion{EntryId: programId, Program: &sidecar.Program{
			Id: programId, Kind: sidecar.ProgramKindImported, Name: "Canary program", Entry: "lead", Source: texts[7],
			Agents: []sidecar.ProgramAgent{{Spec: sidecar.HarnessAgentSpec{Name: "lead", Model: texts[9],
				Profile: sidecar.HarnessProfileLocal, Instructions: texts[i%len(texts)]}}},
			Inputs: []sidecar.ProgramInput{{Name: "goal", Kind: sidecar.ProgramInputText, Prompt: texts[(i+1)%len(texts)]}},
		}}
	}
	unreached := errors.New(texts[5])
	run, err := sidecar.NewProgramRun(&sidecar.ProgramRunSources{
		Program: func(ctx context.Context, id sidecar.Id) (*sidecar.ProgramVersion, error) {
			if version := versions[id]; version != nil {
				return version, nil
			}
			return nil, sidecar.ErrProgramNotFound
		},
		Harness:    func() (*sidecar.Harness, error) { return nil, unreached },
		SupportLog: log,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	refused := 0
	for i, programId := range programIds {
		for _, args := range []*sidecar.ProgramRunArgs{
			{Program: programId, Inputs: map[string]string{"goal": texts[i%len(texts)] + "x", texts[(i+2)%len(texts)]: texts[3]}},
			{Program: programId, Inputs: map[string]string{}},
			{Program: programId, Inputs: map[string]string{"goal": texts[4]}, Enclave: texts[(i+3)%len(texts)]},
		} {
			args.Confirmed = true
			_, err := run.Start(t.Context(), args)
			runRefused := &sidecar.ProgramRunRefusedError{}
			if !errors.As(err, &runRefused) && !errors.Is(err, sidecar.ErrProgramRunNotBuilt) {
				t.Fatalf("canary run %d: %v", i, err)
			}
			refused += 1
		}
	}
	if refused == 0 {
		t.Fatal("the canary drove no refusal")
	}
}
