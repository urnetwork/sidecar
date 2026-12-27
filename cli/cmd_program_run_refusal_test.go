package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Each refusal of a run has a sentence of its own with the way out, no control character of a program's words prints,
// and one that ur doesn't know stays in the daemon's words.
func TestUrProgramRunRefusalNamesTheWayOut(t *testing.T) {
	id := sidecar.NewId()
	seen := map[string]bool{}
	for _, c := range []struct {
		refused *sidecar.ProgramRunRefusedError
		want    []string
	}{
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedInput, Input: "week"}, want: []string{"--input=week=<value>"}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedNothing, Agent: "lead"}, want: []string{"nothing to run"}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedProfile, Agent: "lead"}, want: []string{"Add --enclave=<name>"}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedProfile, Agent: "lead", Place: "build-box"}, want: []string{"Leave out --enclave"}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedModel, Agent: "le\u202ead", Model: "example-model"}, want: []string{"lead", "example-model", "ur program pick " + id.String()}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedDisclosure, Agent: "lead", Model: "example-model"}, want: []string{"ur disclosures"}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedDisclosure, Place: "build-box"}, want: []string{"enclave build-box", "ur disclosures"}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedDisclosure, Model: "example-model", DisclosureId: sidecar.ComputeDisclosureIdModelTiers}, want: []string{"ur models tiers accept"}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedTools, Agent: "lead", Model: "example-model"}, want: []string{"tools"}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedCeilings, Agent: "lead"}, want: []string{"The run didn't start. Try again."}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedImport, Import: "folding"}, want: []string{"ur harness --enclave=folding"}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedPlace, Place: "build-box"}, want: []string{"build-box", "nothing started"}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedTier, Place: "build-box"}, want: []string{"ur models tiers"}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedSkillPlace, Place: "folding"}, want: []string{"belongs to a skill"}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedChanged, Place: "build-box"}, want: []string{"ur program show " + id.String()}},
		{refused: &sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedUnsure, Place: "build-box"}, want: []string{"It may have started", "before you run it again"}},
	} {
		err := urProgramRunRefusal(&sidecar.DaemonRpcError{Data: &sidecar.DaemonRpcErrorData{Reason: sidecar.DaemonReasonProgramRunRefused, ProgramRun: c.refused}}, id)
		again := &sidecar.ProgramRunRefusedError{}
		if !errors.As(err, &again) || again.Code != c.refused.Code || strings.ContainsRune(err.Error(), '\u202e') || seen[err.Error()] {
			t.Errorf("%+v: %q", c.refused, err)
		}
		seen[err.Error()] = true
		for _, want := range c.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q lacks %q", c.refused.Code, err, want)
			}
		}
	}
	for _, other := range []error{sidecar.ErrProgramNotFound, &sidecar.ProgramRunRefusedError{Code: "a_newer_one"}} {
		if err := urProgramRunRefusal(other, id); err != other {
			t.Errorf("%v became %v", other, err)
		}
	}
}

// ur program run of a skill's import says how it is talked to before it asks for anything, and sends no run. ur program
// pick changes a program's model only for a person at the terminal, on the version that was shown.
func TestUrProgramRunOfAnImportAndPick(t *testing.T) {
	program := &sidecar.Program{
		Id: sidecar.NewId(), Kind: sidecar.ProgramKindImport, Name: "Folding", Entry: "folding", Source: "synthetic",
		Agents: []sidecar.ProgramAgent{{Spec: sidecar.HarnessAgentSpec{Name: "folding", Model: "example-model"}, Role: "Folds"}},
		Import: &sidecar.ProgramImportReference{Name: "folding"},
	}
	fake := &testUrProgramRunDaemon{program: program}
	started := startTestUrDaemon(t, shortTestDirectory(t), fake.register(t))
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	tty := &testTty{lines: []string{"y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "program", "run", program.Id.String()}); code == urExitOk ||
		!strings.Contains(stderr.String(), "ur harness --enclave=folding") || stdout.Len() != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	if len(fake.calls()) != 0 || tty.written.Len() != 0 {
		t.Fatal("an import's run was sent, or its inputs were asked")
	}
	stderr.Reset()
	// this daemon's list has nothing that checks a pick, so the page has none to change
	if code := cli.main(t.Context(), []string{"ur", "program", "pick", program.Id.String(), "example-model"}); code == urExitOk ||
		!strings.Contains(stderr.String(), "can't be changed here") || tty.written.Len() != 0 {
		t.Fatalf("pick exit %d, stderr %q", code, stderr.String())
	}
}
