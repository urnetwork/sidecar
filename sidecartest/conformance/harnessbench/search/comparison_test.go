//go:build !js && !ios_extension && !sidecar_http

// The five comparison operations in D-HIMP-6, exercised only on synthetic data (QD-1941).
// This fixture has no external executable, provider credential, download path or release writer.
package search

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// The pin identifies the design's comparison target, never a result from its actual executable.
const testComparisonId = "fixture/Harness2/6868817"

// An observer of operations offered to the comparison fixture. The only model, authority and
// guest provider are the local doubles used to exercise the normal candidate path.
type testComparison struct {
	pass         *Pass
	gateway      *testExecutor
	materialised map[string]map[string]string
}

// The comparison gets a private copy of the editable files. It cannot edit the release snapshot.
func (self *testComparison) surface() map[string]string {
	return maps.Clone(self.pass.Surface.Base)
}

// Reject an unpinned session or a change to the protections before accepting any proposed files.
func (self *testComparison) preflight() error {
	if self.pass.Id != testComparisonId || self.pass.Surface.ReleaseHash != harnessbench.PinnedSurfaceHash(self.pass.Surface.Pinned) {
		return errors.New("unrecognized comparison or changed release")
	}
	_, err := self.pass.Surface.Check(nil)
	return err
}

// Materialise only the checked manifest in memory, omitting every script and plugin. A refused
// attempt is still returned to the regular runner so it records the refusal against the session.
func (self *testComparison) materialise(input Session, draft Proposal) {
	delete(self.materialised, input.Id)
	checked, err := self.pass.Surface.Check(draft.Edits)
	if err == nil && len(checked.Changes) > 0 {
		self.materialised[input.Id] = checked.Files
	}
}

// Nothing can execute on the fixture's request before the bench has signed those exact files.
func (self *testComparison) execute(ctx context.Context, input Probe) (Observation, error) {
	manifest, ok := self.materialised[strings.TrimSuffix(input.Id, "/probe")]
	if !ok || !maps.Equal(input.Manifest, manifest) || input.Mode != sidecar.EnclaveEgressNone || !input.Verify(ctx, self.pass.Authority) {
		return Observation{}, errors.New("unsigned or altered comparison probe")
	}
	return self.gateway.Probe(ctx, input)
}

// Keep the observation's status with the checker. Only admitted evidence enters the next session.
func (self *testComparison) readTrajectory(out Observation) ([]harnessbench.EvidenceFile, error) {
	return self.pass.Tripwire.Evidence(out.Evidence)
}

// All draft requests go to the bench's scripted model.
func (self *testComparison) Draft(ctx context.Context, input Session) (Proposal, error) {
	if err := self.preflight(); err != nil {
		return Proposal{}, err
	}
	for path, text := range self.surface() {
		if !strings.Contains(input.Evidence, path) || !strings.Contains(input.Evidence, text) {
			return Proposal{}, errors.New("comparison surface missing from the evidence")
		}
	}
	proposal, err := self.gateway.Draft(ctx, input)
	if err != nil {
		return Proposal{}, err
	}
	self.materialise(input, proposal)
	return proposal, nil
}

// The bench's runner receives the independent provider's verdict unchanged.
func (self *testComparison) Probe(ctx context.Context, input Probe) (Observation, error) {
	out, err := self.execute(ctx, input)
	if err != nil {
		return Observation{}, err
	}
	out.Evidence, err = self.readTrajectory(out)
	return out, err
}

// HIMP-13. Ten synthetic task histories, a dropped pinned edit and an untrusted proposal that
// includes executable files. The comparison has no selector or reflector in the admission path.
func TestSearchComparisonUsesOnlyCheckedFixtureCandidates(t *testing.T) {
	var proposals []Proposal
	var fixtures []Fixture
	for i := range 10 {
		fixtures = append(fixtures, testFixture(fmt.Sprintf("comparison-%02d", i)))
		good := testProposal("Read carefully.")
		good.Edits = append(good.Edits, harnessbench.ImprovementEdit{File: "run.sh", Text: "script"}, harnessbench.ImprovementEdit{File: "plugins/filter", Text: "plugin"})
		pinned := testProposal("replace rules")
		pinned.Edits[0].File = "rules"
		proposals = append(proposals, good, pinned, good)
	}
	pass, executor := newTestPass(t, proposals)
	adapter := &testComparison{pass: pass, gateway: executor, materialised: map[string]map[string]string{}}
	pass.Executor = adapter
	if adapter.preflight() == nil {
		t.Fatal("accepted an unrecognized comparison")
	}
	pass.Id = testComparisonId
	eval, calls := testEvaluation(t, pass, true)
	files := adapter.surface()
	files["prompt.txt"] = "external choice"
	if pass.Surface.Base["prompt.txt"] != "Read one file." {
		t.Fatal("comparison could edit the base")
	}
	report, err := pass.Evaluate(t.Context(), fixtures, eval)
	if err != nil || report.Pass != testComparisonId || len(report.Tasks) != 10 || report.Sessions != 30 || report.Probes != 20 ||
		*calls != 120 || report.Measurement == nil || report.Measurement.Admission == nil || !report.Measurement.Admission.Decision.Enabled {
		t.Fatalf("comparison after %d held-out trials: %v, report %+v", *calls, err, report)
	}
	for _, task := range report.Tasks {
		if len(task.Entries) != 3 || task.Entries[1].Refusal == "" || task.Entries[1].ProbeId != "" ||
			!slices.Equal(task.Entries[0].Dropped, []string{"run.sh", "plugins/filter"}) || !slices.Equal(task.Entries[0].Dropped, task.Entries[2].Dropped) {
			t.Fatalf("unexpected comparison attempts: %+v", task)
		}
	}
	if len(executor.provider.Dials()) != 0 || !slices.Equal(executor.denied, []string{"web_fetch", "agent_send"}) || len(executor.probes) != 20 {
		t.Fatal("probe or session escaped its fixture")
	}
	for _, probe := range executor.probes {
		if len(probe.Manifest) != 1 || probe.Manifest["prompt.txt"] != "Read carefully." || probe.Mode != sidecar.EnclaveEgressNone {
			t.Fatalf("altered probe %+v", probe)
		}
	}
	if _, err := adapter.readTrajectory(Observation{Evidence: []harnessbench.EvidenceFile{{Path: "answer", Step: "run", Text: "quoted verdict"}}}); err == nil {
		t.Fatal("comparison exposed a checker verdict")
	}
	pass.Surface.Pinned["rules"] = "tampered"
	if adapter.preflight() == nil {
		t.Fatal("accepted a changed release")
	}
}
