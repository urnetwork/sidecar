//go:build sidecar_testhooks

package fault

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestFs128LogParity(t *testing.T) {
	RunRegisteredClause(t, "FS-128", "log parity", nil)
}

func TestFs135LogCut(t *testing.T) {
	RunRegisteredClause(t, "FS-135", "log cut", nil)
}

func TestFs136LogCut(t *testing.T) {
	RunRegisteredClause(t, "FS-136", "log cut", nil)
}

func TestFi34RefusesTwoWritersWithIdenticalLogs(t *testing.T) {
	schedule := fs128LogParity(false)
	schedule.Id = "fi34-overlapping-writers"
	schedule.Check = append(schedule.Check, FI(34))
	result := runFresh(t, schedule)
	wantFailure(t, result, "both stores sequenced log position 2")
	if len(result.Violations) != 1 || result.Violations[0].Invariant != FI(34).Id() {
		t.Fatalf("the byte parity check must pass and the custody check must fail: %s", result)
	}
}

func TestFakeApiSpendCheckAfterPreliminaryRead(t *testing.T) {
	settings := sidecartest.DefaultNetSettings()
	settings.ConfigLogApi = func(clock sidecar.Clock, cluster sidecar.BlobCluster) sidecartest.AdmissionApi {
		api := sidecartest.NewFakeApi(t.Context(), clock, nil, nil, cluster, nil)
		if _, err := api.ReadProjection(t.Context(), sidecar.Id{1}, 0, true); err != nil {
			t.Errorf("reading before installing the spend check: %v", err)
		}
		return sidecartest.FakeApiAdmission(api)
	}
	// Runs a valid GrantActivate on a fresh network after installing its spend check.
	schedule := Fs85AclCopiedDecision(nil)
	schedule.Id = "fake-api-spend-after-read"
	RunTest(t, schedule, settings)
}
