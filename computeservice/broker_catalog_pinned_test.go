// A model whose id is no name (DESIGN-COMPUTE §6.3): Chutes' ids are its chute_ids, so its rows take the public names
// its list gives, held to the names the signed policy pins.
package computeservice

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The synthetic TEE policy as Chutes', pinning models.
func testCatalogPinnedPolicy(t *testing.T, models ...*sidecar.ComputePolicyModel) *sidecar.ComputePolicy {
	t.Helper()
	return testCatalogVerifiedTeePolicy(t, sidecartest.DefaultClockStart(), func(_ *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) {
		provider.Id = string(ComputeProviderIdChutes)
		provider.Models = models
	})
}

// A model whose id is no name is listed under its public name, and only where the signed policy pins that name to that
// id: a chute the policy does not name, one it pins under another name and one with no public name are left out, and of
// two chutes with one name the pinned one stands.
func TestCatalogTeeRowTakesItsPublicNameWhereThePolicyPinsIt(t *testing.T) {
	const (
		chuteId = "7f0c2a51-0000-4000-8000-000000000001"
		otherId = "7f0c2a51-0000-4000-8000-000000000002"
		name    = "Qwen/Harbor-27B-TEE"
		part    = "harbor-27b-tee"
	)
	policy := testCatalogPinnedPolicy(t,
		&sidecar.ComputePolicyModel{Model: part, ProviderModelId: chuteId},
		&sidecar.ComputePolicyModel{Model: "lease-5-tee", ProviderModelId: otherId})
	for _, tc := range []struct {
		name   string
		models [][2]string
		listed bool
	}{
		{name: "the pinned name and id", models: [][2]string{{chuteId, name}}, listed: true},
		{name: "no public name", models: [][2]string{{chuteId, ""}}},
		{name: "a pinned id under another name", models: [][2]string{{chuteId, "Qwen/Harbor-28B-TEE"}}},
		{name: "a pinned id under another pinned name", models: [][2]string{{otherId, name}}},
		{name: "a pinned name under an id the policy does not name", models: [][2]string{{"7f0c2a51-0000-4000-8000-000000000003", name}}},
		{name: "two chutes of one name", models: [][2]string{{otherId, name}, {chuteId, name}}, listed: true},
	} {
		job := newTestCatalogTeeJob(t, policy, nil)
		models := []*ComputeProviderModel{}
		for _, model := range tc.models {
			providerModel := testCatalogProviderModel(model[0], sidecar.ComputeLabelAp, 1, 2, 1)
			providerModel.Name, providerModel.ServingCodeUnmeasured = model[1], true
			models = append(models, providerModel)
		}
		job.run(testCatalogCheckedRead(t, ComputeProviderIdChutes, models...))
		answer := job.store.newest(t).Answer
		row := testCatalogModel(answer, string(ComputeProviderIdChutes), part)
		if tc.listed != (row != nil && row.GetProviderModelId() == chuteId) || tc.listed != (len(answer.GetModels()) == 1) {
			t.Fatalf("%s: lists %v", tc.name, answer.GetModels())
		}
		for _, model := range tc.models {
			if log := job.log.text(); strings.Contains(log, model[0]) || (model[1] != "" && strings.Contains(log, model[1])) {
				t.Fatalf("%s: the log names a withheld model:\n%s", tc.name, log)
			}
		}
	}

	// a public name is bounded as an id is
	settings := DefaultComputeProviderSettings()
	long := testCatalogProviderModel(chuteId, sidecar.ComputeLabelAp, 1, 2, 1)
	long.Name = strings.Repeat("n", settings.CatalogIdMaxByteCount+1)
	catalog := testCatalogRead(ComputeProviderIdChutes, 1_000_000_000, long).Catalog
	if err := computeProviderCheckCatalog(ComputeProviderIdChutes, catalog, settings); err == nil {
		t.Fatal("a name past the id's bound was taken")
	}
}
