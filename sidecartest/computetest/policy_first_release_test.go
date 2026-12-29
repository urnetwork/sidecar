//go:build sidecar_testhooks

// Every field of the list of sellers that the pipeline signs since decision 1448, read by this release: built with the
// pipeline's own settings, signed with test keys, fetched and verified by a device and by the server's holder. The first
// release is the first that reads a list at all, so a field that both read here is one no released reader refuses.

package computetest_test

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// One field, put into a change set and looked for in the policy that a reader holds.
type testFirstReleaseField struct {
	name string
	put  func(changes *sidecar.ComputePolicyChangeSet)
	read func(policy *sidecar.ComputePolicy) bool
}

// The fields SellerPolicySignable, CacheSignable, FeaturedDelistingsSignable and ProviderKeysSignable hold.
func testFirstReleaseFields(measured func(byteCount int) string) []testFirstReleaseField {
	serviceTd, priceKey := measured(48), measured(32)
	score := int32(0)
	const delistings = `[{"name": "superpowers", "commits": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], "code": "security", "reason": "Unsafe script", "advice": "Remove this version.", "date": "2026-12-03"}]`
	profile := func(policy *sidecar.ComputePolicy) *sidecar.ComputePolicyProfile {
		return policy.Provider("sellertest").Profile("sellertest-1")
	}
	same := func(raw json.RawMessage, want string) bool {
		var got, wanted any
		return json.Unmarshal(raw, &got) == nil && json.Unmarshal([]byte(want), &wanted) == nil && testFirstReleaseEqual(got, wanted)
	}
	return []testFirstReleaseField{
		{name: "tcb.snp.min_firmware.microcode",
			put:  func(changes *sidecar.ComputePolicyChangeSet) { changes.Tcb.Snp.MinFirmware[0].Microcode = 222 },
			read: func(policy *sidecar.ComputePolicy) bool { return policy.Tcb.Snp.MinFirmware[0].Microcode == 222 }},
		{name: "tcb.snp.min_firmware.mitigations",
			put:  func(changes *sidecar.ComputePolicyChangeSet) { changes.Tcb.Snp.MinFirmware[0].Mitigations = 8 },
			read: func(policy *sidecar.ComputePolicy) bool { return policy.Tcb.Snp.MinFirmware[0].Mitigations == 8 }},
		{name: "profiles.service_td",
			put:  func(changes *sidecar.ComputePolicyChangeSet) { changes.Providers[0].Profiles[0].ServiceTd = serviceTd },
			read: func(policy *sidecar.ComputePolicy) bool { return profile(policy).ServiceTd == serviceTd }},
		{name: "profiles.gpu_topology, gpu_driver_min, gpu_vbios_releases and gpu_switch_bios_releases, and models.gpu_count",
			put: func(changes *sidecar.ComputePolicyChangeSet) {
				listed := changes.Providers[0].Profiles[0]
				listed.GpuModel, listed.GpuCount, listed.GpuTopology, listed.GpuDriverMin = "h200", 8, "ppcie", "595.112.13"
				listed.GpuVbiosReleases = []*sidecar.ComputePolicyGpuVbiosRelease{{Version: "97.00.88.00.0f", Release: "1.8.0"}}
				listed.GpuSwitchBiosReleases = []*sidecar.ComputePolicyGpuVbiosRelease{{Version: "96.10.88.00.01", Release: "1.8.0"}}
				for _, model := range changes.Providers[0].Models {
					model.GpuCount = 8
				}
			},
			read: func(policy *sidecar.ComputePolicy) bool {
				listed := profile(policy)
				return listed.GpuTopology == "ppcie" && listed.GpuDriverMin == "595.112.13" && len(listed.GpuVbiosReleases) == 1 &&
					listed.GpuVbiosReleases[0].Version == "97.00.88.00.0f" && listed.GpuVbiosReleases[0].Release == "1.8.0" &&
					len(listed.GpuSwitchBiosReleases) == 1 && listed.GpuSwitchBiosReleases[0].Version == "96.10.88.00.01" &&
					policy.Provider("sellertest").Model("test-model-27b").GpuCount == 8
			}},
		{name: "providers.holder",
			put:  func(changes *sidecar.ComputePolicyChangeSet) { changes.Providers[0].Holder = "custodian" },
			read: func(policy *sidecar.ComputePolicy) bool { return policy.Provider("sellertest").Holder == "custodian" }},
		{name: "providers.price_list",
			put: func(changes *sidecar.ComputePolicyChangeSet) {
				changes.Providers[0].PriceList = &sidecar.ComputePolicyTeeEndpoint{Host: "prices.sellertest.example", Path: "/models"}
			},
			read: func(policy *sidecar.ComputePolicy) bool {
				list := policy.Provider("sellertest").PriceList
				return list != nil && list.Host == "prices.sellertest.example" && list.Path == "/models"
			}},
		{name: "providers.price_key",
			put:  func(changes *sidecar.ComputePolicyChangeSet) { changes.Providers[1].PriceKey = priceKey },
			read: func(policy *sidecar.ComputePolicy) bool { return policy.Provider("othertest").PriceKey == priceKey }},
		{name: "models.weights, bench_tasks and a bench_score of 0",
			put: func(changes *sidecar.ComputePolicyChangeSet) {
				model := changes.Providers[0].Models[0]
				model.Weights, model.BenchTasks, model.BenchScore = "q4-fp8", "tasks-1", &score
			},
			read: func(policy *sidecar.ComputePolicy) bool {
				model := policy.Provider("sellertest").Model("test-model-27b")
				return model.Weights == "q4-fp8" && model.BenchTasks == "tasks-1" && model.BenchScore != nil && *model.BenchScore == 0
			}},
		{name: "cache",
			put: func(changes *sidecar.ComputePolicyChangeSet) {
				changes.Cache = &sidecar.ComputePolicyCache{BurstSeconds: 1800, Priors: []sidecar.ComputePolicyCachePrior{
					{TaskType: "chat", Observations: 5, LongUses: 8, WaitReturns: 4}}}
			},
			read: func(policy *sidecar.ComputePolicy) bool {
				return policy.Cache != nil && policy.Cache.BurstSeconds == 1800 && len(policy.Cache.Priors) == 1 && policy.Cache.Priors[0].LongUses == 8
			}},
		{name: "featured_delistings",
			put: func(changes *sidecar.ComputePolicyChangeSet) {
				changes.FeaturedDelistings = json.RawMessage(delistings)
			},
			read: func(policy *sidecar.ComputePolicy) bool { return same(policy.FeaturedDelistings, delistings) }},
		{name: "provider_keys",
			put: func(changes *sidecar.ComputePolicyChangeSet) {
				changes.ProviderKeys = json.RawMessage(`{"off": ["openrouter"]}`)
			},
			read: func(policy *sidecar.ComputePolicy) bool { return same(policy.ProviderKeys, `{"off": ["openrouter"]}`) }},
	}
}

// Whether two decoded JSON values are the same.
func testFirstReleaseEqual(a any, b any) bool {
	left, leftErr := json.Marshal(a)
	right, rightErr := json.Marshal(b)
	return leftErr == nil && rightErr == nil && string(left) == string(right)
}

// Each field alone, then all of them in one list, each list the next version of the one before: the device takes it, the
// server's holder takes it, and both read the field as it was put.
func TestFirstReleaseReadsEveryFieldThePipelineSigns(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	fake, err := computetest.NewFakeComputePolicy(&computetest.FakeComputePolicyArgs{Seed: "first release", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	random := rand.NewChaCha8([32]byte([]byte("first release's measured values.")))
	measured := func(byteCount int) string {
		value := make([]byte, byteCount)
		io.ReadFull(random, value)
		return hex.EncodeToString(value)
	}
	base := fake.NewPolicy(1)
	seller := func(id string) *sidecar.ComputePolicyProvider {
		return &sidecar.ComputePolicyProvider{
			Id: id, Cpus: []string{sidecar.ComputePolicyCpuTdx, sidecar.ComputePolicyCpuSnp}, Schemes: []string{sidecar.ComputePolicySchemeChutesE2e},
			Label:    sidecar.ComputeLabelAp,
			Models:   []*sidecar.ComputePolicyModel{{Model: "test-model-27b", ProviderModelId: id + "-0001"}},
			Profiles: []*sidecar.ComputePolicyProfile{fake.TdxProfile(id + "-1")},
		}
	}
	changes := func() *sidecar.ComputePolicyChangeSet {
		tcb, firmware := base.Tcb, *base.Tcb.Snp.MinFirmware[0]
		tcb.Snp.MinFirmware = []*sidecar.ComputePolicySnpFirmware{&firmware}
		return &sidecar.ComputePolicyChangeSet{
			Roots: &base.Roots, Tcb: &tcb, Providers: []*sidecar.ComputePolicyProvider{seller("sellertest"), seller("othertest")},
		}
	}
	fields := testFirstReleaseFields(measured)
	all := testFirstReleaseField{
		name: "all of them",
		put: func(changes *sidecar.ComputePolicyChangeSet) {
			for _, field := range fields {
				field.put(changes)
			}
		},
		read: func(policy *sidecar.ComputePolicy) bool {
			return !slices.ContainsFunc(fields, func(field testFirstReleaseField) bool { return !field.read(policy) })
		},
	}

	builder := sidecar.NewComputePolicyBuilder(&sidecar.ComputePolicyBuilderArgs{Clock: clock})
	host := fake.NewTicketHost()
	device, err := fake.NewDevice(&computetest.FakePolicyDeviceArgs{Sources: []sidecar.ComputePolicySource{host}})
	if err != nil {
		t.Fatal(err)
	}
	redis := sidecartest.NewFakeRedis(t.Context(), clock, nil, nil, nil)
	defer redis.Close()
	verifier, err := fake.Verifier(false)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := computeservice.NewComputePolicyHolder(&computeservice.ComputePolicyHolderArgs{Redis: redis, Attest: fake.Settings().Attest,
		Verifier: verifier, Sources: []sidecar.ComputePolicySource{host}, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	version := uint64(0)
	for _, field := range append(fields, all) {
		version += 1
		put := changes()
		field.put(put)
		build, err := builder.Build(&sidecar.ComputePolicyBuildArgs{Version: version, Changes: put})
		if err != nil {
			t.Fatalf("%s: %v", field.name, err)
		}
		if _, err := builder.CheckSignable(build.Document); err != nil {
			t.Fatalf("%s: %v", field.name, err)
		}
		signature, err := fake.SignBytes(build.Document, computetest.FakePolicySignerPolicy)
		if err != nil {
			t.Fatal(err)
		}
		host.Publish(&computetest.FakeSignedPolicy{Version: version, Document: build.Document, Signature: signature, Signer: computetest.FakePolicySignerPolicy})
		batch, err := fake.NewBatch(&computetest.FakeTicketBatchArgs{PolicyVersion: version, Revocation: true})
		if err != nil {
			t.Fatal(err)
		}
		host.Sit(batch)

		if err := device.Fetcher.Fetch(t.Context()); err != nil {
			t.Fatalf("%s: a device: %v", field.name, err)
		}
		held, err := device.Gate.PolicyCurrent()
		if err != nil || held.Version != version || !field.read(held) {
			t.Errorf("%s: the device holds %+v, %v", field.name, held, err)
		}
		if err := device.Gate.RemoteWork(t.Context(), sidecar.ComputeRemoteModelCallTee); err != nil {
			t.Errorf("%s: a device's remote work: %v", field.name, err)
		}
		if err := holder.Refresh(t.Context()); err != nil {
			t.Fatalf("%s: the server: %v", field.name, err)
		}
		served := holder.Policy()
		if served == nil || served.Version != version || !slices.Equal(served.Document(), build.Document) || !field.read(served) {
			t.Errorf("%s: the server holds %+v", field.name, served)
		}
		clock.Advance(time.Minute)
	}
}
