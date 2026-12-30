//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The fixtures enter after CPU and vendor verification. A vendor
// release string can take its HGX meaning only from the signed mapping.
func testAttestGpuPlacement(count int) (*ComputePolicyProfile, *attestBinding, *AttestGpuEvidence, []*AttestGpuClaims) {
	profile := &ComputePolicyProfile{
		GpuModel:         "h200",
		GpuCount:         uint32(count),
		GpuTopology:      "ppcie",
		GpuDriverMin:     "595.112.13",
		GpuVbiosReleases: []*ComputePolicyGpuVbiosRelease{{Version: "97.00.88.00.0f", Release: "1.8.0"}},
	}
	if count == 1 {
		profile.GpuTopology = "single"
	} else {
		profile.GpuSwitchBiosReleases = []*ComputePolicyGpuVbiosRelease{{Version: "96.10.55.00.01", Release: "1.8.0"}}
	}
	nonce := attestChutesGpuNonce([]byte("synthetic challenge"), []byte("instance key"))
	binding := &attestBinding{gpuNonce: nonce[:]}
	evidence := &AttestGpuEvidence{}
	gpus := []*AttestGpuClaims{}
	for i := range count {
		raw := []byte(fmt.Sprintf("report-%d", i))
		evidence.Items = append(evidence.Items, &AttestGpuEvidenceItem{Evidence: base64.StdEncoding.EncodeToString(raw)})
		binding.gpuReports = append(binding.gpuReports, sha256.Sum256(raw))
		gpus = append(gpus, &AttestGpuClaims{Index: i, Serial: fmt.Sprintf("device-%d", i), Model: profile.GpuModel, DriverVersion: "595.112.14", VbiosVersion: "97.00.88.00.0f", topology: profile.GpuTopology})
	}
	return profile, binding, evidence, gpus
}

// A seller that is not Chutes: its instances have whole machines, and its
// lowest driver is a repaired one.
var testAttestGpuSeller = &ComputePolicyProvider{Id: "teetest", Schemes: []string{ComputePolicySchemeEnclaveSession}}

// What a GPU verifier says of testAttestGpuPlacement's machine, a whole
// board with its switches where it has eight GPUs.
func testAttestGpuVerdict(gpus []*AttestGpuClaims) *attestGpuVerdict {
	verdict := &attestGpuVerdict{gpus: gpus, verifier: "synthetic"}
	if 1 < len(gpus) {
		for i := range attestGpuBoardSwitchCount {
			verdict.switches = append(verdict.switches, &AttestGpuClaims{Index: i, Serial: fmt.Sprintf("switch-%d", i), VbiosVersion: "96.10.55.00.01"})
		}
	}
	return verdict
}

// Every committed report, driver and VBIOS must agree, including the
// final GPU and NVSwitch of an eight-device machine.
func TestTeePlacementGpuBinding(t *testing.T) {
	settings := DefaultAttestSettings()
	for _, n := range []int{1, 8} {
		p, b, e, g := testAttestGpuPlacement(n)
		v := testAttestGpuVerdict(g)
		check := func() error { return b.verifyGpuPlacement(testAttestGpuSeller, p, settings, e, v) }
		if err := check(); err != nil {
			t.Fatal(err)
		}
		if notes := AttestGpuNotesText(AttestGpuNotes(&protocol.AttestationResult{GpuTopology: g[0].topology})); strings.Contains(notes, "unencrypted") != (n == 8) {
			t.Fatal("incorrect PPCIe warning")
		}
		last := g[n-1]
		for _, field := range []struct {
			target *string
			bad    string
		}{
			{target: &last.topology, bad: ""},
			{target: &last.Model, bad: "b100"},
			{target: &last.DriverVersion, bad: "595.112.12"},
			{target: &last.VbiosVersion, bad: "1.8.0"},
			{target: &p.GpuVbiosReleases[0].Release, bad: "1.7.1"},
			{target: &p.GpuVbiosReleases[0].Release, bad: "1.08.0"},
			{target: &e.Items[n-1].Evidence, bad: "cmVwbGF5"},
		} {
			old := *field.target
			*field.target = field.bad
			if check() == nil {
				t.Fatalf("accepted %q over %q", field.bad, old)
			}
			*field.target = old
		}
		if b.verifyGpuPlacement(testAttestGpuSeller, p, settings, e, &attestGpuVerdict{gpus: g[:n-1], switches: v.switches}) == nil {
			t.Fatal("accepted missing GPU")
		}
		switches := v.switches
		for name, wrong := range map[string][]*AttestGpuClaims{
			"a switch too few":           switches[:max(len(switches)-1, 0)],
			"a switch too many":          append(slices.Clone(switches), &AttestGpuClaims{VbiosVersion: "96.10.55.00.01"}),
			"a switch without claims":    append(slices.Clone(switches[:max(len(switches)-1, 0)]), nil),
			"an unlisted switch BIOS":    append(slices.Clone(switches[:max(len(switches)-1, 0)]), &AttestGpuClaims{VbiosVersion: "96.10.55.00.02"}),
			"a GPU's VBIOS for a switch": append(slices.Clone(switches[:max(len(switches)-1, 0)]), &AttestGpuClaims{VbiosVersion: "97.00.88.00.0f"}),
		} {
			if v.switches = wrong; check() == nil && !(n == 1 && len(wrong) == 0) {
				t.Errorf("%d GPUs: accepted %s", n, name)
			}
		}
		v.switches = switches
		if n > 1 {
			p.GpuSwitchBiosReleases[0].Release = "1.7.1"
			if check() == nil {
				t.Fatal("old switch BIOS")
			}
			p.GpuSwitchBiosReleases[0].Release = "1.8.0"
			last.Serial = g[0].Serial
			if check() == nil {
				t.Fatal("repeated serial")
			}
			last.Serial = "another"
			e.Items[n-1] = e.Items[0]
			b.gpuReports[n-1] = b.gpuReports[0]
			if check() == nil {
				t.Fatal("duplicate report")
			}
		}
		b.gpuReports = nil
		if check() == nil {
			t.Fatal("unbound report")
		}
	}
}

// Each part of what the CPU, the reports and the verifier say is needed,
// whoever sells the machine, the CPU's commitment to the reports first
// (owner decision 1704 ended the one exception).
func TestTeePlacementGpuRefusals(t *testing.T) {
	settings := DefaultAttestSettings()
	type world struct {
		provider *ComputePolicyProvider
		profile  *ComputePolicyProfile
		binding  *attestBinding
		evidence *AttestGpuEvidence
		gpus     []*AttestGpuClaims
	}
	chutes := &ComputePolicyProvider{Id: "chutes", Schemes: []string{ComputePolicySchemeChutesE2e}}
	open := func(n int, provider *ComputePolicyProvider) *world {
		p, b, e, g := testAttestGpuPlacement(n)
		if n == 1 {
			p.GpuModel, g[0].Model = "b200", "b200"
		}
		return &world{provider: provider, profile: p, binding: b, evidence: e, gpus: g}
	}
	check := func(w *world) error {
		return w.binding.verifyGpuPlacement(w.provider, w.profile, settings, w.evidence, testAttestGpuVerdict(w.gpus))
	}
	for _, provider := range []*ComputePolicyProvider{testAttestGpuSeller, chutes} {
		for _, n := range []int{1, 8} {
			if err := check(open(n, provider)); err != nil {
				t.Fatalf("%s, %d GPUs: %v", provider.Id, n, err)
			}
			for name, edit := range map[string]func(w *world){
				"no commitment":           func(w *world) { w.binding.gpuReports = nil },
				"an empty commitment":     func(w *world) { w.binding.gpuReports = [][sha256.Size]byte{} },
				"a commitment to fewer":   func(w *world) { w.binding.gpuReports = w.binding.gpuReports[:n-1] },
				"another's report":        func(w *world) { w.binding.gpuReports[n-1] = sha256.Sum256([]byte("elsewhere")) },
				"no nonce":                func(w *world) { w.binding.gpuNonce = nil },
				"a short nonce":           func(w *world) { w.binding.gpuNonce = w.binding.gpuNonce[:16] },
				"no evidence":             func(w *world) { w.evidence = nil },
				"a report too few":        func(w *world) { w.evidence.Items = w.evidence.Items[:n-1] },
				"a report too many":       func(w *world) { w.evidence.Items = append(w.evidence.Items, &AttestGpuEvidenceItem{Evidence: "b25l"}) },
				"a GPU too few":           func(w *world) { w.gpus = w.gpus[:n-1] },
				"no claims":               func(w *world) { w.gpus[n-1] = nil },
				"no report":               func(w *world) { w.evidence.Items[n-1] = nil },
				"an empty report":         func(w *world) { w.evidence.Items[n-1].Evidence = "" },
				"a report not in base64":  func(w *world) { w.evidence.Items[n-1].Evidence = "not base64" },
				"another place":           func(w *world) { w.gpus[n-1].Index = n },
				"another model":           func(w *world) { w.gpus[n-1].Model = "b100" },
				"no serial":               func(w *world) { w.gpus[n-1].Serial = "" },
				"no topology":             func(w *world) { w.gpus[n-1].topology = "" },
				"another topology":        func(w *world) { w.gpus[n-1].topology = "mesh" },
				"an old driver":           func(w *world) { w.gpus[n-1].DriverVersion = "595.112.12" },
				"an unlisted VBIOS":       func(w *world) { w.gpus[n-1].VbiosVersion = "97.00.88.00.10" },
				"an old VBIOS":            func(w *world) { w.profile.GpuVbiosReleases[0].Release = "1.2.0" },
				"no floor":                func(w *world) { w.profile.GpuDriverMin = "" },
				"more GPUs than measured": func(w *world) { w.profile.GpuCount += 1 },
				"fewer than the model's":  func(w *world) { w.binding.gpuCount = n + 1 },
				"more than the model's":   func(w *world) { w.binding.gpuCount = n - 1; w.profile.GpuCount = 8 },
			} {
				w := open(n, provider)
				edit(w)
				if (name == "more than the model's") == (n == 1) {
					// one GPU fewer than one is no number, which stands for the whole machine
					continue
				}
				if check(w) == nil {
					t.Errorf("%s, %d GPUs: accepted %s", provider.Id, n, name)
				}
			}
		}
	}
	w := open(8, chutes)
	w.gpus[7].Serial = w.gpus[0].Serial
	if check(w) == nil {
		t.Error("accepted one serial twice")
	}
	w = open(8, chutes)
	w.evidence.Items[7], w.binding.gpuReports[7] = w.evidence.Items[0], w.binding.gpuReports[0]
	if check(w) == nil {
		t.Error("accepted one report twice")
	}
}

// Chutes' quote commits to the text that holds each GPU's report, and an
// enclave's to none, so its GPU is refused.
func TestTeePlacementGpuCommitments(t *testing.T) {
	nonce := bytes.Repeat([]byte{7}, 32)
	report := []byte("a GPU's report")
	instance := &AttestChutesInstance{
		Workload: &AttestChutesWorkload{ChuteId: "chute", ConfigId: "config", GpuEvidence: "[{}]", NvswitchEvidence: "[]"},
		Gpus:     &AttestGpuEvidence{Items: []*AttestGpuEvidenceItem{{Evidence: base64.StdEncoding.EncodeToString(report)}}},
	}
	chutes := &ComputePolicyProvider{Id: "chutes", Models: []*ComputePolicyModel{{Model: "one-card", GpuCount: 1}}}
	binding, err := attestChutesBinding(chutes, &AttestExpected{E2ePublicKey: []byte("an instance's key"), Model: "one-card"}, nonce, instance, [sha256.Size]byte{1})
	if err != nil || !slices.Equal(binding.gpuReports, [][sha256.Size]byte{sha256.Sum256(report)}) || binding.gpuCountOf(&ComputePolicyProfile{GpuCount: 8}) != 1 {
		t.Fatalf("Chutes' binding: %v", err)
	}
	binding, err = attestEnclaveBinding(AttestSchemeEnclaveSession, &AttestExpected{BootstrapSha256: bytes.Repeat([]byte{5}, sha256.Size), ExchangeHash: bytes.Repeat([]byte{3}, sha256.Size)}, nonce)
	if err != nil || binding.gpuReports != nil || binding.gpuNonce != nil || binding.gpuCountOf(&ComputePolicyProfile{GpuCount: 8}) != 8 {
		t.Fatalf("an enclave's binding: %v", err)
	}
	p, _, e, g := testAttestGpuPlacement(1)
	if binding.gpuNonce = nonce; binding.verifyGpuPlacement(testAttestGpuSeller, p, DefaultAttestSettings(), e, testAttestGpuVerdict(g)) == nil {
		t.Fatal("an enclave's GPU passed without a commitment")
	}
}

// A driver with the hole of CVE-2026-65152 counts for no seller but Chutes,
// whose lines may go down to the one its machines have (owner decision
// 1703), and a driver above a line's lowest one is still not taken where it
// has the hole and the lowest has not.
func TestTeePlacementGpuDrivers(t *testing.T) {
	settings := DefaultAttestSettings()
	for _, test := range []struct {
		lowest   string
		others   bool
		chutes   bool
		measured map[string]bool
	}{
		{lowest: "595.112.13", others: true, chutes: true,
			measured: map[string]bool{"595.112.13": true, "595.120.01": true, "595.112.12": false, "595.91.07": false, "620.70.10": true, "620.70.09": false, "640.10.01": true, "610.40.02": false}},
		{lowest: "580.196.11", others: true, chutes: true,
			measured: map[string]bool{"580.196.11": true, "595.91.07": false, "595.112.13": true, "570.211.01": false, "580.95.05": false}},
		{lowest: "595.91.07", chutes: true,
			measured: map[string]bool{"595.91.07": true, "595.91.06": false, "595.104.02": true, "595.112.13": true, "580.196.11": false, "620.60.01": false, "620.70.10": true}},
		{lowest: "595.91.06"}, {lowest: "580.95.05"}, {lowest: "620.60.01"}, {lowest: "570.211.01"}, {lowest: "610.40.02"},
		{lowest: ""}, {lowest: "595.112"}, {lowest: "595.112.13.1"}, {lowest: "595.112.130"}, {lowest: "0595.112.13"}, {lowest: "595.112.1"}, {lowest: " 595.112.13"}, {lowest: "R595"},
	} {
		p, _, _, _ := testAttestGpuPlacement(1)
		p.GpuModel, p.GpuDriverMin = "b200", test.lowest
		if others, chutes := p.validGpuFloor(settings, false), p.validGpuFloor(settings, true); others != test.others || chutes != test.chutes {
			t.Errorf("a line from %q: others %t, Chutes %t, want %t, %t", test.lowest, others, chutes, test.others, test.chutes)
		}
		for driver, want := range test.measured {
			if got := p.permitsGpuVersion(&AttestGpuClaims{DriverVersion: driver, VbiosVersion: p.GpuVbiosReleases[0].Version}); got != want {
				t.Errorf("a line from %s takes %s: %t, want %t", test.lowest, driver, got, want)
			}
		}
	}
}

// The machines that a line may name, and the numbers of their GPUs that a
// model on them may use (owner decision 1705).
func TestTeePlacementGpuShapes(t *testing.T) {
	settings := DefaultAttestSettings()
	for _, test := range []struct {
		model, topology string
		count           uint32
		others, chutes  bool
		// the numbers a model may use, 1 to 8
		permits []int
	}{
		{model: "h200", topology: "ppcie", count: 8, others: true, chutes: true, permits: []int{8}},
		{model: "h200", topology: "ppcie", count: 7},
		{model: "h200", topology: "single", count: 1, others: true, permits: []int{1}},
		{model: "h200", topology: "single", count: 8},
		{model: "h200", topology: "mpt", count: 8},
		{model: "b200", topology: "mpt", count: 8, others: true, chutes: true, permits: []int{1, 2, 3, 4, 5, 6, 7, 8}},
		{model: "b300", topology: "mpt", count: 4, others: true, chutes: true, permits: []int{1, 2, 3, 4}},
		{model: "b300", topology: "mpt", count: 9},
		{model: "b200", topology: "ppcie", count: 8},
		{model: "b200", topology: "single", count: 8, chutes: true, permits: []int{1}},
		{model: "b200", topology: "mesh", count: 8},
		{model: "rtx-pro-6000", topology: "single", count: 8, others: true, chutes: true, permits: []int{1, 2, 3, 4, 5, 6, 7, 8}},
		{model: "rtx-pro-6000", topology: "mpt", count: 8},
		{model: "a100", topology: "single", count: 1},
	} {
		p, _, _, _ := testAttestGpuPlacement(8)
		p.GpuModel, p.GpuTopology, p.GpuCount = test.model, test.topology, test.count
		if test.topology != "ppcie" {
			p.GpuSwitchBiosReleases = nil
		}
		if test.model == "rtx-pro-6000" {
			p.GpuVbiosReleases[0].Release = ""
		}
		if others, chutes := p.validGpuFloor(settings, false), p.validGpuFloor(settings, true); others != test.others || chutes != test.chutes {
			t.Errorf("%d %s in %s: others %t, Chutes %t, want %t, %t", test.count, test.model, test.topology, others, chutes, test.others, test.chutes)
		}
		permits := []int(nil)
		for count := range 10 {
			if p.permitsGpuCount(count) {
				permits = append(permits, count)
			}
		}
		if (test.others || test.chutes) && !slices.Equal(permits, test.permits) {
			t.Errorf("%d %s in %s: a model may use %v, want %v", test.count, test.model, test.topology, permits, test.permits)
		}
	}
}

// A card without a published floor is taken with the VBIOS versions that
// the policy names, and one that has a floor never by its version alone.
func TestTeePlacementGpuNamedVbios(t *testing.T) {
	settings := DefaultAttestSettings()
	p, _, _, _ := testAttestGpuPlacement(1)
	p.GpuModel = "rtx-pro-6000"
	if p.validGpuFloor(settings, true) {
		t.Error("a release for a card that has none")
	}
	p.GpuVbiosReleases = []*ComputePolicyGpuVbiosRelease{{Version: "98.02.8D.00.01"}, {Version: "98.02.8D.00.02"}}
	if !p.validGpuFloor(settings, true) {
		t.Error("two versions named one by one")
	}
	for version, want := range map[string]bool{"98.02.8D.00.01": true, "98.02.8D.00.02": true, "98.02.8D.00.03": false, "98.02.8d.00.01": false, "": false} {
		if got := p.permitsGpuVersion(&AttestGpuClaims{DriverVersion: "595.112.13", VbiosVersion: version}); got != want {
			t.Errorf("VBIOS %q: %t, want %t", version, got, want)
		}
	}
	p.GpuVbiosReleases = nil
	if p.validGpuFloor(settings, true) || p.permitsGpuVersion(&AttestGpuClaims{DriverVersion: "595.112.13", VbiosVersion: "98.02.8D.00.01"}) {
		t.Error("nothing named, and the card was taken")
	}
	p.GpuModel, p.GpuVbiosReleases = "b200", []*ComputePolicyGpuVbiosRelease{{Version: "97.00.88.00.0f"}}
	if p.validGpuFloor(settings, true) || p.permitsGpuVersion(&AttestGpuClaims{DriverVersion: "595.112.13", VbiosVersion: "97.00.88.00.0f"}) {
		t.Error("a b200 by its VBIOS's version alone")
	}
}

// What a model may meet is said before its run, by the signed policy
// alone: the driver's hole while its machines may have it, others' cards in
// the machine where the model uses some of it, open links on a board of
// Hopper's. Nothing for machines without GPUs, and no broker's word changes
// it.
func TestTeeGpuNotesBeforeARun(t *testing.T) {
	entry := &InferCatalogEntry{Kind: InferCatalogKindTee, Provider: "chutes", Model: "named"}
	line := func(count uint32, profiles ...*ComputePolicyProfile) *ComputePolicy {
		return &ComputePolicy{Providers: []*ComputePolicyProvider{{
			Id: "chutes", Schemes: []string{ComputePolicySchemeChutesE2e}, Models: []*ComputePolicyModel{{Model: "named", GpuCount: count}}, Profiles: profiles,
		}}}
	}
	keys := func(kind InferCatalogKind, policy *ComputePolicy) []string {
		entry.Kind = kind
		found := []string{}
		for _, note := range inferGpuNotes(policy, entry) {
			if note.Text == "" || note.Key == AttestGpuNoteKeyDriver && !strings.Contains(note.Text, "Until Chutes updates it") {
				t.Errorf("the note %+v", note)
			}
			found = append(found, note.Key)
		}
		return found
	}
	board, _, _, _ := testAttestGpuPlacement(8)
	board.Id = "board"
	shared, _, _, _ := testAttestGpuPlacement(1)
	shared.Id, shared.GpuModel, shared.GpuTopology, shared.GpuCount = "shared", "b200", "mpt", 8
	old := *shared
	old.Id, old.GpuDriverMin = "old", "595.91.07"
	plain := &ComputePolicyProfile{Id: "plain"}
	revoked := line(1, &old, shared, board)
	revoked.Revoked.Profiles = []string{old.Id}
	for _, test := range []struct {
		name   string
		kind   InferCatalogKind
		policy *ComputePolicy
		want   []string
	}{
		{name: "a whole board of Hopper's", kind: InferCatalogKindTee, policy: line(8, plain, board), want: []string{AttestGpuNoteKeyMayBeUnencrypted}},
		{name: "a whole board of Blackwell's", kind: InferCatalogKindTee, policy: line(8, shared), want: []string{}},
		{name: "one card, which no board of Hopper's gives", kind: InferCatalogKindTee, policy: line(1, shared, board), want: []string{AttestGpuNoteKeyShared}},
		{name: "an old driver", kind: InferCatalogKindTee, policy: line(8, &old), want: []string{AttestGpuNoteKeyDriver}},
		{name: "one card and an old driver", kind: InferCatalogKindTee, policy: line(1, shared, &old), want: []string{AttestGpuNoteKeyDriver, AttestGpuNoteKeyShared}},
		{name: "the old driver's machines revoked", kind: InferCatalogKindTee, policy: revoked, want: []string{AttestGpuNoteKeyShared}},
		{name: "no GPU", kind: InferCatalogKindTee, policy: line(0, plain), want: []string{}},
		{name: "no TEE", kind: InferCatalogKindDirect, policy: line(1, &old, board), want: []string{}},
		{name: "no policy", kind: InferCatalogKindTee, want: []string{}},
	} {
		if got := keys(test.kind, test.policy); !slices.Equal(got, test.want) {
			t.Errorf("%s: %q, want %q", test.name, got, test.want)
		}
	}
}

// The pipeline signs the full mapping of cards, driver and VBIOS, and
// refuses it while the switch that keeps it from older releases is off.
func TestTeePlacementGpuPolicy(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	changes := testAttestFirstChanges()
	profile := changes.Providers[0].Profiles[0]
	p, _, _, _ := testAttestGpuPlacement(1)
	profile.GpuCount, profile.GpuModel = 1, "b200"
	profile.GpuDriverMin, profile.GpuTopology = p.GpuDriverMin, p.GpuTopology
	profile.GpuVbiosReleases = p.GpuVbiosReleases
	model := changes.Providers[0].Models[0]
	model.GpuCount = 1
	args := &ComputePolicyBuildArgs{Changes: changes}
	changes.Roots.NvidiaNras = []string{testAttestMeasured("nras certificate", 32)}
	builder.settings.SellerPolicySignable = false
	if _, err := builder.Build(args); err == nil {
		t.Fatal("signed before release gate")
	}
	builder.settings.SellerPolicySignable = true
	build, err := builder.Build(args)
	if err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, keys.release, ComputePolicyNamespace, build.Document)
	policy, err := keys.verifier(false).Verify(build.Document, signature, testAttestNow)
	if err != nil {
		t.Fatal(err)
	}
	got := policy.Provider(changes.Providers[0].Id).Profile(profile.Id)
	if !got.validGpuFloor(DefaultAttestSettings(), true) {
		t.Fatal("lost signed GPU floor")
	}
	gpu := &AttestGpuClaims{DriverVersion: p.GpuDriverMin, VbiosVersion: p.GpuVbiosReleases[0].Version}
	got.GpuVbiosReleases[0].Release = "1.2.0"
	if got.permitsGpuVersion(gpu) {
		t.Fatal("outdated Blackwell")
	}
	got.GpuVbiosReleases[0].Release = "1.2.1"
	if !got.permitsGpuVersion(gpu) {
		t.Fatal("exact Blackwell floor")
	}
	builder.settings.SellerPolicySignable = false
	if _, err := builder.CheckSignable(build.Document); err == nil {
		t.Fatal("reader gate lost on recheck")
	}
	builder.settings.SellerPolicySignable = true

	// a change of the model keeps how many cards it uses on the same pin, and names it for another
	change := func(providerModelId string, gpuCount uint32) (*ComputePolicyBuild, error) {
		return builder.Build(&ComputePolicyBuildArgs{Previous: build.Policy, Changes: &ComputePolicyChangeSet{Models: []*ComputePolicyModelChange{
			{Provider: "teetest", Model: model.Model, ProviderModelId: providerModelId, GpuCount: gpuCount}}}})
	}
	for _, test := range []struct {
		providerModelId string
		gpuCount        uint32
	}{{providerModelId: model.ProviderModelId}, {providerModelId: "chute-test-0002", gpuCount: 1}} {
		if changed, err := change(test.providerModelId, test.gpuCount); err != nil || changed.Policy.Provider("teetest").Models[0].GpuCount != 1 {
			t.Fatalf("the model at %s: %v", test.providerModelId, err)
		}
	}
	if _, err := change("chute-test-0002", 0); err == nil || !strings.Contains(err.Error(), "gpu_count must be there") {
		t.Fatalf("another chute without its count: %v", err)
	}

	profile.GpuVbiosReleases = append(profile.GpuVbiosReleases, profile.GpuVbiosReleases[0])
	if _, err := builder.Build(args); err == nil {
		t.Fatal("duplicate BIOS version")
	}
}

// Link simultaneous authenticated observations locally. Even the
// ordinary copy for attestation records omits the identifiers.
func TestTeePlacementGpuHostIdentity(t *testing.T) {
	_, _, _, gpus := testAttestGpuPlacement(1)
	cache := NewAttestPassCache(nil, nil)
	insert := func(chip string) *AttestPass {
		pass := &AttestPass{Result: &protocol.AttestationResult{InstanceId: chip, GpuIds: []string{gpus[0].Serial}}, ChipId: chip, Gpus: gpus, Expires: time.Now().Add(time.Minute)}
		cache.keep(pass, true)
		return pass
	}
	if insert("first").GpuSeenOnOtherChip || insert("first").GpuSeenOnOtherChip {
		t.Fatal("flagged one chip")
	}
	second := insert("second")
	if !second.GpuSeenOnOtherChip || len(second.ResultCopy().GetGpuIds()) != 0 || !slices.Equal(second.Result.GetGpuIds(), []string{gpus[0].Serial}) {
		t.Fatal("lost local flag or leaked identity")
	}
}

// A pass of before the device slept is no longer current, so a GPU moved to another machine meanwhile is on one chip:
// the pass stood by the time the device had slept, and the person was warned of a GPU seen on two.
func TestTeePlacementGpuHostIdentityEndsOverADevicesSleep(t *testing.T) {
	_, _, _, gpus := testAttestGpuPlacement(1)
	at := time.Now()
	clock := newTestAttestClock(at)
	settings := DefaultAttestSettings()
	cache := NewAttestPassCache(settings, clock)
	insert := func(chip string, now time.Time) *AttestPass {
		pass := &AttestPass{Result: &protocol.AttestationResult{InstanceId: chip, GpuIds: []string{gpus[0].Serial}}, ChipId: chip, Gpus: gpus, Expires: now.Add(settings.PassLifetime)}
		cache.keep(pass, true)
		return pass
	}
	insert("first", at)
	inside := testClockSlept(t, at, time.Minute, settings.PassLifetime-2*time.Minute)
	clock.Set(inside)
	if !insert("second", inside).GpuSeenOnOtherChip {
		t.Fatal("a GPU on two chips a minute inside the pass was not flagged")
	}
	cache.Forget("", "second")
	woke := testClockSlept(t, at, 2*time.Minute, time.Hour)
	clock.Set(woke)
	if insert("third", woke).GpuSeenOnOtherChip {
		t.Fatal("a pass of before the device slept an hour still flagged its GPU")
	}
}
