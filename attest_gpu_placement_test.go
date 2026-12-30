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
		GpuDriverMin:     "570.86.15",
		GpuVbiosReleases: []*ComputePolicyGpuVbiosRelease{{Version: "97.00.88.00.0f", Release: "1.8.0"}},
	}
	if count == 1 {
		profile.GpuTopology = "single"
	}
	nonce := attestChutesGpuNonce([]byte("synthetic challenge"), []byte("instance key"))
	binding := &attestBinding{gpuNonce: nonce[:]}
	evidence := &AttestGpuEvidence{}
	gpus := []*AttestGpuClaims{}
	for i := range count {
		raw := []byte(fmt.Sprintf("report-%d", i))
		evidence.Items = append(evidence.Items, &AttestGpuEvidenceItem{Evidence: base64.StdEncoding.EncodeToString(raw)})
		binding.gpuReports = append(binding.gpuReports, sha256.Sum256(raw))
		gpus = append(gpus, &AttestGpuClaims{Index: i, Serial: fmt.Sprintf("device-%d", i), Model: profile.GpuModel, DriverVersion: "570.86.16", VbiosVersion: "97.00.88.00.0f", topology: profile.GpuTopology})
	}
	return profile, binding, evidence, gpus
}

// Every committed report, driver and VBIOS must agree, including the
// final GPU of an eight-device machine.
func TestTeePlacementGpuBinding(t *testing.T) {
	settings := DefaultAttestSettings()
	for _, n := range []int{1, 8} {
		p, b, e, g := testAttestGpuPlacement(n)
		check := func() error { return b.verifyGpuPlacement(p, settings, e, g) }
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
			{target: &last.DriverVersion, bad: "570.86.14"},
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
		if b.verifyGpuPlacement(p, settings, e, g[:n-1]) == nil {
			t.Fatal("accepted missing GPU")
		}
		if n > 1 {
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

// Chutes' CPU report commits to no GPU report, which alone is no refusal
// (owner decision 1684). Each other check refuses as it does with one.
func TestTeePlacementGpuWithoutCommitment(t *testing.T) {
	settings := DefaultAttestSettings()
	type world struct {
		profile  *ComputePolicyProfile
		binding  *attestBinding
		evidence *AttestGpuEvidence
		gpus     []*AttestGpuClaims
	}
	open := func(n int) *world {
		p, b, e, g := testAttestGpuPlacement(n)
		b.gpuReports, b.gpuPlacementByProvider = nil, true
		return &world{profile: p, binding: b, evidence: e, gpus: g}
	}
	check := func(w *world) error { return w.binding.verifyGpuPlacement(w.profile, settings, w.evidence, w.gpus) }
	for _, n := range []int{1, 8} {
		if w := open(n); check(w) != nil || !w.binding.gpuPlacementUnproven() {
			t.Fatalf("%d GPUs of a scheme without a commitment: %v", n, check(w))
		}
		for name, edit := range map[string]func(w *world){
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
			"an old driver":           func(w *world) { w.gpus[n-1].DriverVersion = "570.86.14" },
			"an unlisted VBIOS":       func(w *world) { w.gpus[n-1].VbiosVersion = "97.00.88.00.10" },
			"an old VBIOS":            func(w *world) { w.profile.GpuVbiosReleases[0].Release = "1.7.1" },
			"no floor":                func(w *world) { w.profile.GpuDriverMin = "" },
			"more GPUs than measured": func(w *world) { w.profile.GpuCount += 1 },
		} {
			w := open(n)
			edit(w)
			if check(w) == nil {
				t.Errorf("%d GPUs: accepted %s", n, name)
			}
		}
	}
	w := open(8)
	w.gpus[7].Serial = w.gpus[0].Serial
	if check(w) == nil {
		t.Error("accepted one serial twice")
	}
	w = open(8)
	w.evidence.Items[7] = w.evidence.Items[0]
	if check(w) == nil {
		t.Error("accepted one report twice")
	}

	// a commitment that is there counts under this scheme as under any, and one that is wrong is no missing one
	_, bound, _, _ := testAttestGpuPlacement(8)
	for name, reports := range map[string][][sha256.Size]byte{
		"none of the reports": {},
		"seven of eight":      bound.gpuReports[:7],
		"another's report":    append(slices.Clone(bound.gpuReports[:7]), sha256.Sum256([]byte("elsewhere"))),
	} {
		w = open(8)
		w.binding.gpuReports = reports
		if check(w) == nil || w.binding.gpuPlacementUnproven() {
			t.Errorf("accepted a commitment to %s", name)
		}
	}
	w = open(8)
	w.binding.gpuReports = bound.gpuReports
	if err := check(w); err != nil || w.binding.gpuPlacementUnproven() {
		t.Errorf("the reports the CPU committed to: %v", err)
	}
}

// Only Chutes' scheme leaves the placement to its provider, by this code
// and nothing the policy or the evidence says.
func TestTeePlacementGpuSchemeAloneIsLenient(t *testing.T) {
	for _, scheme := range computePolicySchemes {
		if AttestScheme(scheme).gpuPlacementByProvider() != (scheme == ComputePolicySchemeChutesE2e) {
			t.Errorf("%s", scheme)
		}
	}
	nonce := bytes.Repeat([]byte{7}, 32)
	binding, err := attestChutesBinding(&ComputePolicyProvider{Id: "chutes"}, &AttestExpected{E2ePublicKey: []byte("an instance's key")}, nonce, [sha256.Size]byte{1})
	if err != nil || !binding.gpuPlacementUnproven() || binding.gpuReports != nil {
		t.Fatalf("Chutes' binding: %v", err)
	}
	binding, err = attestEnclaveBinding(AttestSchemeEnclaveSession, &AttestExpected{BootstrapSha256: bytes.Repeat([]byte{5}, sha256.Size), ExchangeHash: bytes.Repeat([]byte{3}, sha256.Size)}, nonce)
	if err != nil || binding.gpuPlacementByProvider || binding.gpuPlacementUnproven() || binding.gpuNonce != nil {
		t.Fatalf("an enclave's binding: %v", err)
	}
	p, _, e, g := testAttestGpuPlacement(1)
	if binding.gpuNonce = nonce; binding.verifyGpuPlacement(p, DefaultAttestSettings(), e, g) == nil {
		t.Fatal("an enclave's GPU passed without a commitment")
	}
}

// What a model may meet is said before its run, by the signed policy
// alone: nothing for machines without GPUs or for a scheme that has a
// commitment, and no broker's word changes it.
func TestTeeGpuNotesBeforeARun(t *testing.T) {
	entry := &InferCatalogEntry{Kind: InferCatalogKindTee, Provider: "chutes"}
	keys := func(kind InferCatalogKind, schemes []string, profiles ...*ComputePolicyProfile) []string {
		policy := &ComputePolicy{Providers: []*ComputePolicyProvider{{Id: "chutes", Schemes: schemes, Profiles: profiles}}}
		entry.Kind = kind
		found := []string{}
		for _, note := range inferGpuNotes(policy, entry) {
			if note.Text == "" || note.Key == AttestGpuNoteKeyPlacement && !strings.HasSuffix(note.Text, "we rely on Chutes.") {
				t.Errorf("the note %+v", note)
			}
			found = append(found, note.Key)
		}
		return found
	}
	single, _, _, _ := testAttestGpuPlacement(1)
	eight, _, _, _ := testAttestGpuPlacement(8)
	eight.Id = "eight"
	chutes, plain := []string{ComputePolicySchemeChutesE2e}, &ComputePolicyProfile{Id: "plain"}
	for _, test := range []struct {
		name string
		got  []string
		want []string
	}{
		{name: "one GPU", got: keys(InferCatalogKindTee, chutes, plain, single), want: []string{AttestGpuNoteKeyPlacement}},
		{name: "eight GPUs", got: keys(InferCatalogKindTee, chutes, single, eight), want: []string{AttestGpuNoteKeyPlacement, AttestGpuNoteKeyMayBeUnencrypted}},
		{name: "no GPU", got: keys(InferCatalogKindTee, chutes, plain), want: []string{}},
		{name: "a scheme with a commitment", got: keys(InferCatalogKindTee, []string{"another-e2e-v1"}, single), want: []string{}},
		{name: "no TEE", got: keys(InferCatalogKindDirect, chutes, single), want: []string{}},
	} {
		if !slices.Equal(test.got, test.want) {
			t.Errorf("%s: %q, want %q", test.name, test.got, test.want)
		}
	}
	entry.Kind = InferCatalogKindTee
	revoked := &ComputePolicy{
		Providers: []*ComputePolicyProvider{{Id: "chutes", Schemes: chutes, Profiles: []*ComputePolicyProfile{single, eight}}},
		Revoked:   ComputePolicyRevoked{Profiles: []string{eight.Id}},
	}
	if notes := inferGpuNotes(revoked, entry); len(notes) != 1 || notes[0].Key != AttestGpuNoteKeyPlacement {
		t.Errorf("eight GPUs whose profile is revoked: %+v", notes)
	}
	if notes := inferGpuNotes(nil, entry); notes != nil {
		t.Errorf("no policy: %+v", notes)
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
	if !got.validGpuFloor(DefaultAttestSettings()) {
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
