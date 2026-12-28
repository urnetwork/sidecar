//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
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
		if strings.Contains((&AttestPass{Gpus: g}).GpuWarning(), "unencrypted") != (n == 8) {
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
