//go:build !js

package computetest

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The fake's newest round verifies under the settings it gives a device and a broker, a round grown old does not, and
// drand's own chain refuses it.
func TestFakeBeaconRoundsVerifyUnderTheFakesSettings(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	evidence, err := NewFakeTeeEvidence(&FakeTeeEvidenceArgs{Seed: t.Name(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer evidence.Close()
	settings := evidence.AttestSettings()
	beacon, err := sidecar.NewAttestBeacon(settings)
	if err != nil {
		t.Fatal(err)
	}
	round, err := evidence.Beacon().Latest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := beacon.Verify(round, clock.Now()); err != nil {
		t.Fatalf("the newest round: %v", err)
	}
	if _, err := beacon.Verify(round, clock.Now().Add(settings.BeaconMaxAge+time.Minute)); err == nil {
		t.Fatal("a round past its age verifies")
	}
	drand, err := sidecar.NewAttestBeacon(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := drand.VerifySignature(round); err == nil {
		t.Fatal("drand's chain signed the fake's round")
	}
	if reads := evidence.Beacon().Reads(); reads != 1 {
		t.Fatalf("the beacon counts %d reads, wanted 1", reads)
	}
}
