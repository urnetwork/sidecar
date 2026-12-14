//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension

// FS-148 on T2: the registered main case and its forged case (fs148.go). TestFs148 and TestFs148Forged are the
// convention's tests, each case under every rule §22.8 gives it; the others run one schedule fixed, on a fresh Net.

package fault

import (
	"testing"
)

func TestFs148(t *testing.T) {
	RunRow(t, "FS-148", "", nil)
}

func TestFs148Forged(t *testing.T) {
	RunRow(t, "FS-148", "forged", nil)
}

func TestFs148UnpairedIslandReachesNothing(t *testing.T) {
	registration := Lookup("FS-148", "", TierT2)
	if registration == nil {
		t.Fatal("FS-148 has no T2 builder registered")
	}
	RunTest(t, registration.Build(nil), nil)
}

func TestFs148PairedIslandsReach(t *testing.T) {
	RunTest(t, Fs148PairedIslandsReach(nil), nil)
}

func TestFs148SubstitutedKeyAdmitsNothing(t *testing.T) {
	registration := Lookup("FS-148", "forged", TierT2)
	if registration == nil {
		t.Fatal("FS-148's forged case has no T2 builder registered")
	}
	RunTest(t, registration.Build(nil), nil)
}

func TestFs148HonestKeysPair(t *testing.T) {
	RunTest(t, Fs148HonestKeysPair(nil), nil)
}

func TestFs148TwinsAreNamed(t *testing.T) {
	for _, caseName := range []string{"", "forged"} {
		schedule := Lookup("FS-148", caseName, TierT2).Build(nil)
		if schedule.Twin == nil || schedule.Refuses == "" {
			t.Fatalf("FS-148's %q refusal schedule names no twin", caseName)
		}
		if twin := schedule.Twin(nil); twin.Refuses != "" || twin.Forged {
			t.Fatalf("FS-148's %q twin refuses %q, forged %t", caseName, twin.Refuses, twin.Forged)
		}
		if schedule.Forged != (caseName == "forged") {
			t.Fatalf("FS-148's %q schedule is forged %t", caseName, schedule.Forged)
		}
	}
}
