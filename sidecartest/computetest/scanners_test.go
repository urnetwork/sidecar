//go:build !js

package computetest_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A day's scan of a pin is clean until a finding is set at that commit, compares the default branch with the pin, and
// refuses a scanner or a tree it was not given; a failing scan counts.
func TestFakeSkillScannersReportAtACommit(t *testing.T) {
	scanners := computetest.NewFakeSkillScanners(nil)
	pack := newPack(t, computetest.FakePackStack, "/markers")
	digest, err := pack.Files.Digest()
	if err != nil {
		t.Fatal(err)
	}
	pin := sidecar.ProgramFeaturedSource{Name: pack.Name, Repository: pack.Repo, Commit: packCommit, TreeSha256: digest}
	branch := &computetest.FakeDefaultBranch{Commit: "ab" + packCommit[2:], Files: pack.At(3)}
	clean, err := scanners.Observe(pin, pack.Files, branch)
	if err != nil || len(clean.Scans) != 2 || clean.Scans[0].Security || clean.Scans[1].Security || len(clean.Signals) != 0 {
		t.Fatalf("a clean day reads %+v: %v", clean, err)
	}
	scanners.Find(computetest.FakeScannerSkills, packCommit)
	found, err := scanners.Observe(pin, pack.Files, branch)
	if err != nil || found.Scans[0].Security || !found.Scans[1].Security {
		t.Fatalf("a finding reads %+v: %v", found, err)
	}
	gone, err := scanners.Observe(pin, pack.Files, &computetest.FakeDefaultBranch{})
	if err != nil || gone.Current == nil || len(gone.Signals) != 1 || gone.Signals[0] != "dead-repository" {
		t.Fatalf("a repository that is gone reads %+v: %v", gone, err)
	}
	bundle, err := computetest.FakeObservationBundle(found)
	var rows []map[string]any
	if err != nil || json.Unmarshal(bundle, &rows) != nil || len(rows) != 1 || len(rows[0]) != 8 {
		t.Fatalf("the bundle reads %s: %v", bundle, err)
	}
	scanners.Fail(computetest.FakeScannerMcp, packCommit, 1)
	if _, err := scanners.Observe(pin, pack.Files, branch); !errors.Is(err, computetest.ErrFakeScannerFailed) || scanners.FailedCount() != 1 {
		t.Fatalf("a failing scanner: %v", err)
	}
	if err := scanners.Err(); err != nil || len(scanners.Calls()) != 6 {
		t.Fatalf("%d scans: %v", len(scanners.Calls()), err)
	}
	if _, err := scanners.Scan(computetest.FakeScannerMcp, pin, pack.At(1)); !errors.Is(err, computetest.ErrFakeScannerTree) {
		t.Fatal(err)
	}
	if _, err := scanners.Scan("unheard-of", pin, pack.Files); !errors.Is(err, computetest.ErrFakeScannerUnscripted) || scanners.Err() == nil {
		t.Fatal(err)
	}
	for _, set := range []func(scanners *computetest.FakeSkillScanners){
		func(scanners *computetest.FakeSkillScanners) { scanners.Find("unheard-of", packCommit) },
		func(scanners *computetest.FakeSkillScanners) { scanners.Fail("unheard-of", packCommit, 1) },
	} {
		other := computetest.NewFakeSkillScanners(nil)
		if set(other); !errors.Is(other.Err(), computetest.ErrFakeScannerUnscripted) {
			t.Fatalf("a finding set on no scanner: %v", other.Err())
		}
	}
}
