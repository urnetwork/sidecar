//go:build sidecar_check

// make size's sidecar_page js leg (§18.10, §4.9; owner decision 794): ur.io's page Worker's main, sdk's
// cmd/sidecarwasm built GOOS=js -tags sidecar_page, stripped, against its gate, the size spike's measured stripped size
// plus its margin. Unlike the sidecar_http leg's probe, which keeps the root's whole exported surface alive and reads
// high, this builds the main itself, since the spike measured the main and the gate stands on that figure. The
// verdict and the spike's record are read here, which make check runs; the build is make size's (size_gate_test.go),
// and the spike's own run is make page-leg-spike's (page_leg_spike_test.go).

package check

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/pagesize"
)

// The page Worker's main, from the sibling sdk.
const (
	sidecarPageMainModule    = "sdk/js"
	sidecarPageMainPattern   = "./cmd/sidecarwasm"
	sidecarPageMainDirectory = "sdk/js/cmd/sidecarwasm"
)

// The spike's record and its rule, which the end-to-end suite holds a record to as well (sidecartest/pagesize).
type (
	pageLegSpike      = pagesize.Record
	pageLegSpikeBuild = pagesize.Build
	pageLegSpikeTurn  = pagesize.Turn
)

// The page's rule under these settings.
func (self *checkSettings) sidecarPageRule() *pagesize.Rule {
	return &pagesize.Rule{MaxByteCount: self.sidecarPageMaxByteCount, MarginPercent: self.sidecarPageGateMarginPercent, StartRunCount: self.sidecarPageSpikeStartRunCount}
}

// The spike's record from the root module.
func (self *repository) readPageLegSpike() (*pageLegSpike, error) {
	return pagesize.ReadRecord(filepath.Join(self.moduleDirectory, filepath.FromSlash(self.settings.sidecarPageSpikePath)))
}

// §18.10's gate: past it fails, so exactly the gate passes.
func (self *checkSettings) sidecarPageSizeFindings(byteCount int64) []string {
	return self.sidecarPageRule().SizeFindings(byteCount)
}

// Builds the page Worker's main on the page leg with linkerFlags, none for an unstripped build, and overlay, empty for
// none, and answers its size and where it is.
func (self *repository) buildSidecarPageMain(t testing.TB, linkerFlags string, overlay string) (int64, string) {
	t.Helper()
	directory := self.siblingPath(sidecarPageMainModule)
	binaryPath := filepath.Join(t.TempDir(), "sidecar.wasm")
	arguments := []string{"build", "-tags=" + sidecarPageTag, "-o", binaryPath}
	if linkerFlags != "" {
		arguments = append(arguments, "-ldflags="+linkerFlags)
	}
	if overlay != "" {
		arguments = append(arguments, "-overlay="+overlay)
	}
	environment := goEnvironment("GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0")
	if _, err := runGo(directory, environment, append(arguments, sidecarPageMainPattern)...); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	return info.Size(), binaryPath
}

// The page Worker's main, stripped as its gate reads it.
func (self *repository) measureSidecarPage(t testing.TB, overlay string) int64 {
	t.Helper()
	byteCount, _ := self.buildSidecarPageMain(t, self.settings.sidecarPageLinkerFlags, overlay)
	return byteCount
}

// The verdict at its edges, and the gate's own figures: §18.10's margin over the spike's full build, which the record
// states the same way.
func TestPageLegGateIsTheSpikePlusItsMargin(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	settings := repository.settings
	wantFindings(t, settings.sidecarPageSizeFindings(settings.sidecarPageMaxByteCount))
	spike, err := repository.readPageLegSpike()
	if err != nil {
		t.Fatal(err)
	}
	wantFindings(t, spike.BaselineFindings(settings.sidecarPageRule()))
	full := spike.Build("full")
	if full == nil || full.StrippedByteCount <= 0 {
		t.Fatalf("%s records no full build's stripped size", settings.sidecarPageSpikePath)
	}
	if settings.sidecarPageGateMarginPercent != 10 || spike.GateMarginPercent != settings.sidecarPageGateMarginPercent {
		t.Errorf("the margin is %d%% here and %d%% in the record, and §18.10 sets 10%%", settings.sidecarPageGateMarginPercent, spike.GateMarginPercent)
	}
	gate := pagesize.GateByteCount(full.StrippedByteCount, settings.sidecarPageGateMarginPercent)
	if settings.sidecarPageMaxByteCount != gate || spike.GateByteCount != gate {
		t.Errorf("the gate is %d B here and %d B in the record, and the spike's %d B stripped plus %d%% is %d B",
			settings.sidecarPageMaxByteCount, spike.GateByteCount, full.StrippedByteCount, settings.sidecarPageGateMarginPercent, gate)
	}
	if spike.Goos != "js" || spike.Goarch != "wasm" || len(spike.Tags) != 1 || spike.Tags[0] != sidecarPageTag ||
		spike.StrippedLinkerFlags != settings.sidecarPageLinkerFlags || !strings.HasSuffix(spike.Main, "/js/cmd/sidecarwasm") {
		t.Errorf("the spike measured %s on %s/%s tags %v stripped with %q, not the page leg's main as its gate builds it",
			spike.Main, spike.Goos, spike.Goarch, spike.Tags, spike.StrippedLinkerFlags)
	}
	c17 := spike.Build("c17")
	if c17 == nil || c17.GvisorPackageCount != 0 || full.GvisorPackageCount == 0 || c17.StrippedByteCount <= 0 {
		t.Errorf("the record lacks the C17-shaped build beside the full one, with no gVisor package where the full one has them")
	}
	if spike.Turn == nil || spike.Turn.What == "" {
		t.Errorf("the record says nothing of the tool-using turn")
	}
}

// One byte past the gate fails, naming the decision that set it.
func TestSizeFailsOnSidecarPageOverItsGate(t *testing.T) {
	settings := defaultCheckSettings()
	findings := settings.sidecarPageSizeFindings(settings.sidecarPageMaxByteCount + 1)
	wantFindings(t, findings, fmt.Sprintf("over its %d B gate", settings.sidecarPageMaxByteCount))
	if len(findings) == 1 && !strings.Contains(findings[0], "owner decision 794") {
		t.Errorf("the finding does not name the decision its gate stands on: %v", findings)
	}
	if gate := pagesize.GateByteCount(1000, 10); gate != 1100 {
		t.Errorf("1000 B plus 10%% is %d B", gate)
	}
	if gate := pagesize.GateByteCount(1001, 10); gate != 1102 {
		t.Errorf("1001 B plus 10%%, rounded up, is %d B", gate)
	}
}
