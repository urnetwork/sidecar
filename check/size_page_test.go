//go:build sidecar_check

// make size's sidecar_page js leg (§18.10, §4.9; owner decision 794): ur.io's page Worker's main, sdk's
// cmd/sidecarwasm built GOOS=js -tags sidecar_page, stripped, against its gate, the size spike's measured stripped size
// plus its margin. Unlike the sidecar_http leg's probe, which keeps the root's whole exported surface alive and reads
// high, this builds the main itself, since the spike measured the main and the gate stands on that figure. The
// verdict and the spike's record are read here, which make check runs; the build is make size's (size_gate_test.go),
// and the spike's own run is make page-leg-spike's (page_leg_spike_test.go).

package check

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Names a record of the spike's to hold to the rule in the place of this checkout's, before a maintainer commits it.
const pageLegSpikeRecordEnvironment = "SIDECAR_PAGE_LEG_SPIKE_RECORD"

// The page Worker's main, from the sibling sdk.
const (
	sidecarPageMainModule    = "sdk/js"
	sidecarPageMainPattern   = "./cmd/sidecarwasm"
	sidecarPageMainDirectory = "sdk/js/cmd/sidecarwasm"
)

// The spike's record, check/testdata/page_leg_spike.json (HARN-M13-01; §18.10's size spike): what was built, how it
// measured, and the gate the measurement sets.
type pageLegSpike struct {
	Version int `json:"version"`
	// the day it was measured and the toolchain that built it
	Date string `json:"date"`
	Go   string `json:"go"`
	// why it was measured: what the main gained or lost since the measurement before it
	Reason string `json:"reason"`
	// what was built: the main's package, its target and tags, and the flags its stripped build took
	Main                string   `json:"main"`
	Goos                string   `json:"goos"`
	Goarch              string   `json:"goarch"`
	Tags                []string `json:"tags"`
	StrippedLinkerFlags string   `json:"stripped_linker_flags"`
	// the environment Node ran each build with, the page Worker's loader's
	NodeGoEnv map[string]string `json:"node_go_env"`
	Node      string            `json:"node"`
	// the full connect client's build and the C17-shaped one
	Builds []*pageLegSpikeBuild `json:"builds"`
	// a tool-using turn's linear memory
	Turn *pageLegSpikeTurn `json:"turn"`
	// which client the page leg takes, and why
	Choice string `json:"choice"`
	// the gate: the full build's stripped size plus the margin, rounded up
	GateMarginPercent int64 `json:"gate_margin_percent"`
	GateByteCount     int64 `json:"gate_byte_count"`
}

// One build the spike measured.
type pageLegSpikeBuild struct {
	// full or c17
	Name string `json:"name"`
	// what its connect client is
	Client              string `json:"client"`
	UnstrippedByteCount int64  `json:"unstripped_byte_count"`
	StrippedByteCount   int64  `json:"stripped_byte_count"`
	// gVisor's packages in its closure
	GvisorPackageCount int `json:"gvisor_package_count"`
	// from the module's bytes to the main publishing its global, each run, and their median
	StartMilliseconds       []float64 `json:"start_milliseconds"`
	StartMedianMilliseconds float64   `json:"start_median_milliseconds"`
	// linear memory once the main has published its global
	BootLinearMemoryByteCount int64 `json:"boot_linear_memory_byte_count"`
}

// The spike's tool-using turn.
type pageLegSpikeTurn struct {
	Measured bool `json:"measured"`
	// what ran, or why nothing did
	What string `json:"what"`
	// the turn program's own size, unstripped, whose data its linear memory holds beside the heap
	ProgramUnstrippedByteCount int64 `json:"program_unstripped_byte_count,omitempty"`
	// linear memory once the turn ended, and the Go heap the program read then
	LinearMemoryByteCount int64 `json:"linear_memory_byte_count,omitempty"`
	HeapInUseByteCount    int64 `json:"heap_in_use_byte_count,omitempty"`
	HeapSysByteCount      int64 `json:"heap_sys_byte_count,omitempty"`
}

// The build of that name, or nil.
func (self *pageLegSpike) build(name string) *pageLegSpikeBuild {
	for _, build := range self.Builds {
		if build.Name == name {
			return build
		}
	}
	return nil
}

// The gate a stripped size and a margin set: the size plus margin percent of it, rounded up.
func pageLegGateByteCount(strippedByteCount int64, marginPercent int64) int64 {
	return (strippedByteCount*(100+marginPercent) + 99) / 100
}

// The spike's record from the root module.
func (self *repository) readPageLegSpike() (*pageLegSpike, error) {
	return readPageLegSpikeFile(filepath.Join(self.moduleDirectory, filepath.FromSlash(self.settings.sidecarPageSpikePath)))
}

// A record of the spike's at path.
func readPageLegSpikeFile(path string) (*pageLegSpike, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	spike := &pageLegSpike{}
	if err := json.Unmarshal(data, spike); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return spike, nil
}

// Why the record sets no gate; nothing where it sets one. A baseline is one whole measurement: the full build's bytes,
// beside what the spike read of that same build and why it was measured (§18.10; QD-1723). A size alone is none, however
// it was come by: an estimate or a rounded figure has no unstripped build, no starts and no memory of its own.
func (self *pageLegSpike) baselineFindings(settings *checkSettings) []string {
	findings := []string{}
	want := func(held bool, format string, arguments ...any) {
		if !held {
			findings = append(findings, findingf(format, arguments...))
		}
	}
	want(strings.TrimSpace(self.Reason) != "", "the record gives no reason for its measurement: say what changed since the one before it (§18.10)")
	_, dateErr := time.Parse(time.DateOnly, self.Date)
	want(dateErr == nil && self.Go != "" && self.Node != "", "the record does not say when, and with which Go and Node, it was measured (§18.10)")
	want(self.GateMarginPercent == settings.sidecarPageGateMarginPercent, "the record's margin is %d%%, and §18.10 sets %d%%",
		self.GateMarginPercent, settings.sidecarPageGateMarginPercent)
	full := self.build("full")
	if full == nil || full.StrippedByteCount <= 0 {
		return append(findings, findingf("the record has no measured stripped size of the full build: run make page-leg-spike (§18.10)"))
	}
	want(full.StrippedByteCount < full.UnstrippedByteCount && len(full.StartMilliseconds) == settings.sidecarPageSpikeStartRunCount &&
		0 < full.BootLinearMemoryByteCount && 0 < full.GvisorPackageCount && self.Turn != nil && self.Turn.Measured && 0 < self.Turn.LinearMemoryByteCount,
		"the record's %d B stripped is no measurement: the full build's unstripped size, its %d starts, its memory and its turn's are not all beside it; run make page-leg-spike (§18.10)",
		full.StrippedByteCount, settings.sidecarPageSpikeStartRunCount)
	gate := pageLegGateByteCount(full.StrippedByteCount, settings.sidecarPageGateMarginPercent)
	want(self.GateByteCount == gate, "the record's gate is %d B, and its %d B stripped plus %d%%, rounded up, is %d B (§18.10)",
		self.GateByteCount, full.StrippedByteCount, settings.sidecarPageGateMarginPercent, gate)
	return findings
}

// §18.10's gate: past it fails, so exactly the gate passes.
func (self *checkSettings) sidecarPageSizeFindings(byteCount int64) []string {
	if byteCount > self.sidecarPageMaxByteCount {
		return []string{findingf("the sidecar_page js leg's main is %d B stripped, over its %d B gate, the size spike's measured stripped size plus %d%% (§18.10; owner decision 794)",
			byteCount, self.sidecarPageMaxByteCount, self.sidecarPageGateMarginPercent)}
	}
	return nil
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
	full := spike.build("full")
	if full == nil || full.StrippedByteCount <= 0 {
		t.Fatalf("%s records no full build's stripped size", settings.sidecarPageSpikePath)
	}
	if settings.sidecarPageGateMarginPercent != 10 || spike.GateMarginPercent != settings.sidecarPageGateMarginPercent {
		t.Errorf("the margin is %d%% here and %d%% in the record, and §18.10 sets 10%%", settings.sidecarPageGateMarginPercent, spike.GateMarginPercent)
	}
	gate := pageLegGateByteCount(full.StrippedByteCount, settings.sidecarPageGateMarginPercent)
	if settings.sidecarPageMaxByteCount != gate || spike.GateByteCount != gate {
		t.Errorf("the gate is %d B here and %d B in the record, and the spike's %d B stripped plus %d%% is %d B",
			settings.sidecarPageMaxByteCount, spike.GateByteCount, full.StrippedByteCount, settings.sidecarPageGateMarginPercent, gate)
	}
	if spike.Goos != "js" || spike.Goarch != "wasm" || len(spike.Tags) != 1 || spike.Tags[0] != sidecarPageTag ||
		spike.StrippedLinkerFlags != settings.sidecarPageLinkerFlags || !strings.HasSuffix(spike.Main, "/js/cmd/sidecarwasm") {
		t.Errorf("the spike measured %s on %s/%s tags %v stripped with %q, not the page leg's main as its gate builds it",
			spike.Main, spike.Goos, spike.Goarch, spike.Tags, spike.StrippedLinkerFlags)
	}
	c17 := spike.build("c17")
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
	if gate := pageLegGateByteCount(1000, 10); gate != 1100 {
		t.Errorf("1000 B plus 10%% is %d B", gate)
	}
	if gate := pageLegGateByteCount(1001, 10); gate != 1102 {
		t.Errorf("1001 B plus 10%%, rounded up, is %d B", gate)
	}
}

// The record is a whole measurement with its reason, and its gate is that measurement's own. It asks nothing of the
// settings' gate, which moves with the record in one commit (TestPageLegGateIsTheSpikePlusItsMargin).
func TestPageLegRecordSetsItsGate(t *testing.T) {
	settings := defaultCheckSettings()
	path := filepath.Join("..", filepath.FromSlash(settings.sidecarPageSpikePath))
	if other := os.Getenv(pageLegSpikeRecordEnvironment); other != "" {
		path = other
	}
	spike, err := readPageLegSpikeFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if findings := spike.baselineFindings(settings); len(findings) != 0 {
		t.Fatal(strings.Join(findings, "\n"))
	}
	t.Logf("%d B stripped, measured on %s, sets a gate of %d B", spike.build("full").StrippedByteCount, spike.Date, spike.GateByteCount)
}

// A record without its reason, with a size nothing was measured beside, or with a gate of another size sets none.
func TestPageLegBaselineNeedsItsWholeMeasurement(t *testing.T) {
	settings := defaultCheckSettings()
	measured := func() *pageLegSpike {
		return &pageLegSpike{
			Date: "2026-12-22", Go: "go1.27.5", Node: "v24.19.0", Reason: "a synthetic part was added",
			GateMarginPercent: 10, GateByteCount: 1102,
			Builds: []*pageLegSpikeBuild{{Name: "full", UnstrippedByteCount: 1200, StrippedByteCount: 1001, GvisorPackageCount: 1,
				StartMilliseconds: make([]float64, settings.sidecarPageSpikeStartRunCount), BootLinearMemoryByteCount: 1}},
			Turn: &pageLegSpikeTurn{Measured: true, What: "a synthetic turn", LinearMemoryByteCount: 1},
		}
	}
	wantFindings(t, measured().baselineFindings(settings))
	for _, c := range []struct {
		change func(*pageLegSpike)
		want   string
	}{
		{change: func(spike *pageLegSpike) { spike.Reason = " " }, want: "gives no reason"},
		{change: func(spike *pageLegSpike) { spike.Date = "" }, want: "does not say when"},
		{change: func(spike *pageLegSpike) { spike.GateMarginPercent = 12 }, want: "margin is 12%"},
		{change: func(spike *pageLegSpike) { spike.Builds = nil }, want: "no measured stripped size"},
		{change: func(spike *pageLegSpike) { spike.build("full").UnstrippedByteCount = 0 }, want: "is no measurement"},
		{change: func(spike *pageLegSpike) { spike.build("full").StartMilliseconds = nil }, want: "is no measurement"},
		{change: func(spike *pageLegSpike) { spike.Turn = nil }, want: "is no measurement"},
		{change: func(spike *pageLegSpike) { spike.GateByteCount = 1100 }, want: "is 1102 B"},
	} {
		spike := measured()
		c.change(spike)
		wantFindings(t, spike.baselineFindings(settings), c.want)
	}
}
