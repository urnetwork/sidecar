// The size rule of ur.io's page Worker (DESIGN §18.10; owner decisions 794 and 1492, QD-1723): the record a measurement leaves,
// what makes one a baseline, and the verdict on a build at the owner's limit. check/'s size rules and spike and the end-to-end
// test hold the page to this one reading. It builds and measures nothing, and imports nothing of ur's.
package pagesize

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The rule's own numbers, which check's settings hold.
type Rule struct {
	// The largest stripped and packed build that passes, which only the owner raises (decision 1492).
	MaxByteCount int64
	// How many times a measurement starts each build in Node.
	StartRunCount int
}

// A measurement's record, check/testdata/page_leg_spike.json's form (HARN-M13-01; §18.10's size spike): what was built,
// and how it measured.
type Record struct {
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
	Builds []*Build `json:"builds"`
	// a tool-using turn's linear memory
	Turn *Turn `json:"turn"`
	// which client the page leg takes, and why
	Choice string `json:"choice"`
}

// One build a measurement made.
type Build struct {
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

// A measurement's tool-using turn.
type Turn struct {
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
func (self *Record) Build(name string) *Build {
	for _, build := range self.Builds {
		if build.Name == name {
			return build
		}
	}
	return nil
}

// The gate a stripped size and a margin set, as a program that ur.io loads beside the main has one: the size plus margin
// percent of it, rounded up.
func GateByteCount(strippedByteCount int64, marginPercent int64) int64 {
	return (strippedByteCount*(100+marginPercent) + 99) / 100
}

// The record at path. A size that is no whole number of bytes reads as none.
func ReadRecord(path string) (*Record, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	record := &Record{}
	if err := json.Unmarshal(data, record); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return record, nil
}

// Why the record is no baseline; nothing where it is one. A baseline is one whole measurement: the full build's bytes,
// beside what was read of that same build and why it was measured. A size alone is none, however it was come by: an
// estimate or a rounded figure has no unstripped build, no starts and no memory of its own.
func (self *Record) BaselineFindings(rule *Rule) []string {
	findings := []string{}
	want := func(held bool, format string, arguments ...any) {
		if !held {
			findings = append(findings, fmt.Sprintf(format, arguments...))
		}
	}
	want(strings.TrimSpace(self.Reason) != "", "the record gives no reason for its measurement: say what changed since the one before it (§18.10)")
	_, dateErr := time.Parse(time.DateOnly, self.Date)
	want(dateErr == nil && self.Go != "" && self.Node != "", "the record does not say when, and with which Go and Node, it was measured (§18.10)")
	full := self.Build("full")
	if full == nil || full.StrippedByteCount <= 0 {
		return append(findings, "the record has no measured stripped size of the full build: run make page-leg-spike (§18.10)")
	}
	want(full.StrippedByteCount < full.UnstrippedByteCount && len(full.StartMilliseconds) == rule.StartRunCount && 0 < full.BootLinearMemoryByteCount &&
		0 < full.GvisorPackageCount && self.Turn != nil && self.Turn.Measured && 0 < self.Turn.LinearMemoryByteCount,
		"the record's %d B stripped is no measurement: the full build's unstripped size, its %d starts, its memory and its turn's are not all beside it; run make page-leg-spike (§18.10)",
		full.StrippedByteCount, rule.StartRunCount)
	return findings
}

// A size as a person reads it, to the byte: 200 MB, or 200.000001 MB.
func megabytes(byteCount int64) string {
	return strconv.FormatFloat(float64(byteCount)/1e6, 'f', -1, 64) + " MB"
}

// §18.10's limit: past it fails, so exactly the limit passes.
func (self *Rule) SizeFindings(packedByteCount int64) []string {
	if self.MaxByteCount < packedByteCount {
		return []string{fmt.Sprintf("the sidecar_page js leg's main is %s stripped and packed, over its limit of %s, which only the owner raises (§18.10; owner decision 1492)",
			megabytes(packedByteCount), megabytes(self.MaxByteCount))}
	}
	return nil
}
