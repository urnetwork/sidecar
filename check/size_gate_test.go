//go:build sidecar_check && sidecar_size

// make size: the gates themselves, and the proof that a real build trips them. These compile and
// link, and the ios_extension leg needs Xcode, so they stay off make check. The verdicts they apply
// are proved in size_test.go, which make check does run, and the ios_extension leg's list, which
// the gate measures, in legs_closure_test.go.

package check

import (
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
)

// DESIGN-DETAILS 4.2.3 (§18.10, D-SDK-20): what the forwarding leg adds to the iOS extension, stripped: device and
// protocol/bridge, and the root and protocol as the leg's list leaves them.
func TestSizeGateIosExtension(t *testing.T) {
	repository := openThisCheckout(t)
	baselineByteCount, withSidecarByteCount := repository.measureIosExtension(t)
	t.Logf("ios_extension leg, stripped (%s): %d B without the forwarding leg, %d B with it, %d B added, limit %d B",
		repository.settings.iosExtensionLinkerFlags, baselineByteCount, withSidecarByteCount, withSidecarByteCount-baselineByteCount,
		repository.settings.iosExtensionAddedMaxByteCount)
	findings := repository.settings.iosExtensionSizeFindings(baselineByteCount, withSidecarByteCount)
	switchOn := repository.settings.switches.iosExtensionSizeGate
	if !switchOn && len(findings) == 0 {
		t.Errorf("the gate holds, so iosExtensionSizeGate should be on")
	}
	failFindings(t, "size", rowOff(t.Logf, switchOn, "iosExtensionSizeGate", findings))
}

// §18.10, D-SDK-19: the page Worker's leg, stripped and packed, against its goal and miss rule.
func TestSizeGateSidecarHttp(t *testing.T) {
	repository := openThisCheckout(t)
	byteCount := repository.measureSidecarHttp(t)
	t.Logf("sidecar_http js leg: %d B stripped and packed, goal %d B, miss gate %d B",
		byteCount, repository.settings.sidecarHttpGoalByteCount, repository.settings.sidecarHttpMissByteCount)
	findings := repository.settings.sidecarHttpSizeFindings(byteCount)
	switchOn := repository.settings.switches.sidecarHttpSizeGate
	if !switchOn && len(findings) == 0 {
		t.Errorf("the gate holds, so sidecarHttpSizeGate should be on")
	}
	failFindings(t, "size", rowOff(t.Logf, switchOn, "sidecarHttpSizeGate", findings))
}

// §18.10 (owner decision 1492): ur.io's page Worker's main on the sidecar_page leg, stripped and packed, against the owner's
// limit, and against a browser's limit on its data segments, and without the code of the programs beside it; and the same
// main with a planted table, against a limit set just above what it weighs, and with a call of the store's engines, fails
// for both.
func TestPageLegSizeGate(t *testing.T) {
	repository := openThisCheckout(t)
	settings := repository.settings
	size := repository.measureSidecarPage(t, "")
	t.Logf("sidecar_page js leg's main, stripped (%s) and packed: %s, limit %s; %d data segments of at most %d", settings.sidecarPageLinkerFlags,
		megabytes(size.byteCount), megabytes(settings.sidecarPageMaxByteCount), size.segmentCount, settings.sidecarPageMaxSegmentCount)
	findings := settings.sidecarPageSizeFindings(size)
	switchOn := settings.switches.sidecarPageSizeGate
	if !switchOn && len(findings) == 0 {
		t.Errorf("the gate holds, so sidecarPageSizeGate should be on")
	}
	failFindings(t, "size", rowOff(t.Logf, switchOn, "sidecarPageSizeGate", findings))
	failFindings(t, "size", settings.sidecarPageSlipFindings(size))

	near := *settings
	near.sidecarPageMaxByteCount = size.byteCount + plantedPastTheGateByteCount
	settings = &near
	plantByteCount := int64(2 * plantedPastTheGateByteCount)
	directory := t.TempDir()
	plantPath := filepath.Join(directory, "planted_page_size_js.go")
	plant := "//go:build js && wasm && sidecar_page\n\npackage main\n\nimport (\n\t\"os\"\n\n\t\"" + repository.modulePath + "/storageengines\"\n)\n\nvar plantedPageTable = \"" +
		plantedTable(int(plantByteCount)) + "\"\n\nfunc init() {\n\tif 1000000 < len(os.Args) {\n\t\t_, _, err := storageengines.New(nil)(nil)\n\t\tprintln(plantedPageTable[len(os.Args)%len(plantedPageTable)], err)\n\t}\n}\n"
	if err := os.WriteFile(plantPath, []byte(plant), 0o600); err != nil {
		t.Fatal(err)
	}
	overlay := writeOverlay(t, directory, filepath.Join(repository.siblingPath(sidecarPageMainDirectory), "planted_page_size_js.go"), plantPath)
	planted := repository.measureSidecarPage(t, overlay)
	t.Logf("%s with %s planted", megabytes(planted.byteCount), megabytes(plantByteCount))
	wantFindings(t, settings.sidecarPageSizeFindings(planted), fmt.Sprintf("over its limit of %s", megabytes(settings.sidecarPageMaxByteCount)))
	wantFindings(t, settings.sidecarPageSlipFindings(planted), "sidecar/storageengines., which sidecar-store.wasm is there for",
		"sidecar/evsservice., which sidecar-store.wasm is there for", "sidecar/gkmservice., which sidecar-store.wasm is there for")
}

// §18.10: each program that ur.io loads beside that main or in its place, built and packed the same way, against its own limit.
func TestPageProgramSizeGate(t *testing.T) {
	repository := openThisCheckout(t)
	settings := repository.settings
	for _, program := range settings.sidecarPagePrograms {
		size := repository.measureSidecarPageProgram(t, program)
		t.Logf("%s: %s packed, limit %s, measured %s when it was cut; %d data segments", program.name, megabytes(size.byteCount),
			megabytes(settings.sidecarPageProgramMaxByteCount(program)), megabytes(program.measuredByteCount), size.segmentCount)
		failFindings(t, "size", append(settings.sidecarPageProgramFindings(program, size), sidecarPageOwnFunctionFindings(program, size)...))
	}
}

// How far above what the page leg weighs its limit is set for the plant, which is twice as large.
const plantedPastTheGateByteCount = 512 * 1024

// Text of the given size that no compression or dedup shrinks, as a Go string literal, the same on
// every run.
func plantedTable(byteCount int) string {
	generator := rand.NewChaCha8([32]byte{})
	table := make([]byte, byteCount/2)
	if _, err := generator.Read(table); err != nil {
		panic(err)
	}
	return hex.EncodeToString(table)
}

// Text past the limit by a little more than a byte, which only stripping cannot shrink.
const plantedPastTheLimitByteCount = 7864320 + 512*1024

// A table reached only through an exported function: a blank import of device would drop it and
// call the leg clean, so this is what shows the probe measures the role's real cost.
func TestSizeGateFindsATablePlantedInDevice(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("device/device.go", "package device\n\nvar table = \""+plantedTable(plantedPastTheLimitByteCount)+"\"\n\nfunc Lookup(index int) byte {\n\treturn table[index]\n}\n")
	repository := fixture.open()
	baselineByteCount, withSidecarByteCount := repository.measureIosExtension(t)
	t.Logf("%d B added", withSidecarByteCount-baselineByteCount)
	wantFindings(t, repository.settings.iosExtensionSizeFindings(baselineByteCount, withSidecarByteCount), "to the ios_extension leg, stripped, over the 7864320 B limit")
}

// Plants a table in config_table.go, a root file on the fixture's list, read by an exported function of reader, and
// measures the leg.
func plantRootTable(t *testing.T, reader string) (*fixture, int64, int64) {
	t.Helper()
	fixture := newFixture(t)
	fixture.write("config_table.go", "package sidecar\n\nvar configTable = \""+plantedTable(plantedPastTheLimitByteCount)+"\"\n")
	fixture.write(reader, "package sidecar\n\nfunc TableByte(index int) byte {\n\treturn configTable[index]\n}\n")
	writeIosExtensionLegList(fixture, "config_table.go", reader)
	repository := fixture.open()
	baselineByteCount, withSidecarByteCount := repository.measureIosExtension(t)
	t.Logf("%d B added", withSidecarByteCount-baselineByteCount)
	return fixture, baselineByteCount, withSidecarByteCount
}

// The root's part of the leg is what bridge_forward*.go's surface reaches: a table a listed root file holds, read
// through a forwarding file, counts.
func TestSizeGateFindsATablePlantedInAListedRootFile(t *testing.T) {
	fixture, baselineByteCount, withSidecarByteCount := plantRootTable(t, "bridge_forward.go")
	wantFindings(t, fixture.settings.iosExtensionSizeFindings(baselineByteCount, withSidecarByteCount), "to the ios_extension leg, stripped, over the 7864320 B limit")
}

// Its twin: the same table read only through another root file's export is code the VPN component never calls, which
// the linker drops, so the probe keeps of the root bridge_forward*.go's surface alone.
func TestSizeGateLeavesOutARootTableNoForwardingFileReads(t *testing.T) {
	fixture, baselineByteCount, withSidecarByteCount := plantRootTable(t, "config_reader.go")
	wantFindings(t, fixture.settings.iosExtensionSizeFindings(baselineByteCount, withSidecarByteCount))
}

// The same plant on the page Worker's leg, against a goal set just above the clean tree.
func TestSizeGateFindsATablePlantedInTheRoot(t *testing.T) {
	fixture := newFixture(t)
	cleanByteCount := fixture.open().measureSidecarHttp(t)
	fixture.settings.sidecarHttpGoalByteCount = cleanByteCount + 1024*1024
	fixture.settings.sidecarHttpMissByteCount = cleanByteCount + 4*1024*1024
	// decision 1309 records the leg's slip, which would let this one through too
	fixture.settings.sidecarHttpGoalSlipRecorded = false
	fixture.write("planted.go", "package sidecar\n\nvar table = \""+plantedTable(2*1024*1024)+"\"\n\nfunc Lookup(index int) byte {\n\treturn table[index]\n}\n")
	repository := fixture.open()
	byteCount := repository.measureSidecarHttp(t)
	t.Logf("%d B clean, %d B planted", cleanByteCount, byteCount)
	wantFindings(t, repository.settings.sidecarHttpSizeFindings(byteCount), "no Gn-in has recorded the slip")
}
