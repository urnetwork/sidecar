//go:build !js

// Which legs take which class's defaults (settings_leg_*.go; owner decision 815): of every root leg the every-leg
// runner names, which check/legs_table_test.go holds to check/'s, exactly gomobile's Android slices compile
// settings_leg_android.go, its iPhone and simulator slices, their extensions included, settings_leg_ios.go, the js
// legs settings_leg_js.go, and every other, gomobile's macOS slices among them, settings_leg_other.go, each leg one
// file of the four. Each leg is read through its own go/build context, as legs_test.go reads the sidecar_http leg's,
// so this runs on the host, where the source tree is, and the rule is proved on a planted set.

package sidecar_test

import (
	"fmt"
	"go/build"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/legs"
)

// The leg files, one a class.
var testLegFileNames = []string{"settings_leg_android.go", "settings_leg_ios.go", "settings_leg_js.go", "settings_leg_other.go"}

// The file of leg's class, by the leg's name and system.
func testLegFileName(leg *legs.Leg) string {
	switch {
	case strings.HasPrefix(leg.Name, "gomobile android/"):
		return "settings_leg_android.go"
	case strings.HasPrefix(leg.Name, "gomobile ios/") || strings.HasPrefix(leg.Name, "gomobile iossimulator/"):
		return "settings_leg_ios.go"
	case leg.Goos == "js":
		return "settings_leg_js.go"
	default:
		return "settings_leg_other.go"
	}
}

// Each root leg whose context selects other than its class's file alone in directory, and how many legs select each.
func legFileFindings(t *testing.T, directory string) (findings []string, legCounts map[string]int) {
	t.Helper()
	legCounts = map[string]int{}
	for _, leg := range legs.DefaultLegs() {
		if leg.Module != "." {
			continue
		}
		buildContext := build.Default
		buildContext.GOOS = leg.Goos
		buildContext.GOARCH = leg.Goarch
		buildContext.CgoEnabled = leg.Cgo
		buildContext.BuildTags = leg.Tags
		var selected []string
		for _, name := range testLegFileNames {
			match, err := buildContext.MatchFile(directory, name)
			if err != nil {
				t.Fatal(err)
			}
			if match {
				selected = append(selected, name)
				legCounts[name] += 1
			}
		}
		if want := testLegFileName(leg); len(selected) != 1 || selected[0] != want {
			findings = append(findings, fmt.Sprintf("%s compiles %v, not %s alone", leg.Name, selected, want))
		}
	}
	return findings, legCounts
}

func TestEachLegCompilesItsClassFile(t *testing.T) {
	findings, legCounts := legFileFindings(t, ".")
	for _, finding := range findings {
		t.Error(finding)
	}
	// Android's three slices; the iPhone's and the simulator's, and those two's extensions; and the two js legs
	if legCounts["settings_leg_android.go"] != 3 || legCounts["settings_leg_ios.go"] != 4 || legCounts["settings_leg_js.go"] != 2 {
		t.Errorf("legs by file %v", legCounts)
	}
}

// A set whose iPhone file is keyed on sdk_mobile_bind alone takes gomobile's macOS slices, the app's four and the
// extension's four, for the iPhone's, and the rule names each.
func TestLegRuleCatchesPlantedMacSlices(t *testing.T) {
	directory := t.TempDir()
	for name, constraint := range map[string]string{
		"settings_leg_android.go": "android",
		"settings_leg_ios.go":     "sdk_mobile_bind && !android",
		"settings_leg_js.go":      "js",
		"settings_leg_other.go":   "!sdk_mobile_bind && !android && !js",
	} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("//go:build "+constraint+"\n\npackage sidecar\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	findings, _ := legFileFindings(t, directory)
	macFindingCount := 0
	for _, finding := range findings {
		if strings.HasPrefix(finding, "gomobile macos/") {
			macFindingCount += 1
		}
	}
	if len(findings) != 8 || macFindingCount != 8 {
		t.Errorf("the planted set reads %v, want the eight macOS slices", findings)
	}
}
