//go:build sidecar_check

// The Mac apps run their Sidecar themselves (owner decisions 1227, 1238): what a phone's build leaves out and a computer
// needs is in theirs. gomobile reads a Mac slice twice, for its types with GOOS=ios and the tag macos and for its archive
// with GOOS=darwin and without that tag (defaultBuildLegs), so a file with a build line for one step alone passes the
// bind's type check and is missing from the app, or the other way round.

package check

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The index of the folders a person adds for their agents, and the schedules of programs.
var macAppFiles = []string{
	"file_folder_disk.go", "file_folder_watch.go", "file_open_folders.go", "person_home.go",
	"program_schedule_host.go", "program_schedule_local.go", "program_schedule_plan.go", "thread_folder_coverage_desktop.go",
}

// What tells those folders' index of a change on macOS: the package that the Mac apps' sdk links beside the root, and
// its one file.
const (
	macFoldersPattern  = "./macfolders"
	macFoldersFileName = "macfolders_darwin.go"
)

// The Go files that leg compiles of a package of the root module: none where its constraints leave none.
func (self *repository) legFiles(t testing.TB, leg *buildLeg, pattern string) []string {
	t.Helper()
	directory, err := self.legDirectory(leg)
	if err != nil {
		t.Fatal(err)
	}
	output, err := runGo(directory, leg.environment(), "list", "-e", "-tags="+strings.Join(leg.tags, ","), "-json=Dir,GoFiles,CgoFiles", pattern)
	if err != nil {
		t.Fatal(err)
	}
	listed := &listedPackage{}
	if err := json.Unmarshal(output, listed); err != nil {
		t.Fatal(err)
	}
	if listed.Dir == "" {
		t.Fatalf("%s: no package %s", leg.name, pattern)
	}
	return slices.Concat(listed.GoFiles, listed.CgoFiles)
}

func TestMacAppsHaveWhatAComputerNeeds(t *testing.T) {
	repository := openThisCheckout(t)
	macs, phones := 0, 0
	for _, leg := range repository.legs {
		if leg.moduleName != "." || !leg.hasTag(mobileBindTag) {
			continue
		}
		mac := (leg.goos == "darwin" || leg.hasTag(gomobileMacosTag)) && !leg.hasTag(iosExtensionTag)
		compiled := repository.legFiles(t, leg, ".")
		for _, name := range macAppFiles {
			if slices.Contains(compiled, name) != mac {
				t.Errorf("%s: compiles %s: %t, want %t", leg.name, name, !mac, mac)
			}
		}
		if hears := slices.Contains(repository.legFiles(t, leg, macFoldersPattern), macFoldersFileName); hears != mac {
			t.Errorf("%s: compiles %s: %t, want %t", leg.name, macFoldersFileName, hears, mac)
		}
		if links := slices.Contains(leg.patterns, macFoldersPattern); links != mac {
			t.Errorf("%s: links %s: %t, want %t", leg.name, macFoldersPattern, links, mac)
		}
		if slices.Contains(compiled, "program_schedule_host_daemon.go") {
			t.Errorf("%s compiles program_schedule_host_daemon.go, and no app has a daemon", leg.name)
		}
		if mac {
			macs++
		} else {
			phones++
		}
	}
	// two steps for each of the Mac's two architectures; the phones, their simulator and the network extensions
	if macs != 4 || phones == 0 {
		t.Fatalf("read %d legs of the Mac apps, want 4, and %d others", macs, phones)
	}
}
