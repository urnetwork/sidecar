//go:build sidecar_check

// §22.4's T1 runs the sidecar on every §4.7 leg, and the other rows read each leg through go list,
// which resolves a leg's files but compiles none of them. Every go test make check runs is on this
// host's system, so a file only windows builds, or a test only js builds, could break its leg and
// pass every row. Each leg therefore compiles here, with go list -export: every package the leg
// builds, its tests as well on a test leg, compiled and linked into nothing. Each leg compiles once,
// and the reflect rule (legrows_test.go) reads the same compile's export data.
//
// cgo needs a C compiler for the leg's target, and a host has one for its own system at most. A
// darwin host compiles every darwin leg, and the ios legs through Xcode, whose absence fails them as
// it fails make size; any other host compiles the cgo legs of its own GOOS and GOARCH. A cgo leg no
// toolchain here reaches compiles with cgo off instead. For this repository's files that differs
// only where a file reads the cgo tag, since the cgo row leaves them no cgo file on such a leg; std's
// and third parties' cgo halves go uncompiled. The run's report names each such leg, rather than
// passing it as compiled. Without this, a file only android builds would compile nowhere: no other
// leg has its system. Running each leg's tests is T1's runner, not this rule.
//
// An ios leg, a macOS slice's binding step among them, gives the build the cgo tag itself, as an app's
// build does by its toolchain: ios has no build without cgo, and purego, through which the apps reach
// the engines, refuses one. So every Go file that the app's build selects compiles here, of this
// repository, std and third parties alike, but for the files that import "C". What only a Mac proves
// of such a leg is those files, the C and Objective-C beside them, and the link against Apple's SDK.

package check

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// True when a host of hostGoos and hostGoarch compiles the leg. Every leg with cgo off does. A cgo
// leg needs its target's C toolchain, which clang is for every darwin arch and Xcode's SDK for ios.
func (self *buildLeg) compilesOn(hostGoos string, hostGoarch string) bool {
	if !self.cgoEnabled {
		return true
	}
	if hostGoos == "darwin" {
		return self.goos == "darwin" || self.goos == "ios"
	}
	return self.goos == hostGoos && self.goarch == hostGoarch
}

// One package of a compiled leg, as go list -export reports it.
type exportedPackage struct {
	ImportPath string
	Dir        string
	// the compiler's export data, which go/types reads through an importer
	Export   string
	GoFiles  []string
	CgoFiles []string
}

// The fields the rules read, which keeps the listing small.
const exportedPackageFields = "ImportPath,Dir,Export,GoFiles,CgoFiles"

// What compiling one leg left.
type legExport struct {
	// every package the leg builds, its tests' on a test leg
	packages []*exportedPackage
	// the finding, when the leg did not compile, with the go command's own account of what failed
	failure string
}

// A leg compiled, once however many rules read it.
type legExportOnce struct {
	once   sync.Once
	export *legExport
}

// The leg compiled as this host compiles it: as it builds where this host has its toolchain, else with
// cgo off.
func (self *repository) exportLeg(leg *buildLeg) *legExport {
	once := func() *legExportOnce {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		once, ok := self.exportLegOnces[leg.name]
		if !ok {
			once = &legExportOnce{}
			self.exportLegOnces[leg.name] = once
		}
		return once
	}()
	once.once.Do(func() {
		once.export = self.compileLeg(leg, !leg.compilesOn(runtime.GOOS, runtime.GOARCH))
	})
	return once.export
}

// The tags the leg compiles with. With cgo off, go leaves its cgo tag out too; an ios leg, which no app builds
// without, names it for itself, so that the same Go files are selected.
func (self *buildLeg) compileTags(cgoOff bool) []string {
	if cgoOff && self.goos == "ios" {
		return append(slices.Clone(self.tags), "cgo")
	}
	return self.tags
}

// Says that this host compiles the leg with cgo off, for a rule that reads it compiled.
func (self *repository) reportCgoOff(leg *buildLeg) {
	if slices.Contains(leg.compileTags(true), "cgo") {
		self.report("%s compiles with cgo off: every Go file of the app's build but those that import \"C\", which with their C and the link only a Mac with Xcode proves, not this %s/%s host",
			leg.name, runtime.GOOS, runtime.GOARCH)
		return
	}
	self.report("%s compiles with cgo off: its cgo needs a C toolchain for %s/%s, which this %s/%s host does not have",
		leg.name, leg.goos, leg.goarch, runtime.GOOS, runtime.GOARCH)
}

// Compiles one leg as it builds: what it ships, and on a test leg its tests too, with cgo off when
// cgoOff says this host cannot build its cgo. It runs off the test's goroutine, so what goes wrong
// comes back as the failure.
func (self *repository) compileLeg(leg *buildLeg, cgoOff bool) *legExport {
	failed := func(format string, arguments ...any) *legExport {
		return &legExport{failure: findingf(format, arguments...)}
	}
	directory, err := self.legDirectory(leg)
	if err != nil {
		return failed("%v", err)
	}
	patterns, err := self.legPatterns(leg)
	if err != nil {
		return failed("%v", err)
	}
	if len(patterns) == 0 {
		// as listLeg reads it: only an engine leg before the first engine has nothing to build
		if leg.class == classEngine {
			return &legExport{}
		}
		return failed("%s: no pattern of %v exists in %s", leg.name, leg.patterns, directory)
	}
	environment := leg.environment()
	switch {
	case cgoOff:
		environment = append(environment, "CGO_ENABLED=0")
	case leg.cgoEnabled && leg.goos == "ios":
		environment, err = self.iosBuildEnvironment(leg)
		if err != nil {
			return failed("%s compiles only with Xcode: %v", leg.name, err)
		}
	}
	arguments := []string{"list", "-deps", "-export", "-json=" + exportedPackageFields}
	if leg.test {
		arguments = append(arguments, "-test")
	}
	if tags := leg.compileTags(cgoOff); len(tags) != 0 {
		arguments = append(arguments, "-tags="+strings.Join(tags, ","))
	}
	output, err := runGo(directory, environment, append(arguments, patterns...)...)
	if err != nil {
		if cgoOff {
			return failed("%s does not compile with cgo off: %v", leg.name, err)
		}
		return failed("%s does not compile: %v", leg.name, err)
	}
	export := &legExport{}
	decoder := json.NewDecoder(bytes.NewReader(output))
	for {
		listed := &exportedPackage{}
		if err := decoder.Decode(listed); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return failed("%s: reading go list: %v", leg.name, err)
		}
		export.packages = append(export.packages, listed)
	}
	return export
}

// Every leg, some at once: as it builds where this host has its toolchain, else with cgo off and a
// report line saying so.
func (self *repository) legCompileFindings(t testing.TB) []string {
	t.Helper()
	for _, leg := range self.legs {
		if !leg.compilesOn(runtime.GOOS, runtime.GOARCH) {
			self.reportCgoOff(leg)
		}
	}
	slots := make(chan struct{}, max(self.settings.legCompileConcurrency, 1))
	findingLock := sync.Mutex{}
	findings := []string{}
	waitGroup := sync.WaitGroup{}
	for _, leg := range self.legs {
		waitGroup.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			failure := self.exportLeg(leg).failure
			if failure == "" {
				return
			}
			func() {
				findingLock.Lock()
				defer findingLock.Unlock()
				findings = append(findings, failure)
			}()
		})
	}
	waitGroup.Wait()
	slices.Sort(findings)
	return findings
}

// Which host compiles which leg as it builds, read off the table: every leg with cgo off on any
// host, and a cgo leg only on a host of its own system.
func TestLegsCompileWhereTheirToolchainIs(t *testing.T) {
	for _, c := range []struct {
		hostGoos   string
		hostGoarch string
		// the legs such a host compiles with cgo off
		want []string
	}{
		{
			hostGoos: "darwin", hostGoarch: "arm64",
			want: []string{
				"cgo linux/amd64", "cgo windows/amd64", "gomobile android/arm64", "gomobile android/arm", "gomobile android/amd64",
				"tests cgo linux/amd64", "tests cgo windows/amd64",
			},
		},
		{
			hostGoos: "linux", hostGoarch: "amd64",
			want: []string{
				"cgo windows/amd64", "cgo darwin/arm64", "gomobile android/arm64", "gomobile android/arm", "gomobile android/amd64",
				"gomobile ios/arm64", "gomobile iossimulator/arm64", "gomobile macos/arm64 binding step", "gomobile macos/arm64 compile",
				"gomobile macos/amd64 binding step", "gomobile macos/amd64 compile", "gomobile ios/arm64 extension",
				"gomobile iossimulator/arm64 extension", "gomobile macos/arm64 extension binding step",
				"gomobile macos/arm64 extension compile", "gomobile macos/amd64 extension binding step",
				"gomobile macos/amd64 extension compile", "cli darwin/amd64 keychain fallback", "cli darwin/arm64 keychain fallback",
				"tests cgo windows/amd64", "tests cgo darwin/arm64",
			},
		},
		{
			hostGoos: "linux", hostGoarch: "arm64",
			want: []string{
				"cgo linux/amd64", "cgo windows/amd64", "cgo darwin/arm64", "gomobile android/arm64", "gomobile android/arm",
				"gomobile android/amd64", "gomobile ios/arm64", "gomobile iossimulator/arm64", "gomobile macos/arm64 binding step",
				"gomobile macos/arm64 compile", "gomobile macos/amd64 binding step", "gomobile macos/amd64 compile",
				"gomobile ios/arm64 extension", "gomobile iossimulator/arm64 extension", "gomobile macos/arm64 extension binding step",
				"gomobile macos/arm64 extension compile", "gomobile macos/amd64 extension binding step",
				"gomobile macos/amd64 extension compile", "cli darwin/amd64 keychain fallback", "cli darwin/arm64 keychain fallback",
				"tests cgo linux/amd64", "tests cgo windows/amd64", "tests cgo darwin/arm64",
			},
		},
	} {
		cgoOffLegs := []string{}
		for _, leg := range defaultBuildLegs() {
			if !leg.compilesOn(c.hostGoos, c.hostGoarch) {
				cgoOffLegs = append(cgoOffLegs, leg.name)
				if !leg.cgoEnabled {
					t.Errorf("a %s/%s host cannot compile %s as it builds, though its cgo is off", c.hostGoos, c.hostGoarch, leg.name)
				}
			}
		}
		if !slices.Equal(cgoOffLegs, c.want) {
			t.Errorf("a %s/%s host compiles %v with cgo off, want %v", c.hostGoos, c.hostGoarch, cgoOffLegs, c.want)
		}
	}
}

// Each ios leg's cgo builds against its slice's SDK, as gomobile builds it: the simulator's on the simulator legs,
// which otherwise build as the iPhone's; the Mac's, with no minimum version and clang told the leg's arch, on a macOS
// slice's binding step, which gobind runs with GOOS=ios and the host's own clang; and the iPhone's on every other.
// Only the simulator legs are marked so, and an ios leg on an arch clang is not named for here is refused rather than
// built for arm64.
func TestIosLegsBuildAgainstTheirSlicesSdk(t *testing.T) {
	simulatorLegCount := 0
	bindingStepLegCount := 0
	for _, leg := range defaultBuildLegs() {
		simulator := strings.Contains(leg.name, "iossimulator/")
		if leg.iosSimulator != simulator {
			t.Errorf("%s is marked a simulator leg: %t", leg.name, leg.iosSimulator)
		}
		if leg.goos != "ios" || !leg.cgoEnabled {
			continue
		}
		sdk, versionFlag, clangArch, err := leg.iosSdk()
		if err != nil {
			t.Errorf("%s: %v", leg.name, err)
			continue
		}
		wantSdk, wantVersionFlag, wantClangArch := "iphoneos", "-miphoneos-version-min=", "arm64"
		switch {
		case simulator:
			simulatorLegCount += 1
			wantSdk, wantVersionFlag = "iphonesimulator", "-mios-simulator-version-min="
		case strings.HasSuffix(leg.name, " binding step"):
			bindingStepLegCount += 1
			wantSdk, wantVersionFlag = "macosx", ""
			if leg.goarch == "amd64" {
				wantClangArch = "x86_64"
			}
		}
		if sdk != wantSdk || versionFlag != wantVersionFlag || clangArch != wantClangArch {
			t.Errorf("%s builds against %s with %q and -arch %s, want %s with %q and -arch %s",
				leg.name, sdk, versionFlag, clangArch, wantSdk, wantVersionFlag, wantClangArch)
		}
	}
	if simulatorLegCount == 0 || bindingStepLegCount == 0 {
		t.Fatalf("CONTROL FAILED: %d simulator legs and %d macOS binding-step legs were read", simulatorLegCount, bindingStepLegCount)
	}
	simulatorAmd64 := &buildLeg{name: "planted iossimulator/amd64", goos: "ios", goarch: "amd64", cgoEnabled: true, iosSimulator: true}
	if sdk, _, clangArch, err := simulatorAmd64.iosSdk(); err != nil || sdk != "iphonesimulator" || clangArch != "x86_64" {
		t.Errorf("%s builds against %s for -arch %s (%v), want iphonesimulator for x86_64", simulatorAmd64.name, sdk, clangArch, err)
	}
	unnamedArch := &buildLeg{name: "planted ios/386", goos: "ios", goarch: "386", cgoEnabled: true}
	if sdk, _, clangArch, err := unnamedArch.iosSdk(); err == nil {
		t.Errorf("%s read %s for -arch %s rather than being refused", unnamedArch.name, sdk, clangArch)
	}
}
