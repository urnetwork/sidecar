//go:build sidecar_check

// §4.7's and §18.10's sidecar_page js leg (HARN-M13-01; owner decisions 794 and 816): ur.io's page Worker builds
// GOOS=js -tags sidecar_page, the apps' leg of the root with its compute families, the full connect client over C4 and
// the storage service, since a browser with nothing else holds a Community network's island itself (§18.8's Islands
// row, D-SDK-36). The extension's Worker keeps the sidecar_http leg and the VPN components the forwarding legs, and
// neither moves.
//
//   - The leg's root compiles every storage_*.go and host_*.go that the apps' js leg, GOOS=js with no tag, compiles:
//     the storage service and the server engines' host it fills (§4.4), without which a page holds no island (§18.8's
//     Islands; owner decision 816; D-SDK-36). It compiles no host_*.go beside them, which would be a server engine's own.
//   - Its closure holds no <svc>service engine package, as no root does: the page Worker's main, sdk's
//     cmd/sidecarwasm, hands the storage component its engines (§5.4). And it holds connect: the full client is what
//     the page Worker's tools reach URnetwork's network through, so a leg whose closure lost it has lost its client.
//   - A root or protocol file whose constraint names sidecar_page links on neither the sidecar_http leg nor a forwarding
//     leg, so the page tag never moves a file onto either, and the three legs' rows stay as §4.7 names them.

package check

import (
	"go/build"
	"go/build/constraint"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ur.io's page Worker's leg's tag and name (§4.7's legs line).
const (
	sidecarPageTag     = "sidecar_page"
	sidecarPageLegName = "sidecar_page js/wasm"
)

// Whether name is a root file of the storage service or its host (§4.5's storage_ family and §4.4's host_*.go).
func isStorageServiceFileName(name string) bool {
	return strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") &&
		(strings.HasPrefix(name, "storage_") || strings.HasPrefix(name, "host_"))
}

// The page leg's storage service against the apps' js leg's, GOOS=js with no tag: a file of it the page leaves out,
// which a browser's island would lack, and a host file the page alone compiles.
func (self *repository) pageLegStorageFindings(t testing.TB, leg *buildLeg, compiled map[string]bool) []string {
	t.Helper()
	entries, err := os.ReadDir(self.moduleDirectory)
	if err != nil {
		t.Fatal(err)
	}
	appsContext := leg.buildContext()
	appsContext.BuildTags = nil
	findings := []string{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !isStorageServiceFileName(name) {
			continue
		}
		onApps, err := appsContext.MatchFile(self.moduleDirectory, name)
		switch {
		case err != nil:
			findings = append(findings, findingf("matching %s on the apps' js leg: %v", name, err))
		case onApps && !compiled[name]:
			findings = append(findings, findingf("%s does not compile %s, which the apps' js leg compiles: a page holds a Community network's island through it, so it carries no !%s (§18.8, §18.10; owner decision 816)",
				leg.name, name, sidecarPageTag))
		case !onApps && compiled[name] && strings.HasPrefix(name, "host_"):
			findings = append(findings, findingf("%s compiles %s, which the apps' js leg does not: no server engine's host but the storage service's runs in a page (§18.10; owner decisions 794, 816)",
				leg.name, name))
		}
	}
	return findings
}

// The page legs' findings: a storage service or an engines' host unlike the apps' js leg's, an engine package in the
// root's closure, or a closure with no connect package.
func (self *repository) pageLegStoreFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	for _, leg := range self.legs {
		if !leg.hasTag(sidecarPageTag) {
			continue
		}
		linksConnect := false
		compiled := map[string]bool{}
		for _, listed := range self.closure(t, leg) {
			if listed.Module != nil && underPath(firstPartyBase(listed.Module.Path), connectBasePath) {
				linksConnect = true
			}
			if packageName, under := strings.CutPrefix(listed.ImportPath, self.modulePath+"/"); under && isEnginePackage(packageName) {
				findings = append(findings, findingf("%s links %s, a server engine: the page Worker's main hands the storage component its engines (§5.4, §18.10; owner decision 816)",
					leg.name, listed.ImportPath))
			}
			if listed.ImportPath != self.modulePath {
				continue
			}
			for _, goFile := range slices.Concat(listed.GoFiles, listed.CgoFiles) {
				compiled[goFile] = true
			}
		}
		if !linksConnect {
			findings = append(findings, findingf("%s links no connect package: ur.io's page Worker carries the full connect client (§18.10; owner decision 794)",
				leg.name))
		}
		findings = append(findings, self.pageLegStorageFindings(t, leg, compiled)...)
	}
	slices.Sort(findings)
	return findings
}

// Whether a //go:build expression names tag, either way.
func constraintNamesTag(expression constraint.Expr, tag string) bool {
	switch typed := expression.(type) {
	case *constraint.TagExpr:
		return typed.Tag == tag
	case *constraint.NotExpr:
		return constraintNamesTag(typed.X, tag)
	case *constraint.AndExpr:
		return constraintNamesTag(typed.X, tag) || constraintNamesTag(typed.Y, tag)
	case *constraint.OrExpr:
		return constraintNamesTag(typed.X, tag) || constraintNamesTag(typed.Y, tag)
	}
	return false
}

// A file's //go:build expression, nil for none.
func fileBuildConstraint(path string) (constraint.Expr, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "package ") {
			break
		}
		if constraint.IsGoBuild(trimmed) {
			return constraint.Parse(trimmed)
		}
	}
	return nil, nil
}

// The build context a leg's files are matched in.
func (self *buildLeg) buildContext() build.Context {
	context := build.Default
	context.GOOS = self.goos
	context.GOARCH = self.goarch
	context.CgoEnabled = self.cgoEnabled
	context.BuildTags = slices.Clone(self.tags)
	return context
}

// Each root, protocol and protocol/bridge non-test file whose constraint names sidecar_page and that matches the
// sidecar_http leg or a forwarding leg: the page tag adds and takes nothing on either, so such a file also carries
// what keeps it off them.
func (self *repository) pageTagLegFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	unmovedLegs := []*buildLeg{}
	for _, leg := range self.legs {
		if leg.hasTag(sidecarHttpTag) || leg.hasTag(iosExtensionTag) {
			unmovedLegs = append(unmovedLegs, leg)
		}
	}
	for _, directory := range []string{".", "protocol", "protocol/bridge"} {
		fullDirectory := filepath.Join(self.moduleDirectory, filepath.FromSlash(directory))
		entries, err := os.ReadDir(fullDirectory)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatal(err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			expression, err := fileBuildConstraint(filepath.Join(fullDirectory, name))
			if err != nil {
				findings = append(findings, findingf("reading %s's constraint: %v", filepath.ToSlash(filepath.Join(directory, name)), err))
				continue
			}
			if expression == nil || !constraintNamesTag(expression, sidecarPageTag) {
				continue
			}
			for _, leg := range unmovedLegs {
				context := leg.buildContext()
				match, err := context.MatchFile(fullDirectory, name)
				if err != nil {
					findings = append(findings, findingf("matching %s on %s: %v", name, leg.name, err))
					continue
				}
				if match {
					findings = append(findings, findingf("%s names %s and links on %s: the page tag moves no file of the extension's or the forwarding leg, so it carries !%s beside !%s (§18.10; owner decision 794)",
						filepath.ToSlash(filepath.Join(directory, name)), sidecarPageTag, leg.name, sidecarHttpTag, sidecarPageTag))
				}
			}
		}
	}
	slices.Sort(findings)
	return findings
}

// The clean fixture's page leg links connect through its client file and no host of its own.
func TestPageLegHoldsOnTheCleanFixture(t *testing.T) {
	fixture := newFixture(t)
	fixture.keepLegs(sidecarPageLegName)
	wantFindings(t, fixture.open().pageLegStoreFindings(t))
}

// A file of the storage service or of the engines' host that carries !sidecar_page is off the page leg and found. One
// that no js leg compiles is not.
func TestLegsFailsOnAStoreFileOffThePageLeg(t *testing.T) {
	fixture := newFixture(t)
	fixture.keepLegs(sidecarPageLegName)
	fixture.write("host_planted.go", "//go:build !sidecar_http && !sidecar_page && !ios_extension\n\npackage sidecar\n")
	fixture.write("host_kept.go", "//go:build !sidecar_http && !ios_extension\n\npackage sidecar\n")
	fixture.write("storage_planted.go", "//go:build !sidecar_http && !sidecar_page && !ios_extension\n\npackage sidecar\n")
	fixture.write("storage_kept.go", "//go:build !sidecar_http && !ios_extension\n\npackage sidecar\n")
	fixture.write("storage_disk.go", "//go:build linux && !sidecar_page\n\npackage sidecar\n")
	wantFindings(t, fixture.open().pageLegStoreFindings(t),
		"sidecar_page js/wasm does not compile host_planted.go, which the apps' js leg compiles",
		"sidecar_page js/wasm does not compile storage_planted.go, which the apps' js leg compiles")
}

// The storage service's files, compiled on the page leg as on the apps' js leg, are what a browser's island runs on;
// one the page leaves out is found, and so is a host the page alone compiles.
func TestLegsFailsOnAStorageServiceUnlikeTheAppsOnThePageLeg(t *testing.T) {
	fixture := newFixture(t)
	fixture.keepLegs(sidecarPageLegName)
	fixture.write("host_shared.go", "//go:build !sidecar_http && !ios_extension\n\npackage sidecar\n")
	fixture.write("storage_shared.go", "//go:build !sidecar_http && !ios_extension\n\npackage sidecar\n")
	fixture.write("storage_shared_desktop.go", "//go:build !js && !ios && !android\n\npackage sidecar\n")
	wantFindings(t, fixture.open().pageLegStoreFindings(t))

	fixture.write("host_left.go", "//go:build !sidecar_http && !sidecar_page && !ios_extension\n\npackage sidecar\n")
	fixture.write("storage_left.go", "//go:build !sidecar_http && !sidecar_page && !ios_extension\n\npackage sidecar\n")
	fixture.write("host_planted.go", "//go:build !sidecar_http && !ios_extension && (!js || sidecar_page)\n\npackage sidecar\n")
	wantFindings(t, fixture.open().pageLegStoreFindings(t),
		"sidecar_page js/wasm compiles host_planted.go, which the apps' js leg does not",
		"sidecar_page js/wasm does not compile host_left.go, which the apps' js leg compiles",
		"sidecar_page js/wasm does not compile storage_left.go, which the apps' js leg compiles")
}

// A server engine the page leg's root reaches is in its closure and found.
func TestLegsFailsOnAnEngineOnThePageLeg(t *testing.T) {
	fixture := newFixture(t)
	fixture.keepLegs(sidecarPageLegName)
	fixture.write("plantedservice/service.go", "package plantedservice\n")
	fixture.write("engine_planted.go", "//go:build !sidecar_http\n\npackage sidecar\n\nimport _ \"@module@/plantedservice\"\n")
	wantFindings(t, fixture.open().pageLegStoreFindings(t),
		"sidecar_page js/wasm links @module@/plantedservice, a server engine")
}

// A page leg whose files no longer link connect has lost its client.
func TestLegsFailsOnAPageLegWithoutConnect(t *testing.T) {
	fixture := newFixture(t)
	fixture.keepLegs(sidecarPageLegName)
	fixture.edit("connect_require.go", "//go:build !sidecar_http\n", "//go:build !sidecar_http && !sidecar_page\n")
	wantFindings(t, fixture.open().pageLegStoreFindings(t),
		"sidecar_page js/wasm links no connect package")
}

// A file that carries !sidecar_page and nothing that keeps it off the other legs is found on each of them; one that
// carries both, or names the tag only positively off js, is not.
func TestLegsFailsOnAPageTagFileOnTheOtherLegs(t *testing.T) {
	fixture := newFixture(t)
	fixture.keepLegs(sidecarHttpLegName, iosExtensionLegName, sidecarPageLegName)
	fixture.write("planted_page.go", "//go:build !sidecar_page\n\npackage sidecar\n")
	fixture.write("planted_kept.go", "//go:build !sidecar_http && !sidecar_page && !ios_extension\n\npackage sidecar\n")
	fixture.write("planted_page_only.go", "//go:build js && sidecar_page\n\npackage sidecar\n")
	fixture.write("protocol/planted_page.go", "//go:build sidecar_http || !sidecar_page\n\npackage protocol\n")
	wantFindings(t, fixture.open().pageTagLegFindings(t),
		"planted_page.go names sidecar_page and links on gomobile ios/arm64 extension",
		"planted_page.go names sidecar_page and links on sidecar_http js/wasm",
		"protocol/planted_page.go names sidecar_page and links on gomobile ios/arm64 extension",
		"protocol/planted_page.go names sidecar_page and links on sidecar_http js/wasm")
}

// The three browser and forwarding legs' rows as §4.7 names them: the sidecar_http leg the extension's Worker keeps, the
// forwarding legs gomobile binds into the VPN components, and the page leg apart from both, so a change of tags for
// the page Worker moves neither of the others. The page Worker's main, sdk's cmd/sidecarwasm, builds on both browser
// legs, the leg's own file choosing its Sidecar.
func TestForwardingAndExtensionLegsUnchanged(t *testing.T) {
	legs := defaultBuildLegs()
	rootPatterns := []string{".", "./protocol", "./protocol/bridge"}
	var httpLeg, pageLeg *buildLeg
	forwardingLegCount := 0
	for _, leg := range legs {
		switch {
		case leg.name == sidecarHttpLegName:
			httpLeg = leg
		case leg.name == sidecarPageLegName:
			pageLeg = leg
		case leg.hasTag(iosExtensionTag):
			forwardingLegCount += 1
			if !leg.hasTag(mobileBindTag) || leg.hasTag(sidecarPageTag) || leg.hasTag(sidecarHttpTag) || !slices.Equal(leg.patterns, iosExtensionPatterns) {
				t.Errorf("the forwarding leg %s builds with %v over %v", leg.name, leg.tags, leg.patterns)
			}
		case leg.hasTag(sidecarPageTag) || leg.hasTag(sidecarHttpTag):
			t.Errorf("%s carries a browser leg's tag: %v", leg.name, leg.tags)
		}
	}
	if forwardingLegCount != 6 {
		t.Errorf("%d forwarding legs, not the six gomobile slices of the extension's bind", forwardingLegCount)
	}
	for _, c := range []struct {
		leg *buildLeg
		tag string
	}{
		{leg: httpLeg, tag: sidecarHttpTag},
		{leg: pageLeg, tag: sidecarPageTag},
	} {
		if c.leg == nil {
			t.Fatalf("no %s leg", c.tag)
		}
		if !slices.Equal(c.leg.tags, []string{c.tag}) || c.leg.goos != "js" || c.leg.goarch != "wasm" || c.leg.cgoEnabled ||
			!slices.Equal(c.leg.patterns, rootPatterns) || c.leg.class != classClient || !c.leg.ships || c.leg.test {
			t.Errorf("%s builds as %s/%s cgo %t tags %v over %v, class %s", c.leg.name, c.leg.goos, c.leg.goarch, c.leg.cgoEnabled,
				c.leg.tags, c.leg.patterns, c.leg.class)
		}
	}

	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	mainDirectory := repository.siblingPath("sdk/js/cmd/sidecarwasm")
	for _, c := range []struct {
		file   string
		onHttp bool
		onPage bool
	}{
		{file: "main.go", onHttp: true, onPage: true},
		{file: "components_js.go", onHttp: true, onPage: true},
		{file: "leg_http_js.go", onHttp: true, onPage: false},
		{file: "leg_page_js.go", onHttp: false, onPage: true},
	} {
		for _, leg := range []*buildLeg{httpLeg, pageLeg} {
			context := leg.buildContext()
			match, err := context.MatchFile(mainDirectory, c.file)
			if err != nil {
				t.Fatalf("sdk's sidecarwasm/%s: %v", c.file, err)
			}
			want := c.onHttp
			if leg == pageLeg {
				want = c.onPage
			}
			if match != want {
				t.Errorf("sdk's sidecarwasm/%s builds on %s: %t, want %t", c.file, leg.name, match, want)
			}
		}
	}
}
