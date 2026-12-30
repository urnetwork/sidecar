//go:build sidecar_check

// §4.7's layering row and §4.4's dependency directions. These read every Go file's syntax rather
// than a leg's closure, so an import behind a tag no leg sets, an alias, a blank import or an
// internal test file is in scope. CODESTYLE's boundary decides what counts as the package: an
// external _test package is a separately compiled consumer, and nothing else can claim to be one.

package check

import (
	"path"
	"slices"
	"strings"
	"testing"
)

// True for <svc>service and anything beneath it. §4.4 names nine, and more follow the same suffix; one more is named
// in namedEngineDirectories.
func isEnginePackage(packageName string) bool {
	first, _, _ := strings.Cut(packageName, "/")
	return isEngineDirectory(first)
}

// The engines no suffix names: DESIGN-COMPUTE's search signer, which §14.2 and §3.3 call a server engine of its own,
// on hosts apart from the broker's, keeping the name the design writes (CARCH-M11-01).
var namedEngineDirectories = []string{searchSignerPackage}

// True for a top-level directory of this module that holds an engine: <svc>service, or one named above. The engine
// legs list each (legs_test.go), and the clock rule binds each (clock_rule_test.go).
func isEngineDirectory(name string) bool {
	return (strings.HasSuffix(name, "service") && name != "service") || slices.Contains(namedEngineDirectories, name)
}

// True for packages that are no client: an engine may import a peer, and sidecartest hosts engines
// in one process (§22.4's T2). Everything else is a client, so a new package starts out bound.
func clientRuleExempt(packageName string) bool {
	first, _, _ := strings.Cut(packageName, "/")
	return isEnginePackage(packageName) || first == "sidecartest"
}

// True when the file builds only under the tag, so it is one of the hook files a package keeps.
func (self *sourceFile) tagOnly(tag string) bool {
	return self.constraint != nil && requiresTag(self.constraint, tag)
}

// Each file of the packages the rules bind, skipping external tests.
func (self *repository) boundFiles(t testing.TB) []*sourceFile {
	t.Helper()
	files := self.sourceFiles(t)
	boundFiles := []*sourceFile{}
	for _, file := range files {
		if !file.isExternalTest(files) {
			boundFiles = append(boundFiles, file)
		}
	}
	return boundFiles
}

// §4.4: the root imports only protocol, protocol/bridge, protocol/wire and fill of this repository. protocol/wire is what a
// Go app and its app say to each other (DESIGN-COMPUTE §58.5), fill the rules of filling a login (§15.8), and nativehost the frames and
// the published extension ids that the Mac app and the browser's program share (mail_browser_app.go; the standard library alone), and
// ownline how a name stands in a line of ours, for the commands of ur bash too. Internal tests are the package and obey it;
// connect/CODESTYLE.md:30-37.
func (self *repository) rootImportFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	for _, file := range self.boundFiles(t) {
		if file.packageName != "." {
			continue
		}
		for _, site := range file.imports() {
			relative, ours := repositoryRelative(site.importPath)
			if ours && !slices.Contains(rootImportPackages, relative) {
				findings = append(findings, findingf("%s:%d: the root imports %s", self.displayPath(file.path), site.line, site.importPath))
			}
		}
	}
	return findings
}

var rootImportPackages = []string{"protocol", "protocol/bridge", goAppWirePackage, fillPackage, nativeHostPackage, ownLinePackage}

// How a name is written in a line of ours. ur calc and the shell, which know nothing of the root, use it as the root does, so it
// imports the standard library alone.
const ownLinePackage = "ownline"

// The browser's native messaging: the extension's frames and its stores' ids. The browser's program carries it, so it imports the
// standard library alone.
const nativeHostPackage = "nativehost"

// The package that the bridge of a Go app is written in, at both of its ends. Every Go app carries it, so it imports the
// standard library alone.
const goAppWirePackage = "protocol/wire"

// The ur package, which Go apps call sidecar with, and what it imports of this repository.
const goAppCallerPackage = "ur"

// Holds both ends' shared packages to what a Go app may carry.
func (self *repository) goAppWireImportFindings(t testing.TB) []string {
	t.Helper()
	stdPackages := self.stdPackages(t)
	findings := []string{}
	for _, file := range self.boundFiles(t) {
		isWire := underPath(file.packageName, goAppWirePackage) || underPath(file.packageName, nativeHostPackage)
		if !isWire && !underPath(file.packageName, goAppCallerPackage) {
			continue
		}
		for _, site := range file.imports() {
			relative, ours := repositoryRelative(site.importPath)
			if !stdPackages[site.importPath] && (isWire || !ours || relative != goAppWirePackage) {
				findings = append(findings, findingf("%s:%d: %s imports %s, which every Go app would carry", self.displayPath(file.path), site.line, file.packageName, site.importPath))
			}
		}
	}
	return findings
}

// The rules of filling a login into another program. Apple's AutoFill extension carries it under a hard bound on its
// memory, so it imports nothing of this repository, and of others only the two packages that say what a site is.
const fillPackage = "fill"

var fillImportPackages = []string{"golang.org/x/net/idna", "golang.org/x/net/publicsuffix"}

// Holds fill to what the extension may carry.
func (self *repository) fillImportFindings(t testing.TB) []string {
	t.Helper()
	stdPackages := self.stdPackages(t)
	findings := []string{}
	for _, file := range self.boundFiles(t) {
		if !underPath(file.packageName, fillPackage) {
			continue
		}
		for _, site := range file.imports() {
			if !stdPackages[site.importPath] && !slices.Contains(fillImportPackages, site.importPath) {
				findings = append(findings, findingf("%s:%d: %s imports %s, which Apple's AutoFill extension would carry", self.displayPath(file.path), site.line, file.packageName, site.importPath))
			}
		}
	}
	return findings
}

// True for the protobuf module's packages, by whole elements.
func isProtobufPackage(importPath string) bool {
	return underPath(importPath, protobufBasePath)
}

// §4.4, owner decision 52: protocol imports std, protobuf and protocol/bridge; protocol/bridge
// imports std and protobuf. Packages under them are held to the same line.
func (self *repository) protocolImportFindings(t testing.TB) []string {
	t.Helper()
	stdPackages := self.stdPackages(t)
	findings := []string{}
	for _, file := range self.boundFiles(t) {
		isBridge := underPath(file.packageName, "protocol/bridge")
		if !isBridge && !underPath(file.packageName, "protocol") {
			continue
		}
		for _, site := range file.imports() {
			relative, ours := repositoryRelative(site.importPath)
			allowed := stdPackages[site.importPath] || isProtobufPackage(site.importPath)
			if !isBridge && ours && relative == "protocol/bridge" {
				allowed = true
			}
			if !allowed {
				findings = append(findings, findingf("%s:%d: %s imports %s", self.displayPath(file.path), site.line, file.packageName, site.importPath))
			}
		}
	}
	return findings
}

// §4.4's one client that links engines (D-REPO-10, D-CORE-21; storage-service): a device's storage service runs a held
// store's evs and gkm in process, on a daemon, a phone or ur.io's page Worker alike, which this package builds, and only
// it, from these packages alone.
const storageEnginesPackage = "storageengines"

var storageEnginePackages = []string{"evsservice", "evsservice/dropverify", "gkmservice"}

// §4.4: no client package imports a <svc>service; only server does, and the storage engines package its three.
func (self *repository) clientEngineImportFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	for _, file := range self.boundFiles(t) {
		if clientRuleExempt(file.packageName) {
			continue
		}
		storageEngines := file.packageName == storageEnginesPackage
		for _, site := range file.imports() {
			relative, ours := repositoryRelative(site.importPath)
			if ours && isEnginePackage(relative) && !(storageEngines && slices.Contains(storageEnginePackages, relative)) {
				findings = append(findings, findingf("%s:%d: the client package %s imports %s", self.displayPath(file.path), site.line, file.packageName, site.importPath))
			}
		}
	}
	return findings
}

// The closure's reading of the same rule, for a route the import rule cannot see: a client that is
// allowed to import sidecartest, which is allowed to import an engine. Only server links an engine,
// and sidecartest's fakes reach no release, server's included, so an engine leg answers only for
// that.
//
// A cli leg links the storage engines too, but only where nothing in its closure imports one except the storage engines
// package, whose imports the syntax rule above holds to its three, and the three themselves.
func (self *repository) legEngineFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	for _, leg := range self.shippedLegs() {
		closure := self.closure(t, leg)
		importers := map[string][]string{}
		for _, listed := range closure {
			for _, imported := range listed.Imports {
				importers[imported] = append(importers[imported], listed.ImportPath)
			}
		}
		for _, listed := range closure {
			relative, ours := repositoryRelative(listed.ImportPath)
			if !ours || !clientRuleExempt(relative) {
				continue
			}
			if leg.class == classCli && storageEngineLinked(relative, importers[listed.ImportPath]) {
				continue
			}
			if leg.class != classEngine || !isEnginePackage(relative) {
				findings = append(findings, findingf("%s links %s", leg.name, listed.ImportPath))
			}
		}
	}
	slices.Sort(findings)
	return findings
}

// §4.4, D-SDK-20: device imports connect and protocol/bridge only, so the iOS extension links no
// root init or protocol descriptor. Beside std it may have protobuf, whose runtime bridge's types
// are built on. That holds for its hook files too: under the tag it keeps an installer of its own
// and forwards to nothing (testhook.go).
func (self *repository) deviceImportFindings(t testing.TB) []string {
	t.Helper()
	stdPackages := self.stdPackages(t)
	findings := []string{}
	for _, file := range self.boundFiles(t) {
		if !underPath(file.packageName, "device") {
			continue
		}
		for _, site := range file.imports() {
			relative, ours := repositoryRelative(site.importPath)
			allowed := stdPackages[site.importPath] || isProtobufPackage(site.importPath) ||
				underPath(firstPartyBase(site.importPath), connectBasePath) ||
				(ours && relative == "protocol/bridge")
			if !allowed {
				findings = append(findings, findingf("%s:%d: device imports %s", self.displayPath(file.path), site.line, site.importPath))
			}
		}
	}
	return findings
}

// The package that builds Go apps (DESIGN-COMPUTE §58.3).
const goAppPackage = "goapp"

// The package that gives it to a Sidecar.
const goAppBuilderPackage = "goappbuilder"

// The module that goapp reads go.mod files with.
const goAppModModule = "golang.org/x/mod"

// goapp, which an app may build into a program of its own such as ur.io's build Worker, imports std and x/mod alone.
func (self *repository) goAppImportFindings(t testing.TB) []string {
	t.Helper()
	stdPackages := self.stdPackages(t)
	findings := []string{}
	for _, file := range self.boundFiles(t) {
		if !underPath(file.packageName, goAppPackage) {
			continue
		}
		for _, site := range file.imports() {
			if !stdPackages[site.importPath] && !underPath(site.importPath, goAppModModule) {
				findings = append(findings, findingf("%s:%d: goapp imports %s", self.displayPath(file.path), site.line, site.importPath))
			}
		}
	}
	return findings
}

// D-WASM-8, R-WASM-6: no network extension links any of what builds Go apps, and neither do ur.io's page Worker and the
// extension's Worker, which hold keys or are over their size goal (§58.3, §58.4). A leg is told by its tag, so a new leg
// of either kind is held too.
func (self *repository) goAppLegFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	for _, leg := range self.legs {
		if !leg.hasTag(iosExtensionTag) && !leg.hasTag(sidecarHttpTag) && !leg.hasTag(sidecarPageTag) {
			continue
		}
		for _, listed := range self.closure(t, leg) {
			relative, ours := repositoryRelative(listed.ImportPath)
			if (ours && (underPath(relative, goAppPackage) || underPath(relative, goAppBuilderPackage))) || underPath(listed.ImportPath, goAppModModule) {
				findings = append(findings, findingf("%s links %s, which builds Go apps", leg.name, listed.ImportPath))
			}
		}
	}
	slices.Sort(findings)
	return findings
}

// The package that runs Go apps on desktops and cloud computers, and the module it does it with (DESIGN-COMPUTE §58.2).
const goAppEnginePackage = "goappengine"
const goAppEngineModule = "github.com/tetratelabs/wazero"

// D-WASM-2, D-WASM-8: a phone, a page and a network extension link nothing of what runs Go apps on a desktop. The first
// two run them in the browser engine that the device has, and the last runs none.
func (self *repository) goAppEngineLegFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	for _, leg := range self.legs {
		phone := leg.goos == "android" || leg.goos == "ios" && !leg.hasTag(gomobileMacosTag)
		if !phone && leg.goos != "js" && !leg.hasTag(iosExtensionTag) && !leg.hasTag(sidecarHttpTag) && !leg.hasTag(sidecarPageTag) {
			continue
		}
		for _, listed := range self.closure(t, leg) {
			relative, ours := repositoryRelative(listed.ImportPath)
			if ours && underPath(relative, goAppEnginePackage) || underPath(listed.ImportPath, goAppEngineModule) {
				findings = append(findings, findingf("%s links %s, which runs Go apps on desktops alone", leg.name, listed.ImportPath))
			}
		}
	}
	slices.Sort(findings)
	return findings
}

// R-REPO-5: no parent package imports a child, connect/CODESTYLE.md:26. §4.4's one exception is the
// root over protocol, and protocol over protocol/bridge (owner decision 52), which the rules above
// bound; the root rule covers the rest of the root.
func (self *repository) parentImportFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	for _, file := range self.boundFiles(t) {
		if file.packageName == "." || file.packageName == "protocol" {
			continue
		}
		for _, site := range file.imports() {
			relative, ours := repositoryRelative(site.importPath)
			if ours && relative != file.packageName && underPath(relative, file.packageName) {
				findings = append(findings, findingf("%s:%d: %s imports its child %s", self.displayPath(file.path), site.line, file.packageName, site.importPath))
			}
		}
	}
	return findings
}

// §4.9, protos only in protocol and protocol/bridge: a .pb.go elsewhere would register outside the
// names the descriptors keep. Fixture protos live under testdata, which no walk enters.
func (self *repository) protoHomeFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	for _, file := range self.sourceFiles(t) {
		if strings.HasSuffix(path.Base(file.path), ".pb.go") && !slices.Contains([]string{"protocol", "protocol/bridge"}, file.packageName) {
			findings = append(findings, findingf("%s: generated protobuf outside protocol and protocol/bridge", self.displayPath(file.path)))
		}
	}
	return findings
}

// Whether a cli leg links relative only as a storage engine: one of the three, imported by the storage engines package
// and the three alone.
func storageEngineLinked(relative string, importers []string) bool {
	if !slices.Contains(storageEnginePackages, relative) || len(importers) == 0 {
		return false
	}
	for _, importer := range importers {
		importerRelative, ours := repositoryRelative(importer)
		if !ours || (importerRelative != storageEnginesPackage && !slices.Contains(storageEnginePackages, importerRelative)) {
			return false
		}
	}
	return true
}
