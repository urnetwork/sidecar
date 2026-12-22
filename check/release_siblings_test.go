//go:build sidecar_check

// MERGE-4's first step (QD-1522, QD-1530, QD-1583): this repository's own module files, carried through the release
// step beside its siblings' own, still resolve one quic-go, one asm and one protobuf. The other release tests run the
// step over a fixture's small modules; this one runs it over the requirements that ship, and lists modules alone, so it
// compiles nothing and fetches nothing.

package check

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The modules a release shares with this checkout.
const (
	asmModulePath      = "github.com/segmentio/asm"
	protobufModulePath = "google.golang.org/protobuf"
	// what §4.7 and §4.9 name
	asmModuleVersion      = "v1.2.1"
	protobufModuleVersion = "v1.36.12"
)

// One module as the go command selects it: its replacement's directory, if it has one.
type selectedModule struct {
	Path    string
	Version string
	Dir     string
	Replace *struct {
		Path    string
		Version string
	}
}

// What one of this repository's modules selects of modulePaths, by each path without its release suffix.
func selectModules(moduleDirectory string, modulePaths ...string) (map[string]*selectedModule, error) {
	output, err := runGo(moduleDirectory, goEnvironment("GOPROXY=off"), append([]string{"list", "-m", "-json"}, modulePaths...)...)
	if err != nil {
		return nil, err
	}
	modules := map[string]*selectedModule{}
	decoder := json.NewDecoder(strings.NewReader(string(output)))
	for {
		module := &selectedModule{}
		if err := decoder.Decode(module); errors.Is(err, io.EOF) {
			return modules, nil
		} else if err != nil {
			return nil, err
		}
		modules[firstPartyBase(module.Path)] = module
	}
}

// Where the modules of a tree do not share one quic-go, one asm at its version and one protobuf at its version.
// directories holds each module of this repository by its name; siblings is the directory quic-go stands in.
func sharedModuleFindings(directories map[string]string, suffix string, siblings string) []string {
	findings := []string{}
	siblingDirectory, err := filepath.EvalSymlinks(filepath.Join(siblings, "quic-go"))
	if err != nil {
		return []string{findingf("the quic-go sibling: %v", err)}
	}
	for _, name := range slices.Sorted(maps.Keys(directories)) {
		versions := map[string]string{protobufModulePath: protobufModuleVersion}
		if name == "root" || name == "cli" {
			// the two whose dependencies reach asm
			versions[asmModulePath] = asmModuleVersion
		}
		modules, err := selectModules(directories[name], append(slices.Sorted(maps.Keys(versions)), quicGoBasePath+suffix)...)
		if err != nil {
			findings = append(findings, findingf("%s: %v", name, err))
			continue
		}
		quicGo := modules[quicGoBasePath]
		if directory, err := filepath.EvalSymlinks(quicGo.Dir); err != nil || quicGo.Replace == nil || directory != siblingDirectory {
			findings = append(findings, findingf("%s resolves quic-go in %s, and the sibling is %s", name, quicGo.Dir, siblingDirectory))
		}
		for modulePath, version := range versions {
			if module := modules[modulePath]; module.Version != version || module.Replace != nil {
				findings = append(findings, findingf("%s resolves %s %s in %s, and every module here has %s", name, modulePath, module.Version, module.Dir, version))
			}
		}
	}
	slices.Sort(findings)
	return findings
}

// A fixture whose module files are this checkout's and its siblings' own.
func newShippedModulesFixture(t testing.TB) *fixture {
	t.Helper()
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	if repository.releaseSuffix != "" {
		t.Skip("a release tree is the released half of this comparison, and has no development half")
	}
	fixture := newFixture(t)
	copyModule := func(source string, name string) {
		for _, fileName := range []string{"go.mod", "go.sum"} {
			data, err := os.ReadFile(filepath.Join(source, fileName))
			if errors.Is(err, os.ErrNotExist) && fileName == "go.sum" {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			fixture.writeSibling(name+"/"+fileName, string(data))
		}
	}
	for _, sibling := range []string{"connect", "connect/sctp", "glog", "quic-go", "operator-core", "gvisor"} {
		copyModule(repository.siblingPath(sibling), sibling)
	}
	for _, module := range []string{".", "cli", "smtpproof", "mlsinterop"} {
		copyModule(filepath.Join(repository.topDirectory, module), filepath.ToSlash(filepath.Join("sidecar", module)))
	}
	for _, fork := range forkReplaces {
		copyModule(filepath.Join(repository.topDirectory, filepath.FromSlash(fork)), "sidecar/"+fork)
	}
	return fixture
}

// The modules of the fixture's tree by name, after the release step when released.
func (self *fixture) moduleDirectories(released bool) map[string]string {
	top := filepath.Join(self.directory, "sidecar")
	if released {
		return map[string]string{
			"root": filepath.Join(top, "v2026"), "cli": filepath.Join(top, "cli"),
			"smtpproof": filepath.Join(top, "smtpproof", "v2026"), "mlsinterop": filepath.Join(top, "mlsinterop"),
		}
	}
	return map[string]string{
		"root": top, "cli": filepath.Join(top, "cli"), "smtpproof": filepath.Join(top, "smtpproof"), "mlsinterop": filepath.Join(top, "mlsinterop"),
	}
}

// MERGE-4 step 1: the checkout, its CLI and a simulated release take the shared modules from the same place, and one
// planted difference in the release is named.
func TestTheReleaseResolvesTheSameSiblings(t *testing.T) {
	fixture := newShippedModulesFixture(t)
	failFindings(t, "development modules", sharedModuleFindings(fixture.moduleDirectories(false), "", fixture.directory))
	checkTheGeneratorIsTheLibrary(t, fixture.moduleDirectories(false)["root"])

	fixture.toRelease()
	directories := fixture.moduleDirectories(true)
	// run.sh's tidy gives mlsinterop the root's tag, which toRelease leaves to it
	if _, err := runGo(directories["mlsinterop"], goEnvironment(), "mod", "edit", "-droprequire="+sidecarBasePath,
		"-require="+sidecarBasePath+releaseSuffix+"@v2026.11.6"); err != nil {
		t.Fatal(err)
	}
	failFindings(t, "released modules", sharedModuleFindings(directories, releaseSuffix, fixture.directory))
	checkTheGeneratorIsTheLibrary(t, directories["root"])

	// one module that reads another copy, or another version, is named
	for _, name := range []string{"root", "cli"} {
		for _, planted := range []struct {
			replace string
			want    string
		}{
			{replace: quicGoBasePath + releaseSuffix + "=" + filepath.Join(fixture.directory, "quic-go-copy"), want: name + " resolves quic-go in "},
			{replace: asmModulePath + "=" + filepath.Join(fixture.directory, "asm-copy"), want: name + " resolves " + asmModulePath},
			{replace: protobufModulePath + "=" + filepath.Join(fixture.directory, "protobuf-copy"), want: name + " resolves " + protobufModulePath},
		} {
			modulePath, directory, _ := strings.Cut(planted.replace, "=")
			fixture.writeSibling(filepath.Base(directory)+"/go.mod", "module "+modulePath+"\n\ngo 1.27.5\n")
			goModPath := filepath.Join(directories[name], "go.mod")
			original, err := os.ReadFile(goModPath)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := runGo(directories[name], goEnvironment(), "mod", "edit", "-replace="+planted.replace); err != nil {
				t.Fatal(err)
			}
			wantFindings(t, sharedModuleFindings(directories, releaseSuffix, fixture.directory), planted.want)
			if err := os.WriteFile(goModPath, original, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	failFindings(t, "released modules, restored", sharedModuleFindings(directories, releaseSuffix, fixture.directory))
}

// Requires the root's tool line to name the generator of the protobuf module the root links, so the two share a version.
func checkTheGeneratorIsTheLibrary(t testing.TB, rootDirectory string) {
	t.Helper()
	file, err := readModuleFile(filepath.Join(rootDirectory, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Tool) != 1 || file.Tool[0].Path != protobufModulePath+"/cmd/protoc-gen-go" {
		t.Errorf("%s names the tools %+v", rootDirectory, file.Tool)
	}
}

// Every generated file this repository commits says it came from that generator's version.
func TestGeneratedProtocolNamesTheSharedProtobuf(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	headerPattern := regexp.MustCompile(`(?m)^// \tprotoc-gen-go (\S+)$`)
	generatedCount := 0
	for _, pattern := range []string{"protocol/*.pb.go", "protocol/bridge/*.pb.go"} {
		paths, err := filepath.Glob(filepath.Join(repository.moduleDirectory, filepath.FromSlash(pattern)))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range paths {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			header := headerPattern.FindSubmatch(data)
			if header == nil || string(header[1]) != protobufModuleVersion {
				t.Errorf("%s was generated by %q, want protoc-gen-go %s", path, header, protobufModuleVersion)
			}
			generatedCount += 1
		}
	}
	if generatedCount == 0 {
		t.Error("no generated protocol file was read")
	}
}

// §4.7's license rule over the asm that the module cache holds: MIT-0 admits it, and neither its older name nor its
// older version does.
func TestAsmShipsUnderMit0(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	texts, err := licenseTexts()
	if err != nil {
		t.Fatal(err)
	}
	rows, findings := repository.dependencyRows(t)
	failFindings(t, "dependencies.yml", findings)
	row := rows[asmModulePath]
	if row == nil || row.spdx != "MIT-0" || !strings.Contains(row.reason, asmModuleVersion) {
		t.Fatalf("dependencies.yml lists asm as %+v, want MIT-0 at %s", row, asmModuleVersion)
	}
	modules, err := selectModules(filepath.Join(repository.topDirectory, "cli"), asmModulePath)
	if err != nil {
		t.Fatal(err)
	}
	files, err := readLinkedLicenseFiles(modules[asmModulePath].Dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantFindings(t, repository.settings.licenseFindings(row, files, texts))
	mislabeled := *row
	mislabeled.spdx = "MIT"
	if len(repository.settings.licenseFindings(&mislabeled, files, texts)) == 0 {
		t.Error("asm passes under plain MIT, whose condition its license does not have")
	}
	withoutMit0 := *repository.settings
	withoutMit0.allowedLicenses = slices.DeleteFunc(slices.Clone(withoutMit0.allowedLicenses), func(id string) bool { return id == "MIT-0" })
	wantFindings(t, withoutMit0.licenseFindings(row, files, texts), asmModulePath+" is MIT-0, which §4.7 does not allow",
		asmModulePath+"'s LICENSE holds words beyond MIT-0")
}

// The release prepares sn before server at every stage, since server requires sn's tag and sn drops its own edge to
// server.
func TestTheReleaseTakesSnBeforeServer(t *testing.T) {
	script, err := os.ReadFile(filepath.Join(releaseScriptDirectory(t), "run.sh"))
	if err != nil {
		t.Fatal(err)
	}
	positions := func(name string, step string) []int {
		pattern := regexp.MustCompile(`(?m)^\(cd \$BUILD_HOME/` + name + ` &&\s+` + step)
		starts := []int{}
		for _, match := range pattern.FindAllIndex(script, -1) {
			starts = append(starts, match[0])
		}
		return starts
	}
	for _, step := range []string{`git_main\)`, `git checkout -b v`, `go_mod_edit_module `} {
		sn, server := positions("sn", step), positions("server", step)
		if len(sn) != 1 || len(server) != 1 || server[0] <= sn[0] {
			t.Errorf("run.sh takes the step %s in sn at %v and in server at %v", step, sn, server)
		}
	}
}
