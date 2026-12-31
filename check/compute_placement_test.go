//go:build sidecar_check

// DESIGN-COMPUTE §3.3's placement (CARCH-M11-01): where compute's code lives and what each place may import. These read
// every Go file's syntax, as the layering rules do, so an import behind a tag no leg sets is in scope too.
//
//   - The root's compute families, the files §3.3's table puts in the root by prefix, import connect and the root
//     only: of the first-party modules, connect and this module's root, protocol and protocol/bridge, never server,
//     sdk, computeservice or searchsigner (owner rule 2). Third-party modules and std are the dependency rows' to hold.
//   - computeservice/, the broker and orchestrator, and searchsigner/, the search payer key's engine on hosts of its
//     own, may import the root and operator-core, never server or sdk (§3.3, §14.2), and searchsigner/ imports nothing
//     of computeservice/, which is its separation from the broker (§21.5, D-CSRV-1).
//   - sidecar/model, controller, work and handler, the server-hosted code owner decision 594 places there, never import
//     server or sdk either: server hosts them, through operator-core's Env.
//
// isEnginePackage counts searchsigner/ as an engine by name (§14.2 calls it one, and check/ otherwise counts only a
// directory ending in service), so the client rule refuses every client import of it as it does computeservice's.

package check

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

// The root's compute families by file prefix, §3.3's table: harness_, infer_, attest_, gateway_, compute_, enclave_,
// ssh_, git_, websearch_ (the web search §3.3 writes as search_, whose prefix §16.10's index search already holds; C-37),
// fetch_, calendar_, oauth_, listeners_, safety_, skill_, and the families the plan adds for the components' settings
// and their files: session_ (§24), disclosure_ (§2.8), budget_ and models_ (§16.4), support_ (§28), and plan_ (§30).
// CSURF's page Worker rule reads the same list.
var computeRootFamilyPrefixes = []string{
	"attest_", "budget_", "calendar_", "compute_", "disclosure_", "enclave_", "fetch_", "gateway_", "git_", "harness_",
	"infer_", "listeners_", "models_", "oauth_", "plan_", "safety_", "session_", "skill_", "ssh_", "support_", "websearch_",
}

// Compute's root files no family prefix names: the compute policy's settings, in the acl_ family (§16; CACL).
var computeRootFamilyFiles = []string{"acl_compute_settings.go"}

// The server engines compute adds (§14.2).
const (
	computeServicePackage = "computeservice"
	searchSignerPackage   = "searchsigner"
)

// The server-hosted packages of owner decision 594.
var serverHostedPackages = []string{"model", "controller", "work", "handler"}

// True for a root file of a compute family.
func isComputeRootFile(file *sourceFile) bool {
	if file.packageName != "." {
		return false
	}
	name := path.Base(file.path)
	return slices.Contains(computeRootFamilyFiles, name) ||
		slices.ContainsFunc(computeRootFamilyPrefixes, func(prefix string) bool { return strings.HasPrefix(name, prefix) })
}

// True for a path of one of URnetwork's modules, which the first-party rules bind.
func isFirstPartyPath(importPath string) bool {
	return strings.HasPrefix(importPath, urnetworkPrefix) || strings.HasPrefix(importPath, urfoundationPrefix)
}

// §3.3's placement over every bound file.
func (self *repository) computePlacementFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	for _, file := range self.boundFiles(t) {
		first, _, _ := strings.Cut(file.packageName, "/")
		computeRoot := isComputeRootFile(file)
		engine := first == computeServicePackage || first == searchSignerPackage
		serverHosted := slices.Contains(serverHostedPackages, first)
		if !computeRoot && !engine && !serverHosted {
			continue
		}
		for _, site := range file.imports() {
			base := firstPartyBase(site.importPath)
			relative, ours := repositoryRelative(site.importPath)
			switch {
			case computeRoot:
				allowed := !isFirstPartyPath(base) || underPath(base, connectBasePath) ||
					(ours && slices.Contains([]string{".", "protocol", "protocol/bridge"}, relative))
				if !allowed {
					findings = append(findings, findingf("%s:%d: the compute file %s imports %s, and §3.3 lets the root's compute families import connect and the root only",
						self.displayPath(file.path), site.line, path.Base(file.path), site.importPath))
				}
			case underPath(base, serverBasePath) || underPath(base, sdkBasePath):
				findings = append(findings, findingf("%s:%d: %s imports %s, which hosts it: owner rule 2 and owner decision 594 keep server and sdk out of sidecar",
					self.displayPath(file.path), site.line, file.packageName, site.importPath))
			case first == searchSignerPackage && ours && underPath(relative, computeServicePackage):
				findings = append(findings, findingf("%s:%d: %s imports %s, and the search signer stands apart from the broker (§21.5)",
					self.displayPath(file.path), site.line, file.packageName, site.importPath))
			}
		}
	}
	return findings
}

// §3.3's placement over this checkout.
func TestComputePlacement(t *testing.T) {
	repository := openThisCheckout(t)
	failFindings(t, "compute placement", repository.computePlacementFindings(t))
}

func TestComputePlacementFailsOnAnInferFileImportingServer(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("infer_planted.go", "package sidecar\n\nimport _ \"@server@/model\"\n")
	wantFindings(t, fixture.open().computePlacementFindings(t), "infer_planted.go:3: the compute file infer_planted.go imports @server@/model")
}

// PLAN's policy reader belongs to the same root compute families.
func TestComputePlacementHoldsPlanFiles(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("plan_planted.go", "package sidecar\n\nimport _ \"@server@/model\"\n")
	wantFindings(t, fixture.open().computePlacementFindings(t), "plan_planted.go:3: the compute file plan_planted.go imports @server@/model")
}

// The pages of the companies that a plan source may name, each by the one file that has it and its whole address: a link that
// the app shows the person and never calls. What the person used of their ChatGPT plan stands on OpenAI's own page, which the
// card and Plans link to (DESIGN-COMPUTE §30.9; owner decision 1594). Every host that a plan's calls go to comes from the
// signed definitions (§30.4) and is named by no source.
var planCompanyPages = map[string]string{"plan_views.go": "https://chatgpt.com/settings/usage"}

var planHostPattern = regexp.MustCompile(`(?i)https?://([a-z0-9.-]+)`)

// Until the live check, literal host URLs in plan sources and fixtures use the reserved example domain, but for
// planCompanyPages, each once.
func planHostFindings(root fs.FS) ([]string, error) {
	files, err := fs.Glob(root, "plan_*.go")
	if err != nil || len(files) == 0 {
		return nil, fmt.Errorf("finding plan sources: %v, %v", files, err)
	}
	err = fs.WalkDir(root, "testdata/plan", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	findings := []string{}
	for _, file := range files {
		data, err := fs.ReadFile(root, file)
		if err != nil {
			return nil, err
		}
		source := string(data)
		if page := planCompanyPages[file]; page != "" {
			// the whole literal, so that no other page of the company passes with it
			source = strings.Replace(source, strconv.Quote(page), "", 1)
		}
		for _, match := range planHostPattern.FindAllStringSubmatch(source, -1) {
			host := strings.TrimSuffix(strings.ToLower(match[1]), ".")
			if !strings.HasSuffix(host, ".example") {
				findings = append(findings, findingf("%s names a host outside .example: %s", file, host))
			}
		}
	}
	return findings, nil
}

func TestPlanFilesNameNoVendorHost(t *testing.T) {
	findings, err := planHostFindings(os.DirFS(".."))
	if err != nil {
		t.Fatal(err)
	}
	failFindings(t, "plan hosts", findings)
}

// The usage page passes in its own file, once and whole. Any other address of the company's, the same one elsewhere and
// this computer's own are found, in sources, tests and fixtures alike.
func TestPlanFilesRuleFindsEveryOtherHost(t *testing.T) {
	address := planCompanyPages["plan_views.go"]
	page := "const page = " + strconv.Quote(address) + "\n"
	file := func(source string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(source)} }
	findings, err := planHostFindings(fstest.MapFS{
		"plan_views.go":  file(page + "const api = \"https://api.browser.example/v1\"\n"),
		"plan_usage.go":  file("package sidecar\n"),
		"infer_usage.go": file(page),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantFindings(t, findings)
	findings, err = planHostFindings(fstest.MapFS{
		"plan_views.go":               file(page + page + "const api = " + strconv.Quote(address+"/api") + "\n"),
		"plan_page.go":                file(page),
		"plan_planted_test.go":        file("const redirect = \"http://127.0.0.1:8080/cb\"\n"),
		"testdata/plan/login/one.txt": file("https://auth.vendor.test/authorize"),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantFindings(t, findings,
		"plan_page.go names a host outside .example: chatgpt.com",
		"plan_planted_test.go names a host outside .example: 127.0.0.1",
		"plan_views.go names a host outside .example: chatgpt.com",
		"plan_views.go names a host outside .example: chatgpt.com",
		"testdata/plan/login/one.txt names a host outside .example: auth.vendor.test")
}

// No leg compiles this file, so only the syntax rule can see it.
func TestComputePlacementFailsOnAComputeFileImportingSdk(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("harness_planted.go", "//go:build never_set\n\npackage sidecar\n\nimport _ \"@sdk@\"\n")
	wantFindings(t, fixture.open().computePlacementFindings(t), "harness_planted.go:5: the compute file harness_planted.go imports @sdk@")
}

// Connect and the root only: operator-core, which other root files reach for the host seams, is no compute family's.
func TestComputePlacementFailsOnAComputeFileImportingOperatorCore(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("acl_compute_settings.go", "package sidecar\n\nimport _ \"@operator-core@\"\n")
	fixture.write("acl_planted.go", "package sidecar\n\nimport _ \"@operator-core@\"\n")
	wantFindings(t, fixture.open().computePlacementFindings(t), "acl_compute_settings.go:3: the compute file acl_compute_settings.go imports @operator-core@")
}

func TestComputePlacementFailsOnSearchsignerImportingComputeservice(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("computeservice/broker.go", "package computeservice\n")
	fixture.write("searchsigner/signer.go", "package searchsigner\n\nimport _ \"@module@/computeservice\"\n")
	wantFindings(t, fixture.open().computePlacementFindings(t), "searchsigner/signer.go:3: searchsigner imports @module@/computeservice")
}

func TestComputePlacementFailsOnTheBrokerImportingServer(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("computeservice/ledger/ledger.go", "package ledger\n\nimport _ \"@server@/model\"\n")
	wantFindings(t, fixture.open().computePlacementFindings(t), "computeservice/ledger/ledger.go:3: computeservice/ledger imports @server@/model")
}

func TestComputePlacementFailsOnAServerHostedPackageImportingServer(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("controller/compute_ledger.go", "package controller\n\nimport _ \"@server@\"\n")
	fixture.write("work/compute_settle.go", "package work\n\nimport _ \"@sdk@\"\n")
	wantFindings(t, fixture.open().computePlacementFindings(t),
		"controller/compute_ledger.go:3: controller imports @server@",
		"work/compute_settle.go:3: work imports @sdk@")
}

// What §3.3 allows: a compute file over connect, the root's protocols, std and a third party's module; the engines over
// the root and operator-core; the broker over the signer's package, which only the signer's separation binds; and a
// root file of no compute family, which the root's own rule binds.
func TestComputePlacementAllowsWhatSection33Allows(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("infer_planted.go", "package sidecar\n\nimport (\n\t_ \"context\"\n\n\t_ \"@connect@\"\n\t_ \"@connect@/protocol\"\n\t_ \"@module@/protocol\"\n\t_ \"@module@/protocol/bridge\"\n\t_ \"github.com/ebitengine/purego\"\n)\n")
	fixture.write("searchsigner/signer.go", "package searchsigner\n\nimport (\n\t_ \"@module@\"\n\t_ \"@operator-core@\"\n)\n")
	fixture.write("computeservice/broker.go", "package computeservice\n\nimport (\n\t_ \"@module@\"\n\t_ \"@module@/searchsigner\"\n\t_ \"@operator-core@\"\n)\n")
	fixture.write("model/compute_account.go", "package model\n\nimport _ \"@operator-core@\"\n")
	fixture.write("host_planted.go", "package sidecar\n\nimport _ \"@operator-core@\"\n")
	wantFindings(t, fixture.open().computePlacementFindings(t))
}

// §14.2's search signer is an engine by name, so a client importing it is refused as for any <svc>service.
func TestLayeringFailsOnTheRootImportingTheSearchSigner(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("searchsigner/signer.go", "package searchsigner\n")
	fixture.write("planted.go", "package sidecar\n\nimport _ \"@module@/searchsigner\"\n")
	wantFindings(t, fixture.open().clientEngineImportFindings(t), "the client package . imports @module@/searchsigner")
}

// And the engine legs list it as they list each <svc>service, so server's build of it is read like theirs.
func TestLegsPickUpTheSearchSignerAsAnEngine(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("searchsigner/signer.go", "package searchsigner\n\nimport _ \"@module@\"\n")
	repository := fixture.open()
	closure := repository.closure(t, repository.leg(t, "engines linux/amd64"))
	if !slices.ContainsFunc(closure, func(listed *listedPackage) bool { return listed.ImportPath == repository.modulePath+"/searchsigner" }) {
		t.Errorf("the engine leg's closure lacks the search signer")
	}
}
