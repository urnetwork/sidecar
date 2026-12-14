//go:build sidecar_check

// §4's ids, each mapped to what holds it in this repository: a rule of failsOnRows, a test of this
// package or a path. Most point at rows make check already runs, so this proves §4 closed rather than
// rebuilding it, and TestEveryRepoIdHasEvidence fails an id the design names and the matrix does not,
// and a rule, test or path the matrix names that does not exist, as TestEveryRowHasARuleAndAPlantedViolation
// does for the rows. What §4 holds in other repositories (build's release and branch tools, server's
// lock) is theirs to show; each id here also has evidence in this one.

package check

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// One thing that holds an id. Exactly one field is set.
type repoEvidence struct {
	// a failsOnRows item, word for word
	rule string
	// a test this package declares
	test string
	// a file or directory, relative to the repository's top; a root module file is read in v2026/ on a
	// release tree
	path string
	// for a withdrawn id: what withdrew it
	withdrawn string
}

// §4.2's requirements, §4.13's decisions and §4.14's questions.
var repoMatrix = map[string][]repoEvidence{
	"R-REPO-1": {
		{path: "cli/main.go"}, {path: "sidecar.go"},
		{rule: "server, sdk, sn or an unlisted module in a leg's go list -deps"},
		{rule: "a client package importing a <svc>service"},
	},
	"R-REPO-2": {
		{rule: "a first-party require §4.7's imports bullet does not name"},
		{rule: "connect requiring sidecar (R-REPO-2)"},
		{rule: "server, sdk, sn or an unlisted module in a leg's go list -deps"},
	},
	"R-REPO-3": {
		{path: "go.mod"}, {path: "sidecar.go"}, {path: "protocol"}, {path: "cli/main.go"},
		{rule: "the root importing a package of this module other than protocol and protocol/bridge"},
	},
	"R-REPO-4": {
		{path: "mls_group.go"}, {path: "mls_treekem.go"}, {path: "smtpproof/go.mod"},
		{test: "TestX9ReadyForMain"},
	},
	"R-REPO-5": {
		{rule: "a parent importing its child (R-REPO-5)"},
		{path: ".githooks/commit-msg"},
	},
	"R-REPO-6": {
		{rule: "go and tool lines other than §4.7's"},
		{rule: "replaces other than §4.7's"},
		{rule: "a shared module's version other than connect's, sdk's and server's"},
		{rule: "CgoFiles anywhere in this repository, except keychain_darwin.go"},
	},
	"R-REPO-7": {
		{path: "LICENSE"}, {path: "NOTICE"}, {path: "cli/Makefile"},
		{test: "TestHygieneReleaseBinary"},
		{test: "TestToReleaseAndTheReleaseStepAreOneTransformation"},
	},
	"R-REPO-8": {
		{path: "README.md"}, {path: "design"},
		{test: "TestX9ReadyForMain"},
	},
	// owner decisions 816 and 817 (2026-12-01): the storage service and the cloud wizard are unbuilt until M2 and M8, so
	// what holds their placement until then is the engines and the host they run on and the rules their files will meet;
	// the tracks that build them add their own paths
	"R-REPO-9": {
		{path: "host_service.go"}, {path: "evsservice"}, {path: "gkmservice"},
		{rule: "a client package importing a <svc>service"},
		{rule: "a client or cli leg linking a <svc>service, or any shipped leg linking sidecartest"},
	},
	"R-REPO-10": {
		{path: "STORAGE-HANDOFF.md"}, {path: "disclosure_registry.go"},
		{rule: "a module outside §4.7's table, or one no leg reads"},
		{rule: "server, sdk, sn or an unlisted module in a leg's go list -deps"},
	},
	"D-REPO-1": {
		{path: "go.mod"},
		{rule: "registry conflicts"}, {rule: "stale generated code"},
		{test: "TestNoQuotedFirstPartyPathHere"}, {test: "TestRulesPassAReleaseTree"},
	},
	"D-REPO-2": {
		{rule: "the root importing a package of this module other than protocol and protocol/bridge"},
		{rule: "protocol beyond std, protobuf and protocol/bridge, or protocol/bridge beyond std and protobuf"},
		{rule: "device beyond connect and protocol/bridge (§4.4, D-SDK-20)"},
		{rule: "the root module requiring any module of this repository"},
		{rule: "a package beside cli's or mlsinterop's own, or a file naming one, which the release's rewrite would break (§4.9)"},
	},
	"D-REPO-3": {
		{path: "host_service.go"},
		{rule: "a client package importing a <svc>service"},
		{rule: "a client or cli leg linking a <svc>service, or any shipped leg linking sidecartest"},
	},
	"D-REPO-4": {
		{path: "Makefile"},
		{rule: "CgoFiles on a leg, keychain_darwin.go outside §5.10's fallback leg included"},
		{test: "TestSizeVerdictsHoldTheirLimits"},
		{test: "TestEveryRowHasARuleAndAPlantedViolation"},
	},
	"D-REPO-5": {
		{rule: "a connect proto that is not additive against connect's main, or no main to compare (D-REPO-5)"},
		{rule: "a connect shape §4.6 rejects, defers or leaves for later (C1, C2, C4, C6b, C7, C10, C17)"},
		{test: "TestX9ReadyForMain"},
	},
	"D-REPO-6": {
		{rule: "a first-party require §4.7's imports bullet does not name"},
		{test: "TestToReleaseAndTheReleaseStepAreOneTransformation"},
		{test: "TestX9ReadyForMain"},
	},
	"D-REPO-7": {
		{path: "LICENSE"}, {path: "CODESTYLE.md"}, {path: ".githooks/commit-msg"}, {path: "cli/Makefile"}, {path: "README.md"},
		{rule: "a license §4.7 refuses, or a row its module's files do not back, word for word, beside every package a leg links"},
		{test: "TestHygieneReleaseBinary"},
	},
	"D-REPO-8": {{withdrawn: "owner decision 117: no scrub, archive, filtered clone or path allowlist"}},
	"D-REPO-9": {{withdrawn: "owner decision 118: no private mirrors"}},
	"D-REPO-10": {
		{path: "host_service.go"}, {path: "evsservice"}, {path: "gkmservice"},
		{rule: "the root importing a package of this module other than protocol and protocol/bridge"},
		{rule: "a client package importing a <svc>service"},
		{rule: "a client or cli leg linking a <svc>service, or any shipped leg linking sidecartest"},
		{rule: "the ios_extension legs compiling a root or protocol file their list does not name, or linking any other package of this repository but device and protocol/bridge (D-SDK-20, DESIGN-DETAILS 4.2.3)"},
	},
	"D-REPO-11": {
		{path: "cli/main.go"},
		{rule: "a module outside §4.7's table, or one no leg reads"},
		{rule: "server, sdk, sn or an unlisted module in a leg's go list -deps"},
		{rule: "the ios_extension legs compiling a root or protocol file their list does not name, or linking any other package of this repository but device and protocol/bridge (D-SDK-20, DESIGN-DETAILS 4.2.3)"},
	},
	"D-REPO-12": {{test: "TestDRepo12PreCeremonyEvidence"}},
	"Q-REPO-1": {
		{path: "host_service.go"},
		{rule: "a client package importing a <svc>service"},
	},
	"Q-REPO-2": {
		{rule: "a connect shape §4.6 rejects, defers or leaves for later (C1, C2, C4, C6b, C7, C10, C17)"},
		{test: "TestX9RowsAreSection46"},
	},
	"Q-REPO-3": {
		{rule: "protocol beyond std, protobuf and protocol/bridge, or protocol/bridge beyond std and protobuf"},
	},
	"Q-REPO-4": {
		{path: "README.md"}, {path: "design"}, {path: "LICENSE"},
	},
	"Q-REPO-5": {
		{rule: "the root module requiring any module of this repository"},
		{path: "smtpproof/go.mod"}, {path: "cli/go.mod"},
	},
	"Q-REPO-6": {
		{path: "README.md"},
	},
}

const repoDesignPath = "design/source/sections/04-REPO.md"

// The R-REPO, D-REPO and Q-REPO ids §4 names, in order of first appearance.
func repoIdsInDesign(t *testing.T, repository *repository) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repository.topDirectory, filepath.FromSlash(repoDesignPath)))
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, match := range regexp.MustCompile(`\b[RDQ]-REPO-[0-9]+\b`).FindAll(data, -1) {
		if !slices.Contains(ids, string(match)) {
			ids = append(ids, string(match))
		}
	}
	return ids
}

// A path of the repository: the root module's own first, which a release tree holds in v2026/, then
// the top, where the nested modules and the documents stay, and smtpproof's, which a release tree holds
// in smtpproof/v2026/ (QD-1003).
func (self *repository) repositoryPathExists(relativePath string) bool {
	candidates := []string{
		filepath.Join(self.moduleDirectory, filepath.FromSlash(relativePath)),
		filepath.Join(self.topDirectory, filepath.FromSlash(relativePath)),
	}
	if rest, nested := strings.CutPrefix(relativePath, "smtpproof/"); nested && self.releaseSuffix != "" {
		candidates = append(candidates, filepath.Join(self.topDirectory, "smtpproof", strings.TrimPrefix(self.releaseSuffix, "/"), filepath.FromSlash(rest)))
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return true
		}
	}
	return false
}

func TestEveryRepoIdHasEvidence(t *testing.T) {
	repository := openThisCheckout(t)
	designIds := repoIdsInDesign(t, repository)
	if len(designIds) == 0 {
		t.Fatal("§4 names no R-REPO, D-REPO or Q-REPO id, so nothing was read")
	}
	items := map[string]bool{}
	for _, entry := range failsOnRows {
		items[entry.item] = true
	}
	tests := declaredTests(t)
	for _, id := range designIds {
		if len(repoMatrix[id]) == 0 {
			t.Errorf("%s is in §4 and has no evidence in repoMatrix", id)
		}
	}
	for id, evidences := range repoMatrix {
		if !slices.Contains(designIds, id) {
			t.Errorf("repoMatrix maps %s, which §4 does not name", id)
		}
		for _, evidence := range evidences {
			set := 0
			for _, value := range []string{evidence.rule, evidence.test, evidence.path, evidence.withdrawn} {
				if value != "" {
					set += 1
				}
			}
			if set != 1 {
				t.Errorf("%s has evidence %+v, which names not exactly one thing", id, evidence)
				continue
			}
			switch {
			case evidence.rule != "" && !items[evidence.rule]:
				t.Errorf("%s names the rule %q, which no row of failsOnRows holds", id, evidence.rule)
			case evidence.test != "" && !tests[evidence.test]:
				t.Errorf("%s names the test %s, which this package does not declare", id, evidence.test)
			case evidence.path != "" && !repository.repositoryPathExists(evidence.path):
				t.Errorf("%s names the path %s, which this repository does not hold", id, evidence.path)
			}
		}
		withdrawn := slices.ContainsFunc(evidences, func(evidence repoEvidence) bool { return evidence.withdrawn != "" })
		if withdrawn && len(evidences) != 1 {
			t.Errorf("%s is withdrawn and still names evidence", id)
		}
	}
}

// Owner decision 821 answer 6, owner decision 822 for ML-DSA-87, and the §4.10 promise before the release keys exist.
const (
	repoReleaseSigningProposal = "**D-REPO-12 (proposed).** Releases carry two signatures, RSA-4096 by `ssh-keygen` and ML-DSA-87, by two offline two-person keys; " +
		"`install.sh` checks the first, with tools the host already has, and `ur` both wherever it checks a release. *Why:* [owner decision 821](#od-821)'s answer 6, and [owner decision 822](#od-822) for ML-DSA-87, so that every long-lived release key is of one kind; " +
		"the release key was to be Ed25519 ([owner decision 77](#od-77)) and is not made yet; a fresh host has no ML-DSA verifier, and RSA is the advisory's stopgap."
	repoReleaseIntegrityHeading = "- **Release integrity.**"
	repoOwnerDecisionsPath      = "design/source/owner/DECISIONS.md"
	repoReleasePinPath          = "attest_policy_root.go"
	repoReleaseWitnessPath      = "attest_release_test.go"
	repoReleaseWitnessTest      = "TestDRepo12DefaultReleasePinRefusesAnOtherwiseValidArtifact"
)

// Owner decision 820(c) names the public release-key URL independently of §4.10.
func (self *repository) repoReleaseRsaKeyUrl() (string, error) {
	data, err := os.ReadFile(filepath.Join(self.topDirectory, filepath.FromSlash(repoOwnerDecisionsPath)))
	if err != nil {
		return "", err
	}
	decision := regexp.MustCompile("(?m)^820\\. \\*\\*[^\\n]*(?:\\n[ \\t]+[^\\n]*)*").FindString(string(data))
	keys := regexp.MustCompile("and the release key `(https://[a-z0-9-]+(?:\\.[a-z0-9-]+)+/app/release-key\\.pub)`").FindAllStringSubmatch(decision, -1)
	if len(keys) != 1 {
		return "", fmt.Errorf("owner decision 820 must name one RSA release-key URL, found %d", len(keys))
	}
	return keys[0][1], nil
}

// The exact §4.10 publication clause, with both keys at the owner's release origin.
func repoReleaseSigningNoKeys(rsaKeyUrl string) string {
	mldsaKeyUrl := strings.TrimSuffix(rsaKeyUrl, ".pub") + ".mldsa"
	return "The public keys are published at `sidecar/RELEASE-KEY.pub` and `sidecar/RELEASE-KEY.mldsa`, " +
		"and at `" + rsaKeyUrl + "` and `" + mldsaKeyUrl + "`; " +
		"before the keys exist none of these files does, and `install.sh` refuses."
}

// Until the key ceremony, §4.10 names no published key, and the verifier refuses a release with the
// default build pin. TestDRepo12DefaultReleasePinRefusesAnOtherwiseValidArtifact holds the latter in
// the root package. sig-release built the signing program, cmd/ur-sign, and `ur release verify` in
// cli/cmd_release_verify.go, which check both signatures (RSA-4096 and ML-DSA-87, owner decision 822)
// in their own tests; their presence, and the keys' absence, is the evidence here. The installer
// refusal is exercised in its own repository.
func TestDRepo12PreCeremonyEvidence(t *testing.T) {
	repository := openThisCheckout(t)
	if findings := repository.repoReleaseSigningFindings(); len(findings) != 0 {
		failFindings(t, "D-REPO-12 pre-ceremony evidence", findings)
		t.Fatal("the D-REPO-12 pre-ceremony evidence must be replaced when the release keys are published")
	}
	repository.report("D-REPO-12 holds before the release-key ceremony: ur-sign and ur release verify exist, and no release key does.")
}

// The proposed decision, empty default pin, behavioral witness, absence of keys and presence of the signing entry
// points.
func (self *repository) repoReleaseSigningFindings() []string {
	findings := []string{}
	data, err := os.ReadFile(filepath.Join(self.topDirectory, filepath.FromSlash(repoDesignPath)))
	if err != nil {
		findings = append(findings, findingf("reading %s: %v", repoDesignPath, err))
	} else {
		design := string(data)
		proposals := regexp.MustCompile("(?m)^\\*\\*D-REPO-12\\b.*$").FindAllString(design, -1)
		if len(proposals) != 1 || proposals[0] != repoReleaseSigningProposal {
			findings = append(findings, "§4 no longer has the exact proposed release-signing decision from owner 821")
		}
		releaseIntegrity := regexp.MustCompile("(?m)^" + regexp.QuoteMeta(repoReleaseIntegrityHeading) + ".*$").FindString(design)
		rsaKeyUrl, err := self.repoReleaseRsaKeyUrl()
		if err != nil {
			findings = append(findings, findingf("reading %s: %v", repoOwnerDecisionsPath, err))
		} else if !strings.Contains(releaseIntegrity, repoReleaseSigningNoKeys(rsaKeyUrl)) {
			findings = append(findings, "§4.10's release-key paths or pre-ceremony refusal have changed")
		}
	}

	syntax, err := parser.ParseFile(token.NewFileSet(), filepath.Join(self.moduleDirectory, repoReleasePinPath), nil, parser.SkipObjectResolution)
	if err != nil {
		findings = append(findings, findingf("reading %s: %v", repoReleasePinPath, err))
	} else if !repoReleasePinIsEmpty(syntax) {
		findings = append(findings, repoReleasePinPath+" no longer declares the empty release-key pin")
	}

	syntax, err = parser.ParseFile(token.NewFileSet(), filepath.Join(self.moduleDirectory, repoReleaseWitnessPath), nil, parser.SkipObjectResolution)
	if err != nil {
		findings = append(findings, findingf("reading %s: %v", repoReleaseWitnessPath, err))
	} else if !slices.ContainsFunc(syntax.Decls, func(declaration ast.Decl) bool {
		function, ok := declaration.(*ast.FuncDecl)
		return ok && function.Recv == nil && function.Body != nil && function.Name.Name == repoReleaseWitnessTest
	}) {
		findings = append(findings, findingf("%s no longer declares the refusal test %s", repoReleaseWitnessPath, repoReleaseWitnessTest))
	}

	for _, path := range []string{"cmd/ur-sign/main.go", "cli/cmd_release_verify.go"} {
		directory := self.moduleDirectory
		if strings.HasPrefix(path, "cli/") {
			directory = self.topDirectory
		}
		if _, err := os.Lstat(filepath.Join(directory, filepath.FromSlash(path))); os.IsNotExist(err) {
			findings = append(findings, findingf("release-signing path %s is absent", path))
		} else if err != nil {
			findings = append(findings, findingf("checking %s: %v", path, err))
		}
	}
	for _, path := range []string{"RELEASE-KEY.pub", "RELEASE-KEY.mldsa"} {
		for _, directory := range slices.Compact([]string{self.topDirectory, self.moduleDirectory}) {
			candidate := filepath.Join(directory, filepath.FromSlash(path))
			if _, err := os.Lstat(candidate); err == nil {
				findings = append(findings, findingf("release-signing path %s is present", path))
				break
			} else if !os.IsNotExist(err) {
				findings = append(findings, findingf("checking %s: %v", path, err))
			}
		}
	}
	return append(findings, self.repoReleaseCliFindings()...)
}

// The embedded pin declared explicitly as an empty string in the production source.
func repoReleasePinIsEmpty(syntax *ast.File) bool {
	for _, declaration := range syntax.Decls {
		constants, ok := declaration.(*ast.GenDecl)
		if !ok || constants.Tok != token.CONST {
			continue
		}
		for _, spec := range constants.Specs {
			values := spec.(*ast.ValueSpec)
			index := slices.IndexFunc(values.Names, func(name *ast.Ident) bool { return name.Name == "computePolicyReleaseKeys" })
			if index == -1 {
				continue
			}
			if index >= len(values.Values) {
				return false
			}
			return repoReleaseStringIs(values.Values[index], "")
		}
	}
	return false
}

// A Go string literal with the given content.
func repoReleaseStringIs(expression ast.Expr, expected string) bool {
	literal, ok := ast.Unparen(expression).(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return false
	}
	value, err := strconv.Unquote(literal.Value)
	return err == nil && value == expected
}

// The release command registers from cli/cmd_release_verify.go alone, among the package's production files. The CLI
// stays at the top on a release tree.
func (self *repository) repoReleaseCliFindings() []string {
	directory := filepath.Join(self.topDirectory, "cli")
	entries, err := os.ReadDir(directory)
	if err != nil {
		return []string{findingf("reading cli: %v", err)}
	}
	findings := []string{}
	present, declared := false, false
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		syntax, err := parser.ParseFile(token.NewFileSet(), filepath.Join(directory, name), nil, parser.SkipObjectResolution)
		if err != nil {
			findings = append(findings, findingf("reading cli/%s: %v", name, err))
		} else if name == "cmd_release_verify.go" {
			present = true
			declared = repoReleaseCommandDeclared(syntax)
		} else if repoReleaseCommandDeclared(syntax) {
			findings = append(findings, findingf("cli/%s declares the release command", name))
		}
	}
	// the file's absence is repoReleaseSigningFindings' own finding
	if present && !declared {
		findings = append(findings, "cli/cmd_release_verify.go does not declare the release command")
	}
	return findings
}

// A release command object, whether passed to registerUrCommand inline or declared before registration.
func repoReleaseCommandDeclared(syntax *ast.File) bool {
	for node := range ast.Preorder(syntax) {
		command, ok := node.(*ast.CompositeLit)
		if !ok {
			continue
		}
		commandType, ok := command.Type.(*ast.Ident)
		if !ok || commandType.Name != "urCommand" {
			continue
		}
		if slices.ContainsFunc(command.Elts, func(element ast.Expr) bool {
			field, ok := element.(*ast.KeyValueExpr)
			if !ok {
				return false
			}
			name, ok := field.Key.(*ast.Ident)
			return ok && name.Name == "name" && repoReleaseStringIs(field.Value, "release")
		}) {
			return true
		}
	}
	return false
}

// Changes that end the pre-ceremony evidence fail independently in development and release layouts.
func TestDRepo12PreCeremonyEvidenceExpires(t *testing.T) {
	const rsaKeyUrl = "https://release.example/app/release-key.pub"
	const ownerDecision = "820. **Release paths.**\n    - (c) The release paths and the release key `" + rsaKeyUrl + "`.\n"
	design := repoReleaseIntegrityHeading + " " + repoReleaseSigningNoKeys(rsaKeyUrl) + "\n\n" + repoReleaseSigningProposal + "\n"
	const pin = "package sidecar\n\nconst computePolicyReleaseKeys = \"\"\n"
	const witness = "package sidecar\n\nimport \"testing\"\n\nfunc " + repoReleaseWitnessTest + "(t *testing.T) {}\n"
	const command = "package main\n\nfunc init() {\n\tregisterUrCommand(&urCommand{name: \"release\", usage: \"ur release verify <dir>\", run: runUrReleaseVerify})\n}\n"
	for _, layout := range []string{"development", "release"} {
		modulePath := "."
		if layout == "release" {
			modulePath = strings.TrimPrefix(releaseSuffix, "/")
		}
		pinPath := filepath.Join(modulePath, repoReleasePinPath)
		witnessPath := filepath.Join(modulePath, repoReleaseWitnessPath)
		for _, plant := range []struct{ name, path, source, finding string }{
			{name: "pre-ceremony"},
			{"decision adopted", repoDesignPath, strings.Replace(design, "(proposed)", "(decided)", 1), "exact proposed release-signing decision"},
			{"owner text changed", repoDesignPath, strings.Replace(design, "RSA-4096", "Ed25519", 1), "exact proposed release-signing decision"},
			{"pre-ceremony clause changed", repoDesignPath, strings.Replace(design, "none of these files does", "publish a placeholder", 1), "pre-ceremony refusal have changed"},
			{"key publication path changed", repoDesignPath, strings.Replace(design, "sidecar/RELEASE-KEY.mldsa", "sidecar/other.mldsa", 1), "release-key paths or pre-ceremony refusal have changed"},
			{"embedded pin", pinPath, strings.Replace(pin, "\"\"", "\"published key\"", 1), "no longer declares the empty release-key pin"},
			{"behavioral witness removed", witnessPath, "package sidecar\n", "no longer declares the refusal test " + repoReleaseWitnessTest},
			{"RSA key", "RELEASE-KEY.pub", "published key", "release-signing path RELEASE-KEY.pub is present"},
			{"ML-DSA key", filepath.Join(modulePath, "RELEASE-KEY.mldsa"), "published key", "release-signing path RELEASE-KEY.mldsa is present"},
			{name: "signing program removed", finding: "release-signing path cmd/ur-sign/main.go is absent"},
			{name: "release verify file removed", finding: "release-signing path cli/cmd_release_verify.go is absent"},
			{"release verify command removed", "cli/cmd_release_verify.go", "package main\n", "cli/cmd_release_verify.go does not declare the release command"},
			{"release command in another file", "cli/cmd_other.go", command, "cli/cmd_other.go declares the release command"},
			{"test-only command", "cli/cmd_other_test.go", command, ""},
		} {
			t.Logf("%s / %s", layout, plant.name)
			fixture := &fixture{t: t, directory: t.TempDir()}
			fixture.write(repoDesignPath, design)
			fixture.write(repoOwnerDecisionsPath, ownerDecision)
			fixture.write(pinPath, pin)
			fixture.write(witnessPath, witness)
			fixture.write("cli/commands.go", "package main\n")
			if plant.name != "signing program removed" {
				fixture.write(filepath.Join(modulePath, "cmd", "ur-sign", "main.go"), "package main\n")
			}
			if plant.name != "release verify file removed" {
				fixture.write("cli/cmd_release_verify.go", command)
			}
			if plant.path != "" {
				fixture.write(plant.path, plant.source)
			}
			topDirectory := filepath.Join(fixture.directory, "sidecar")
			repository := &repository{topDirectory: topDirectory, moduleDirectory: filepath.Join(topDirectory, modulePath)}
			var wants []string
			if plant.finding != "" {
				wants = append(wants, plant.finding)
			}
			wantFindings(t, repository.repoReleaseSigningFindings(), wants...)
		}
	}
}
