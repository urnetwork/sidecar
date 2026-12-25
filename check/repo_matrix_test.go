//go:build sidecar_check

// §4's ids, each mapped to what holds it in this repository: a rule of failsOnRows, a test of this
// package or a path. Most point at rows make check already runs, so this proves §4 closed rather than
// rebuilding it, and TestEveryRepoIdHasEvidence fails an id the design names and the matrix does not,
// and a rule, test or path the matrix names that does not exist, as TestEveryRowHasARuleAndAPlantedViolation
// does for the rows. What §4 holds in other repositories (build's release and branch tools, server's
// lock) is theirs to show; each id here also has evidence in this one.

package check

import (
	"encoding/base64"
	"encoding/binary"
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
	"sync"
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
		{path: "cli/ur/main.go"}, {path: "sidecar.go"},
		{rule: "server, sdk, sn or an unlisted module in a leg's go list -deps"},
		{rule: "a client package importing a <svc>service"},
	},
	"R-REPO-2": {
		{rule: "a first-party require §4.7's imports bullet does not name"},
		{rule: "connect requiring sidecar (R-REPO-2)"},
		{rule: "server, sdk, sn or an unlisted module in a leg's go list -deps"},
	},
	"R-REPO-3": {
		{path: "go.mod"}, {path: "sidecar.go"}, {path: "protocol"}, {path: "cli/ur/main.go"},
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
		{rule: "a package beside mlsinterop's own, or a file naming mlsinterop or cli so that the release's rewrite would break it (§4.9)"},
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
		{path: "cli/ur/main.go"},
		{rule: "a module outside §4.7's table, or one no leg reads"},
		{rule: "server, sdk, sn or an unlisted module in a leg's go list -deps"},
		{rule: "the ios_extension legs compiling a root or protocol file their list does not name, or linking any other package of this repository but device and protocol/bridge (D-SDK-20, DESIGN-DETAILS 4.2.3)"},
	},
	"D-REPO-12": {{test: "TestDRepo12ReleaseKeys"}},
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

// Owner decision 1149: the keys every app release of ours is signed with sign ur's releases too.
const (
	repoReleaseSigningProposal = "**D-REPO-12 (proposed).** Releases of `ur` carry two signatures, Ed25519 and ML-DSA-87, by the keys every app release of ours is signed with; " +
		"`install.sh` checks the first, with tools the host already has, and `ur` both wherever it checks a release. *Why:* owner decision 1149, in place of the two offline two-person keys of owner decision 821's answer 6 and owner decision 822; " +
		"one person with the release Mac can release `ur` alone, which the owner accepted; a fresh host has no ML-DSA verifier."
	repoReleaseIntegrityHeading = "- **Release integrity.**"
	repoOwnerDecisionsPath      = "design/source/owner/DECISIONS.md"
	repoReleaseKeyPath          = "RELEASE-KEY.pub"
)

// Owner decision 820(c) names the public release-key URL independently of §4.10.
func (self *repository) repoReleaseKeyUrl() (string, error) {
	data, err := os.ReadFile(filepath.Join(self.topDirectory, filepath.FromSlash(repoOwnerDecisionsPath)))
	if err != nil {
		return "", err
	}
	decision := regexp.MustCompile("(?m)^820\\. \\*\\*[^\\n]*(?:\\n[ \\t]+[^\\n]*)*").FindString(string(data))
	keys := regexp.MustCompile("and the release key `(https://[a-z0-9-]+(?:\\.[a-z0-9-]+)+/app/release-key\\.pub)`").FindAllStringSubmatch(decision, -1)
	if len(keys) != 1 {
		return "", fmt.Errorf("owner decision 820 must name one release-key URL, found %d", len(keys))
	}
	return keys[0][1], nil
}

// The exact §4.10 publication clause, with the key at the owner's release origin.
func repoReleaseKeySentence(keyUrl string) string {
	return "The public key `install.sh` pins is published at `sidecar/RELEASE-KEY.pub` and at `" + keyUrl + "`."
}

// Today's Ed25519 release key, the first of releasesig.ReleaseKeys, as connect's source beside this checkout writes it.
// It is read and not imported, since no file here may hold a quoted first-party path (TestNoQuotedFirstPartyPathHere).
var repoConnectReleaseKey = sync.OnceValues(func() ([]byte, error) {
	repository, err := thisCheckout()
	if err != nil {
		return nil, err
	}
	path := repository.siblingPath("connect/releasesig/keys.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		return nil, err
	}
	variables := map[string]ast.Expr{}
	for _, declaration := range file.Decls {
		if general, ok := declaration.(*ast.GenDecl); ok && general.Tok == token.VAR {
			for _, spec := range general.Specs {
				if values := spec.(*ast.ValueSpec); len(values.Names) == 1 && len(values.Values) == 1 {
					variables[values.Names[0].Name] = values.Values[0]
				}
			}
		}
	}
	releaseKeys, ok := variables["ReleaseKeys"].(*ast.CompositeLit)
	if !ok {
		return nil, fmt.Errorf("%s declares no ReleaseKeys", path)
	}
	for _, element := range releaseKeys.Elts {
		field, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if name, ok := field.Key.(*ast.Ident); !ok || name.Name != "Ed25519" {
			continue
		}
		if keys, ok := field.Value.(*ast.CompositeLit); ok && 0 < len(keys.Elts) {
			if name, ok := keys.Elts[0].(*ast.Ident); ok {
				if call, ok := variables[name.Name].(*ast.CallExpr); ok && len(call.Args) == 1 {
					if literal, ok := call.Args[0].(*ast.BasicLit); ok && literal.Kind == token.STRING {
						encoded, err := strconv.Unquote(literal.Value)
						if err != nil {
							return nil, err
						}
						key, err := base64.StdEncoding.DecodeString(encoded)
						if err != nil || len(key) != 32 {
							return nil, fmt.Errorf("%s's first Ed25519 release key is no 32-byte key", path)
						}
						return key, nil
					}
				}
			}
		}
	}
	return nil, fmt.Errorf("%s does not say its first Ed25519 release key", path)
})

// RELEASE-KEY.pub's one line: today's Ed25519 key of connect's releasesig, as ssh-keygen reads it for install.sh's
// namespace. mmm's TestReleaseKeyPinMatchesThePublishedKey holds install.sh and ur.io's copy to the same key.
func repoReleaseKeyLine() (string, error) {
	key, err := repoConnectReleaseKey()
	if err != nil {
		return "", err
	}
	field := func(data []byte) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), data...)
	}
	blob := append(field([]byte("ssh-ed25519")), field(key)...)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " ur-install\n", nil
}

// ur's releases are signed with the keys connect's releasesig holds, and this repository publishes the one install.sh
// pins. The check of both signatures has its own tests in cli/, the installer's in mmm.
func TestDRepo12ReleaseKeys(t *testing.T) {
	repository := openThisCheckout(t)
	if findings := repository.repoReleaseSigningFindings(); len(findings) != 0 {
		failFindings(t, "D-REPO-12", findings)
	}
	repository.report("D-REPO-12: RELEASE-KEY.pub is connect's Ed25519 release key, and ur release verify exists.")
}

// The decision's words, the published key and the command that checks a release.
func (self *repository) repoReleaseSigningFindings() []string {
	findings := []string{}
	data, err := os.ReadFile(filepath.Join(self.topDirectory, filepath.FromSlash(repoDesignPath)))
	if err != nil {
		findings = append(findings, findingf("reading %s: %v", repoDesignPath, err))
	} else {
		design := string(data)
		proposals := regexp.MustCompile("(?m)^\\*\\*D-REPO-12\\b.*$").FindAllString(design, -1)
		if len(proposals) != 1 || proposals[0] != repoReleaseSigningProposal {
			findings = append(findings, "§4 no longer has the exact release-signing decision of owner decision 1149")
		}
		releaseIntegrity := regexp.MustCompile("(?m)^" + regexp.QuoteMeta(repoReleaseIntegrityHeading) + ".*$").FindString(design)
		keyUrl, err := self.repoReleaseKeyUrl()
		if err != nil {
			findings = append(findings, findingf("reading %s: %v", repoOwnerDecisionsPath, err))
		} else if !strings.Contains(releaseIntegrity, repoReleaseKeySentence(keyUrl)) {
			findings = append(findings, "§4.10 no longer says where the release key is published")
		}
	}

	if _, err := os.Lstat(filepath.Join(self.topDirectory, "cli", "cmd_release_verify.go")); os.IsNotExist(err) {
		findings = append(findings, "cli/cmd_release_verify.go is absent")
	} else if err != nil {
		findings = append(findings, findingf("checking cli/cmd_release_verify.go: %v", err))
	}

	// a release tree holds it in the version folder
	published := []string{}
	for _, directory := range slices.Compact([]string{self.topDirectory, self.moduleDirectory}) {
		data, err := os.ReadFile(filepath.Join(directory, repoReleaseKeyPath))
		if err == nil {
			published = append(published, string(data))
		} else if !os.IsNotExist(err) {
			findings = append(findings, findingf("reading %s: %v", repoReleaseKeyPath, err))
		}
	}
	keyLine, err := repoReleaseKeyLine()
	if err != nil {
		findings = append(findings, findingf("reading connect's Ed25519 release key: %v", err))
	}
	if len(published) != 1 {
		findings = append(findings, findingf("%s is published %d times, not once", repoReleaseKeyPath, len(published)))
	} else if published[0] != keyLine {
		findings = append(findings, repoReleaseKeyPath+" is not connect's Ed25519 release key")
	}
	return append(findings, self.repoReleaseCliFindings()...)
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

// Each change that breaks the decision's evidence is found, in development and release layouts.
func TestDRepo12ReleaseKeysFindings(t *testing.T) {
	const keyUrl = "https://release.example/app/release-key.pub"
	const ownerDecision = "820. **Release paths.**\n    - (c) The release paths and the release key `" + keyUrl + "`.\n"
	design := repoReleaseIntegrityHeading + " " + repoReleaseKeySentence(keyUrl) + "\n\n" + repoReleaseSigningProposal + "\n"
	keyLine, err := repoReleaseKeyLine()
	if err != nil {
		t.Fatal(err)
	}
	const command = "package cli\n\nfunc init() {\n\tregisterUrCommand(&urCommand{name: \"release\", usage: \"ur release verify <dir>\", run: runUrReleaseVerify})\n}\n"
	for _, layout := range []string{"development", "release"} {
		modulePath := "."
		if layout == "release" {
			modulePath = strings.TrimPrefix(releaseSuffix, "/")
		}
		keyPath := filepath.Join(modulePath, repoReleaseKeyPath)
		for _, plant := range []struct{ name, path, source, finding string }{
			{name: "as released"},
			{"owner text changed", repoDesignPath, strings.Replace(design, "Ed25519", "RSA-4096", 1), "exact release-signing decision"},
			{"key publication path changed", repoDesignPath, strings.Replace(design, "sidecar/RELEASE-KEY.pub", "sidecar/other.pub", 1), "where the release key is published"},
			{"another key", keyPath, strings.Replace(keyLine, "AAAAC3", "AAAAC4", 1), "is not connect's Ed25519 release key"},
			{"another namespace", keyPath, strings.Replace(keyLine, "ur-install", "ur-release", 1), "is not connect's Ed25519 release key"},
			{name: "no key", finding: "RELEASE-KEY.pub is published 0 times"},
			{name: "release verify file removed", finding: "cli/cmd_release_verify.go is absent"},
			{"release verify command removed", "cli/cmd_release_verify.go", "package cli\n", "cli/cmd_release_verify.go does not declare the release command"},
			{"release command in another file", "cli/cmd_other.go", command, "cli/cmd_other.go declares the release command"},
			{"test-only command", "cli/cmd_other_test.go", command, ""},
		} {
			t.Logf("%s / %s", layout, plant.name)
			fixture := &fixture{t: t, directory: t.TempDir()}
			fixture.write(repoDesignPath, design)
			fixture.write(repoOwnerDecisionsPath, ownerDecision)
			fixture.write("cli/commands.go", "package cli\n")
			if plant.name != "no key" {
				fixture.write(keyPath, keyLine)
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
