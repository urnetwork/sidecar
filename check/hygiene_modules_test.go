//go:build sidecar_check

// §4.7's hygiene row, the module files: replaces other than §4.7's, and the go and tool lines of its
// block. A replace is the one go.mod line that decides where code comes from without showing in a
// version, and Go does not inherit one, so each module's list is checked on its own. Beside them, a
// go.work, and the one shape §4.9's release needs of the modules it never tags: one package each,
// which no file names by its path.

package check

import (
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Where the root's sibling replaces point, from the root's own directory (§4.7).
var siblingReplaces = map[string]string{
	connectBasePath:      "../connect",
	sctpBasePath:         "../connect/sctp",
	glogBasePath:         "../glog",
	quicGoBasePath:       "../quic-go",
	gvisorBasePath:       "../gvisor",
	operatorCoreBasePath: "../operator-core",
}

// The modules of this repository a nested module may replace, and what they are relative to it.
var repositoryReplaces = map[string]string{
	sidecarBasePath:                "..",
	sidecarBasePath + "/smtpproof": "../smtpproof",
}

// The third-party modules this repository carries a fork of, by the fork's directory from the root
// module's (QD-193): D-MAIL-3's go-smtp and plan-MAIL-mox-subset's mox, the attestation verifiers'
// trimmed go-tdx-guest and go-sev-guest (DESIGN-COMPUTE §5.3, CONTRACTS C-28) with their silent logger
// shim (QD-1526), and the calendars' rrule-go, vendored unchanged so its generator can be bounded at
// the source (DESIGN-COMPUTE §23.7, QD-1469). A module whose graph holds one replaces it with the
// fork, since Go does not inherit a replace and upstream's go-smtp refuses every session. A module
// may also name a fork before its graph holds it, as each names mox's.
var forkReplaces = map[string]string{
	"github.com/emersion/go-smtp":    "third_party/go-smtp",
	"github.com/google/go-sev-guest": "third_party/go-sev-guest",
	"github.com/google/go-tdx-guest": "third_party/go-tdx-guest",
	"github.com/google/logger":       "third_party/logger",
	"github.com/mjl-/mox":            "third_party/mox",
	"github.com/teambition/rrule-go": "third_party/rrule-go",
}

// §4.7's replaces, development layout: the five siblings exactly, one level further up in a nested
// module, which may also point at this repository's own modules, and QD-193's forks.
func replaceFindingsDevelopment(module *repositoryModule) []string {
	findings := []string{}
	targets := map[string]string{}
	for _, replace := range module.file.Replace {
		old := replace.Old.Path
		if replace.Old.Version != "" || replace.New.Version != "" {
			findings = append(findings, findingf("%s: replace %s pins a version, and §4.7's do not", module.relativeName, old))
		}
		targets[old] = replace.New.Path
	}
	for old, target := range siblingReplaces {
		if module.relativeName != "." {
			target = "../" + target
		}
		got, found := targets[old]
		if !found {
			findings = append(findings, findingf("%s: no replace for %s, which §4.7 has it repeat", module.relativeName, old))
			continue
		}
		if got != target {
			findings = append(findings, findingf("%s: replace %s => %s, and §4.7's is %s", module.relativeName, old, got, target))
		}
		delete(targets, old)
	}
	required := map[string]bool{}
	for _, require := range module.file.Require {
		required[require.Path] = true
	}
	for old, directory := range forkReplaces {
		target := "./" + directory
		if module.relativeName != "." {
			target = "../" + directory
		}
		got, found := targets[old]
		if !found {
			if required[old] {
				findings = append(findings, findingf("%s: requires %s and does not replace it with QD-193's fork at %s", module.relativeName, old, target))
			}
			continue
		}
		if got != target {
			findings = append(findings, findingf("%s: replace %s => %s, and QD-193's is %s", module.relativeName, old, got, target))
		}
		delete(targets, old)
	}
	for old, got := range targets {
		target, own := repositoryReplaces[old]
		if !own || module.relativeName == "." {
			findings = append(findings, findingf("%s: replace %s => %s is not one of §4.7's", module.relativeName, old, got))
			continue
		}
		if got != target {
			findings = append(findings, findingf("%s: replace %s => %s, and §4.7's is %s", module.relativeName, old, got, target))
		}
	}
	slices.Sort(findings)
	return findings
}

// A moved sibling's last element, such as /v2026.
var versionElementSuffixPattern = regexp.MustCompile(`/v[0-9]+$`)

// §4.7's replaces, release layout. The release step drops connect's and glog's for tagged requires
// (build/all/run.sh:1546-1549), points gVisor at the urnetwork fork (:1551) and rebases what stays
// (:1568), so each may be absent, and a path may climb further, but nothing else may appear. A fork's
// replace stays a local path that ends at its directory, wherever the step leaves third_party/: the
// root's moves with the root into v2026/, and a nested module's climbs as far as it must.
func replaceFindingsRelease(module *repositoryModule) []string {
	findings := []string{}
	for _, replace := range module.file.Replace {
		old := firstPartyBase(replace.Old.Path)
		newPath := replace.New.Path
		if directory, fork := forkReplaces[old]; fork {
			cleaned := path.Clean(newPath)
			local := strings.HasPrefix(newPath, "./") || strings.HasPrefix(newPath, "../")
			if replace.New.Version != "" || !local {
				findings = append(findings, findingf("%s: replace %s => %s %s is not a local path", module.relativeName, replace.Old.Path, newPath, replace.New.Version))
			} else if cleaned != directory && !strings.HasSuffix(cleaned, "/"+directory) {
				findings = append(findings, findingf("%s: replace %s => %s does not end at %s", module.relativeName, replace.Old.Path, newPath, directory))
			}
			continue
		}
		_, sibling := siblingReplaces[old]
		_, own := repositoryReplaces[old]
		if !sibling && !own {
			findings = append(findings, findingf("%s: replace %s => %s is not one of §4.7's", module.relativeName, replace.Old.Path, newPath))
			continue
		}
		if old == gvisorBasePath && firstPartyBase(newPath) == gvisorReleaseFork {
			continue
		}
		if replace.New.Version != "" || !strings.HasPrefix(newPath, "../") {
			findings = append(findings, findingf("%s: replace %s => %s %s is not a rebased local path", module.relativeName, replace.Old.Path, newPath, replace.New.Version))
			continue
		}
		if sibling {
			want := strings.TrimPrefix(siblingReplaces[old], "../")
			target := versionElementSuffixPattern.ReplaceAllString(path.Clean(newPath), "")
			if !strings.HasSuffix(target, "/"+want) {
				findings = append(findings, findingf("%s: replace %s => %s does not end at %s", module.relativeName, replace.Old.Path, newPath, want))
			}
		}
	}
	return findings
}

// Every module's replaces.
func (self *repository) replaceFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	for _, module := range self.modules(t) {
		if self.releaseSuffix != "" {
			findings = append(findings, replaceFindingsRelease(module)...)
			continue
		}
		findings = append(findings, replaceFindingsDevelopment(module)...)
	}
	return findings
}

// §4.7's block: go 1.27.5 on every module, and the root's one tool line, whose requirements would
// otherwise enter every consumer's graph.
func (self *repository) moduleLineFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	for _, module := range self.modules(t) {
		if module.file.Go != self.settings.goVersion {
			findings = append(findings, findingf("%s: go %s, and §4.7's is %s", module.relativeName, module.file.Go, self.settings.goVersion))
		}
		tools := []string{}
		for _, tool := range module.file.Tool {
			tools = append(tools, tool.Path)
		}
		wantTools := []string{}
		if module.relativeName == "." {
			wantTools = []string{self.settings.protocGenGoTool}
		}
		if !slices.Equal(tools, wantTools) {
			findings = append(findings, findingf("%s: tool lines %v, and §4.7's are %v", module.relativeName, tools, wantTools))
		}
	}
	return findings
}

// A go.work file would change what a developer's builds resolve while every rule here, which runs
// with GOWORK=off, sees none of it.
func (self *repository) workFileFindings(t testing.TB) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(self.topDirectory, "go.work*"))
	if err != nil {
		t.Fatal(err)
	}
	findings := []string{}
	for _, match := range matches {
		findings = append(findings, findingf("%s changes what builds resolve, out of the rules' sight", self.displayPath(match)))
	}
	return findings
}

// The modules a release leaves unversioned in place, never tagged (§4.9).
var untaggedModuleNames = []string{"cli", "mlsinterop"}

// Those whose own paths the release puts back after the root's rewrite (build/all/run.sh's sidecar_cli_restore_paths),
// so that they may hold packages: cli/ur, the program, imports cli, and the desktop apps' C library links it (owner
// decisions 1226 and 1227).
var restoredModuleNames = []string{"cli"}

// A quoted path of this repository, as the release's rewrite finds one, up to what ends a path: a
// Makefile's go install path@version, say, a second word in the quotes, or the backslash of an
// escaped quote, which the subpackage pass keeps after the /vN it adds.
var quotedRepositoryPathPattern = regexp.MustCompile(`"(` + regexp.QuoteMeta(sidecarBasePath) + `[^"\\\s@]*)`)

// mlsinterop stays one package that others could import, and no file names it by its path. The release
// rewrites every quoted path under the root's to .../sidecar/v2026 in every .go file and Makefile
// (build/all/run.sh's go_edit_require_subpackages, which sidecar_release_edit runs), and cli and mlsinterop
// keep their unversioned paths. So a package beside mlsinterop's own is one the rewrite would import
// as nothing provides, and so is its own package wherever a file names it: an external test
// of mlsinterop, in package mlsinterop_test, would import .../sidecar/v2026/mlsinterop. A command beside
// it would be no such package: Go refuses an import of package main, and a file that names it in quotes is a
// finding by itself. cli's paths go back after the rewrite, so cli holds packages and files import them; a path of
// its that the restore misses, such as one in an escaped string, is a finding still. Each file is read as the
// rewrite leaves it, which on a release branch is as it stands.
func (self *repository) untaggedSubpackageFindings(t testing.TB) []string {
	t.Helper()
	packageNames := map[string]bool{}
	for _, file := range self.sourceFiles(t) {
		for _, name := range untaggedModuleNames {
			if slices.Contains(restoredModuleNames, name) {
				continue
			}
			if strings.HasPrefix(file.packageName, name+"/") && strings.TrimSuffix(file.clauseName, "_test") != "main" {
				packageNames[file.packageName] = true
			}
		}
	}
	findings := []string{}
	for _, packageName := range slices.Sorted(maps.Keys(packageNames)) {
		module, _, _ := strings.Cut(packageName, "/")
		findings = append(findings, findingf("%s: a package beside %s's own, which the release's rewrite would import as one under .../sidecar/v2026 that nothing provides", packageName, module))
	}
	for _, file := range self.releaseRewrittenFiles(t) {
		for index, line := range strings.Split(file.rewritten, "\n") {
			for _, match := range quotedRepositoryPathPattern.FindAllStringSubmatch(line, -1) {
				quotedPath := match[1]
				base := firstPartyBase(quotedPath)
				for _, name := range untaggedModuleNames {
					if underPath(base, sidecarBasePath+"/"+name) && quotedPath != base {
						findings = append(findings, findingf("%s:%d: the release's rewrite makes this %q, which nothing provides: %s keeps its unversioned path", file.displayPath, index+1, quotedPath, name))
					}
				}
			}
		}
	}
	return findings
}
