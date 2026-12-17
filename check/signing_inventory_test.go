//go:build sidecar_check

// §2.6's Algorithms as a rule (owner decision 821; D-TRUST-14): nothing rests on a 256-bit elliptic curve alone but
// what §2.6 names, and §2.6 is the one list. A statement's signer is a double key (D-PROTO-27), and new code signs and
// checks statements only through protocol/bridge's signing functions (signing_key.go), never through crypto/ed25519
// itself. So each non-test file a release can link that imports crypto/ed25519, that names P-256 (crypto/elliptic's or
// crypto/ecdh's P256), or that makes or takes an RSA key of 2048 bits (a file importing crypto/rsa that writes the
// integer 2048) is listed in the settings' curveUses, keyed "<file> <algorithm>" as the clock rule keys a file, with
// the §2.6 row it rests under and why. An unlisted one fails, in a file under any build constraint. A listed use that
// matches nothing fails too, so the list only shrinks, and each row a use names is held to §2.6's table as
// design/source writes it.
//
// A use §2.6 has no row for yet names its question in place of a row, and every run reports it, so the inventory the
// NSA's advisory of 2026-12-01 asks for stays in one place together with what is still open. Tests may hold any key,
// and sidecartest's fakes, FS-150's forger among them, reach no release (layering_test.go): neither is bound. Nor is
// third_party/, which the source walk skips; its DKIM library's Ed25519 is listed through the files that call it.
//
// The three tests that read this checkout are named under TestHygiene, as TestHygieneGovulncheck is, so a run that
// names the hygiene row by its test's name, as a track's quick check does, runs them too. They stand apart from
// failsOnRows because the list is this checkout's own: the fixtures every row must read as clean, a release tree's
// included, hold none of its files, so each listed use would match nothing there.

package check

import (
	"go/ast"
	"go/token"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The algorithms the rule finds, as a key names them.
const (
	curveAlgorithmEd25519 = "ed25519"
	curveAlgorithmP256    = "p-256"
	curveAlgorithmRsa2048 = "rsa-2048"
)

// The row a use names when nothing rests on the algorithm there: the file names a key's type or size only to refuse,
// redact or recognize it (a secret matcher's leak forms, an RPC's list of types it never carries). No §2.6 row.
const curveUseRestsOnNothing = "nothing"

// Where §2.6's Algorithms table sits, relative to the repository's top.
const curveRowsSectionPath = "design/source/sections/02-TRUST.md"

// One listed use of an algorithm in a file.
type curveUse struct {
	// the key of the §2.6 row it rests under (checkSettings.curveRows), curveUseRestsOnNothing, or empty for a use
	// §2.6 has no row for yet, which names its question instead
	row string
	// the open question or ledger id of a use §2.6 has no row for yet; empty when row is set
	question string
	why      string
}

// Whether the rule binds a package, by its name relative to its module with the module's name in front: every one but
// sidecartest and its children, whose fakes reach no release.
func curveUsePackage(packageName string) bool {
	first, _, _ := strings.Cut(packageName, "/")
	return first != "sidecartest"
}

// The key a use is listed under: the file's name in its package, the root's files bare, then the algorithm, as
// "socket_ticket.go ed25519". It reads the same on a release branch.
func curveUseKey(packageName string, fileName string, algorithm string) string {
	if packageName != "." {
		fileName = path.Join(packageName, fileName)
	}
	return fileName + " " + algorithm
}

// One file's use of one algorithm, at its first site.
type curveUseReference struct {
	key  string
	site string
}

// Each algorithm each bound non-test file uses, once per file, at the first place it does.
func (self *repository) curveUseReferences(t testing.TB) []curveUseReference {
	t.Helper()
	references := []curveUseReference{}
	for _, file := range self.sourceFiles(t) {
		if file.isTest || !curveUsePackage(file.packageName) {
			continue
		}
		// the names each package of interest is imported under in this file, aliases included
		importNames := map[string]map[string]bool{}
		firstSite := map[string]token.Pos{}
		note := func(algorithm string, position token.Pos) {
			if _, ok := firstSite[algorithm]; !ok {
				firstSite[algorithm] = position
			}
		}
		for _, spec := range file.syntax.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				continue
			}
			switch importPath {
			case "crypto/ed25519", "golang.org/x/crypto/ed25519":
				note(curveAlgorithmEd25519, spec.Pos())
			case "crypto/elliptic", "crypto/ecdh", "crypto/rsa":
				name := path.Base(importPath)
				if spec.Name != nil {
					name = spec.Name.Name
				}
				if importNames[importPath] == nil {
					importNames[importPath] = map[string]bool{}
				}
				importNames[importPath][name] = true
			}
		}
		if len(importNames) != 0 {
			ast.Inspect(file.syntax, func(node ast.Node) bool {
				switch node := node.(type) {
				case *ast.SelectorExpr:
					packageIdent, ok := node.X.(*ast.Ident)
					if ok && node.Sel.Name == "P256" &&
						(importNames["crypto/elliptic"][packageIdent.Name] || importNames["crypto/ecdh"][packageIdent.Name]) {
						note(curveAlgorithmP256, node.Pos())
					}
				case *ast.BasicLit:
					if node.Kind == token.INT && node.Value == "2048" && len(importNames["crypto/rsa"]) != 0 {
						note(curveAlgorithmRsa2048, node.Pos())
					}
				}
				return true
			})
		}
		for _, algorithm := range []string{curveAlgorithmEd25519, curveAlgorithmP256, curveAlgorithmRsa2048} {
			position, ok := firstSite[algorithm]
			if !ok {
				continue
			}
			references = append(references, curveUseReference{
				key:  curveUseKey(file.packageName, filepath.Base(file.path), algorithm),
				site: findingf("%s:%d", self.displayPath(file.path), file.fileSet.Position(position).Line),
			})
		}
	}
	return references
}

// A use of Ed25519, P-256 or RSA-2048 in a bound file that curveUses does not list.
func (self *repository) curveUseFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	for _, reference := range self.curveUseReferences(t) {
		if _, listed := self.settings.curveUses[reference.key]; listed {
			continue
		}
		algorithm := reference.key[strings.LastIndex(reference.key, " ")+1:]
		findings = append(findings, findingf(
			"%s: uses %s, which §2.6's Algorithms (D-TRUST-14) lists nowhere for this file: sign and check a "+
				"statement through protocol/bridge's double key (signing_key.go), or list the use in check's curveUses "+
				"with the §2.6 row it rests under",
			reference.site,
			algorithm,
		))
	}
	return findings
}

// Each listed use against this checkout: it still matches a file's use, it names exactly one of a row and a question,
// its row is one curveRows holds or curveUseRestsOnNothing, and it says why. The ones §2.6 has no row for yet are
// reported, by question.
func (self *repository) curveListFindings(t testing.TB) []string {
	t.Helper()
	matched := map[string]bool{}
	for _, reference := range self.curveUseReferences(t) {
		matched[reference.key] = true
	}
	findings := []string{}
	for _, key := range slices.Sorted(maps.Keys(self.settings.curveUses)) {
		use := self.settings.curveUses[key]
		if !matched[key] {
			findings = append(findings, findingf("§2.6's use %q matches nothing: remove it", key))
		}
		switch {
		case use.why == "":
			findings = append(findings, findingf("§2.6's use %q says not why", key))
		case (use.row == "") == (use.question == ""):
			findings = append(findings, findingf("§2.6's use %q names both a row and a question, or neither", key))
		case use.row != "" && use.row != curveUseRestsOnNothing && self.settings.curveRows[use.row] == "":
			findings = append(findings, findingf("§2.6's use %q names row %q, which curveRows does not hold", key, use.row))
		case use.question != "" && self.report != nil:
			self.report("§2.6 has no row yet for %s (%s): %s", key, use.question, use.why)
		}
	}
	return findings
}

// The Use cells of §2.6's Algorithms table, as the design source writes them: the table that follows the paragraph
// that opens "**Algorithms (owner decision 821; D-TRUST-14).**".
func curveRowsInSection(section []byte) []string {
	text := string(section)
	start := strings.Index(text, "**Algorithms (owner decision 821; D-TRUST-14).**")
	if start < 0 {
		return nil
	}
	cells := []string{}
	inTable := false
	for _, line := range strings.Split(text[start:], "\n")[1:] {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "|") {
			if inTable {
				break
			}
			continue
		}
		inTable = true
		parts := strings.Split(strings.Trim(trimmed, "|"), "|")
		use := strings.TrimSpace(parts[0])
		if use == "Use" || curveTableRulePattern.MatchString(use) {
			continue
		}
		cells = append(cells, use)
	}
	return cells
}

// A table's header rule cell.
var curveTableRulePattern = regexp.MustCompile(`^:?-+:?$`)

// This checkout without its legs, which the rule never reads, so it lists no leg's packages; its report reaches make
// check's as openThisCheckout's does.
func openCurveCheckout(t testing.TB) *repository {
	t.Helper()
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	repository.report = func(format string, arguments ...any) {
		t.Logf(format, arguments...)
		runReportLock.Lock()
		defer runReportLock.Unlock()
		runReportLines[findingf(format, arguments...)] = true
	}
	return repository
}

// Every bound file's use of Ed25519, P-256 or RSA-2048 is listed.
func TestHygieneCurveUsesAreListed(t *testing.T) {
	failFindings(t, "§2.6's Algorithms", openCurveCheckout(t).curveUseFindings(t))
}

// Every listed use still matches, names a row or a question, and says why, so the list only shrinks.
func TestHygieneCurveUsesAllStillMatch(t *testing.T) {
	failFindings(t, "§2.6's Algorithms", openCurveCheckout(t).curveListFindings(t))
}

// Each row the list may name is a Use cell of §2.6's Algorithms table as the design source holds it, so a row the
// design renames or drops shows here, and every use resting on it with it.
func TestHygieneCurveRowsAreSection26(t *testing.T) {
	repository := openCurveCheckout(t)
	section, err := os.ReadFile(filepath.Join(repository.topDirectory, filepath.FromSlash(curveRowsSectionPath)))
	if err != nil {
		t.Fatal(err)
	}
	cells := curveRowsInSection(section)
	if len(cells) == 0 {
		t.Fatalf("%s holds no Algorithms table", curveRowsSectionPath)
	}
	for _, key := range slices.Sorted(maps.Keys(repository.settings.curveRows)) {
		if !slices.Contains(cells, repository.settings.curveRows[key]) {
			t.Errorf("curveRows' %q is %q, which §2.6's Algorithms table does not hold: it holds %q", key, repository.settings.curveRows[key], cells)
		}
	}
	if repository.settings.curveRows[curveUseRestsOnNothing] != "" {
		t.Errorf("curveRows names %q, which is no row", curveUseRestsOnNothing)
	}
}
