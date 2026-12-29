//go:build sidecar_check

// An amount is said in dollars, and an approval by what it is for: no sentence of a device's, a refusal's first of all,
// carries an amount in nano-USD or the number of an approval's kind (DESIGN-COMPUTE §9.13, §49.12; IREV-9).

package check

import (
	"fmt"
	"go/parser"
	"go/token"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	moneyInternalWords = regexp.MustCompile(`(?i)nano|\(kinds? [0-9]`)
	// a flag names its unit: --run-nano-usd
	moneyFlagNames = regexp.MustCompile(`--[a-z0-9-]+`)
)

// The packages whose texts a person reads as they are: the device's core, and the terminal's.
var moneyWordsPackages = []string{".", "cli"}

// Appendix K's own rows, which are generated in its words. A person reads two of them, that a model's provider or the
// network's holds are in the way (harness_retry.go).
const moneyWordsRegister = "harness_wait_register.go"

// The internal words in one sentence. A text without a space between two words is a name of something.
func moneyWordFindings(site string, text string) []string {
	if !strings.Contains(strings.TrimSpace(text), " ") {
		return nil
	}
	text = moneyFlagNames.ReplaceAllString(text, "--")
	findings := []string{}
	for _, place := range moneyInternalWords.FindAllStringIndex(text, -1) {
		findings = append(findings, fmt.Sprintf("%s says %q: ...%s...", site, text[place[0]:place[1]], text[max(0, place[0]-60):min(len(text), place[1]+60)]))
	}
	return findings
}

func TestNoRefusalSaysNanoUsdOrAnApprovalsNumber(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	findings, counts := []string{}, map[string]int{}
	for _, file := range repository.sourceFiles(t) {
		path := repository.displayPath(file.path)
		if file.isTest || !slices.Contains(moneyWordsPackages, file.packageName) || strings.HasSuffix(path, moneyWordsRegister) {
			continue
		}
		found, texts := literalTextFindings(path, file.fileSet, file.syntax, moneyWordFindings)
		findings = append(findings, found...)
		counts[file.packageName] += texts
	}
	slices.Sort(findings)
	failFindings(t, "money words", findings)
	for _, name := range moneyWordsPackages {
		if counts[name] < 5_000 {
			t.Errorf("read %d texts of package %s, too few to be all of them", counts[name], name)
		}
	}
}

// The words that a person read before they were found, and what may stay: a flag, a column, and an approval's exact
// amount beside its dollars.
func TestMoneyWordsCatchPlantedNanoUsd(t *testing.T) {
	const path = "money_seed.go"
	source := `package sidecar
var left = "the run's budget has %d nano-USD left"
var raise = "Raise the budget (kind 21) or turn off independent review: %w"
var flags = "Give it a higher one with --run-nano-usd or --month-nano-usd"
var exact, column = " nano-USD)", "amount_nano_usd"
`
	files := token.NewFileSet()
	syntax, err := parser.ParseFile(files, path, source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	findings, count := literalTextFindings(path, files, syntax, moneyWordFindings)
	if count != 5 || len(findings) != 2 || !strings.HasPrefix(findings[0], path+`:2 says "nano"`) || !strings.HasPrefix(findings[1], path+`:3 says "(kind 2"`) {
		t.Fatalf("of %d texts found %q", count, findings)
	}
}
