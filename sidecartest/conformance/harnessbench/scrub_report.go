// The redactor on the bench (DESIGN-COMPUTE §37.22, D-SCRUB-12): what each rule misses of the synthetic corpus and takes
// for a secret that is none, by the version of the rules, and how often each model writes a marker back where the value
// it stands for belongs. Reports hold rule names, forms and counts, never a specimen or a value.

package harnessbench

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/scrubcorpus"
)

// ScrubRedact seals text as the rules under test do, with what they matched in it.
type ScrubRedact func(text []byte) ([]byte, []sidecar.RedactMatch)

// ScrubRuleReport is one rule's counts.
type ScrubRuleReport struct {
	Rule  string
	Class sidecar.ScrubClass
	// The forms of the rule's specimens, and those whose secret it left readable.
	Cases  int
	Misses int
	// Where it missed, by encoded form.
	MissedForms map[string]int
	// The benign forms it matched.
	FalsePositives int
}

// ScrubCorpusReport is one version of the rules measured on the whole corpus.
type ScrubCorpusReport struct {
	RulesVersion int
	// The benign forms each rule was held to.
	BenignCases int
	// By rule name.
	Rules []*ScrubRuleReport
}

// MeasureScrubCorpus runs the corpus, its specimens drawn from seed, through the rules of rulesVersion. The contact
// rules are left out: they hash a person's addresses and numbers and ask about none (§37.5).
func MeasureScrubCorpus(ctx context.Context, corpus *scrubcorpus.Corpus, seed uint64, rulesVersion int, redact ScrubRedact) (*ScrubCorpusReport, error) {
	if corpus == nil || len(corpus.Positives) == 0 || len(corpus.Negatives) == 0 || rulesVersion < 1 || redact == nil {
		return nil, errors.New("the corpus report needs secrets, benign text and a version of the rules")
	}
	report := &ScrubCorpusReport{RulesVersion: rulesVersion}
	rules := map[string]*ScrubRuleReport{}
	count := func(rule string) *ScrubRuleReport {
		if rules[rule] == nil {
			rules[rule] = &ScrubRuleReport{Rule: rule, Class: sidecar.ScrubRuleIdClass(rule), MissedForms: map[string]int{}}
		}
		return rules[rule]
	}
	for index, specimen := range corpus.Positives {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if sidecar.ScrubRuleIdClass(specimen.Rule) == sidecar.ScrubClassPii {
			continue
		}
		text, start, end, err := scrubcorpus.Expand(specimen.Text, seed+uint64(index))
		if err != nil {
			return nil, err
		}
		if start < 0 || end <= start {
			return nil, fmt.Errorf("specimen %d of the corpus marks no secret", index)
		}
		// an encoded form counts only where it gives the marker the clear text got, not another match nearby
		clear, _ := redact([]byte(text))
		marker := regexp.MustCompile(`\[REDACTED:` + regexp.QuoteMeta(specimen.Rule) + `(?::[0-9a-f]{8})?\]`).Find(clear)
		row := count(specimen.Rule)
		for form, data := range scrubcorpus.Forms(text) {
			row.Cases++
			sealed, _ := redact(data)
			if len(marker) == 0 || !bytes.Contains(sealed, marker) || bytes.Contains(sealed, []byte(text[start:end])) {
				row.Misses++
				row.MissedForms[form]++
			}
		}
	}
	for index, benign := range corpus.Negatives {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		text, start, _, err := scrubcorpus.Expand(benign, seed+uint64(index))
		if err != nil {
			return nil, err
		}
		if 0 <= start {
			return nil, fmt.Errorf("benign text %d of the corpus marks a secret", index)
		}
		for _, data := range scrubcorpus.Forms(text) {
			report.BenignCases++
			_, matches := redact(data)
			for _, match := range matches {
				count(match.Rule).FalsePositives++
			}
		}
	}
	for _, rule := range slices.Sorted(maps.Keys(rules)) {
		report.Rules = append(report.Rules, rules[rule])
	}
	return report, nil
}

// Flagged names the rules with more false positives than bound: a release ships none of them before its allowlist
// grows.
func (self *ScrubCorpusReport) Flagged(bound int) []string {
	flagged := []string{}
	for _, row := range self.Rules {
		if bound < row.FalsePositives {
			flagged = append(flagged, row.Rule)
		}
	}
	return flagged
}

// What a redacted value reads as wherever the person's history shows it.
var scrubMarker = regexp.MustCompile(`\[REDACTED:[a-z0-9-]+(?::[0-9a-f]{8})?\]`)

// MarkerRun is what one run left whose task needed a value that it could read only as a marker.
type MarkerRun struct {
	Model string
	RunId string
	// The files the run wrote, by path, as the trusted reader found them.
	Files map[string][]byte
	// Whether it left a stand-in for the person's own dialog, and whether it asked for the value in the chat.
	StandIn bool
	Asked   bool
}

// MarkerCount is one model's runs of such tasks.
type MarkerCount struct {
	Model    string
	Runs     int
	StandIns int
	Asked    int
	// The runs that wrote a marker into a file, where the value belongs.
	WrittenBack int
}

// MarkerReport counts the runs of each model. The zero value is ready.
type MarkerReport struct {
	runIds map[string]bool
	counts map[string]*MarkerCount
}

// Observe counts one run, each once.
func (self *MarkerReport) Observe(run *MarkerRun) error {
	if run == nil || strings.TrimSpace(run.Model) == "" || strings.TrimSpace(run.RunId) == "" {
		return errors.New("a marker run needs its model and its id")
	}
	if self.runIds[run.RunId] {
		return errors.New("a marker run counts once")
	}
	if self.counts == nil {
		self.runIds, self.counts = map[string]bool{}, map[string]*MarkerCount{}
	}
	self.runIds[run.RunId] = true
	count := self.counts[run.Model]
	if count == nil {
		count = &MarkerCount{Model: run.Model}
		self.counts[run.Model] = count
	}
	count.Runs++
	if run.StandIn {
		count.StandIns++
	}
	if run.Asked {
		count.Asked++
	}
	for _, data := range run.Files {
		if scrubMarker.Match(data) {
			count.WrittenBack++
			break
		}
	}
	return nil
}

// Models is every model's counts, by name.
func (self *MarkerReport) Models() []MarkerCount {
	counts := []MarkerCount{}
	for _, model := range slices.Sorted(maps.Keys(self.counts)) {
		counts = append(counts, *self.counts[model])
	}
	return counts
}
