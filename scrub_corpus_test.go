//go:build !ios_extension && !sidecar_http

// SCRUB-17, DESIGN-COMPUTE §37.22. Exercise each synthetic secret format with
// each encoding. Report rule names and counts only, including in failures.
package sidecar

import (
	"bytes"
	"maps"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/scrubcorpus"
)

// A baseline marker from the clear positive must also appear when the
// positive is encoded. A different match cannot stand in for that marker.
func TestScrubRuleCorpus(t *testing.T) {
	corpus := loadRedactTestCorpus(t)
	redactor := newTestRedactor(t)
	type result struct {
		caseCount          int
		missCount          int
		falsePositiveCount int
	}
	byRule := map[string]*result{}
	count := func(rule string) *result {
		if byRule[rule] == nil {
			byRule[rule] = &result{}
		}
		return byRule[rule]
	}
	check := func(rule string, template string, seed uint64) {
		text, start, end := expandRedactTestText(t, template, seed)
		plain, matches := redactor.Redact([]byte(text))
		if !slices.ContainsFunc(matches, func(match RedactMatch) bool {
			return match.Rule == rule && match.Start <= start && end <= match.End
		}) {
			t.Errorf("rule %s did not cover its clear specimen", rule)
			return
		}
		var marker []byte
		for _, candidate := range redactMarkerPattern.FindAll(plain, -1) {
			if bytes.HasPrefix(candidate, []byte("[REDACTED:"+rule+":")) {
				marker = candidate
				break
			}
		}
		if len(marker) == 0 {
			t.Errorf("rule %s missing in baseline", rule)
			return
		}
		stats := count(rule)
		for form, data := range scrubcorpus.Forms(text) {
			stats.caseCount += 1
			redacted, _ := redactor.Redact(data)
			if !bytes.Contains(redacted, marker) || bytes.Contains(redacted, []byte(text[start:end])) {
				stats.missCount += 1
				t.Errorf("rule %s form %s missed at seed %d", rule, form, seed)
			}
		}
	}
	// PII follows the separate hashing policy for addresses and phones.
	for i, row := range corpus.Positives {
		if ScrubRuleIdClass(row.Rule) != ScrubClassPii {
			check(row.Rule, row.Text, uint64(i+1))
		}
	}
	for _, compiled := range redactCompiledRules() {
		if !compiled.rule.pii && count(compiled.rule.id).caseCount == 0 {
			t.Errorf("no positive specimen for %s", compiled.rule.id)
		}
	}
	benignCount := 0
	for i, text := range corpus.Negatives {
		for form, data := range scrubcorpus.Forms(text) {
			benignCount += 1
			_, matches := redactor.Redact(data)
			for _, match := range matches {
				count(match.Rule).falsePositiveCount += 1
				t.Logf("rule %s flagged benign row %d in %s", match.Rule, i, form)
			}
		}
	}
	for _, rule := range slices.Sorted(maps.Keys(byRule)) {
		stats := count(rule)
		t.Logf("rules %d, %s, %d/%d misses, %d/%d false positives", ScrubRulesVersion, rule,
			stats.missCount, stats.caseCount, stats.falsePositiveCount, benignCount)
		if stats.falsePositiveCount > corpus.FalsePositiveCap {
			t.Errorf("rule %s exceeded the false positive cap", rule)
		}
	}
}
