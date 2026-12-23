//go:build !ios_extension && !sidecar_http

// SCRUB-17, DESIGN-COMPUTE §37.22. Exercise each synthetic secret format with
// each encoding. Report rule names and counts only, including in failures.
package sidecar

import (
	"bytes"
	"maps"
	"slices"
	"strings"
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

// A token of a known format is found whatever a sentence puts after it, and is the same value there: a comma, a closing
// bracket or quote, a mark at the sentence's end, or an escape of JSON text. One that goes on is another word.
func TestScrubKnownTokenEndsInProse(t *testing.T) {
	corpus, redactor := loadRedactTestCorpus(t), newTestRedactor(t)
	taken := func(text, token string) (rule string, exact bool) {
		matches := redactor.Scan([]byte(text))
		if len(matches) != 1 {
			return "", false
		}
		return matches[0].Rule, text[matches[0].Start:matches[0].End] == token
	}
	rules := map[string]bool{}
	for index, specimen := range corpus.Positives {
		text, start, end, err := scrubcorpus.Expand(specimen.Text, uint64(index)+1)
		if err != nil {
			t.Fatal(err)
		}
		token := text[start:end]
		// a value known only by the name before it is an assignment's
		if rule, exact := taken("Use "+token+" today", token); !exact || rule != specimen.Rule {
			continue
		}
		rules[specimen.Rule] = true
		for _, after := range []string{", then deploy", ") today", "] today", "}", ">", "</b>", "|", "&x=1", ".", ". Then deploy", "...", "?", "!", ".)", ".\"",
			": it is new", "\\n then", "\\\" then", "\\t then", "\u201d then", "\u3002", "**"} {
			if rule, exact := taken("Use "+token+after, token); !exact || rule != specimen.Rule {
				t.Errorf("a %s before %q is found as %q, its own value %v", specimen.Rule, after, rule, exact)
			}
		}
	}
	for _, rule := range []string{"jwt", "npm-access-token", "anthropic-api-key", "stripe-access-token", "gcp-api-key"} {
		if !rules[rule] {
			t.Errorf("no %s was tried", rule)
		}
	}
	if matches := redactor.Scan([]byte("npm_" + strings.Repeat("a1b2", 9) + ".tgz")); len(matches) != 0 {
		t.Errorf("a file's name is taken for a token: %+v", matches)
	}
}
