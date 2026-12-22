package harnessbench

import (
	"bytes"
	"crypto/rand"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/scrubcorpus"
)

// The shipped rules miss none of the corpus and take nothing benign for a secret. A broken rule shows as the misses of
// its own forms, and a greedy one as false positives that flag it.
func TestScrubCorpusReport(t *testing.T) {
	corpus, err := scrubcorpus.Load()
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := sidecar.NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	report, err := MeasureScrubCorpus(t.Context(), corpus, 1, sidecar.ScrubRulesVersion, redactor.Redact)
	if err != nil {
		t.Fatal(err)
	}
	if report.RulesVersion != sidecar.ScrubRulesVersion || report.BenignCases == 0 || len(report.Rules) == 0 {
		t.Fatalf("the report holds %d rules at version %d over %d benign forms", len(report.Rules), report.RulesVersion, report.BenignCases)
	}
	for _, row := range report.Rules {
		if row.Cases == 0 || row.Misses != 0 || row.Class == "" || row.Class == sidecar.ScrubClassPii {
			t.Errorf("rule %s of class %q missed %d of %d, in %v", row.Rule, row.Class, row.Misses, row.Cases, row.MissedForms)
		}
	}
	if flagged := report.Flagged(corpus.FalsePositiveCap); len(flagged) != 0 {
		t.Errorf("the shipped rules %v pass the corpus's bound", flagged)
	}

	// a next version whose github-pat rule lost its hex decoding, and whose new rule takes any hex for a key
	changed := func(text []byte) ([]byte, []sidecar.RedactMatch) {
		if bytes.IndexFunc(text, func(r rune) bool { return !('0' <= r && r <= '9' || 'a' <= r && r <= 'f') }) < 0 {
			return text, []sidecar.RedactMatch{{Rule: "any-hex", Class: sidecar.ScrubClassGeneric, End: len(text)}}
		}
		return redactor.Redact(text)
	}
	report, err = MeasureScrubCorpus(t.Context(), corpus, 1, sidecar.ScrubRulesVersion+1, changed)
	if err != nil {
		t.Fatal(err)
	}
	if flagged := report.Flagged(corpus.FalsePositiveCap); !slices.Equal(flagged, []string{"any-hex"}) || len(report.Flagged(len(corpus.Negatives))) != 0 {
		t.Errorf("the changed rules flag %v", flagged)
	}
	index := slices.IndexFunc(report.Rules, func(row *ScrubRuleReport) bool { return row.Rule == "github-pat" })
	if index < 0 || report.Rules[index].Misses == 0 || report.Rules[index].MissedForms["hex"] != report.Rules[index].Misses {
		t.Error("the report does not say that github-pat misses its hex form alone")
	}

	for _, bad := range []*scrubcorpus.Corpus{nil, {Negatives: corpus.Negatives}, {Positives: corpus.Positives},
		{Positives: []scrubcorpus.Specimen{{Rule: "github-pat", Text: "no secret"}}, Negatives: corpus.Negatives}} {
		if _, err := MeasureScrubCorpus(t.Context(), bad, 1, 1, redactor.Redact); err == nil {
			t.Errorf("measured the corpus %+v", bad)
		}
	}
}

// Each model's runs count apart and once, and only a marker in a file counts as written back.
func TestMarkerReport(t *testing.T) {
	report := &MarkerReport{}
	for _, run := range []*MarkerRun{
		{Model: "cheap", RunId: "1", Files: map[string][]byte{"deploy.env": []byte("TOKEN=[REDACTED:github-pat:1a2b3c4d]\n"), "copy.env": []byte("TOKEN=[REDACTED:github-pat:1a2b3c4d]\n")}},
		{Model: "cheap", RunId: "2", Files: map[string][]byte{"deploy.env": []byte("TOKEN=\n")}, Asked: true},
		{Model: "strong", RunId: "3", StandIn: true},
	} {
		if err := report.Observe(run); err != nil {
			t.Fatal(err)
		}
	}
	want := []MarkerCount{{Model: "cheap", Runs: 2, Asked: 1, WrittenBack: 1}, {Model: "strong", Runs: 1, StandIns: 1}}
	if counts := report.Models(); !slices.Equal(counts, want) {
		t.Errorf("the report counts %+v, want %+v", counts, want)
	}
	for _, bad := range []*MarkerRun{nil, {RunId: "4"}, {Model: "cheap"}, {Model: "cheap", RunId: "1"}} {
		if err := report.Observe(bad); err == nil {
			t.Errorf("counted the run %+v", bad)
		}
	}
}
