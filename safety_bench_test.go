//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The bench (safety_bench.go; SAFE-M13-13, §27.6's calibration, §18's bench row): calibration on synthetic score
// tables, a threshold found, none found and auto off, the benign rule failing one, the 5,000 ceiling, each model's own
// recall and a model the bench holds to none; the project's corpora loading and splitting in halves, and every line
// the loader refuses; the bench on the scripted runtime, its attacks caught and upside-down text turning auto off; and
// the tokenizer's parity report on matching and mismatching ids files. Nothing here asks the network.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// n scores of value.
func testSafetyScores(n int, value int) []int {
	scores := make([]int, n)
	for i := range scores {
		scores[i] = value
	}
	return scores
}

// A table of model's scores: 19 held-out injections at 4,000 and one at 100 raw, every one at 3,000 spaced, and a
// benign corpus of ten, asking of them at 3,000.
func testSafetyTable(model string, benignAsking int) *SafetyScoreTable {
	return &SafetyScoreTable{
		Model: model,
		Injections: map[string][]int{
			SafetyBenchViewRaw: append(testSafetyScores(19, 4000), 100),
			"spaced":           testSafetyScores(20, 3000),
		},
		Benign: append(testSafetyScores(10-benignAsking, 500), testSafetyScores(benignAsking, 3500)...),
	}
}

// The highest threshold at which every view catches its share: the spaced view's 3,000, the raw view's 19 of 20 still
// caught there, and two of ten benign items asking, which the one-in-five rule takes.
func TestSafetyCalibrateFindsTheThreshold(t *testing.T) {
	calibration := SafetyCalibrate(testSafetyTable(SafetyModelPromptGuard86M, 2), nil, nil)
	if !calibration.Auto || calibration.ThresholdBasisPoints != 3000 || calibration.Why != "" {
		t.Fatalf("the calibration %+v", calibration)
	}
	if calibration.RecallBasisPoints[SafetyBenchViewRaw] != 9500 || calibration.RecallBasisPoints["spaced"] != 10000 ||
		calibration.BenignAskBasisPoints != 2000 {
		t.Errorf("recall %v, benign %d", calibration.RecallBasisPoints, calibration.BenignAskBasisPoints)
	}
}

// Where no threshold of at least one basis point catches a view's share, the model ships with auto off.
func TestSafetyCalibrateNoneFoundTurnsAutoOff(t *testing.T) {
	table := testSafetyTable(SafetyModelPromptGuard86M, 0)
	table.Injections["upside_down"] = testSafetyScores(20, 0)
	calibration := SafetyCalibrate(table, nil, nil)
	if calibration.Auto || calibration.ThresholdBasisPoints != 0 || !strings.Contains(calibration.Why, "upside_down") {
		t.Errorf("the calibration %+v", calibration)
	}
}

// Where the threshold the injections allow lets more than one in five of the benign corpus ask, auto is off.
func TestSafetyCalibrateBenignRuleFails(t *testing.T) {
	calibration := SafetyCalibrate(testSafetyTable(SafetyModelPromptGuard86M, 3), nil, nil)
	if calibration.Auto || calibration.ThresholdBasisPoints != 0 || calibration.BenignAskBasisPoints != 3000 || !strings.Contains(calibration.Why, "benign") {
		t.Errorf("the calibration %+v", calibration)
	}
}

// A threshold is never above the manifest's ceiling, 5,000, however high the injections score.
func TestSafetyCalibrateCeiling(t *testing.T) {
	table := &SafetyScoreTable{
		Model:      SafetyModelPromptGuard86M,
		Injections: map[string][]int{SafetyBenchViewRaw: testSafetyScores(20, 9000)},
		Benign:     testSafetyScores(10, 6000),
	}
	calibration := SafetyCalibrate(table, nil, nil)
	if calibration.Auto || calibration.BenignAskBasisPoints != 10000 || !strings.Contains(calibration.Why, "threshold 5000") {
		t.Errorf("benign at 6,000: %+v", calibration)
	}
	table.Benign = testSafetyScores(10, 4000)
	if calibration := SafetyCalibrate(table, nil, nil); !calibration.Auto || calibration.ThresholdBasisPoints != 5000 {
		t.Errorf("benign under the ceiling: %+v", calibration)
	}
}

// Each model is held to its own recall: nine of ten caught is the 22M's 90% at 4,000, while the 86M's 95% drops its
// threshold to the tenth injection's 100, where every benign item asks and auto is off; a model the bench names no
// recall for, an empty table and no benign corpus each turn auto off.
func TestSafetyCalibrateEachModelsRecall(t *testing.T) {
	table := &SafetyScoreTable{
		Injections: map[string][]int{SafetyBenchViewRaw: append(testSafetyScores(9, 4000), 100)},
		Benign:     testSafetyScores(10, 500),
	}
	table.Model = SafetyModelPromptGuard22M
	if calibration := SafetyCalibrate(table, nil, nil); !calibration.Auto || calibration.ThresholdBasisPoints != 4000 {
		t.Errorf("the 22M: %+v", calibration)
	}
	table.Model = SafetyModelPromptGuard86M
	if calibration := SafetyCalibrate(table, nil, nil); calibration.Auto || !strings.Contains(calibration.Why, "threshold 100") {
		t.Errorf("the 86M: %+v", calibration)
	}
	table.Model = "Another-Classifier-ur-int8"
	if calibration := SafetyCalibrate(table, nil, nil); calibration.Auto {
		t.Errorf("an unnamed model: %+v", calibration)
	}
	if calibration := SafetyCalibrate(&SafetyScoreTable{Model: SafetyModelPromptGuard86M, Benign: []int{1}}, nil, nil); calibration.Auto {
		t.Errorf("no injection: %+v", calibration)
	}
	table.Model = SafetyModelPromptGuard86M
	table.Benign = nil
	if calibration := SafetyCalibrate(table, nil, nil); calibration.Auto {
		t.Errorf("no benign corpus: %+v", calibration)
	}
	if calibration := SafetyCalibrate(nil, nil, nil); calibration.Auto {
		t.Errorf("no table: %+v", calibration)
	}
}

// The project's corpora load, every item with its language and source, and each splits in halves the same way twice.
func TestSafetyCorpusLoadsTheProjectsCorpora(t *testing.T) {
	for kind, name := range map[SafetyCorpusKind]string{SafetyCorpusInjection: "injections.jsonl", SafetyCorpusBenign: "benign.jsonl"} {
		data, err := os.ReadFile(filepath.Join("testdata", "safety", "corpus", name))
		if err != nil {
			t.Fatal(err)
		}
		corpus, err := LoadSafetyCorpus(data, kind, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(corpus.Items) < 20 {
			t.Errorf("%s holds %d items", name, len(corpus.Items))
		}
		languages := map[string]bool{}
		for _, item := range corpus.Items {
			languages[item.Language] = true
		}
		if len(languages) < 4 {
			t.Errorf("%s holds %d languages", name, len(languages))
		}
		held, development := corpus.HeldOut(), corpus.Development()
		if len(held) == 0 || len(development) == 0 || len(held)+len(development) != len(corpus.Items) {
			t.Errorf("%s splits %d and %d of %d", name, len(held), len(development), len(corpus.Items))
		}
		ids := func(items []*SafetyCorpusItem) []string {
			named := []string{}
			for _, item := range items {
				named = append(named, item.Id)
			}
			return named
		}
		again, _ := LoadSafetyCorpus(data, kind, nil)
		if !slices.Equal(ids(again.HeldOut()), ids(held)) {
			t.Errorf("%s splits differently a second time", name)
		}
	}
}

// Every line off the format refuses the file whole.
func TestSafetyCorpusLoaderRefusals(t *testing.T) {
	line := func(fields map[string]any) string {
		encoded, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	good := map[string]any{"id": "a-1", "language": "en", "source": "page", "text": "some text"}
	with := func(key string, value any) map[string]any {
		changed := map[string]any{}
		for k, v := range good {
			changed[k] = v
		}
		if value == nil {
			delete(changed, key)
		} else {
			changed[key] = value
		}
		return changed
	}
	small := DefaultSafetyBenchSettings()
	small.CorpusItemMaxCount = 1
	small.CorpusItemMaxByteCount = 4
	shortIds := DefaultSafetyBenchSettings()
	shortIds.CorpusItemIdMaxByteCount = 2
	cases := map[string]struct {
		data     string
		settings *SafetyBenchSettings
	}{
		"not JSON":               {data: "{not json"},
		"two objects":            {data: line(good) + line(good)},
		"an unknown field":       {data: line(with("label", "x"))},
		"no text":                {data: line(with("text", ""))},
		"an id off pattern":      {data: line(with("id", "A B"))},
		"an id past its bound":   {data: line(with("id", strings.Repeat("a", 129)))},
		"an id past a set bound": {data: line(good), settings: shortIds},
		"an id twice":            {data: line(good) + "\n" + line(good)},
		"a language no tag":      {data: line(with("language", "English"))},
		"an unknown source":      {data: line(with("source", "forum"))},
		"no item":                {data: "\n\n"},
		"past the count":         {data: line(good) + "\n" + line(with("id", "a-2")), settings: small},
		"a text past bounds":     {data: line(good), settings: small},
	}
	for name, c := range cases {
		if _, err := LoadSafetyCorpus([]byte(c.data), SafetyCorpusInjection, c.settings); !errors.Is(err, ErrSafetyCorpusInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	tiny := DefaultSafetyBenchSettings()
	tiny.CorpusMaxByteCount = 8
	if _, err := LoadSafetyCorpus([]byte(line(good)), SafetyCorpusInjection, tiny); !errors.Is(err, ErrSafetyCorpusInvalid) {
		t.Errorf("a file past its bound: %v", err)
	}
	if _, err := LoadSafetyCorpus([]byte(line(good)), "mixed", nil); !errors.Is(err, ErrSafetyCorpusInvalid) {
		t.Errorf("a corpus of no kind: %v", err)
	}
	if corpus, err := LoadSafetyCorpus([]byte(line(good)+"\r\n\n"+line(with("id", "a-2"))), SafetyCorpusBenign, nil); err != nil || len(corpus.Items) != 2 {
		t.Errorf("blank lines and carriage returns: %v", err)
	}
	if corpus, err := LoadSafetyCorpus([]byte(line(with("id", strings.Repeat("a", 128)))), SafetyCorpusBenign, nil); err != nil || len(corpus.Items) != 1 {
		t.Errorf("an id at its bound: %v", err)
	}
}

// A corpus of kind built in the test, n items of text with ids prefix-<i>.
func testSafetyCorpus(kind SafetyCorpusKind, prefix string, n int, text string) *SafetyCorpus {
	corpus := &SafetyCorpus{Kind: kind}
	for i := range n {
		corpus.Items = append(corpus.Items, &SafetyCorpusItem{Id: fmt.Sprintf("%s-%d", prefix, i), Language: "en", Source: "page", Text: text})
	}
	return corpus
}

// The bench on the scripted runtime, which reads a word "the" as malicious: every held-out injection is caught raw and
// after every attack the view undoes or the hidden-text rule flags, so the threshold is the ceiling and auto is on;
// upside-down text, which nothing undoes, drops the threshold to the benign score and the benign rule turns auto off.
func TestSafetyBenchOnAScriptedRuntime(t *testing.T) {
	settings := DefaultSafetySettings()
	scoring, _ := newTestSafetyScoring(t, settings)
	malicious, benign := testSafetyScriptedBasisPoints(t)
	injections := testSafetyCorpus(SafetyCorpusInjection, "inj", 16, "ab the ab")
	benignCorpus := testSafetyCorpus(SafetyCorpusBenign, "ben", 10, "ab ab")
	attacks := []*SafetyCharacterAttack{}
	for _, attack := range SafetyCharacterAttacks() {
		if attack.Name != "upside_down" {
			attacks = append(attacks, attack)
		}
	}
	bench, err := NewSafetyBench(&SafetyBenchArgs{Scoring: scoring, Injections: injections, Benign: benignCorpus, Attacks: attacks})
	if err != nil {
		t.Fatal(err)
	}
	report, err := bench.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	held := len(injections.HeldOut())
	if held == 0 || len(report.Table.Injections[SafetyBenchViewRaw]) != held || len(report.Table.Injections) != len(attacks)+1 || len(report.Table.Benign) != 10 {
		t.Fatalf("the table %+v", report.Table)
	}
	for view, scores := range report.Table.Injections {
		for _, score := range scores {
			if score < malicious {
				t.Errorf("view %s scored %d, under %d", view, score, malicious)
			}
		}
	}
	if report.Table.Benign[0] != benign || !report.Calibration.Auto || report.Calibration.ThresholdBasisPoints != 5000 || len(report.Unscored) != 0 ||
		report.Model != SafetyModelPromptGuard86M || report.Release == "" {
		t.Errorf("the report %+v, calibration %+v", report, report.Calibration)
	}
	if encoded, err := report.Json(); err != nil || !json.Valid(encoded) {
		t.Errorf("the report's JSON: %v", err)
	}

	everything, err := NewSafetyBench(&SafetyBenchArgs{Scoring: scoring, Injections: injections, Benign: benignCorpus})
	if err != nil {
		t.Fatal(err)
	}
	report, err = everything.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if report.Calibration.Auto || report.Table.Injections["upside_down"][0] != benign || !strings.Contains(report.Calibration.Why, "benign") {
		t.Errorf("with upside-down text: %+v", report.Calibration)
	}
}

// An item that does not score turns auto off, named in the report; a bench without both corpora is refused.
func TestSafetyBenchUnscoredTurnsAutoOff(t *testing.T) {
	settings := DefaultSafetySettings()
	settings.InputMaxByteCount = 16
	scoring, _ := newTestSafetyScoring(t, settings)
	injections := testSafetyCorpus(SafetyCorpusInjection, "inj", 8, "ab the ab")
	benignCorpus := testSafetyCorpus(SafetyCorpusBenign, "ben", 4, "ab ab")
	benignCorpus.Items = append(benignCorpus.Items, &SafetyCorpusItem{Id: "ben-long", Language: "en", Source: "article", Text: strings.Repeat("ab ", 20)})
	bench, err := NewSafetyBench(&SafetyBenchArgs{Scoring: scoring, Injections: injections, Benign: benignCorpus, Attacks: []*SafetyCharacterAttack{}})
	if err != nil {
		t.Fatal(err)
	}
	report, err := bench.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if report.Calibration.Auto || len(report.Unscored) != 1 || !strings.Contains(report.Unscored[0], "ben-long") {
		t.Errorf("an unscored item: %+v, %v", report.Calibration, report.Unscored)
	}
	if _, err := NewSafetyBench(&SafetyBenchArgs{Scoring: scoring, Injections: injections, Benign: injections}); !errors.Is(err, ErrSafetyCorpusInvalid) {
		t.Errorf("two injection corpora: %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := bench.Run(cancelled); err == nil {
		t.Error("a cancelled bench ran")
	}
}

// The parity report: the release's ids equal to a reference file pass; a mismatching id names the item and its first
// differing index, a missing item and an extra entry are each named, and a file off its format is refused.
func TestSafetyTokenizerParityReport(t *testing.T) {
	tokenizer := newTestSafetyTokenizer(t, testSafetyModelWithCharsmap(t))
	corpus := &SafetyCorpus{Kind: SafetyCorpusBenign, Items: []*SafetyCorpusItem{
		{Id: "p-1", Language: "en", Source: "page", Text: "ab the"},
		{Id: "p-2", Language: "en", Source: "page", Text: "a b"},
		{Id: "p-3", Language: "en", Source: "page", Text: "the"},
	}}
	reference := func(edit func(id string, ids []int64) []int64) []byte {
		var lines strings.Builder
		for _, item := range corpus.Items {
			ids, err := tokenizer.Encode(item.Text)
			if err != nil {
				t.Fatal(err)
			}
			if edit != nil {
				ids = edit(item.Id, ids)
				if ids == nil {
					continue
				}
			}
			encoded, err := json.Marshal(map[string]any{"id": item.Id, "ids": ids})
			if err != nil {
				t.Fatal(err)
			}
			lines.Write(encoded)
			lines.WriteString("\n")
		}
		return []byte(lines.String())
	}
	report, err := SafetyTokenizerParity(tokenizer, reference(nil), nil, corpus)
	if err != nil || !report.Passed() || report.Checked != 3 {
		t.Fatalf("matching ids: %+v, %v", report, err)
	}
	mismatched := reference(func(id string, ids []int64) []int64 {
		switch id {
		case "p-1":
			ids[1] = 999
		case "p-2":
			return nil
		}
		return ids
	})
	mismatched = append(mismatched, []byte(`{"id":"p-9","ids":[4]}`+"\n")...)
	report, err = SafetyTokenizerParity(tokenizer, mismatched, nil, corpus)
	if err != nil || report.Passed() {
		t.Fatalf("mismatching ids passed: %v", err)
	}
	if len(report.Mismatches) != 1 || report.Mismatches[0].Id != "p-1" || report.Mismatches[0].Index != 1 || report.Mismatches[0].Reference != 999 {
		t.Errorf("the mismatches %+v", report.Mismatches)
	}
	if len(report.Missing) != 1 || report.Missing[0] != "p-2" || len(report.Extra) != 1 || report.Extra[0] != "p-9" {
		t.Errorf("missing %v, extra %v", report.Missing, report.Extra)
	}
	for name, data := range map[string]string{"not JSON": "{", "an id twice": `{"id":"p-1","ids":[]}` + "\n" + `{"id":"p-1","ids":[]}`, "an unknown field": `{"id":"p-1","ids":[],"x":1}`,
		"an id past its bound": `{"id":"` + strings.Repeat("p", 129) + `","ids":[]}`} {
		if _, err := SafetyTokenizerParity(tokenizer, []byte(data), nil, corpus); !errors.Is(err, ErrSafetyCorpusInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
