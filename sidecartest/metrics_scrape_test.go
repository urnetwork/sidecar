package sidecartest

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

const testMetricsExposition = `# HELP direct_settled_total Direct calls settled.
# TYPE direct_settled_total counter
direct_settled_total{model="glm-5.2",provider="saygm"} 3
direct_settled_total{model="other",provider="saygm",} 1.5e+01
# TYPE direct_answers_total counter
direct_answers_total{answer="keep \"it\"\n\\",provider="engy"} 1 1793700000000
up 1
`

// The exposition is read whole: types, escapes, a trailing comma, a time and an exponent, and a malformed line named.
func TestParseMetricsScrape(t *testing.T) {
	scrape, err := ParseMetricsScrape(strings.NewReader(testMetricsExposition))
	if err != nil {
		t.Fatal(err)
	}
	if len(scrape.Samples) != 4 || scrape.Types["direct_settled_total"] != "counter" {
		t.Fatalf("%d samples, types %v", len(scrape.Samples), scrape.Types)
	}
	if answer := scrape.Family("direct_answers")[0].Labels["answer"]; answer != "keep \"it\"\n\\" {
		t.Errorf("an escaped label reads %q", answer)
	}
	if sum := scrape.Sum("direct_settled_total", map[string]string{"provider": "saygm"}); sum != 18 {
		t.Errorf("the provider's calls sum to %v", sum)
	}
	if sum := scrape.Sum("direct_settled_total", map[string]string{"provider": "engy"}); sum != 0 {
		t.Errorf("a provider with no series sums to %v", sum)
	}
	for _, line := range []string{"name", "name{a=1} 1", `name{a="1} 1`, `name{a="1",a="2"} 1`, `name{a="\q"} 1`, "name one", "name 1\nname 1", "{} 1"} {
		if _, err := ParseMetricsScrape(strings.NewReader(line)); !errors.Is(err, ErrMetricsScrapeLine) {
			t.Errorf("%q: %v", line, err)
		}
	}
}

// What rose, and what labels may say.
func TestMetricsScrapeChecks(t *testing.T) {
	before, err := ParseMetricsScrape(strings.NewReader(testMetricsExposition))
	if err != nil {
		t.Fatal(err)
	}
	after, err := ParseMetricsScrape(strings.NewReader(strings.Replace(testMetricsExposition, `provider="saygm"} 3`, `provider="saygm"} 5`, 1) + `direct_settled_total{model="new",provider="engy"} 2` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{`direct_settled_total{model="glm-5.2",provider="saygm"}`: 2, `direct_settled_total{model="new",provider="engy"}`: 2}
	if rises := after.Rise(before, "direct_"); !reflect.DeepEqual(rises, want) {
		t.Errorf("rose by %v, want %v", rises, want)
	}
	allowed := map[string][]string{"direct_settled_total": {"provider", "model"}, "direct_answers_total": {"provider", "answer"}}
	if err := after.CheckLabels("direct_", allowed); err != nil {
		t.Error(err)
	}
	allowed["direct_settled_total"] = []string{"provider"}
	if err := after.CheckLabels("direct_", allowed); !errors.Is(err, ErrMetricsScrapeLabels) {
		t.Errorf("a label too many: %v", err)
	}
	if err := after.CheckNone("", "a-network"); err != nil {
		t.Error(err)
	}
	if err := after.CheckNone("glm-5.2"); !errors.Is(err, ErrMetricsScrapeLeak) {
		t.Errorf("a value none may hold: %v", err)
	}
}

// Each spelling and unkeyed hash of an id is found, cut short or not, and another id's is not.
func TestIdentityForms(t *testing.T) {
	id, other := sidecar.NewId(), sidecar.NewId()
	sum := sha256.Sum256([]byte(id.String()))
	for _, held := range []string{id.String(), strings.ToUpper(id.String()), hex.EncodeToString(id.Bytes()), base64.StdEncoding.EncodeToString(id.Bytes()), hex.EncodeToString(sum[:]), hex.EncodeToString(sum[:8])} {
		scrape, err := ParseMetricsScrape(strings.NewReader(`calls_total{model="m-` + held + `"} 1` + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if err := scrape.CheckNone(IdentityForms(id)...); !errors.Is(err, ErrMetricsScrapeLeak) {
			t.Errorf("an id as %q: %v", held, err)
		}
		if err := scrape.CheckNone(IdentityForms(other)...); err != nil {
			t.Errorf("another id: %v", err)
		}
	}
}

// What a process started at a scrape reports: counters from nothing, those unmoved unseen, and a gauge as it stands.
func TestMetricsScrapeSince(t *testing.T) {
	scrapeOf := func(settled string, bucket string, depth string) *MetricsScrape {
		scrape, err := ParseMetricsScrape(strings.NewReader("# TYPE calls_total counter\ncalls_total{provider=\"p\"} " + settled + "\ncalls_total{provider=\"q\"} 4\n" +
			"# TYPE wait_seconds histogram\nwait_seconds_bucket{le=\"+Inf\"} " + bucket + "\nwait_seconds_count 7\n# TYPE depth gauge\ndepth " + depth + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		return scrape
	}
	since := scrapeOf("5", "9", "3").Since(scrapeOf("2", "7", "3"))
	want := []*MetricsSample{
		{Name: "calls_total", Labels: map[string]string{"provider": "p"}, Value: 3},
		{Name: "wait_seconds_bucket", Labels: map[string]string{"le": "+Inf"}, Value: 2},
		{Name: "depth", Labels: map[string]string{}, Value: 3},
	}
	if !reflect.DeepEqual(since.Samples, want) {
		t.Fatalf("a process started then reports %v", since.Samples)
	}
}

// A process that restarts is a new instance: its counters start again, and the old one's series end.
func TestMetricsHistoryPromtoolSeries(t *testing.T) {
	scrapeOf := func(text string) *MetricsScrape {
		scrape, err := ParseMetricsScrape(strings.NewReader(text))
		if err != nil {
			t.Fatal(err)
		}
		return scrape
	}
	start := DefaultClockStart()
	history := NewMetricsHistory()
	history.Add(start, "a", scrapeOf("up 1\n"))
	history.Add(start.Add(time.Minute), "a", scrapeOf("calls_total{provider=\"p\"} 1\n"))
	history.Add(start.Add(2*time.Minute), "a", scrapeOf("calls_total{provider=\"p\"} 2000000000\n"))
	history.Add(start.Add(3*time.Minute), "b", scrapeOf("calls_total{provider=\"p\"} 1\n"))
	series := history.PromtoolSeries("calls_", map[string]string{"env": "synthetic"}, start, time.Minute, 5)
	want := []*PromtoolSeries{
		{Series: `calls_total{env="synthetic",instance="a",provider="p"}`, Values: "_ 1 2000000000 _ _"},
		{Series: `calls_total{env="synthetic",instance="b",provider="p"}`, Values: "_ _ _ 1 _"},
	}
	if !reflect.DeepEqual(series, want) {
		t.Fatalf("%+v and %+v", series[0], series[len(series)-1])
	}
}
