// MetricsScrape: what a metrics collector reads from a service (INTEGRATION.md 10.8 item 15; OVR-7): the Prometheus
// text exposition, version 0.0.4, parsed by this file alone, so a check of the labels a service gives away does not
// rest on the library that wrote them. It answers a series' value, what a family rose by between two scrapes, whether
// each series carries exactly the labels it may (CheckLabels), and whether any label holds a value none may, such as a
// network's id (CheckNone).
//
// MetricsHistory keeps the scrapes of several processes in time, each under its own instance, as a collector that is
// pushed to does; a process that restarts is a new instance whose counters start again. A test whose services share its
// one process restarts one with Since: what the counters hold past a scrape is what a process started then reports.
// PromtoolSeries writes the history as the input_series of a `promtool test rules` file (PromtoolTestFile), so a
// dashboard's own expressions run over what was scraped (server/monitort3's T3Dashboard).
//
// A scrape is not changed once parsed. MetricsHistory is safe for concurrent use.

package sidecartest

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// A line that is no exposition line.
	ErrMetricsScrapeLine = errors.New("metrics scrape: not a line of the exposition")
	// A series with a label it may not carry, or without one it must.
	ErrMetricsScrapeLabels = errors.New("metrics scrape: a series carries other labels than it may")
	// A label that holds a value none may.
	ErrMetricsScrapeLeak = errors.New("metrics scrape: a label holds a value it must not")
)

// One series at one time.
type MetricsSample struct {
	Name   string
	Labels map[string]string
	Value  float64
}

// The series as an exposition names it, its labels sorted.
func (self *MetricsSample) String() string {
	parts := make([]string, 0, len(self.Labels))
	for _, name := range slices.Sorted(maps.Keys(self.Labels)) {
		parts = append(parts, name+"="+strconv.Quote(self.Labels[name]))
	}
	return self.Name + "{" + strings.Join(parts, ",") + "}"
}

type MetricsScrape struct {
	Samples []*MetricsSample
	// Each family's type as its TYPE line gives it.
	Types map[string]string
}

// The exposition r holds.
func ParseMetricsScrape(r io.Reader) (*MetricsScrape, error) {
	text, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	scrape := &MetricsScrape{Samples: []*MetricsSample{}, Types: map[string]string{}}
	seen := map[string]bool{}
	number := 0
	for line := range strings.Lines(string(text)) {
		number += 1
		line = strings.TrimSpace(line)
		if comment, ok := strings.CutPrefix(line, "#"); ok {
			if fields := strings.Fields(comment); len(fields) == 3 && fields[0] == "TYPE" {
				scrape.Types[fields[1]] = fields[2]
			}
			continue
		}
		if line == "" {
			continue
		}
		sample, err := parseMetricsSample(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", number, err)
		}
		if series := sample.String(); seen[series] {
			return nil, fmt.Errorf("line %d: %w: %s twice", number, ErrMetricsScrapeLine, series)
		} else {
			seen[series] = true
		}
		scrape.Samples = append(scrape.Samples, sample)
	}
	return scrape, nil
}

// name, optionally {label="value",...}, a value and optionally a time.
func parseMetricsSample(line string) (*MetricsSample, error) {
	malformed := func(what string) (*MetricsSample, error) {
		return nil, fmt.Errorf("%w: %s", ErrMetricsScrapeLine, what)
	}
	nameEnd := strings.IndexAny(line, "{ \t")
	if nameEnd <= 0 {
		return malformed("no name")
	}
	sample := &MetricsSample{Name: line[:nameEnd], Labels: map[string]string{}}
	rest := line[nameEnd:]
	if strings.HasPrefix(rest, "{") {
		rest = rest[1:]
		for {
			rest = strings.TrimLeft(rest, ", \t")
			if strings.HasPrefix(rest, "}") {
				rest = rest[1:]
				break
			}
			name, after, ok := strings.Cut(rest, "=")
			name = strings.TrimSpace(name)
			if !ok || name == "" || !strings.HasPrefix(after, `"`) {
				return malformed("a label without a quoted value")
			}
			value, length, ok := metricsLabelValue(after[1:])
			if _, isRepeat := sample.Labels[name]; !ok || isRepeat {
				return malformed("label " + name)
			}
			sample.Labels[name] = value
			rest = after[1+length:]
		}
	}
	fields := strings.Fields(rest)
	if len(fields) != 1 && len(fields) != 2 {
		return malformed("no value")
	}
	value, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return malformed("value " + fields[0])
	}
	sample.Value = value
	return sample, nil
}

// A label's value up to its closing quote, its three escapes undone, and how many bytes it took with the quote.
func metricsLabelValue(text string) (string, int, bool) {
	value := &strings.Builder{}
	for i := 0; i < len(text); i += 1 {
		switch text[i] {
		case '"':
			return value.String(), i + 1, true
		case '\\':
			i += 1
			if len(text) <= i {
				return "", 0, false
			}
			switch text[i] {
			case 'n':
				value.WriteByte('\n')
			case '\\', '"':
				value.WriteByte(text[i])
			default:
				return "", 0, false
			}
		default:
			value.WriteByte(text[i])
		}
	}
	return "", 0, false
}

// The series of the metrics whose names begin with prefix, and of a histogram's parts.
func (self *MetricsScrape) Family(prefix string) []*MetricsSample {
	return slices.DeleteFunc(slices.Clone(self.Samples), func(sample *MetricsSample) bool { return !strings.HasPrefix(sample.Name, prefix) })
}

// The sum of name's series whose labels hold every one of labels, 0 for none: a counter nobody raised has no series.
func (self *MetricsScrape) Sum(name string, labels map[string]string) float64 {
	sum := 0.0
	for _, sample := range self.Samples {
		if sample.Name != name {
			continue
		}
		isMatch := true
		for label, value := range labels {
			isMatch = isMatch && sample.Labels[label] == value
		}
		if isMatch {
			sum += sample.Value
		}
	}
	return sum
}

// What each series whose name begins with prefix rose by since before, those that did not move left out: counters of
// one process, which never fall.
func (self *MetricsScrape) Rise(before *MetricsScrape, prefix string) map[string]float64 {
	was := map[string]float64{}
	if before != nil {
		for _, sample := range before.Family(prefix) {
			was[sample.String()] = sample.Value
		}
	}
	rises := map[string]float64{}
	for _, sample := range self.Family(prefix) {
		if rise := sample.Value - was[sample.String()]; rise != 0 {
			rises[sample.String()] = rise
		}
	}
	return rises
}

// What a process that started at before would report: each counter less what it held then, one that has not moved left
// out, since a counter's series appears at its first count. A gauge is as it stands.
func (self *MetricsScrape) Since(before *MetricsScrape) *MetricsScrape {
	was := map[string]float64{}
	for _, sample := range before.Samples {
		was[sample.String()] = sample.Value
	}
	since := &MetricsScrape{Samples: []*MetricsSample{}, Types: maps.Clone(self.Types)}
	for _, sample := range self.Samples {
		value := sample.Value
		if self.counts(sample.Name) {
			if value -= was[sample.String()]; value == 0 {
				continue
			}
		}
		since.Samples = append(since.Samples, &MetricsSample{Name: sample.Name, Labels: maps.Clone(sample.Labels), Value: value})
	}
	return since
}

// Whether name only rises: a counter, or a histogram's or a summary's count, sum or bucket.
func (self *MetricsScrape) counts(name string) bool {
	if self.Types[name] == "counter" {
		return true
	}
	for _, suffix := range []string{"_bucket", "_count", "_sum"} {
		if family, ok := strings.CutSuffix(name, suffix); ok && (self.Types[family] == "histogram" || self.Types[family] == "summary") {
			return true
		}
	}
	return false
}

// nil when every series whose name begins with prefix is a metric nameLabels lists, with exactly the labels listed.
func (self *MetricsScrape) CheckLabels(prefix string, nameLabels map[string][]string) error {
	for _, sample := range self.Family(prefix) {
		labels, ok := nameLabels[sample.Name]
		if !ok {
			return fmt.Errorf("%w: %s is not listed", ErrMetricsScrapeLabels, sample.Name)
		}
		if held := slices.Sorted(maps.Keys(sample.Labels)); !slices.Equal(held, slices.Sorted(slices.Values(labels))) {
			return fmt.Errorf("%w: %s carries %v, and may carry %v", ErrMetricsScrapeLabels, sample.Name, held, labels)
		}
	}
	return nil
}

// nil when no series' name, label or label value holds any of values, "" aside. IdentityForms gives an id's.
func (self *MetricsScrape) CheckNone(values ...string) error {
	for _, sample := range self.Samples {
		for i, value := range values {
			// the metric and which value, never the value
			if value != "" && strings.Contains(sample.String(), value) {
				return fmt.Errorf("%w: %s, value %d", ErrMetricsScrapeLeak, sample.Name, i+1)
			}
		}
	}
	return nil
}

// One process's scrape at a time, as a collector files it.
type metricsHistoryPoint struct {
	at       time.Time
	instance string
	scrape   *MetricsScrape
}

type MetricsHistory struct {
	stateLock sync.Mutex
	points    []*metricsHistoryPoint
}

func NewMetricsHistory() *MetricsHistory {
	return &MetricsHistory{}
}

// Files a process's scrape at a time. A process that restarted is another instance.
func (self *MetricsHistory) Add(at time.Time, instance string, scrape *MetricsScrape) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.points = append(self.points, &metricsHistoryPoint{at: at, instance: instance, scrape: scrape})
}

// One line of a promtool unit test's input_series.
type PromtoolSeries struct {
	Series string `json:"series" yaml:"series"`
	Values string `json:"values" yaml:"values"`
}

// Every series whose name begins with prefix, sampled each interval from start for count steps, with labels added and
// each process under its instance: "_" before a series is first seen and after its process stopped reporting. A step
// holds the newest scrape at or before it and within an interval, as a collector's own staleness does.
func (self *MetricsHistory) PromtoolSeries(prefix string, labels map[string]string, start time.Time, interval time.Duration, count int) []*PromtoolSeries {
	points := func() []*metricsHistoryPoint {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.points)
	}()
	slices.SortStableFunc(points, func(a *metricsHistoryPoint, b *metricsHistoryPoint) int { return a.at.Compare(b.at) })
	seriesValues := map[string][]string{}
	for step := range count {
		at := start.Add(time.Duration(step) * interval)
		newest := map[string]*MetricsScrape{}
		for _, point := range points {
			if !at.Before(point.at) && at.Sub(point.at) < interval {
				newest[point.instance] = point.scrape
			}
		}
		for instance, scrape := range newest {
			for _, sample := range scrape.Family(prefix) {
				held := &MetricsSample{Name: sample.Name, Labels: maps.Clone(sample.Labels)}
				maps.Copy(held.Labels, labels)
				held.Labels["instance"] = instance
				values := seriesValues[held.String()]
				if values == nil {
					values = slices.Repeat([]string{"_"}, count)
					seriesValues[held.String()] = values
				}
				values[step] = metricsPromtoolValue(sample.Value)
			}
		}
	}
	series := []*PromtoolSeries{}
	for _, name := range slices.Sorted(maps.Keys(seriesValues)) {
		series = append(series, &PromtoolSeries{Series: name, Values: strings.Join(seriesValues[name], " ")})
	}
	return series
}

// One sample a promtool expression test expects: its labels as {name="value"}, and its value.
type PromtoolSample struct {
	Labels string  `json:"labels"`
	Value  float64 `json:"value"`
}

// One expression at one time, counted from the series' start, and every sample it answers then.
type PromtoolExpression struct {
	Expr     string            `json:"expr"`
	EvalTime string            `json:"eval_time"`
	Samples  []*PromtoolSample `json:"exp_samples"`
}

// A `promtool test rules` file of expressions over series sampled each interval. JSON is YAML too, so its marshaling
// is the file, with every expression's quotes kept.
type PromtoolTestFile struct {
	EvaluationInterval string          `json:"evaluation_interval"`
	Tests              []*PromtoolTest `json:"tests"`
}

type PromtoolTest struct {
	Interval    string                `json:"interval"`
	Series      []*PromtoolSeries     `json:"input_series"`
	Expressions []*PromtoolExpression `json:"promql_expr_test"`
}

func NewPromtoolTestFile(interval time.Duration, series []*PromtoolSeries, expressions ...*PromtoolExpression) *PromtoolTestFile {
	return &PromtoolTestFile{
		EvaluationInterval: PromtoolDuration(interval),
		Tests:              []*PromtoolTest{{Interval: PromtoolDuration(interval), Series: series, Expressions: expressions}},
	}
}

// A duration as promtool reads one, in whole milliseconds.
func PromtoolDuration(duration time.Duration) string {
	return strconv.FormatInt(duration.Milliseconds(), 10) + "ms"
}

// A value as promtool's series notation takes it, in full.
func metricsPromtoolValue(value float64) string {
	switch {
	case math.IsNaN(value):
		return "NaN"
	case math.IsInf(value, 1):
		return "Inf"
	case math.IsInf(value, -1):
		return "-Inf"
	}
	return strconv.FormatFloat(value, 'f', -1, 64)
}
