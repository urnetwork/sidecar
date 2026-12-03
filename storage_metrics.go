//go:build !sidecar_http && !sidecar_page && !ios_extension

// A held store's ServiceHost.Metrics (§11.13.1's reading row: §19's metrics reach no local store): an in-memory
// registry per store, which evs and gkm declare and write as they do on a hosted host, and which the holder reads back
// for its status and its tests, exporting nothing. It keeps prometheus's refusals, so an engine that runs clean here
// runs clean hosted: a name declared again with another kind or label set panics, as MustRegister does, and a wrong
// count of label values panics, as WithLabelValues does. A counter keeps its total, a gauge its level and a histogram
// its sum and count, with no buckets.
//
// Labels come from closed sets (§19.8, I-13), so one metric's series stay few; MetricSeriesMaxCount bounds them all
// the same on a phone, a write to a new series past it dropped and counted.
//
// Safe for concurrent use.

package sidecar

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
)

// The registry's tunables.
type StorageMetricsSettings struct {
	// The most series one metric keeps: 1,024, past any closed label set an engine writes. A write to another series
	// past it is dropped and counted. Positive.
	MetricSeriesMaxCount int
}

// The defaults.
func DefaultStorageMetricsSettings() *StorageMetricsSettings {
	return &StorageMetricsSettings{
		MetricSeriesMaxCount: 1024,
	}
}

// What a metric is, as prometheus names it.
type storageMetricKind string

const (
	storageMetricCounter   storageMetricKind = "counter"
	storageMetricGauge     storageMetricKind = "gauge"
	storageMetricHistogram storageMetricKind = "histogram"
)

// One metric's series: label values joined with a unit separator, to a total, a level or a sum, and a histogram's
// counts.
type storageMetric struct {
	metrics      *StorageMetrics
	name         string
	kind         storageMetricKind
	labelNames   []string
	seriesValues map[string]float64
	seriesCounts map[string]int
}

// See the file header.
type StorageMetrics struct {
	settings *StorageMetricsSettings

	stateLock sync.Mutex
	metrics   map[string]*storageMetric
	// writes to a new series past MetricSeriesMaxCount
	droppedCount uint64
}

var _ Metrics = (*StorageMetrics)(nil)

// An empty registry. settings may be nil for the defaults.
func NewStorageMetrics(settings *StorageMetricsSettings) *StorageMetrics {
	if settings == nil {
		settings = DefaultStorageMetricsSettings()
	}
	return &StorageMetrics{settings: settings, metrics: map[string]*storageMetric{}}
}

// The metric of name, made when none is declared, or a panic for one declared with another kind or label set.
func (self *StorageMetrics) declare(name string, kind storageMetricKind, labelNames []string) *storageMetric {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if metric, ok := self.metrics[name]; ok {
		if metric.kind != kind || !slices.Equal(metric.labelNames, labelNames) {
			panic(fmt.Sprintf("metric %q declared again: a %s of %v, then a %s of %v", name, metric.kind, metric.labelNames, kind, labelNames))
		}
		return metric
	}
	metric := &storageMetric{
		metrics:      self,
		name:         name,
		kind:         kind,
		labelNames:   slices.Clone(labelNames),
		seriesValues: map[string]float64{},
		seriesCounts: map[string]int{},
	}
	self.metrics[name] = metric
	return metric
}

// See Metrics.
func (self *StorageMetrics) Counter(name string, help string, labelNames ...string) MetricsCounter {
	return &storageMetricsCounter{metric: self.declare(name, storageMetricCounter, labelNames)}
}

// See Metrics.
func (self *StorageMetrics) Gauge(name string, help string, labelNames ...string) MetricsGauge {
	return &storageMetricsGauge{metric: self.declare(name, storageMetricGauge, labelNames)}
}

// See Metrics. The buckets are not kept.
func (self *StorageMetrics) Histogram(name string, help string, bucketUpperBounds []float64, labelNames ...string) MetricsHistogram {
	return &storageMetricsHistogram{metric: self.declare(name, storageMetricHistogram, labelNames)}
}

// A series' key: its label values joined with a unit separator, which no label value holds.
func storageMetricSeries(labelValues []string) string {
	return strings.Join(labelValues, "\x1f")
}

// Applies change to one series, with prometheus's label count check.
func (self *storageMetric) update(labelValues []string, change func(series string)) {
	if len(labelValues) != len(self.labelNames) {
		panic(fmt.Sprintf("metric %q: %d label values for labels %v", self.name, len(labelValues), self.labelNames))
	}
	series := storageMetricSeries(labelValues)
	self.metrics.stateLock.Lock()
	defer self.metrics.stateLock.Unlock()
	if _, ok := self.seriesValues[series]; !ok && self.metrics.settings.MetricSeriesMaxCount <= len(self.seriesValues) {
		self.metrics.droppedCount += 1
		return
	}
	change(series)
}

// A declared counter.
type storageMetricsCounter struct {
	metric *storageMetric
}

// See MetricsCounter: a negative value panics, as prometheus's does.
func (self *storageMetricsCounter) Add(value float64, labelValues ...string) {
	if value < 0 {
		panic(fmt.Sprintf("counter %q: Add of %v", self.metric.name, value))
	}
	self.metric.update(labelValues, func(series string) {
		self.metric.seriesValues[series] += value
	})
}

// A declared gauge.
type storageMetricsGauge struct {
	metric *storageMetric
}

// See MetricsGauge.
func (self *storageMetricsGauge) Set(value float64, labelValues ...string) {
	self.metric.update(labelValues, func(series string) {
		self.metric.seriesValues[series] = value
	})
}

// A declared histogram, its sum and count kept and no buckets.
type storageMetricsHistogram struct {
	metric *storageMetric
}

// See MetricsHistogram.
func (self *storageMetricsHistogram) Observe(value float64, labelValues ...string) {
	self.metric.update(labelValues, func(series string) {
		self.metric.seriesValues[series] += value
		self.metric.seriesCounts[series] += 1
	})
}

// A counter's total, a gauge's level or a histogram's sum: zero for a series never written.
func (self *StorageMetrics) Value(name string, labelValues ...string) float64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	metric, ok := self.metrics[name]
	if !ok {
		return 0
	}
	return metric.seriesValues[storageMetricSeries(labelValues)]
}

// How many times a histogram observed a series.
func (self *StorageMetrics) ObservationCount(name string, labelValues ...string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	metric, ok := self.metrics[name]
	if !ok {
		return 0
	}
	return metric.seriesCounts[storageMetricSeries(labelValues)]
}

// Every metric declared, by name.
func (self *StorageMetrics) Names() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Sorted(maps.Keys(self.metrics))
}

// Writes dropped past MetricSeriesMaxCount.
func (self *StorageMetrics) DroppedCount() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.droppedCount
}
