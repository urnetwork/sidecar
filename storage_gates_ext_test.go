//go:build !sidecar_http && !sidecar_page && !ios_extension

// StorageGates (§19.11's gates as a held store has them): evs and gkm open to the store's network alone with writes
// on, every other service closed; format 2 and its modes from the settings, off and observe by default; re-seed on
// while an inbound migration runs; and the settings' metrics registry, StorageMetrics, which a held store's host
// carries beside them.

package sidecar_test

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

func TestStorageGatesAdmitTheStoresNetworkToEvsAndGkm(t *testing.T) {
	networkId := sidecar.NewId()
	gates := sidecar.NewStorageGates(networkId, nil)
	other := connect.Id(sidecar.NewId())
	for _, service := range []string{sidecar.ServiceGateEvs, sidecar.ServiceGateGkm} {
		gate := gates.Service(service)
		if !gate.Enabled() || !gate.Writes() || !gate.Admits(connect.Id(networkId)) {
			t.Fatalf("%s: enabled %v, writes %v, admits the store %v", service, gate.Enabled(), gate.Writes(), gate.Admits(connect.Id(networkId)))
		}
		if gate.Admits(other) || gate.Percent() != 0 {
			t.Fatalf("%s admits another network", service)
		}
	}
	for _, service := range []string{sidecar.ServiceGateSockets, sidecar.ServiceGateTlsedge, sidecar.ServiceGateMxedge, sidecar.ServiceGateSmtpedge, sidecar.ServiceGateDns, sidecar.ServiceGateCompute, "unknown"} {
		if gate := gates.Service(service); gate.Enabled() || gate.Admits(connect.Id(networkId)) {
			t.Fatalf("%s is open on a held store", service)
		}
	}
	for _, name := range []string{sidecar.GateSwitchPush, sidecar.GateSwitchWake, sidecar.GateSwitchBridge, sidecar.GateSwitchEscrowDrawOrder} {
		if gates.Switch(name) {
			t.Fatalf("switch %s is on by default", name)
		}
	}
	if gates.PlaceNew() != "" || gates.Drained() != nil || gates.RetryAfter() != 60*time.Second {
		t.Fatalf("place %q, drained %v, retry after %v", gates.PlaceNew(), gates.Drained(), gates.RetryAfter())
	}
	if _, _, ok := gates.SocketsControlQps(); ok {
		t.Fatal("a sockets rate is set")
	}
	if _, ok := gates.UrnetworkEdge(); ok {
		t.Fatal("an edge network is set")
	}
	if gate := gates.FileCluster("local"); gate.SettlePassedBuild != "" || gate.HddCapacityOps != 0 {
		t.Fatalf("a file cluster entry %+v", gate)
	}
}

// A held store deletes for real by default; settings that say anything but `on` observe, as the hosted file's do.
func TestStorageGatesDeleteByDefault(t *testing.T) {
	networkId := sidecar.NewId()
	if modes := sidecar.NewStorageGates(networkId, nil).Format2(); modes.Purge() != sidecar.Format2On || modes.Drop() != sidecar.Format2On {
		t.Fatalf("by default purge %s, drop %s", modes.Purge(), modes.Drop())
	}
	settings := sidecar.DefaultStorageGatesSettings()
	settings.Format2Purge, settings.Format2Drop = "On", sidecar.Format2Observe
	settings.Switches = []string{sidecar.GateSwitchPush}
	gates := sidecar.NewStorageGates(networkId, settings)
	if modes := gates.Format2(); modes.Purge() != sidecar.Format2Observe || modes.Drop() != sidecar.Format2Observe {
		t.Fatalf("misspelled and off, purge %s, drop %s", modes.Purge(), modes.Drop())
	}
	if !gates.Switch(sidecar.GateSwitchPush) || gates.Switch(sidecar.GateSwitchWake) {
		t.Fatal("the switches the settings name")
	}
}

func TestStorageGatesReseedWhileAnInboundMigrationRuns(t *testing.T) {
	gates := sidecar.NewStorageGates(sidecar.NewId(), nil)
	if gates.Reseed() {
		t.Fatal("re-seed with no migration")
	}
	first := sidecar.NewId()
	second := sidecar.NewId()
	endFirst := gates.BeginInbound(first)
	endSecond := gates.BeginInbound(second)
	endSecondAgain := gates.BeginInbound(second)
	if !gates.Reseed() {
		t.Fatal("no re-seed while migrations run")
	}
	want := []sidecar.Id{first, second}
	slices.SortFunc(want, sidecar.Id.Cmp)
	if running := gates.InboundMigrations(); !slices.Equal(running, want) {
		t.Fatalf("running %v", running)
	}
	endFirst()
	endFirst()
	endSecond()
	if !gates.Reseed() {
		t.Fatal("no re-seed while the second migration's other run lasts")
	}
	endSecondAgain()
	if gates.Reseed() || len(gates.InboundMigrations()) != 0 {
		t.Fatalf("re-seed after every migration ended: %v", gates.InboundMigrations())
	}
}

func TestStorageMetricsKeepWhatTheEnginesWrite(t *testing.T) {
	metrics := sidecar.NewStorageMetrics(nil)
	counter := metrics.Counter("urnetwork_evs_pushes_total", "pushes", "result")
	counter.Add(2, "ok")
	metrics.Counter("urnetwork_evs_pushes_total", "pushes", "result").Add(1, "ok")
	metrics.Gauge("urnetwork_evs_level", "level").Set(5)
	histogram := metrics.Histogram("urnetwork_evs_seconds", "seconds", nil, "route")
	histogram.Observe(0.5, "push")
	histogram.Observe(1.5, "push")
	if value := metrics.Value("urnetwork_evs_pushes_total", "ok"); value != 3 {
		t.Fatalf("counter %v", value)
	}
	if value := metrics.Value("urnetwork_evs_level"); value != 5 {
		t.Fatalf("gauge %v", value)
	}
	if value, count := metrics.Value("urnetwork_evs_seconds", "push"), metrics.ObservationCount("urnetwork_evs_seconds", "push"); value != 2 || count != 2 {
		t.Fatalf("histogram %v over %d", value, count)
	}
	if names := metrics.Names(); !slices.Equal(names, []string{"urnetwork_evs_level", "urnetwork_evs_pushes_total", "urnetwork_evs_seconds"}) {
		t.Fatalf("names %v", names)
	}
}

func TestStorageMetricsRefuseWhatPrometheusRefuses(t *testing.T) {
	metrics := sidecar.NewStorageMetrics(nil)
	metrics.Counter("urnetwork_evs_total", "total", "result")
	panics := func(name string, f func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s did not panic", name)
			}
		}()
		f()
	}
	panics("another kind", func() { metrics.Gauge("urnetwork_evs_total", "total", "result") })
	panics("other labels", func() { metrics.Counter("urnetwork_evs_total", "total", "code") })
	panics("a wrong label count", func() { metrics.Counter("urnetwork_evs_total", "total", "result").Add(1) })
	panics("a negative add", func() { metrics.Counter("urnetwork_evs_total", "total", "result").Add(-1, "ok") })
}

func TestStorageMetricsBoundTheirSeries(t *testing.T) {
	settings := sidecar.DefaultStorageMetricsSettings()
	settings.MetricSeriesMaxCount = 2
	metrics := sidecar.NewStorageMetrics(settings)
	counter := metrics.Counter("urnetwork_evs_total", "total", "result")
	for _, result := range []string{"a", "b", "c", "a"} {
		counter.Add(1, result)
	}
	if metrics.Value("urnetwork_evs_total", "a") != 2 || metrics.Value("urnetwork_evs_total", "c") != 0 || metrics.DroppedCount() != 1 {
		t.Fatalf("a %v, c %v, dropped %d", metrics.Value("urnetwork_evs_total", "a"), metrics.Value("urnetwork_evs_total", "c"), metrics.DroppedCount())
	}
}
