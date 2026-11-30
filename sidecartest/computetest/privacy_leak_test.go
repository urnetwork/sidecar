//go:build sidecar_leaktest

package computetest

// CTEST-M12-04's leak leg (§22.7's self-test, make leaktest): a value planted where a broker bug would put it is found
// by the harness's scan of what servers keep and log, through the broker's own stores and loggers, never through
// PrivacyCapture.Add. The value is one a request carried in a header, which reaches CC1 as the request's head, so only
// what is kept or logged can find it.

import (
	"context"
	"encoding/hex"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A header value planted in the service log, the engine's logger, a metric's label, the main Redis instance and
// {cmpa}'s, each in a broker of its own after a request carried it, is found there, by its class and source, and
// nowhere else; with nothing planted, the same request leaves no finding.
func TestComputePrivacyScanCatchesAPlantedLeak(t *testing.T) {
	cases := []struct {
		label  string
		class  sidecartest.PrivacyClass
		source string
		plant  func(t *testing.T, broker *Broker, value []byte)
	}{
		{label: "nothing planted"},
		{label: "service log", class: sidecartest.PrivacyClassLog, source: computePrivacyServiceLogSource, plant: func(t *testing.T, broker *Broker, value []byte) {
			// the line's one caller-shaped field: a row id a handler noted from the header
			broker.ServiceLog().Write(&computeservice.ComputeServiceLogEntry{
				Time:      broker.Clock().Now(),
				RequestId: sidecar.NewId(),
				Route:     computeservice.ComputeRouteInferDispute,
				Status:    http.StatusOK,
				RowIds:    []sidecar.Id{sidecar.Id(value)},
			})
		}},
		{label: "engine log", class: sidecartest.PrivacyClassLog, source: "compute engine", plant: func(t *testing.T, broker *Broker, value []byte) {
			log := broker.Engine().Log()
			if log.V(2).Enabled() {
				log.Infof("[compute] request from %s", hex.EncodeToString(value))
			}
		}},
		{label: "metric label", class: sidecartest.PrivacyClassMetric, source: "compute metric", plant: func(t *testing.T, broker *Broker, value []byte) {
			broker.Metrics().Counter("urnetwork_compute_leak_total", "leaks", "device").Add(1, hex.EncodeToString(value))
		}},
		{label: "main Redis", class: sidecartest.PrivacyClassRedis, plant: func(t *testing.T, broker *Broker, value []byte) {
			key := computeservice.ComputeNetworkRedisKey(broker.Networks()[0].NetworkId)
			if err := broker.Redis().HashSet(context.Background(), key, map[string][]byte{"device": value}); err != nil {
				t.Fatal(err)
			}
		}},
		{label: "{cmpa}", class: sidecartest.PrivacyClassRedis, plant: func(t *testing.T, broker *Broker, value []byte) {
			if err := broker.AdmissionsRedis().Set(context.Background(), computeservice.ComputeSearchAdmissionsRedisKey(), value, 0); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		world := newTestPrivacyWorld(t, nil)
		value := fakeBytes("leak", c.label+" "+sidecar.NewId().String(), 16)
		world.privacy.ForbidKept("device header", value)
		response, err := world.laptop.Do(context.Background(), http.MethodPost, "/v1/infer/dispute", nil, map[string]string{"X-Ur-Device": hex.EncodeToString(value)})
		if err != nil {
			t.Fatalf("%s: %v", c.label, err)
		}
		if response.Status == 0 {
			t.Fatalf("%s: no answer", c.label)
		}
		if c.plant != nil {
			c.plant(t, world.broker, value)
		}
		findings := world.privacy.Scan()
		if c.plant == nil {
			for _, finding := range findings {
				t.Errorf("%s: %s", c.label, finding)
			}
			continue
		}
		if len(findings) == 0 {
			t.Errorf("%s: the planted value was not found", c.label)
		}
		for _, finding := range findings {
			if finding.Needle != "device header" || finding.Class != c.class || (c.source != "" && finding.Source != c.source) {
				t.Errorf("%s: %s", c.label, finding)
			}
		}
	}
}
