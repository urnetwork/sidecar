//go:build !ios_extension && !sidecar_http

package sidecar

// The direct path's bridge for its tests in package sidecar_test (infer_direct_test.go, infer_direct_send_test.go), which
// run on computetest's fakes and so cannot live in this package: the provider halves a test plants, since no half of
// PROV's has landed. And the upload meter's own rule, which needs no fake.

import (
	"testing"
	"time"
)

// Plants halves, by slug, in path's place of the registered ones.
func SetInferDirectPathHalvesForTest(path *InferDirectPath, halves map[string]InferProviderHalfConstructor) {
	path.halves = func(provider string, settings *InferSettings) (InferProviderHalf, error) {
		return inferProviderHalfIn(halves, provider, settings)
	}
}

// The upload rate is each send's rate where it wrote enough to measure the link, weighted into the last: none before the
// first, a short send passed over.
func TestDirectUploadRateMeasuresEachSend(t *testing.T) {
	settings := DefaultInferSettings()
	meter := newInferUploadRate(settings)
	if _, known := meter.Rate(); known {
		t.Fatal("a rate before any send")
	}
	meter.Observe(int64(settings.DirectUploadMeasureMinByteCount)-1, time.Millisecond)
	if _, known := meter.Rate(); known {
		t.Fatal("a send too short to measure the link was taken")
	}
	meter.Observe(1024*1024, time.Second)
	if rate, known := meter.Rate(); !known || rate != 1024*1024 {
		t.Fatalf("rate %v %v", rate, known)
	}
	meter.Observe(3*1024*1024, time.Second)
	if rate, _ := meter.Rate(); rate != 2*1024*1024 {
		t.Fatalf("rate %v, want the half-weighted mean", rate)
	}
	meter.Observe(1024*1024, 0)
	if rate, _ := meter.Rate(); rate != 2*1024*1024 {
		t.Fatalf("a send of no duration changed the rate to %v", rate)
	}
}
