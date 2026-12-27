//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A rate whose measurements answer rates in turn, then the last again.
func newTestInferMemoryRate(path string, clock Clock, rates ...int64) (*inferMemoryRate, *int) {
	measureCount := 0
	rate := newInferMemoryRate(testInferManifest(), path, DefaultInferSettings(), clock, NewNoopLogger())
	rate.enoughBytesPerSecond = 1000
	rate.measure = func() int64 {
		measured := rates[min(measureCount, len(rates)-1)]
		measureCount += 1
		return measured
	}
	return rate, &measureCount
}

// A device with the memory for a model but without the speed is told so where the download would be, and the next smaller
// default is recommended to it. An unmeasured device, a model that asks for no speed, and a rule turned off find none slow.
func TestInferLocalCatalogSaysWhichModelIsTooSlowHere(t *testing.T) {
	manifest := testInferManifest()
	for _, model := range manifest.Models {
		model.DecodeByteCount = 1000 * 1000 * 1000
		if model.Model == "gemma-4-e4b" {
			model.DecodeByteCount = 2000 * 1000 * 1000
		}
	}
	device := testInferDevice("windows/arm64", InferDeviceClassLaptop, 16, false)
	manifest.Engines = append(manifest.Engines, &InferManifestEngine{Platform: device.Platform, Version: "v0.19.1", Libraries: manifest.Engines[1].Libraries})
	settings := DefaultInferSettings()
	reasonOf := func(rate int64, settings *InferSettings) (string, string) {
		device.MemoryBytesPerSecond = rate
		catalog, err := NewInferLocalCatalog(manifest, device, settings)
		if err != nil {
			t.Fatal(err)
		}
		recommended, _ := catalog.Recommended()
		for _, entry := range catalog.Entries() {
			if entry.Model == "gemma-4-e4b" {
				return entry.Unavailable, recommended
			}
		}
		t.Fatal("no E4B in the catalog")
		return "", ""
	}
	const small, large = "local-gemma-4-e2b-off", "local-gemma-4-e4b-off"
	for _, c := range []struct {
		rate        int64
		reason      string
		recommended string
	}{
		{rate: 0, recommended: large},
		{rate: 8000 * 1000 * 1000, recommended: large},
		{rate: 7999 * 1000 * 1000, reason: "this device is too slow for it: at most 3 words a second", recommended: small},
		{rate: 4000 * 1000 * 1000, reason: "this device is too slow for it: at most 2 words a second", recommended: small},
		{rate: 1000 * 1000, reason: "this device is too slow for it: at most 1 word a second"},
	} {
		if reason, recommended := reasonOf(c.rate, settings); reason != c.reason || recommended != c.recommended {
			t.Errorf("a device that reads %d bytes a second: %q and %q recommended, want %q and %q", c.rate, reason, recommended, c.reason, c.recommended)
		}
	}
	settings.EngineMinDecodeTokensPerSecond = 0
	if reason, _ := reasonOf(1, settings); reason != "" {
		t.Errorf("with no least speed: %q", reason)
	}
	// too little memory is said first: no speed would help
	device.MemoryByteCount = 4 * inferGibByteCount
	if reason, _ := reasonOf(1, DefaultInferSettings()); !strings.Contains(reason, "of memory") {
		t.Errorf("a slow device with too little memory: %q", reason)
	}
}

// The library for Linux ends its process on a processor without AVX, so no model is offered there. The one for macOS runs without.
func TestInferLocalCatalogNamesAProcessorWithoutAvx(t *testing.T) {
	settings := DefaultInferSettings()
	manifest, err := InferReleaseManifest(settings)
	if err != nil {
		t.Fatal(err)
	}
	for platform, offered := range map[string]bool{"linux/amd64": false, "darwin/amd64": true} {
		device := testInferDevice(platform, InferDeviceClassDesktop, 32, false)
		device.LacksAvx = true
		for _, entry := range testInferLocalCatalog(t, manifest, device).Entries() {
			if (entry.Unavailable == "") != offered || !offered && !strings.Contains(entry.Unavailable, "AVX") {
				t.Errorf("%s without AVX: %s is %q", platform, entry.Model, entry.Unavailable)
			}
		}
	}
}

// The best rate counts: a computer busy at one look is measured again a minute later, and one found fast enough never is.
func TestInferMemoryRateKeepsItsBest(t *testing.T) {
	clock := newTestEnvelopeClock()
	path := filepath.Join(t.TempDir(), "engine-speed")
	rate, measureCount := newTestInferMemoryRate(path, clock, 400, 300, 1200, 100)
	want := func(bytesPerSecond int64, count int) {
		t.Helper()
		if got := rate.bytesPerSecond(); got != bytesPerSecond || *measureCount != count {
			t.Errorf("%d bytes a second after %d measurements, want %d after %d", got, *measureCount, bytesPerSecond, count)
		}
	}
	want(400, 1)
	want(400, 1)
	clock.Advance(time.Minute)
	want(400, 2)
	clock.Advance(time.Minute)
	want(1200, 3)
	clock.Advance(time.Hour)
	want(1200, 3)

	// the next process reads what this one kept, and a file that holds no number is as none
	rate, measureCount = newTestInferMemoryRate(path, clock, 100)
	want(1200, 0)
	if err := os.WriteFile(path, []byte("fast\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rate, measureCount = newTestInferMemoryRate(path, clock, 100)
	want(100, 1)

	// a release whose models ask for no speed measures nothing
	rate, measureCount = newTestInferMemoryRate("", clock, 100)
	rate.enoughBytesPerSecond = 0
	want(0, 0)
}

// This computer's own rate: some number, and in the time that a page may wait.
func TestMeasureInferMemoryRate(t *testing.T) {
	settings := DefaultInferSettings()
	settings.EngineSpeedByteCount = 1024 * 1024
	bytesPerSecond := measureInferMemoryRate(settings)
	t.Logf("%d MB a second", bytesPerSecond/1000/1000)
	if bytesPerSecond < 10*1000*1000 {
		t.Errorf("%d bytes a second", bytesPerSecond)
	}
	settings.EngineSpeedSampleCount = 0
	if bytesPerSecond := measureInferMemoryRate(settings); bytesPerSecond != 0 {
		t.Errorf("no sample measured %d", bytesPerSecond)
	}
}

// The release asks a speed of every model it offers, below what a computer of its memory has: 4 tokens a second of the E4B
// are 8 GB of memory a second.
func TestInferReleaseManifestAsksASpeed(t *testing.T) {
	settings := DefaultInferSettings()
	manifest, err := InferReleaseManifest(settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, model := range manifest.Models {
		if model.DecodeByteCount <= 0 || model.Files[0].ByteCount < model.DecodeByteCount {
			t.Errorf("%s reads %d bytes for a token, of a file of %d", model.Model, model.DecodeByteCount, model.Files[0].ByteCount)
		}
	}
	enough := newInferMemoryRate(manifest, "", settings, RealClock{}, NewNoopLogger()).enoughBytesPerSecond
	if enough != 4*2027683840 {
		t.Errorf("enough for every model is %d bytes a second", enough)
	}
}
