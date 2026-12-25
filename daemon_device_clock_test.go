//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's measure of the device clock (START-6): a wrong clock is named from api's own answers, and neither a clock
// since set right nor a computer that slept is.
package sidecar

import (
	"testing"
	"time"
)

// One answer, read at its receipt and later.
func TestDeviceClockSkewOfAnAnswer(t *testing.T) {
	date := time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC)
	const threshold, uncertainty = 5 * time.Minute, 31 * time.Second
	for _, check := range []struct {
		name string
		// the device's wall clock less api's at the receipt and now, and the elapsed time counted between
		atReceipt time.Duration
		now       time.Duration
		elapsed   time.Duration
		ahead     time.Duration
		wrong     bool
	}{
		{name: "a right clock", atReceipt: time.Second, now: time.Second, elapsed: time.Hour, ahead: time.Second},
		{name: "two hours ahead", atReceipt: 2 * time.Hour, now: 2 * time.Hour, elapsed: time.Minute, ahead: 2 * time.Hour, wrong: true},
		{name: "two hours behind", atReceipt: -2 * time.Hour, now: -2 * time.Hour, elapsed: time.Minute, ahead: -2 * time.Hour, wrong: true},
		{name: "inside the threshold and the uncertainty", atReceipt: threshold + uncertainty, now: threshold + uncertainty, ahead: threshold + uncertainty},
		{name: "past them", atReceipt: threshold + uncertainty + time.Second, now: threshold + uncertainty + time.Second,
			ahead: threshold + uncertainty + time.Second, wrong: true},
		{name: "set right since", atReceipt: 2 * time.Hour, now: time.Second, elapsed: time.Minute, ahead: time.Second},
		{name: "set right since, to just behind", atReceipt: 2 * time.Hour, now: -time.Second, elapsed: time.Minute},
		// the elapsed time stood still for the eight hours, so the clock reads eight hours further
		{name: "slept since", atReceipt: time.Second, now: 8 * time.Hour, elapsed: time.Minute, ahead: time.Second},
	} {
		skew := deviceClockSkewOf(&deviceClockAnswer{
			date:        date,
			receivedAt:  date.Add(check.atReceipt),
			now:         date.Add(check.elapsed + check.now),
			elapsed:     check.elapsed,
			uncertainty: uncertainty,
		}, threshold)
		if want := (DeviceClockSkew{
			Known: true, DeviceAheadMillis: check.ahead.Milliseconds(), UncertaintyMillis: uncertainty.Milliseconds(), Wrong: check.wrong,
		}); skew != want {
			t.Errorf("%s: %+v, want %+v", check.name, skew, want)
		}
	}
}

// The daemon reads the newest answer among its networks, and knows nothing before one.
func TestDaemonDeviceClockSkewReadsTheNewestAnswer(t *testing.T) {
	daemon := &Daemon{settings: &DaemonSettings{Local: DefaultSidecarSettings().LocalSettings}}
	if skew := daemon.DeviceClockSkew(); skew != (DeviceClockSkew{}) {
		t.Fatalf("a daemon that heard no api knows %+v of its clock", skew)
	}
	right, wrong := newTestApiClockWorld(t, 0), newTestApiClockWorld(t, 2*time.Hour)
	rightId, wrongId := NewId(), NewId()
	for networkId, world := range map[Id]*testApiClockWorld{rightId: right, wrongId: wrong} {
		if err := daemon.AddSidecar(networkId, &Sidecar{sidecarApi: world.api}); err != nil {
			t.Fatal(err)
		}
		if skew := daemon.DeviceClockSkew(); skew.Known {
			t.Fatalf("a network whose api answered nothing measured %+v", skew)
		}
	}
	for _, world := range []*testApiClockWorld{right, wrong} {
		if err := world.api.RemoveClient(t.Context(), NewId()); err != nil {
			t.Fatal(err)
		}
	}
	if skew := daemon.DeviceClockSkew(); !skew.Known || !skew.Wrong || skew.DeviceAheadMillis != (2*time.Hour).Milliseconds() {
		t.Fatalf("two hours ahead read as %+v", skew)
	}
	daemon.RemoveSidecar(wrongId)
	if skew := daemon.DeviceClockSkew(); !skew.Known || skew.Wrong || skew.DeviceAheadMillis != 0 {
		t.Fatalf("the network left has a right clock, read as %+v", skew)
	}
}

// An app's Sidecar measures its own phone's clock by its network's api, with no daemon beside it.
func TestSidecarDeviceClockSkewReadsItsOwnApi(t *testing.T) {
	world := newTestApiClockWorld(t, 3*time.Hour)
	app := &Sidecar{sidecarApi: world.api, settings: DefaultSidecarSettings()}
	if skew := app.DeviceClockSkew(); skew != (DeviceClockSkew{}) {
		t.Fatalf("an app that heard no api knows %+v of its clock", skew)
	}
	if err := world.api.RemoveClient(t.Context(), NewId()); err != nil {
		t.Fatal(err)
	}
	if skew := app.DeviceClockSkew(); !skew.Known || !skew.Wrong || skew.DeviceAheadMillis != (3*time.Hour).Milliseconds() {
		t.Fatalf("three hours ahead read as %+v", skew)
	}
}
