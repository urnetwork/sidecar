//go:build !ios_extension

package sidecar

import (
	"testing"
	"time"
)

// An app's Sidecar reads its own device's clock from the answers api gave it: nothing before the first, wrong with the
// key of the text to show while the clock is off, and right at the first answer after the person set it. The threshold is
// its own settings'.
func TestSidecarDeviceClockSkewReadsItsOwnApi(t *testing.T) {
	if skew := (&Sidecar{}).DeviceClockSkew(); skew != (DeviceClockSkew{}) {
		t.Fatalf("a Sidecar with no api knows %+v of its clock", skew)
	}
	for _, check := range []struct {
		offset  time.Duration
		textKey string
	}{
		{offset: 8 * time.Hour, textKey: DeviceClockAheadTextKey},
		{offset: -2 * time.Hour, textKey: DeviceClockBehindTextKey},
		{offset: 2 * time.Minute},
	} {
		world := newTestApiClockWorld(t, check.offset)
		settings := DefaultSidecarSettings()
		core := &Sidecar{sidecarApi: world.api, settings: settings}
		if skew := core.DeviceClockSkew(); skew.Known || DeviceClockTextKey(skew) != "" {
			t.Fatalf("api answered nothing, and the clock measured %+v", skew)
		}
		if err := world.api.RemoveClient(t.Context(), NewId()); err != nil {
			t.Fatal(err)
		}
		skew := core.DeviceClockSkew()
		if !skew.Known || skew.Wrong != (check.textKey != "") || DeviceClockTextKey(skew) != check.textKey ||
			skew.DeviceAheadMillis != check.offset.Milliseconds() {
			t.Fatalf("%s off read as %+v, text %q", check.offset, skew, DeviceClockTextKey(skew))
		}
		settings.LocalSettings.ClockSkewThreshold = 24 * time.Hour
		if skew := core.DeviceClockSkew(); skew.Wrong {
			t.Fatalf("%s off is past a threshold of a day: %+v", check.offset, skew)
		}
		settings.LocalSettings.ClockSkewThreshold = time.Minute
		// the next answer comes later than the last by a real device's monotonic clock, whatever its wall clock was set to
		// meanwhile; this world has the wall clock alone, so the api's goes on past what the device's is set back by
		world.advance(max(0, check.offset))
		world.setDeviceOffset(0)
		if err := world.api.RemoveClient(t.Context(), NewId()); err != nil {
			t.Fatal(err)
		}
		if skew := core.DeviceClockSkew(); !skew.Known || skew.Wrong || DeviceClockTextKey(skew) != "" {
			t.Fatalf("a clock set right reads as %+v", skew)
		}
	}
}
