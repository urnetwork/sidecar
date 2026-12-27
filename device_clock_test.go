//go:build !ios_extension

// A skewed clock named with the apps' own words (DESIGN-MCP.md §51.27; D-AG-36): the duration in words to the minute,
// ahead or behind, the dual-boot fix on Linux and Windows only, nothing for a clock not known to be wrong, and the
// texts the same as urnetwork/localizations' approved keys where the store is checked out beside sidecar.

package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// How far a clock is off, in a person's words.
func TestDeviceClockDurationWords(t *testing.T) {
	for millis, want := range map[int64]string{
		(8 * time.Hour).Milliseconds():                   "8 hours",
		-(8 * time.Hour).Milliseconds():                  "8 hours",
		(time.Hour + 12*time.Minute).Milliseconds():      "1 hour 12 minutes",
		(5*time.Minute + 29*time.Second).Milliseconds():  "5 minutes",
		(59*time.Minute + 31*time.Second).Milliseconds(): "1 hour",
		(2*time.Hour + time.Minute).Milliseconds():       "2 hours 1 minute",
		(time.Minute).Milliseconds():                     "1 minute",
	} {
		if got := DeviceClockDurationWords(millis); got != want {
			t.Errorf("%d ms: %q, want %q", millis, got, want)
		}
	}
}

// A wrong clock tells its person which way it is off, with the dual boot hint only off a Mac. A right one and one never
// measured say nothing.
func TestDeviceClockMessages(t *testing.T) {
	ahead := DeviceClockSkew{Known: true, Wrong: true, DeviceAheadMillis: (8 * time.Hour).Milliseconds()}
	if got := DeviceClockMessages(ahead, "darwin"); !slices.Equal(got, []string{
		"This device's clock is 8 hours ahead. Turn on setting the date and time automatically, then connect again.",
	}) {
		t.Errorf("ahead on darwin: %q", got)
	}
	behind := DeviceClockSkew{Known: true, Wrong: true, DeviceAheadMillis: -(time.Hour + 12*time.Minute).Milliseconds()}
	for _, goos := range []string{"linux", "windows"} {
		got := DeviceClockMessages(behind, goos)
		if len(got) != 2 || !strings.Contains(got[0], "1 hour 12 minutes behind") || got[1] != DeviceClockDualBootText {
			t.Errorf("behind on %s: %q", goos, got)
		}
	}
	for _, skew := range []DeviceClockSkew{{}, {Known: true, DeviceAheadMillis: 60_000}, {Wrong: true, DeviceAheadMillis: 60_000}} {
		if got := DeviceClockMessages(skew, "linux"); got != nil {
			t.Errorf("%+v says %q", skew, got)
		}
	}
	SetDeviceClockSkewSource(nil)
	if skew := CurrentDeviceClockSkew(); skew.Known || skew.Wrong {
		t.Errorf("with no measure: %+v", skew)
	}
}

// A source that measured one skew and always answers it.
type testDeviceClockSource DeviceClockSkew

// The skew it measured.
func (self testDeviceClockSource) DeviceClockSkew() DeviceClockSkew {
	return DeviceClockSkew(self)
}

// The skew is the installed source's.
func TestDeviceClockSource(t *testing.T) {
	defer SetDeviceClockSkewSource(nil)
	SetDeviceClockSkewSource(testDeviceClockSource{Known: true, Wrong: true, DeviceAheadMillis: 1})
	if skew := CurrentDeviceClockSkew(); !skew.Wrong || skew.DeviceAheadMillis != 1 {
		t.Errorf("the installed measure: %+v", skew)
	}
}

// The store's en text of key, "" where the store beside sidecar has no such key.
func testLocalizationsEn(t *testing.T, key string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "localizations", "keys", key+".yaml"))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "  en: "); ok {
			text, err := strconv.Unquote(value)
			if err != nil {
				t.Fatalf("%s's en: %v", key, err)
			}
			return text
		}
	}
	t.Fatalf("%s has no en", key)
	return ""
}

// The texts are the store's approved ones, word for word: sidecar writes no wording of its own for a skewed clock. No app
// shows the dual-boot text, only ur on Linux and Windows, so the store may be without its key; where it has one, it holds.
func TestDeviceClockTextsAreTheStores(t *testing.T) {
	if _, err := os.Stat(filepath.Join("..", "localizations", "keys")); err != nil {
		t.Skipf("urnetwork/localizations isn't checked out beside sidecar: %v", err)
	}
	for key, text := range map[string]string{
		"device_clock_ahead":         DeviceClockAheadText,
		"device_clock_behind":        DeviceClockBehindText,
		"device_clock_fix_dual_boot": DeviceClockDualBootText,
	} {
		en := testLocalizationsEn(t, key)
		if en == "" && text == DeviceClockDualBootText {
			t.Logf("the store has no %s yet", key)
			continue
		}
		if en != text {
			t.Errorf("%s: %q, the store says %q", key, text, en)
		}
	}
}
