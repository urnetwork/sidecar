//go:build !ios_extension && !sidecar_http

// Program schedules in named zones and across changes to their clocks (DESIGN-COMPUTE §29.10).

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

// Each grammar has exactly the fields the approval records.
func TestTriggerParse(t *testing.T) {
	for _, text := range []string{
		"daily 00:00", "weekly mon,tue,wed,thu,fri,sat,sun 23:59",
		"every 1h", "every 24h", "once 2028-02-29 07:00",
	} {
		if _, err := ParseProgramTrigger(text, "Europe/Lisbon", nil); err != nil {
			t.Errorf("parse %q: %v", text, err)
		}
	}
	for _, text := range []string{
		"", "daily", "daily 7:00", "daily 24:00", "daily 23:60", "daily 07:00:00",
		"daily  07:00", "daily 07:00 ", "weekly 07:00", "weekly mon, 07:00",
		"weekly thu,thu 07:00", "weekly holiday 07:00", "weekly ,wed 07:00",
		"every 0h", "every 25h", "every -1h", "every +1h", "every 01h", "every 1",
		"every 9223372036854775808h", "every 1h 01:10", "once 2027-02-29 07:00",
		"once 2028-02-29", "once 2026-2-03 10:00", "once 2026-02-03 10:00 UTC",
	} {
		if value, err := ParseProgramTrigger(text, "UTC", nil); value != nil || !errors.Is(err, ErrProgramTriggerInvalid) {
			t.Errorf("accepted %q or gave the wrong error: %v", text, err)
		}
	}
	for _, zone := range []string{"", "Local", "localtime", "./localtime", "America//New_York", "Unknown/City"} {
		if _, err := ParseProgramTrigger("daily 00:00", zone, nil); !errors.Is(err, ErrProgramTriggerInvalid) {
			t.Errorf("zone %q: %v", zone, err)
		}
	}
}

// A deployment can narrow the allowed interval or disable it.
func TestTriggerIntervalLimits(t *testing.T) {
	settings := DefaultProgramSettings()
	settings.EveryMinHours, settings.EveryMaxHours = 2, 3
	for _, text := range []string{"every 1h", "every 4h"} {
		if _, err := ParseProgramTrigger(text, "UTC", settings); !errors.Is(err, ErrProgramTriggerInvalid) {
			t.Errorf("outside the configured range %q: %v", text, err)
		}
	}
	trigger, err := ParseProgramTrigger("every 2h", "America/New_York", settings)
	if err != nil {
		t.Fatal(err)
	}
	settings.EveryMaxHours = 0
	if _, err := ParseProgramTrigger("every 2h", "UTC", settings); !errors.Is(err, ErrProgramTriggerInvalid) {
		t.Errorf("intervals disabled: %v", err)
	}
	start := time.Date(2026, time.March, 8, 6, 30, 0, 0, time.UTC)
	next, ok := trigger.Next(start)
	if !ok || next.Sub(start) != 2*time.Hour || next.Hour() != 4 || next.Minute() != 30 {
		t.Fatalf("two elapsed hours across the change: %v, %v", next, ok)
	}
}

// The caller's clock and its location never choose the weekday.
func TestTriggerWeekdaysFollowNamedZone(t *testing.T) {
	trigger, err := ParseProgramTrigger("weekly mon,wed 18:30", "America/Los_Angeles", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Tuesday in UTC, still Monday at 18:29 in California.
	start := time.Date(2026, time.January, 6, 2, 29, 0, 0, time.UTC)
	for _, day := range []int{6, 8, 13} {
		next, ok := trigger.Next(start)
		want := time.Date(2026, time.January, day, 2, 30, 0, 0, time.UTC)
		if !ok || !next.Equal(want) || next.Location().String() != "America/Los_Angeles" {
			t.Fatalf("after %v: got %v, %v, want %v", start, next, ok, want)
		}
		start = next
	}
}

// A missing wall minute fires at the end of the gap. An overlap uses its first occurrence only.
func TestTriggerNextAcrossDst(t *testing.T) {
	for _, row := range []struct {
		zone    string
		trigger string
		after   string
		want    string
	}{
		{zone: "America/New_York", trigger: "daily 02:30", after: "2026-03-08T06:59:59Z", want: "2026-03-08T07:00:00Z"},
		{zone: "America/New_York", trigger: "daily 02:30", after: "2026-03-08T07:00:00Z", want: "2026-03-09T06:30:00Z"},
		{zone: "America/New_York", trigger: "daily 01:30", after: "2026-11-01T05:00:00Z", want: "2026-11-01T05:30:00Z"},
		{zone: "America/New_York", trigger: "daily 01:30", after: "2026-11-01T05:30:00Z", want: "2026-11-02T06:30:00Z"},
		{zone: "America/New_York", trigger: "daily 01:30", after: "2026-11-01T06:10:00Z", want: "2026-11-02T06:30:00Z"},
		{zone: "Europe/Berlin", trigger: "weekly sun 02:30", after: "2026-10-25T00:00:00Z", want: "2026-10-25T00:30:00Z"},
		{zone: "Europe/Berlin", trigger: "weekly sun 02:30", after: "2026-10-25T00:30:00Z", want: "2026-11-01T01:30:00Z"},
		{zone: "Australia/Lord_Howe", trigger: "daily 02:10", after: "2026-10-03T15:29:00Z", want: "2026-10-03T15:30:00Z"},
		{zone: "Africa/Monrovia", trigger: "daily 00:30", after: "1972-01-07T00:44:29Z", want: "1972-01-07T00:45:00Z"},
		{zone: "Pacific/Apia", trigger: "once 2011-12-30 09:00", after: "2011-12-30T09:59:00Z", want: "2011-12-30T10:00:00Z"},
		{zone: "America/New_York", trigger: "daily 23:30", after: "2040-12-31T12:00:00Z", want: "2041-01-01T04:30:00Z"},
	} {
		trigger, err := ParseProgramTrigger(row.trigger, row.zone, nil)
		if err != nil {
			t.Fatal(err)
		}
		after, err := time.Parse(time.RFC3339, row.after)
		if err != nil {
			t.Fatal(err)
		}
		next, ok := trigger.Next(after)
		if !ok || next.UTC().Format(time.RFC3339) != row.want {
			t.Errorf("%s %s after %v: got %v, %v, want %s", row.zone, row.trigger, after, next, ok, row.want)
		}
	}
}

// Even a one-time trigger in the repeated hour exhausts after its first fire.
func TestTriggerOnceFiresOnce(t *testing.T) {
	trigger, err := ParseProgramTrigger("once 2026-11-01 01:15", "America/New_York", nil)
	if err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, time.November, 1, 5, 15, 0, 0, time.UTC)
	if next, ok := trigger.Next(first.Add(-time.Nanosecond)); !ok || !next.Equal(first) {
		t.Fatalf("first fire: %v, %v", next, ok)
	}
	for _, after := range []time.Time{first, first.Add(45 * time.Minute), first.AddDate(0, 0, 1)} {
		if next, ok := trigger.Next(after); ok || !next.IsZero() {
			t.Errorf("another fire after %v: %v", after, next)
		}
	}
}

// Platform files and the case rules of the runner's filesystem cannot widen the release's zone list.
func TestTriggerPortableZones(t *testing.T) {
	zones := strings.Fields(programTriggerZones)
	digest := sha256.Sum256([]byte(strings.Join(zones, "\n") + "\n"))
	if hex.EncodeToString(digest[:]) != "92b90ad47e72e7d816bee5df595b9dc387ba95b43f48090cf47a9953064cdfa1" {
		t.Fatal("the program zones differ from the release inventory")
	}
	for _, zone := range zones {
		trigger, err := ParseProgramTrigger("daily 08:00", zone, nil)
		if err != nil || trigger == nil || trigger.location.String() != zone {
			t.Fatalf("release zone %q: %v", zone, err)
		}
	}
	for _, zone := range []string{
		"america/new_york", "America/new_York", "utc", "Etc/utc", "posixrules", "Factory",
		"right/UTC", "posix/America/New_York", "SystemV/EST5", "US/Eastern Canada/Eastern",
	} {
		if trigger, err := ParseProgramTrigger("daily 08:00", zone, nil); trigger != nil || !errors.Is(err, ErrProgramTriggerInvalid) {
			t.Errorf("nonportable zone %q: %v", zone, err)
		}
	}
}

// A window is an elapsed duration from an actual start even when a clock
// skips an hour, and a time before the start means the following day.
func TestTriggerParseDueWindow(t *testing.T) {
	for text, minutes := range map[string]int{
		"daily 07:00": 0, "daily 07:00 due 07:30": 30, "weekly mon,wed 23:55 due 00:20": 25,
		"once 2027-03-14 01:30 due 03:30": 120, "every 1h due in 60m": 60, "every 24h due in 1m": 1,
	} {
		trigger, err := ParseProgramTrigger(text, "America/New_York", nil)
		if err != nil || trigger.Window() != time.Duration(minutes)*time.Minute {
			t.Errorf("window for %q = %+v, %v", text, trigger, err)
		}
	}
	for _, text := range []string{
		"daily 07:00 due 07:00", "daily 07:00 due 7:30", "daily 07:00 due 24:00", "daily 07:00 due 08:00 due 09:00",
		"daily 07:00 due in 1m", "every 1h due 12:00", "every 1h due in 61m", "every 1h due in 00m", "every 1h due in 0m",
		"every 1h due in +2m", "every 2h due in 01m", "every 1h due in 99999999999999999999m",
	} {
		if _, err := ParseProgramTrigger(text, "UTC", nil); !errors.Is(err, ErrProgramTriggerInvalid) {
			t.Errorf("accepted %q", text)
		}
	}
}
