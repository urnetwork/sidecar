// Check names and offsets across hosts, dates and clock changes.

package timezone

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Require a known entry from the bundled time zone data.
func mustLoad(t *testing.T, name string) *time.Location {
	t.Helper()
	zone, err := Load(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return zone
}

// Read a reference instant with an explicit offset.
func moment(t *testing.T, text string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, text)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// The list and the data in the program belong to one release: each name loads.
func TestEveryNameHasItsZone(t *testing.T) {
	if len(Names()) < 500 || !slices.IsSorted(Names()) {
		t.Fatalf("%d names", len(Names()))
	}
	for _, name := range Names() {
		if resolved, ok := Resolve(strings.ToLower(name)); !isName(name) || !ok || resolved != name {
			t.Errorf("%s resolves to %q", name, resolved)
		}
		if zone := mustLoad(t, name); zone.String() != name {
			t.Errorf("%s is called %s", name, zone)
		}
	}
}

// Each mapped Windows name has a zone in the bundled data.
func TestEveryWindowsZoneIsOneOfOurs(t *testing.T) {
	text, err := os.ReadFile("windows_zones.txt")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for line := range strings.Lines(string(text)) {
		windows, ours, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if resolved, isOurs := Resolve(ours); !ok || windows == "" || !isOurs || resolved != ours {
			t.Errorf("%q", line)
		}
		count += 1
	}
	if count != 132 {
		t.Errorf("%d zones", count)
	}
}

// Alternative spelling and capitalization resolve to the same zone.
func TestANameIsTakenInOtherLetters(t *testing.T) {
	for given, want := range map[string]string{
		"America/Chicago": "America/Chicago", "america/chicago": "America/Chicago", " America/New York ": "America/New_York", "AMERICA/NEW_YORK": "America/New_York",
		"japan": "Japan", "utc": "UTC", "Etc/UTC": "UTC", "GMT": "UTC", "Zulu": "UTC",
	} {
		if resolved, ok := Resolve(given); !ok || resolved != want {
			t.Errorf("%q: %q", given, resolved)
		}
	}
	// an offset is no place, and a city alone is no name
	for _, given := range []string{"", "Local", "EST", "CST6CDT", "Etc/GMT+6", "UTC-6", "-06:00", "Chicago", "America", "Mars/Olympus"} {
		if resolved, ok := Resolve(given); ok {
			t.Errorf("%q: %q", given, resolved)
		}
	}
}

// An unknown zone cannot silently resolve to another place.
func TestANameThatIsNoZoneHasNoLocation(t *testing.T) {
	for _, name := range []string{"", "local", "Local", "/etc/passwd", "../America/Chicago", "America/Chicago\n", strings.Repeat("a", 65), "Mars/Olympus"} {
		if zone, err := Load(name); !errors.Is(err, ErrUnknown) || zone != nil {
			t.Errorf("%q: %v, %v", name, zone, err)
		}
	}
	if !isName("America/Port-au-Prince") || !isName("Etc/GMT+6") || !isName("Mars/Olympus") || isName("America/New York") || isName("a/../b") {
		t.Error("the form of a name")
	}
}

// Suggestions refer to known places and remain bounded.
func TestNearNames(t *testing.T) {
	for given, want := range map[string]string{
		"Chicago": "America/Chicago", "chicago": "America/Chicago", "new york": "America/New_York", "NewYork": "America/New_York", "Amercia/Chicago": "America/Chicago",
		"America/Chicgo": "America/Chicago", "US/Chicago": "America/Chicago", "york": "America/New_York", "Berln": "Europe/Berlin", "Port au Prince": "America/Port-au-Prince",
		"CST": "America/Chicago Asia/Shanghai", "Eastern Time": "America/New_York", "Eastern Standard Time": "America/New_York", "PT": "America/Los_Angeles", "CEST": "Europe/Berlin Europe/Paris Europe/Madrid Europe/Rome",
		"Buenos Aires": "America/Buenos_Aires America/Argentina/Buenos_Aires", "Louisville": "America/Louisville America/Kentucky/Louisville",
		"": "", "Mars/Olympus": "", "-06:00": "", "xq": "",
	} {
		if near := strings.Join(Near(given), " "); near != want {
			t.Errorf("%q: %s", given, near)
		}
	}
	for word, zones := range zonesOfOffsetNames {
		for _, zone := range zones {
			if resolved, ok := Resolve(zone); !ok || resolved != zone {
				t.Errorf("%s: %s", word, zone)
			}
		}
	}
	if near := Near(strings.Repeat("Chicago", 20)); len(near) != 0 {
		t.Errorf("%v", near)
	}
}

// An instant on each side of a clock change keeps its own offset.
func TestATimeIsWrittenWithTheOffsetOfItsDay(t *testing.T) {
	chicago := mustLoad(t, "America/Chicago")
	for utc, want := range map[string]string{
		"2026-12-29T15:12:00Z": "2026-12-29T09:12:00-06:00",
		"2026-07-04T15:12:00Z": "2026-07-04T10:12:00-05:00",
		// an evening in America is tomorrow in UTC
		"2026-12-30T01:30:00Z": "2026-12-29T19:30:00-06:00",
		// 01:30 twice in one night
		"2026-11-01T06:30:00Z": "2026-11-01T01:30:00-05:00",
		"2026-11-01T07:30:00Z": "2026-11-01T01:30:00-06:00",
	} {
		if text := Text(moment(t, utc), chicago); text != want {
			t.Errorf("%s: %s", utc, text)
		}
		if at, err := Parse(want, false, time.UTC); err != nil || !at.Equal(moment(t, utc)) {
			t.Errorf("%s is read as %v, %v", want, at, err)
		}
	}
	if text := Text(time.Time{}, chicago); text != "" {
		t.Errorf("no time: %s", text)
	}
	if text := Text(moment(t, "2026-12-29T15:12:00.987Z"), mustLoad(t, "Asia/Kathmandu")); text != "2026-12-29T20:57:00+05:45" {
		t.Errorf("Kathmandu: %s", text)
	}
}

// Distinguish an explicit offset from a skipped or repeated local hour.
func TestATimeIsReadByTheZonesClocks(t *testing.T) {
	cases := []struct {
		text  string
		isEnd bool
		zone  string
		want  string
	}{
		{text: "2026-12-29T09:12:00", zone: "America/Chicago", want: "2026-12-29T15:12:00Z"},
		{text: "2026-12-29 09:12", zone: "America/Chicago", want: "2026-12-29T15:12:00Z"},
		{text: "2026-07-04t09:12", zone: "America/Chicago", want: "2026-07-04T14:12:00Z"},
		{text: "2026-12-29T09:12:00Z", zone: "America/Chicago", want: "2026-12-29T09:12:00Z"},
		{text: "2026-12-29T09:12:00+01:00", zone: "America/Chicago", want: "2026-12-29T08:12:00Z"},
		{text: "1798557120000", zone: "America/Chicago", want: "2026-12-29T15:12:00Z"},
		{text: "2026-12-29", zone: "America/Chicago", want: "2026-12-29T06:00:00Z"},
		{text: "2026-12-29", isEnd: true, zone: "America/Chicago", want: "2026-12-30T05:59:59.999999999Z"},
		// a day of 23 hours and one of 25
		{text: "2026-03-08", isEnd: true, zone: "America/Chicago", want: "2026-03-09T04:59:59.999999999Z"},
		{text: "2026-11-01", isEnd: true, zone: "America/Chicago", want: "2026-11-02T05:59:59.999999999Z"},
		// the hours beside the one that comes twice, and beside the one that is skipped
		{text: "2026-11-01T00:59:59", zone: "America/Chicago", want: "2026-11-01T05:59:59Z"},
		{text: "2026-11-01T02:00:00", zone: "America/Chicago", want: "2026-11-01T08:00:00Z"},
		{text: "2026-03-08T01:59:59", zone: "America/Chicago", want: "2026-03-08T07:59:59Z"},
		{text: "2026-03-08T03:00:00", zone: "America/Chicago", want: "2026-03-08T08:00:00Z"},
		// midnight is skipped here, and comes twice there: the day begins at the first moment it has
		{text: "2024-03-31", zone: "Asia/Beirut", want: "2024-03-30T22:00:00Z"},
		{text: "2024-03-30", isEnd: true, zone: "Asia/Beirut", want: "2024-03-30T21:59:59.999999999Z"},
		{text: "2024-11-03", zone: "America/Havana", want: "2024-11-03T04:00:00Z"},
		// a day that never was, on the other side of the date line
		{text: "2011-12-31", zone: "Pacific/Apia", want: "2011-12-30T10:00:00Z"},
	}
	for _, one := range cases {
		want, err := time.Parse(time.RFC3339Nano, one.want)
		if err != nil {
			t.Fatal(err)
		}
		if at, err := Parse(one.text, one.isEnd, mustLoad(t, one.zone)); err != nil || !at.Equal(want) {
			t.Errorf("%s in %s (end %v): %s, %v", one.text, one.zone, one.isEnd, at.UTC().Format(time.RFC3339Nano), err)
		}
	}
	if at, err := Parse(" ", false, time.UTC); err != nil || !at.IsZero() {
		t.Errorf("no time: %v, %v", at, err)
	}
	for _, text := range []string{"yesterday", "2026", "12/29/2026", "2026-13-01", "2026-02-30T10:00:00", "1798557120"} {
		if at, err := Parse(text, false, time.UTC); !errors.Is(err, ErrTime) || !at.IsZero() {
			t.Errorf("%q: %v, %v", text, at, err)
		}
	}
}

// No time is chosen for anybody where the clocks show it twice, or never.
func TestATimeThatComesTwiceOrNeverIsAsked(t *testing.T) {
	chicago := mustLoad(t, "America/Chicago")
	for text, want := range map[string]string{
		"2026-11-01T01:30:00": "which time is meant: on that day, 01:30 comes twice in America/Chicago, first as 2026-11-01T01:30:00-05:00 and then as 2026-11-01T01:30:00-06:00",
		"2026-03-08 02:30":    "which time is meant: on that day, the clocks of America/Chicago skip 02:30, and go on at 2026-03-08T03:00:00-05:00",
	} {
		if at, err := Parse(text, false, chicago); !errors.Is(err, ErrTimeOffset) || err.Error() != want || !at.IsZero() {
			t.Errorf("%s: %v, %v", text, at, err)
		}
	}
	// half an hour, and back over midnight
	if at, err := Parse("2026-04-05T01:45:00", false, mustLoad(t, "Australia/Lord_Howe")); !errors.Is(err, ErrTimeOffset) {
		t.Errorf("Lord Howe: %v, %v", at, err)
	}
	if at, err := Parse("2024-11-03T00:30:00", false, mustLoad(t, "America/Havana")); !errors.Is(err, ErrTimeOffset) {
		t.Errorf("Havana: %v, %v", at, err)
	}
}

// What is written is read as the same moment, on every side of every change of a year, in every zone.
func TestWhatIsWrittenIsReadAgain(t *testing.T) {
	for _, name := range Names() {
		zone := mustLoad(t, name)
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		for at.Year() == 2026 {
			for _, step := range []time.Duration{-time.Second, 0, 30 * time.Minute, 90 * time.Minute} {
				one := at.Add(step)
				text := Text(one, zone)
				if read, err := Parse(text, false, time.UTC); err != nil || !read.Equal(one) {
					t.Fatalf("%s: %s is read as %v, %v", name, text, read, err)
				}
				local := text[:len("2026-12-29T09:12:00")]
				if read, err := Parse(local, false, zone); !errors.Is(err, ErrTimeOffset) && (err != nil || !read.Equal(one)) {
					t.Fatalf("%s: %s is read as %v, %v", name, local, read, err)
				}
			}
			_, end := at.In(zone).ZoneBounds()
			if end.IsZero() {
				break
			}
			at = end
		}
	}
}

// The system may supply a known zone or just a local offset.
func TestTheDevicesZoneIsAPlaceOrNone(t *testing.T) {
	name := Device()
	if name == "" {
		if DeviceLocation() != time.Local {
			t.Error("a zone without a name isn't the system's own")
		}
		return
	}
	if resolved, ok := Resolve(name); !ok || resolved != name || DeviceLocation().String() != name {
		t.Errorf("%s, %s", name, DeviceLocation())
	}
}
