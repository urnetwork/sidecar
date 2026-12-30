//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/timezone"
)

func TestAnIdIsWrittenOneWayAndReadInEach(t *testing.T) {
	id, err := ParseId("710cf990-1111-4222-8333-00000000000a")
	if err != nil {
		t.Fatal(err)
	}
	bare := strings.ReplaceAll(id.String(), "-", "")
	for _, text := range []string{id.String(), strings.ToUpper(id.String()), bare, "id:" + id.String(), " " + id.String() + "\n"} {
		if read, err := ParseToolId(text); err != nil || read != id {
			t.Errorf("%q: %s, %v", text, read, err)
		}
	}
	if ToolIdText(id) != id.String() || ToolIdText(Id{}) != "" || ToolIdTextOf(bare) != id.String() || ToolIdTextOf("a name") != "a name" || ToolIdDigits(id.String()) != bare {
		t.Errorf("written %s, %s, %s", ToolIdText(id), ToolIdTextOf(bare), ToolIdDigits(id.String()))
	}
	for _, text := range []string{"", "710cf990", Id{}.String(), id.String() + "0", "notes"} {
		if read, err := ParseToolId(text); !errors.Is(err, ErrToolId) || !IsToolFormError(err) {
			t.Errorf("%q: %s, %v", text, read, err)
		}
	}
}

func TestTheStartOfAnIdMeansOneThatTheCallerReads(t *testing.T) {
	one, _ := ParseId("710cf990-1111-4222-8333-000000000001")
	two, _ := ParseId("710cf990-2222-4222-8333-000000000002")
	known := []Id{one, two, one}
	for text, want := range map[string]Id{"710cf990-1": one, "710CF9902222": two, two.String(): two} {
		if read, err := ParseToolIdStart(text, known); err != nil || read != want {
			t.Errorf("%s: %s, %v", text, read, err)
		}
	}
	for text, want := range map[string]error{"710cf990": ErrToolIdShared, "710cf99": ErrToolId, "aaaaaaaa": ErrToolId, "710cf99-0111": ErrToolId, "": ErrToolId} {
		if read, err := ParseToolIdStart(text, known); !errors.Is(err, want) {
			t.Errorf("%q: %s, %v; want %v", text, read, err, want)
		}
	}
}

func testTimeZone(t *testing.T, name string) *TimeZone {
	t.Helper()
	location, err := timezone.Load(name)
	if err != nil {
		t.Fatal(err)
	}
	return &TimeZone{Location: location, Name: name, IsNetworks: true}
}

// Every time in an answer has the network's hour and offset, and a time in a call is taken in each form that has one meaning.
func TestATimeIsWrittenOneWayAndReadInEach(t *testing.T) {
	chicago, none := testTimeZone(t, "America/Chicago"), (*TimeZone)(nil)
	at := time.Date(2026, 12, 29, 15, 12, 0, 500_000_000, time.UTC)
	for _, check := range []struct{ got, want string }{
		{chicago.TimeText(at.In(time.FixedZone("", 3600))), "2026-12-29T09:12:00-06:00"}, {chicago.MillisText(at.UnixMilli()), "2026-12-29T09:12:00-06:00"},
		{chicago.TimeText(time.Date(2026, 7, 1, 4, 30, 0, 0, time.UTC)), "2026-06-30T23:30:00-05:00"},
		{chicago.TimeText(time.Time{}), ""}, {chicago.MillisText(0), ""}, {chicago.DayText(0), ""},
		// an evening in America is the next day in UTC
		{chicago.DayText(time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC).UnixMilli()), "2026-12-29"},
		{chicago.TextOf("2026-12-29T15:12:00Z"), "2026-12-29T09:12:00-06:00"}, {chicago.TextOf(""), ""}, {chicago.TextOf("soon"), "soon"},
		{none.TimeText(at), "2026-12-29T15:12:00Z"}, {none.MillisText(at.UnixMilli()), "2026-12-29T15:12:00Z"}, {ToolTimeText(at), "2026-12-29T15:12:00Z"},
	} {
		if check.got != check.want {
			t.Errorf("written %q, not %q", check.got, check.want)
		}
	}
	whole := time.Date(2026, 12, 29, 15, 12, 0, 0, time.UTC)
	for text, want := range map[string]time.Time{
		"2026-12-29T15:12:00Z": whole, "2026-12-29T16:12:00+01:00": whole, "2026-12-29t15:12:00z": whole, "2026-12-29T15:12:00.5Z": at,
		"1798557120000": whole, " 2026-12-29T15:12:00Z ": whole, "2026-12-29T09:12:00": whole, "2026-12-29 09:12": whole,
		"2026-12-29": time.Date(2026, 12, 29, 6, 0, 0, 0, time.UTC), "": {},
	} {
		if read, err := chicago.Parse(text, false); err != nil || !read.Equal(want) {
			t.Errorf("%q: %s, %v; want %s", text, read, err, want)
		}
	}
	if end, err := chicago.Parse("2026-12-29", true); err != nil || end.UTC().Format(time.DateTime) != "2026-12-30 05:59:59" {
		t.Errorf("a day for an end: %s, %v", end, err)
	}
	if day, err := none.Parse("2026-12-29", false); err != nil || !day.Equal(time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("a day without a zone: %s, %v", day, err)
	}
	for text, want := range map[string]error{"2026-11-01T01:30": ErrToolTimeOffset, "2026-03-08 02:30": ErrToolTimeOffset, "yesterday": ErrToolTime, "2026": ErrToolTime, "1767020000": ErrToolTime} {
		if read, err := chicago.Parse(text, false); !errors.Is(err, want) || !IsToolFormError(err) {
			t.Errorf("%q: %s, %v; want %v", text, read, err, want)
		}
	}
	if _, err := chicago.Parse("2026-11-01T01:30", false); !strings.Contains(err.Error(), "2026-11-01T01:30:00-05:00") || !strings.Contains(err.Error(), "2026-11-01T01:30:00-06:00") {
		t.Errorf("an hour that comes twice doesn't name both: %v", err)
	}
}

func TestARecordEntrysTargetsKeepItsGrammar(t *testing.T) {
	id := NewId()
	bare := strings.ReplaceAll(id.String(), "-", "")
	given := []string{"claim:" + id.String(), "claim:" + bare, "agent:pale:fig", "src/a.go", "result:pass", "project:plum"}
	if got, want := ToolRecordTargets(given), []string{"claim:" + bare, "claim:" + bare, "agent:pale:fig", "src/a.go", "result:pass", "project:plum"}; !slices.Equal(got, want) {
		t.Errorf("the targets are %q", got)
	}
	if given[0] != "claim:"+id.String() {
		t.Error("the call's own targets changed")
	}
}
