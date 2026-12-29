//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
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

func TestATimeIsWrittenOneWayAndReadInEach(t *testing.T) {
	at := time.Date(2026, 12, 29, 15, 12, 0, 500_000_000, time.UTC)
	if got := ToolTimeText(at.In(time.FixedZone("", 3600))); got != "2026-12-29T15:12:00Z" {
		t.Errorf("written %s", got)
	}
	if ToolTimeText(time.Time{}) != "" || ToolMillisText(0) != "" || ToolMillisText(at.UnixMilli()) != "2026-12-29T15:12:00Z" {
		t.Error("no time, or one in milliseconds, is written otherwise")
	}
	whole := time.Date(2026, 12, 29, 15, 12, 0, 0, time.UTC)
	for text, want := range map[string]time.Time{
		"2026-12-29T15:12:00Z": whole, "2026-12-29T16:12:00+01:00": whole, "2026-12-29t15:12:00z": whole, "2026-12-29T15:12:00.5Z": at,
		"1798557120000": whole, " 2026-12-29T15:12:00Z ": whole, "2026-12-29": time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC), "": {},
	} {
		if read, err := ParseToolTime(text, false); err != nil || !read.Equal(want) {
			t.Errorf("%q: %s, %v; want %s", text, read, err, want)
		}
	}
	if end, err := ParseToolTime("2026-12-29", true); err != nil || end.Format(time.DateTime) != "2026-12-29 23:59:59" {
		t.Errorf("a date for an end: %s, %v", end, err)
	}
	for text, want := range map[string]error{"2026-12-29T15:12:00": ErrToolTimeZone, "2026-12-29 15:12": ErrToolTimeZone, "yesterday": ErrToolTime, "2026": ErrToolTime, "1767020000": ErrToolTime} {
		if read, err := ParseToolTime(text, false); !errors.Is(err, want) || !IsToolFormError(err) {
			t.Errorf("%q: %s, %v; want %v", text, read, err, want)
		}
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
