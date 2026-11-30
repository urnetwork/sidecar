//go:build !ios_extension && !sidecar_http

// FuzzCalendarParseIcs and FuzzCalendarInvitation (MAILCAL-M13-02; DESIGN-COMPUTE §23.7, §23.4): the iCalendar reader
// and the invitation parser are total and bounded on anyone's data, and what they read writes back and reads again.
// Seeded from testdata/calendar/ics. Short runs here; long campaigns are the review phase's.

package sidecar

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Every test file's bytes as a seed.
func testCalendarIcsSeeds(f *testing.F) {
	names, err := filepath.Glob(filepath.Join(testCalendarIcsDirectory, "*.ics"))
	if err != nil || len(names) == 0 {
		f.Fatalf("no seeds: %v", err)
	}
	for _, name := range names {
		content, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(content)
	}
	f.Add([]byte("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nBEGIN:VALARM\r\nBEGIN:X\r\nEND:X\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"))
	f.Add([]byte("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nATTENDEE;CN=\"" + strings.Repeat("a", 200) + "\":mailto:a@calendar.example\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"))
}

// Any bytes read as calendar data, or are refused: what reads expands within the cap and writes back as data that
// reads again with the same events.
func FuzzCalendarParseIcs(f *testing.F) {
	testCalendarIcsSeeds(f)
	settings := DefaultCalendarSettings()
	caps := testCalendarIcsCaps()
	caps.MaxInstanceCount = 500
	zone := testCalendarIcsZone(f)
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	f.Fuzz(func(t *testing.T, content []byte) {
		ics, err := CalendarParseIcs(content, &CalendarParseArgs{Caps: caps, Zone: zone, OwnAddresses: []string{testCalendarIcsOwnAddress}})
		if err != nil {
			return
		}
		for _, event := range ics.Events {
			window := &CalendarExpandArgs{Start: event.Start.AddDate(0, -1, 0), End: event.Start.AddDate(1, 0, 0), Caps: caps}
			if expansion, err := CalendarExpand(event, window); err == nil && caps.MaxInstanceCount < len(expansion.Instances) {
				t.Fatalf("%d instances past the cap", len(expansion.Instances))
			}
			if event.Uid == "" {
				continue
			}
			written, err := CalendarWriteIcs(event, &CalendarWriteArgs{Now: now, Settings: settings})
			if err != nil {
				continue
			}
			// the write's VTIMEZONEs are components the input did not hold: the read back has room for them
			roomy := NewCalendarIcsCaps(settings, 4*settings.IcsFileMaxByteCount, settings.ReadEventMaxCount)
			roomy.MaxComponentCount *= 2
			roomy.MaxPropertyCount *= 2
			again, err := CalendarParseIcs(written, &CalendarParseArgs{Caps: roomy, Zone: zone})
			if err != nil {
				t.Fatalf("a written event does not read: %v\n%s", err, written)
			}
			if len(again.Events) != 1 || again.Events[0].Uid != event.Uid || !again.Events[0].Start.Equal(event.Start) {
				t.Fatalf("a written event read back otherwise: %+v", again.Events)
			}
		}
	})
}

// Any bytes read as an invitation, or are refused, under mail_read's caps: its fields marshal, and none of them is the
// part's own content beyond the fields the model reads.
func FuzzCalendarInvitation(f *testing.F) {
	testCalendarIcsSeeds(f)
	args := testCalendarInvitationArgs(f)
	f.Fuzz(func(t *testing.T, content []byte) {
		invitation, err := CalendarParseInvitation(content, args)
		if err != nil {
			return
		}
		if args.Caps.MaxEventCount < len(invitation.Events) {
			t.Fatalf("%d events past the cap", len(invitation.Events))
		}
		if _, err := json.Marshal(invitation); err != nil {
			t.Fatalf("an invitation does not marshal: %v", err)
		}
	})
}
