//go:build !ios_extension && !sidecar_http

// A series moved in time (DESIGN-COMPUTE §23.8): an EXDATE and an override's RECURRENCE-ID name an occurrence by its
// start, so where a change moves the series' start, each moves with the occurrence it names. Left where they were they
// would name no occurrence, and a meeting taken out would stand again, or an occurrence changed alone would stand twice.
//
//	hour   an occurrence taken out or changed at the old hour is the one of its day at the new hour
//	day    a rule that names no day (weekly, monthly or yearly with no BY part) puts its occurrences on the start's own,
//	       which move by as many days as the start; any other rule keeps its days
//	own    an override at its occurrence's own time and length moves with it, one that was given a time of its own
//	       stays there; an RDATE is a date somebody added, and stays, as does an EXDATE that names one
//
// Nothing here logs.

package sidecar

import (
	"slices"
	"strings"
	"time"
)

// How a series' occurrences are read as wall clocks, their fields in UTC, and wall clocks as instants.
type calendarSeriesClock struct {
	wall    func(at time.Time) time.Time
	instant func(wall time.Time) time.Time
}

// The clock event's rule runs on: its sender's own zone where it names one, else its start's.
func calendarSeriesClockOf(event *CalendarEvent, caps *CalendarIcsCaps) *calendarSeriesClock {
	location := event.Start.Location()
	fields := func(at time.Time) time.Time {
		local := at.In(location)
		return time.Date(local.Year(), local.Month(), local.Day(), local.Hour(), local.Minute(), local.Second(), 0, time.UTC)
	}
	if zone := calendarIcsSenderZone(event); zone != nil {
		return &calendarSeriesClock{
			wall: func(at time.Time) time.Time {
				if wall, ok := zone.wallAt(at, caps); ok {
					return wall
				}
				return fields(at)
			},
			instant: func(wall time.Time) time.Time {
				return wall.Add(-time.Duration(zone.offsetAt(wall, caps)) * time.Second)
			},
		}
	}
	return &calendarSeriesClock{wall: fields, instant: func(wall time.Time) time.Time { return calendarIcsInZone(wall, location) }}
}

// Whether a rule's occurrences fall on its start's own day, so that they move by days as it does.
func calendarRuleFollowsStart(rule string) bool {
	follows := false
	for _, part := range strings.Split(strings.ToUpper(rule), ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		if strings.HasPrefix(name, "BY") {
			return false
		}
		if name == "FREQ" {
			follows = value == "WEEKLY" || value == "MONTHLY" || value == "YEARLY"
		}
	}
	return follows
}

// Moves event's exceptions and overrides with its start, moved from standing's; event's own lists are made anew, so
// standing keeps its. Nothing where the start stands or the event does not recur. caps bound the reading of a sender's
// zone.
func calendarSeriesMove(standing *CalendarEvent, event *CalendarEvent, caps *CalendarIcsCaps) {
	if standing.Recurrence == "" || event.Recurrence == "" || event.Start.Equal(standing.Start) && event.AllDay == standing.AllDay {
		return
	}
	before, after := calendarSeriesClockOf(standing, caps), calendarSeriesClockOf(event, caps)
	shift := after.wall(event.Start).Sub(before.wall(standing.Start))
	if !calendarRuleFollowsStart(event.Recurrence) {
		midnight := func(wall time.Time) time.Time { return wall.Truncate(24 * time.Hour) }
		shift -= midnight(after.wall(event.Start)).Sub(midnight(before.wall(standing.Start)))
	}
	moved := func(at time.Time) time.Time {
		if slices.ContainsFunc(standing.RecurrenceDates, at.Equal) {
			return at
		}
		return after.instant(before.wall(at).Add(shift))
	}
	exceptions := []time.Time{}
	for _, excluded := range standing.ExceptionDates {
		exceptions = append(exceptions, moved(excluded))
	}
	event.ExceptionDates = exceptions
	overrides := []*CalendarEvent{}
	for _, override := range standing.Overrides {
		if override == nil {
			continue
		}
		written := *override
		written.RecurrenceId = moved(override.RecurrenceId)
		if override.Start.Equal(override.RecurrenceId) && override.End.Sub(override.Start) == standing.End.Sub(standing.Start) {
			written.Start = written.RecurrenceId
			written.End = written.Start.Add(event.End.Sub(event.Start))
			written.AllDay, written.Zone = event.AllDay, event.Zone
		}
		overrides = append(overrides, &written)
	}
	event.Overrides = overrides
}
