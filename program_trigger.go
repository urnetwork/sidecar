//go:build !ios_extension && !sidecar_http

// The four program schedule forms (DESIGN-COMPUTE §29.10). The scheduler supplies its last fire or the
// initial activation. Wall-clock schedules follow the person's named zone, independent of the runner's clock.

package sidecar

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

// A malformed schedule, an unknown zone or an interval outside the configured range.
var ErrProgramTriggerInvalid = errors.New("invalid program trigger")

// A parsed schedule. Immutable and safe for concurrent use.
type ProgramTrigger struct {
	location *time.Location
	interval time.Duration
	// Civil fields use a neutral calendar so even a date skipped in location can be represented.
	date   *time.Time
	days   [7]bool
	hour   int
	minute int
}

// Accepts daily HH:MM, weekly mon,wed HH:MM, every Nh or once YYYY-MM-DD HH:MM. The caller resolves
// the person's default zone at setup. Local would silently change meaning on another runner.
func ParseProgramTrigger(trigger string, zone string, settings *ProgramSettings) (*ProgramTrigger, error) {
	if zone == "" || strings.EqualFold(zone, "Local") || strings.EqualFold(zone, "localtime") ||
		strings.Contains(zone, ".") || strings.Contains(zone, "//") {
		return nil, ErrProgramTriggerInvalid
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		return nil, ErrProgramTriggerInvalid
	}
	parsed := &ProgramTrigger{location: location}
	form, value, ok := strings.Cut(trigger, " ")
	if !ok {
		return nil, ErrProgramTriggerInvalid
	}
	switch form {
	case "every":
		if settings == nil {
			settings = DefaultProgramSettings()
		}
		number, found := strings.CutSuffix(value, "h")
		hours, err := strconv.Atoi(number)
		if !found || err != nil || hours < 1 || strconv.Itoa(hours) != number ||
			hours < settings.EveryMinHours || settings.EveryMaxHours < hours ||
			math.MaxInt64/int64(time.Hour) < int64(hours) {
			return nil, ErrProgramTriggerInvalid
		}
		parsed.interval = time.Duration(hours) * time.Hour
		return parsed, nil
	case "daily":
		for day := range parsed.days {
			parsed.days[day] = true
		}
	case "weekly":
		var names string
		names, value, _ = strings.Cut(value, " ")
		for name := range strings.SplitSeq(names, ",") {
			day, ok := programTriggerDay(name)
			if !ok || parsed.days[day] {
				return nil, ErrProgramTriggerInvalid
			}
			parsed.days[day] = true
		}
	case "once":
		var date string
		date, value, _ = strings.Cut(value, " ")
		day, err := time.Parse(time.DateOnly, date)
		if err != nil || day.Year() < 1 {
			return nil, ErrProgramTriggerInvalid
		}
		parsed.date = &day
	default:
		return nil, ErrProgramTriggerInvalid
	}
	at, err := time.Parse("15:04", value)
	if err != nil || len(value) != len("15:04") {
		return nil, ErrProgramTriggerInvalid
	}
	parsed.hour, parsed.minute = at.Hour(), at.Minute()
	return parsed, nil
}

// The three-letter day names in weekday order.
func programTriggerDay(name string) (time.Weekday, bool) {
	for day, short := range [...]string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"} {
		if short == name {
			return time.Weekday(day), true
		}
	}
	return 0, false
}

// The first fire strictly after the supplied instant, or false for an exhausted one-time trigger.
// An hourly interval measures elapsed time from the previous fire. A calendar trigger fires once
// on a matching local date, including when the clocks move back.
func (self *ProgramTrigger) Next(after time.Time) (time.Time, bool) {
	if self == nil || self.location == nil {
		return time.Time{}, false
	}
	if self.interval > 0 {
		return after.In(self.location).Add(self.interval), true
	}
	if self.date != nil {
		if at := self.fireOn(*self.date); at.After(after) {
			return at, true
		}
		return time.Time{}, false
	}
	year, month, day := after.In(self.location).Date()
	date := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	// Include the same weekday next week if today's fire already passed.
	for range len(self.days) + 1 {
		if self.days[date.Weekday()] {
			if at := self.fireOn(date); at.After(after) {
				return at, true
			}
		}
		date = date.AddDate(0, 0, 1)
	}
	return time.Time{}, false
}

// Search offset periods from the earliest possible instant. This chooses the first occurrence
// of a repeated minute. For a skipped minute the new period starts after the requested wall time,
// so use the first full minute there, even for a half-hour change or a skipped date.
func (self *ProgramTrigger) fireOn(date time.Time) time.Time {
	wall := time.Date(date.Year(), date.Month(), date.Day(), self.hour, self.minute, 0, 0, time.UTC)
	start := wall.AddDate(0, 0, -1).In(self.location)
	for {
		_, offset := start.Zone()
		at := wall.Add(-time.Duration(offset) * time.Second).In(self.location)
		if at.Before(start) {
			if second := start.Second(); second != 0 {
				return start.Add(time.Minute - time.Duration(second)*time.Second)
			}
			return start
		}
		_, end := start.ZoneBounds()
		// Beyond the zone's transition table a synthetic year boundary may equal start.
		if end.IsZero() || at.Before(end) || !end.After(start) {
			return at
		}
		start = end
	}
}
