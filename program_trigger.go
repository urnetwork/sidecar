//go:build !ios_extension && !sidecar_http

// The four program schedule forms (DESIGN-COMPUTE §29.10). The scheduler supplies its last fire or the
// initial activation. Wall-clock schedules follow the person's named zone, independent of the runner's clock.

package sidecar

import (
	"time"
	_ "time/tzdata"
)

// A parsed schedule. Immutable and safe for concurrent use.
type ProgramTrigger struct {
	programTriggerForm
	location *time.Location
}

// Accepts daily HH:MM, weekly mon,wed HH:MM, every Nh or once YYYY-MM-DD HH:MM. The caller resolves
// the person's default zone at setup. Local would silently change meaning on another runner.
// A nil settings reads DefaultProgramSettings(). The runner's range applies inside the protocol's.
func ParseProgramTrigger(trigger string, zone string, settings *ProgramSettings) (*ProgramTrigger, error) {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	protocol := DefaultProgramActionSettings()
	form, err := parseProgramTriggerForm(trigger, zone, max(settings.EveryMinHours, protocol.TriggerEveryMinHours),
		min(settings.EveryMaxHours, protocol.TriggerEveryMaxHours))
	if err != nil {
		return nil, err
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		return nil, ErrProgramTriggerInvalid
	}
	return &ProgramTrigger{programTriggerForm: *form, location: location}, nil
}

// The signed window length, or zero to use the program's deadline rules.
// Clock differences are measured on a neutral calendar. The actual start
// gets the full duration over a clock change or a late catch-up (QD-1980).
func (self *ProgramTrigger) Window() time.Duration {
	return self.window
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
