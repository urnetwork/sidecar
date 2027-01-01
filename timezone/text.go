// Read and write instants at the local offset for their date.

package timezone

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var (
	ErrTime = errors.New("a time is like 2026-12-29T09:12:00-06:00, and a day like 2026-12-29")
	// The hour that the clocks have twice in autumn, or skip in spring. The error that wraps it names the times there are.
	ErrTimeOffset = errors.New("which time is meant")
)

// A time as it is written for a person and for a model, to the second, "" for the zero time.
func Text(at time.Time, zone *time.Location) string {
	if at.IsZero() {
		return ""
	}
	return at.In(zone).Format(time.RFC3339)
}

// The first moment of a day, which isn't midnight where the clocks skip that hour.
func DayStart(year int, month time.Month, day int, zone *time.Location) time.Time {
	utc := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	if times := timesOf(utc, zone); 0 < len(times) {
		return times[0]
	}
	return skippedTo(utc, zone)
}

// Longer than any offset from UTC, and shorter than the time between two changes of a zone's clocks.
const changeWait = 48 * time.Hour

// The moments at which the clocks of a zone show what utc shows: one, two in the hour that comes twice in autumn, the
// earlier first, and none in the hour that they skip in spring.
func timesOf(utc time.Time, zone *time.Location) []time.Time {
	times := []time.Time{}
	for _, wait := range []time.Duration{-changeWait, changeWait} {
		_, offset := utc.Add(wait).In(zone).Zone()
		at := utc.Add(-time.Duration(offset) * time.Second).In(zone)
		if _, has := at.Zone(); has == offset && (len(times) == 0 || !times[0].Equal(at)) {
			times = append(times, at)
		}
	}
	return times
}

// The moment that the clocks are moved over what utc shows, which they skip.
func skippedTo(utc time.Time, zone *time.Location) time.Time {
	start, _ := utc.Add(changeWait).In(zone).ZoneBounds()
	return start
}

// The whole numbers that are taken for milliseconds: of the years 2001 to 2286, so that none is a count of seconds or a
// year.
const (
	millisMin = 1_000_000_000_000
	millisEnd = 10_000_000_000_000
)

// A time that a person or a model gave, the zero time for "". One with an offset or a Z is that moment, one without is
// by the zone's clocks, and a day is its first moment, or its last where isEnd. ErrTimeOffset for one that the clocks
// have twice or not at all, ErrTime for any other text.
func Parse(text string, isEnd bool, zone *time.Location) (time.Time, error) {
	text = strings.ToUpper(strings.TrimSpace(text))
	if text == "" {
		return time.Time{}, nil
	}
	if at, err := time.Parse(time.RFC3339Nano, text); err == nil {
		return at, nil
	}
	if day, err := time.Parse(time.DateOnly, text); err == nil {
		if isEnd {
			next := day.AddDate(0, 0, 1)
			return DayStart(next.Year(), next.Month(), next.Day(), zone).Add(-time.Nanosecond), nil
		}
		return DayStart(day.Year(), day.Month(), day.Day(), zone), nil
	}
	if millis, err := strconv.ParseInt(text, 10, 64); err == nil && millisMin <= millis && millis < millisEnd {
		return time.UnixMilli(millis).In(zone), nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02T15:04", time.DateTime, "2006-01-02 15:04"} {
		utc, err := time.Parse(layout, text)
		if err != nil {
			continue
		}
		switch times := timesOf(utc, zone); len(times) {
		case 1:
			return times[0], nil
		case 2:
			return time.Time{}, fmt.Errorf("%w: on that day, %s comes twice in %s, first as %s and then as %s", ErrTimeOffset, utc.Format("15:04"), Name(zone),
				Text(times[0], zone), Text(times[1], zone))
		default:
			return time.Time{}, fmt.Errorf("%w: on that day, the clocks of %s skip %s, and go on at %s", ErrTimeOffset, Name(zone), utc.Format("15:04"),
				Text(skippedTo(utc, zone), zone))
		}
	}
	return time.Time{}, ErrTime
}

// A zone's name in a sentence.
func Name(zone *time.Location) string {
	if zone == time.Local {
		return "this device's time zone"
	}
	return zone.String()
}
