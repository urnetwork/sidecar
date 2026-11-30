//go:build !ios_extension && !sidecar_http

// Recurrences (DESIGN-COMPUTE §23.7's iCalendar row, §23.8's recurrence; MAILCAL-M13-02). teambition/rrule-go expands
// them, and nothing reaches it but through this file, since it parses the RRULE of anyone's invitation and has been
// unmaintained since 2023 (§23.7: "vendored, fuzzed, and run under a cap of 10,000 instances a series"):
//
//   - calendarRecurrenceOption reads a rule and holds it to RFC 5545 before rrule-go builds it: each part once, no
//     part RFC 5545 does not define (rrule-go's BYEASTER among them), COUNT and UNTIL not both, BYWEEKNO only yearly,
//     BYYEARDAY never daily, weekly or monthly, BYMONTHDAY never weekly, a numbered BYDAY only monthly or yearly,
//     BYSETPOS only beside another BY part, a COUNT that is not negative (rrule-go reads one as no end), an INTERVAL
//     within the caps, and each BY list without repeats. Two guards follow for what rrule-go cannot end on its own: a
//     sub-daily rule whose BYHOUR, BYMINUTE or BYSECOND its INTERVAL can never reach from its start (rrule-go v1.8.2
//     loops forever there), refused by the reach of the interval's step through the day; and a daily or sub-daily rule
//     whose day filters no date matches (rrule-go would iterate to the year 9999), refused by trying them over a leap
//     year and a common year.
//   - calendarRecurrenceVisit pulls instances under the instance cap and turns a panic into invalid input.
//   - CalendarExpand gives a series' instances in a window: the rule's, with EXDATEs taken out, RDATEs added and
//     RECURRENCE-ID overrides in place of the instances they replace. A rule with no COUNT, yearly to daily, starts
//     its iteration whole periods before the window, its implicit parts made explicit first, so a long series reaches
//     the window without spending the cap on years of instances before it; a sub-daily one starts at its start, the cap
//     bounding it.
//   - CalendarRecurrenceWriteCheck holds an agent's rule to §23.8's subset (FREQ, INTERVAL, COUNT or UNTIL, BYDAY,
//     BYMONTHDAY), refusing the rest as invalid_event; FREQ daily to yearly, a reading, since a calendar event does not
//     recur by the hour and the providers' calendars do not offer it.
//   - CalendarRecurrenceWords says a rule in English, for the model and the cards ("every 2 weeks on Monday and
//     Wednesday, 10 times").
//
// Rules count local time (RFC 5545 §3.3.10), so rrule-go expands the start's wall clock, read in UTC, where no
// transition moves it, and each instance becomes an instant in the start's zone by calendarIcsInZone: a wall time
// that occurs twice in an overlap is its first occurrence, and one a gap skips is read at the offset before the gap
// (§3.3.5), so a 02:30 daily meeting on the spring-forward day is at 03:30. An UNTIL with Z is an instant, read as the
// start's zone's wall clock at it; a local one reads in the start's zone, so an UNTIL written in another zone than the
// start compares as the instant it names; a date UNTIL ends at that date's end (inclusive, as a date-valued series
// reads it).
//
// third_party/rrule-go holds rrule-go v1.8.2's source, which no module replaces yet: the fix track rrule-go-replace lands
// the replace in every module (mailcal-m13-01-rrule-go-vendoring, QD-1469). Until it does, every build links that release
// from the module proxy, the same bytes go.sum pins, and the guards here are what keep it bounded.

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/teambition/rrule-go"
)

// RFC 5545's weekday codes and English names by time.Weekday: identifiers.
var (
	calendarRecurrenceWeekdayCodes = [7]string{"SU", "MO", "TU", "WE", "TH", "FR", "SA"}
	calendarRecurrenceWeekdayNames = [7]string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}
)

// The last wall-clock instant a rule with neither COUNT nor UNTIL is expanded to: rrule-go's last year, 9999, a fact of
// the calendar arithmetic it does.
var calendarRecurrenceHorizon = time.Date(rrule.MAXYEAR, time.December, 31, 23, 59, 59, 0, time.UTC)

// The rule parts RFC 5545 defines (§3.3.10): identifiers.
var calendarRecurrenceRuleParts = []string{
	"FREQ", "UNTIL", "COUNT", "INTERVAL", "BYSECOND", "BYMINUTE", "BYHOUR", "BYDAY", "BYMONTHDAY", "BYYEARDAY",
	"BYWEEKNO", "BYMONTH", "BYSETPOS", "WKST",
}

// The parts an agent's write may give (§23.8's schema): identifiers.
var calendarRecurrenceWriteParts = []string{"FREQ", "INTERVAL", "COUNT", "UNTIL", "BYDAY", "BYMONTHDAY"}

// A recurrence that does not hold to RFC 5545 or the caps, or that rrule-go cannot end on: the series is read as its
// first instance alone by a caller that shows it, and refused by one that writes it.
var ErrCalendarRecurrenceInvalid = errors.New("recurrence refused")

// A rule's parts by name, its text uppercased (RFC 5545 reads rule parts without regard to case), each part once. The
// text without its RRULE: prefix, uppercased.
func calendarRecurrenceParts(rule string, maxByteCount int) (map[string]string, string, error) {
	rule = strings.ToUpper(strings.TrimSpace(rule))
	rule = strings.TrimPrefix(rule, "RRULE:")
	if rule == "" || (0 < maxByteCount && maxByteCount < len(rule)) {
		return nil, "", fmt.Errorf("%w: a rule that is empty or too long", ErrCalendarRecurrenceInvalid)
	}
	// rrule-go reads a line break as a DTSTART line before the rule: no control character is taken
	if strings.ContainsFunc(rule, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return nil, "", fmt.Errorf("%w: a rule with a control character", ErrCalendarRecurrenceInvalid)
	}
	parts := map[string]string{}
	for _, part := range strings.Split(rule, ";") {
		key, value, found := strings.Cut(part, "=")
		if !found || value == "" || !slices.Contains(calendarRecurrenceRuleParts, key) {
			return nil, "", fmt.Errorf("%w: a rule part RFC 5545 does not define", ErrCalendarRecurrenceInvalid)
		}
		if _, seen := parts[key]; seen {
			return nil, "", fmt.Errorf("%w: a rule part given twice", ErrCalendarRecurrenceInvalid)
		}
		parts[key] = value
	}
	if parts["FREQ"] == "" {
		return nil, "", fmt.Errorf("%w: a rule without FREQ", ErrCalendarRecurrenceInvalid)
	}
	return parts, rule, nil
}

// values with repeats taken out, in order.
func calendarRecurrenceUniqueInts(values []int) []int {
	unique := []int{}
	for _, value := range values {
		if !slices.Contains(unique, value) {
			unique = append(unique, value)
		}
	}
	return unique
}

// weekdays with repeats taken out, in order.
func calendarRecurrenceUniqueWeekdays(weekdays []rrule.Weekday) []rrule.Weekday {
	unique := []rrule.Weekday{}
	for _, weekday := range weekdays {
		if !slices.ContainsFunc(unique, func(seen rrule.Weekday) bool { return seen.Day() == weekday.Day() && seen.N() == weekday.N() }) {
			unique = append(unique, weekday)
		}
	}
	return unique
}

// rrule-go's weekday index (Monday 0) as time's.
func calendarRecurrenceWeekdayOf(weekday rrule.Weekday) time.Weekday {
	return time.Weekday((weekday.Day() + 1) % 7)
}

// A time's wall-clock fields read in UTC: what rrule-go expands, since RFC 5545's rules count local time, and a zone's
// transitions would otherwise move its instants (each instance goes back through calendarIcsInZone).
func calendarRecurrenceWall(at time.Time) time.Time {
	return time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), at.Minute(), at.Second(), at.Nanosecond(), time.UTC)
}

// The greatest common divisor of two positive integers.
func calendarRecurrenceGcd(a int, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

// rule read for a series starting at dtstart, held to RFC 5545 and the caps: see the file header. The option it answers
// counts wall-clock time (calendarRecurrenceWall): its DTSTART and UNTIL are the zone's wall clock read in UTC, and so
// is every instance it gives. allDay reads a date UNTIL as that day's midnight, the series' own instants; otherwise as
// that day's end.
func calendarRecurrenceOption(rule string, dtstart time.Time, allDay bool, caps *CalendarIcsCaps) (option *rrule.ROption, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			option, err = nil, fmt.Errorf("%w: rrule-go failed on the rule", ErrCalendarRecurrenceInvalid)
		}
	}()
	parts, normalized, err := calendarRecurrenceParts(rule, caps.MaxLineByteCount)
	if err != nil {
		return nil, err
	}
	if parts["COUNT"] != "" && parts["UNTIL"] != "" {
		return nil, fmt.Errorf("%w: a rule with both COUNT and UNTIL", ErrCalendarRecurrenceInvalid)
	}
	option, err = rrule.StrToROptionInLocation(normalized, dtstart.Location())
	if err != nil {
		return nil, fmt.Errorf("%w: a rule rrule-go does not read", ErrCalendarRecurrenceInvalid)
	}
	switch {
	case option.Count < 0:
		return nil, fmt.Errorf("%w: a negative COUNT", ErrCalendarRecurrenceInvalid)
	case option.Interval < 0 || caps.MaxInterval < option.Interval:
		return nil, fmt.Errorf("%w: an INTERVAL past %d", ErrCalendarRecurrenceInvalid, caps.MaxInterval)
	case 0 < len(option.Byeaster):
		return nil, fmt.Errorf("%w: BYEASTER, which RFC 5545 does not define", ErrCalendarRecurrenceInvalid)
	case 0 < len(option.Byweekno) && option.Freq != rrule.YEARLY:
		return nil, fmt.Errorf("%w: BYWEEKNO in a rule that is not yearly", ErrCalendarRecurrenceInvalid)
	case 0 < len(option.Byyearday) && (option.Freq == rrule.DAILY || option.Freq == rrule.WEEKLY || option.Freq == rrule.MONTHLY):
		return nil, fmt.Errorf("%w: BYYEARDAY in a daily, weekly or monthly rule", ErrCalendarRecurrenceInvalid)
	case 0 < len(option.Bymonthday) && option.Freq == rrule.WEEKLY:
		return nil, fmt.Errorf("%w: BYMONTHDAY in a weekly rule", ErrCalendarRecurrenceInvalid)
	case 0 < len(option.Bysetpos) && len(option.Bysecond)+len(option.Byminute)+len(option.Byhour)+len(option.Byweekday)+
		len(option.Bymonthday)+len(option.Byyearday)+len(option.Byweekno)+len(option.Bymonth) == 0:
		return nil, fmt.Errorf("%w: BYSETPOS without another BY part", ErrCalendarRecurrenceInvalid)
	}
	for _, weekday := range option.Byweekday {
		if weekday.N() != 0 && (option.Freq != rrule.MONTHLY && option.Freq != rrule.YEARLY || 0 < len(option.Byweekno)) {
			return nil, fmt.Errorf("%w: a numbered BYDAY outside a monthly or yearly rule", ErrCalendarRecurrenceInvalid)
		}
	}
	option.Bysecond = calendarRecurrenceUniqueInts(option.Bysecond)
	option.Byminute = calendarRecurrenceUniqueInts(option.Byminute)
	option.Byhour = calendarRecurrenceUniqueInts(option.Byhour)
	option.Bymonthday = calendarRecurrenceUniqueInts(option.Bymonthday)
	option.Byyearday = calendarRecurrenceUniqueInts(option.Byyearday)
	option.Byweekno = calendarRecurrenceUniqueInts(option.Byweekno)
	option.Bymonth = calendarRecurrenceUniqueInts(option.Bymonth)
	option.Bysetpos = calendarRecurrenceUniqueInts(option.Bysetpos)
	option.Byweekday = calendarRecurrenceUniqueWeekdays(option.Byweekday)
	// expanded in wall-clock time: the start's fields, and UNTIL's in the start's zone (an UNTIL with Z, or written for
	// another zone, is the instant it names, read here as the start's zone's wall clock at that instant)
	option.Dtstart = calendarRecurrenceWall(dtstart)
	if !option.Until.IsZero() {
		option.Until = calendarRecurrenceWall(option.Until.In(dtstart.Location()))
	}
	if until := parts["UNTIL"]; until != "" && len(until) == len(calendarIcsDateLayout) && !allDay {
		// a date UNTIL on a timed series: through that day's end
		option.Until = option.Until.AddDate(0, 0, 1).Add(-time.Second)
	}
	if err := calendarRecurrenceReachable(option); err != nil {
		return nil, err
	}
	if err := calendarRecurrenceDaysMatch(option, caps.DayCycleCount); err != nil {
		return nil, err
	}
	// a rule rrule-go refuses on its own bounds is refused here too, before any iteration
	if _, err := rrule.NewRRule(*option); err != nil {
		return nil, fmt.Errorf("%w: a rule outside RFC 5545's bounds", ErrCalendarRecurrenceInvalid)
	}
	return option, nil
}

// Whether a sub-daily rule's step reaches its BYHOUR, BYMINUTE and BYSECOND from its start: the times of day it can
// stand at are its start's second of the day plus multiples of gcd(interval in seconds, a day), and one of them must be
// a time the BY parts allow. rrule-go v1.8.2 loops forever on a rule where none is.
func calendarRecurrenceReachable(option *rrule.ROption) error {
	var unit int
	switch option.Freq {
	case rrule.HOURLY:
		unit = 3600
	case rrule.MINUTELY:
		unit = 60
	case rrule.SECONDLY:
		unit = 1
	default:
		return nil
	}
	if len(option.Byhour) == 0 && (option.Freq == rrule.HOURLY || len(option.Byminute) == 0) &&
		(option.Freq != rrule.SECONDLY || len(option.Bysecond) == 0) {
		return nil
	}
	interval := max(1, option.Interval)
	day := 24 * 3600
	step := calendarRecurrenceGcd(interval*unit%day, day)
	if step == 0 {
		step = day
	}
	start := option.Dtstart.Hour()*3600 + option.Dtstart.Minute()*60 + option.Dtstart.Second()
	allowed := func(values []int, value int) bool { return len(values) == 0 || slices.Contains(values, value) }
	for second := start % step; second < day; second += step {
		hour, minute, secondOfMinute := second/3600, second%3600/60, second%60
		// an hourly rule keeps its start's minute and second, a minutely rule its second
		if option.Freq == rrule.HOURLY && (minute != option.Dtstart.Minute() || secondOfMinute != option.Dtstart.Second()) {
			continue
		}
		if option.Freq == rrule.MINUTELY && secondOfMinute != option.Dtstart.Second() {
			continue
		}
		if allowed(option.Byhour, hour) && (option.Freq == rrule.HOURLY || allowed(option.Byminute, minute)) &&
			(option.Freq != rrule.SECONDLY || allowed(option.Bysecond, secondOfMinute)) {
			return nil
		}
	}
	return fmt.Errorf("%w: a sub-daily rule whose interval never reaches its BY times", ErrCalendarRecurrenceInvalid)
}

// Whether some date matches a daily or sub-daily rule's day filters (BYMONTH, BYMONTHDAY and BYYEARDAY): rrule-go
// iterates such a rule to the year 9999 when none does. The dates tried are a leap year's and a common year's, which name
// every month, day of the month and day of the year; an unnumbered BYDAY never decides it, since every date falls on
// every weekday within the 400-year cycle, and the iteration that finds the match stays within a few decades of days.
// Yearly, monthly and weekly rules iterate a few thousand periods at most there, so they are left to rrule-go.
func calendarRecurrenceDaysMatch(option *rrule.ROption, cycleCount int) error {
	if option.Freq < rrule.DAILY || len(option.Bymonth)+len(option.Bymonthday)+len(option.Byyearday) == 0 {
		return nil
	}
	day := time.Date(2000, time.January, 1, 12, 0, 0, 0, time.UTC)
	for range max(0, cycleCount) {
		year, month, dayOfMonth := day.Date()
		daysInMonth := time.Date(year, month+1, 0, 12, 0, 0, 0, time.UTC).Day()
		yearDay := day.YearDay()
		daysInYear := time.Date(year, time.December, 31, 12, 0, 0, 0, time.UTC).YearDay()
		match := (len(option.Bymonth) == 0 || slices.Contains(option.Bymonth, int(month))) &&
			(len(option.Bymonthday) == 0 || slices.Contains(option.Bymonthday, dayOfMonth) || slices.Contains(option.Bymonthday, dayOfMonth-daysInMonth-1)) &&
			(len(option.Byyearday) == 0 || slices.Contains(option.Byyearday, yearDay) || slices.Contains(option.Byyearday, yearDay-daysInYear-1))
		if match {
			return nil
		}
		day = day.AddDate(0, 0, 1)
	}
	return fmt.Errorf("%w: day filters no date matches", ErrCalendarRecurrenceInvalid)
}

// Pulls option's instances in order, at most maxCount, each to visit until it answers false: whether the cap stopped
// it, and ErrCalendarRecurrenceInvalid where rrule-go panicked or refused the rule.
func calendarRecurrenceVisit(option *rrule.ROption, maxCount int, visit func(instance time.Time) bool) (capped bool, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			capped, err = false, fmt.Errorf("%w: rrule-go failed on the rule", ErrCalendarRecurrenceInvalid)
		}
	}()
	bounded := *option
	if bounded.Until.IsZero() && bounded.Count == 0 {
		// rrule-go ends a rule with neither at its start plus the longest Duration, about 292 years, so an
		// observance from 1601 would stop in 1893: the calendar's last year stands in for no end
		bounded.Until = calendarRecurrenceHorizon
	}
	rule, err := rrule.NewRRule(bounded)
	if err != nil {
		return false, fmt.Errorf("%w: a rule outside RFC 5545's bounds", ErrCalendarRecurrenceInvalid)
	}
	next := rule.Iterator()
	for count := 0; count < maxCount; count += 1 {
		instance, ok := next()
		if !ok || !visit(instance) {
			return false, nil
		}
	}
	return true, nil
}

// The rule with the parts rrule-go derives from its start made explicit (a yearly rule's month and day, a monthly
// rule's day, a weekly rule's weekday, a daily or slower rule's time of day), so its start may move by whole periods.
func calendarRecurrenceExplicit(option *rrule.ROption) {
	start := option.Dtstart
	if len(option.Byweekno)+len(option.Byyearday)+len(option.Bymonthday)+len(option.Byweekday)+len(option.Byeaster) == 0 {
		switch option.Freq {
		case rrule.YEARLY:
			if len(option.Bymonth) == 0 {
				option.Bymonth = []int{int(start.Month())}
			}
			option.Bymonthday = []int{start.Day()}
		case rrule.MONTHLY:
			option.Bymonthday = []int{start.Day()}
		case rrule.WEEKLY:
			option.Byweekday = []rrule.Weekday{[7]rrule.Weekday{rrule.SU, rrule.MO, rrule.TU, rrule.WE, rrule.TH, rrule.FR, rrule.SA}[start.Weekday()]}
		}
	}
	if option.Freq < rrule.HOURLY {
		if len(option.Byhour) == 0 {
			option.Byhour = []int{start.Hour()}
		}
		if len(option.Byminute) == 0 {
			option.Byminute = []int{start.Minute()}
		}
		if len(option.Bysecond) == 0 {
			option.Bysecond = []int{start.Second()}
		}
	}
}

// Moves a rule with no COUNT, yearly to daily, to start whole periods before target, a wall-clock time as the rule's,
// at the start of a period, its implicit parts made explicit first: the instances from target on are the rule's own,
// and none before it is spent.
func calendarRecurrenceAdvance(option *rrule.ROption, target time.Time) {
	if 0 < option.Count || rrule.DAILY < option.Freq || !option.Dtstart.Before(target) {
		return
	}
	start := option.Dtstart
	location := start.Location()
	target = target.In(location)
	interval := max(1, option.Interval)
	var moved time.Time
	switch option.Freq {
	case rrule.YEARLY:
		periods := (target.Year()-start.Year())/interval - 1
		if periods <= 0 {
			return
		}
		moved = time.Date(start.Year()+periods*interval, time.January, 1, 0, 0, 0, 0, location)
	case rrule.MONTHLY:
		months := (target.Year()*12 + int(target.Month())) - (start.Year()*12 + int(start.Month()))
		periods := months/interval - 1
		if periods <= 0 {
			return
		}
		moved = time.Date(start.Year(), start.Month()+time.Month(periods*interval), 1, 0, 0, 0, 0, location)
	case rrule.WEEKLY:
		// by Unix seconds, which a span of centuries does not saturate as a Duration does
		days := int((target.Unix() - start.Unix()) / (24 * 3600))
		periods := days/(7*interval) - 1
		if periods <= 0 {
			return
		}
		day := start.AddDate(0, 0, periods*interval*7)
		moved = time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, location)
	case rrule.DAILY:
		days := int((target.Unix() - start.Unix()) / (24 * 3600))
		periods := days/interval - 1
		if periods <= 0 {
			return
		}
		day := start.AddDate(0, 0, periods*interval)
		moved = time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, location)
	default:
		return
	}
	calendarRecurrenceExplicit(option)
	option.Dtstart = moved
}

// What an expansion takes.
type CalendarExpandArgs struct {
	// The window: instances that start before End and end after Start, or start at Start for one with no length.
	Start time.Time
	End   time.Time
	// The instance cap and the rule bounds (CalendarSettings' SeriesInstanceMaxCount, RecurrenceIntervalMax and
	// RecurrenceDayCycleCount, through NewCalendarIcsCaps).
	Caps *CalendarIcsCaps
}

// One instance of a series in a window.
type CalendarInstance struct {
	Start time.Time
	End   time.Time
	// The start the series gives the instance, its RECURRENCE-ID: Start unless an override moved it.
	RecurrenceId time.Time
	// The override in its place; nil for the series' own instance.
	Override *CalendarEvent
}

// A series' instances in a window, sorted by start, and whether the cap ended the expansion before the window did.
type CalendarExpansion struct {
	Instances []*CalendarInstance
	Capped    bool
}

// The instances of event in the window: see the file header. An event that does not recur is its own one instance where
// it overlaps the window. ErrCalendarRecurrenceInvalid for a rule this file refuses or rrule-go fails on.
func CalendarExpand(event *CalendarEvent, args *CalendarExpandArgs) (expansion *CalendarExpansion, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			expansion, err = nil, fmt.Errorf("%w: the expansion failed", ErrCalendarRecurrenceInvalid)
		}
	}()
	if event == nil || args == nil || args.Caps == nil || !args.Start.Before(args.End) {
		return nil, fmt.Errorf("%w: an expansion without its event, caps or window", ErrCalendarRecurrenceInvalid)
	}
	duration := event.End.Sub(event.Start)
	days := 0
	if event.AllDay {
		startYear, startMonth, startDay := event.Start.Date()
		endYear, endMonth, endDay := event.End.Date()
		days = int(time.Date(endYear, endMonth, endDay, 12, 0, 0, 0, time.UTC).Sub(time.Date(startYear, startMonth, startDay, 12, 0, 0, 0, time.UTC)).Hours() / 24)
	}
	endOf := func(start time.Time) time.Time {
		if event.AllDay {
			return start.AddDate(0, 0, days)
		}
		return start.Add(duration)
	}
	overlaps := func(start time.Time, end time.Time) bool {
		if !start.Before(args.End) {
			return false
		}
		if end.Equal(start) {
			return !start.Before(args.Start)
		}
		return end.After(args.Start)
	}
	excluded := map[int64]bool{}
	for _, date := range event.ExceptionDates {
		excluded[date.Unix()] = true
	}
	overridden := map[int64]bool{}
	for _, override := range event.Overrides {
		if override != nil && !override.RecurrenceId.IsZero() {
			overridden[override.RecurrenceId.Unix()] = true
		}
	}
	expansion = &CalendarExpansion{Instances: []*CalendarInstance{}}
	add := func(start time.Time) {
		if excluded[start.Unix()] || overridden[start.Unix()] {
			return
		}
		if end := endOf(start); overlaps(start, end) {
			expansion.Instances = append(expansion.Instances, &CalendarInstance{Start: start, End: end, RecurrenceId: start})
		}
	}
	if event.Recurrence == "" {
		add(event.Start)
	} else {
		option, err := calendarRecurrenceOption(event.Recurrence, event.Start, event.AllDay, args.Caps)
		if err != nil {
			return nil, err
		}
		// iterate from whole periods before the earliest start whose instance could reach the window
		location := event.Start.Location()
		reach := args.Start.Add(-duration)
		if event.AllDay {
			reach = args.Start.AddDate(0, 0, -days-1)
		}
		calendarRecurrenceAdvance(option, calendarRecurrenceWall(reach.In(location)))
		capped, err := calendarRecurrenceVisit(option, args.Caps.MaxInstanceCount, func(wall time.Time) bool {
			instance := calendarIcsInZone(wall, location)
			if !instance.Before(args.End) {
				return false
			}
			add(instance)
			return true
		})
		if err != nil {
			return nil, err
		}
		expansion.Capped = capped
	}
	for _, date := range event.RecurrenceDates {
		add(date)
	}
	for _, override := range event.Overrides {
		if override == nil || override.RecurrenceId.IsZero() || override.Status == "CANCELLED" || !overlaps(override.Start, override.End) {
			continue
		}
		expansion.Instances = append(expansion.Instances, &CalendarInstance{
			Start: override.Start, End: override.End, RecurrenceId: override.RecurrenceId, Override: override,
		})
	}
	slices.SortStableFunc(expansion.Instances, func(a *CalendarInstance, b *CalendarInstance) int {
		if order := a.Start.Compare(b.Start); order != 0 {
			return order
		}
		return a.RecurrenceId.Compare(b.RecurrenceId)
	})
	expansion.Instances = slices.CompactFunc(expansion.Instances, func(a *CalendarInstance, b *CalendarInstance) bool {
		return a.Start.Equal(b.Start) && a.RecurrenceId.Equal(b.RecurrenceId)
	})
	if max(0, args.Caps.MaxInstanceCount) < len(expansion.Instances) {
		expansion.Instances = expansion.Instances[:max(0, args.Caps.MaxInstanceCount)]
		expansion.Capped = true
	}
	return expansion, nil
}

// Holds an agent's rule to §23.8's subset: FREQ daily to yearly, INTERVAL, COUNT or UNTIL, BYDAY and BYMONTHDAY, and
// whatever RFC 5545 asks of those; every other part, and a rule this file refuses, is ErrCalendarEventInvalid.
func CalendarRecurrenceWriteCheck(rule string, settings *CalendarSettings) error {
	refuse := func(message string) error {
		return fmt.Errorf("%w: %s", ErrCalendarEventInvalid, message)
	}
	caps := NewCalendarIcsCaps(settings, 0, 0)
	parts, _, err := calendarRecurrenceParts(rule, caps.MaxLineByteCount)
	if err != nil {
		return refuse("a recurrence that does not read")
	}
	for key := range parts {
		if !slices.Contains(calendarRecurrenceWriteParts, key) {
			return refuse("a recurrence part beyond FREQ, INTERVAL, COUNT or UNTIL, BYDAY and BYMONTHDAY")
		}
	}
	switch parts["FREQ"] {
	case "DAILY", "WEEKLY", "MONTHLY", "YEARLY":
	default:
		return refuse("a recurrence more often than daily")
	}
	if count := parts["COUNT"]; count != "" {
		if value, err := strconv.Atoi(count); err != nil || value < 1 {
			return refuse("a COUNT that is not a positive number")
		}
	}
	if interval := parts["INTERVAL"]; interval != "" {
		if value, err := strconv.Atoi(interval); err != nil || value < 1 {
			return refuse("an INTERVAL that is not a positive number")
		}
	}
	// the rule against a fixed start, for everything RFC 5545 and the guards ask of it
	if _, err := calendarRecurrenceOption(rule, time.Date(2026, time.January, 5, 9, 0, 0, 0, time.UTC), false, caps); err != nil {
		return refuse("a recurrence outside RFC 5545 or the caps")
	}
	return nil
}

// English ordinals for a day of the month or an occurrence: identifiers of the words.
func calendarRecurrenceOrdinal(number int) string {
	words := map[int]string{1: "first", 2: "second", 3: "third", 4: "fourth", 5: "fifth"}
	if word, ok := words[number]; ok {
		return word
	}
	return calendarRecurrenceNumbered(number)
}

// A number as 1st, 2nd, 3rd, 4th, 11th, 21st.
func calendarRecurrenceNumbered(number int) string {
	suffix := "th"
	if number%100 < 11 || 13 < number%100 {
		switch number % 10 {
		case 1:
			suffix = "st"
		case 2:
			suffix = "nd"
		case 3:
			suffix = "rd"
		}
	}
	return strconv.Itoa(number) + suffix
}

// words joined as English lists them: a, a and b, a, b and c.
func calendarRecurrenceList(words []string) string {
	switch len(words) {
	case 0:
		return ""
	case 1:
		return words[0]
	}
	return strings.Join(words[:len(words)-1], ", ") + " and " + words[len(words)-1]
}

// The rule in English, for a series starting at dtstart: its frequency and interval, its weekdays (numbered ones as
// "the second Tuesday" or "the last Friday", Monday to Friday as "weekdays"), its days of the month, its months, and
// its COUNT or UNTIL; any other part is said as "with further rules". ErrCalendarRecurrenceInvalid for a rule this file
// refuses, which is never said.
func CalendarRecurrenceWords(rule string, dtstart time.Time, caps *CalendarIcsCaps) (string, error) {
	parts, _, err := calendarRecurrenceParts(rule, caps.MaxLineByteCount)
	if err != nil {
		return "", err
	}
	option, err := calendarRecurrenceOption(rule, dtstart, false, caps)
	if err != nil {
		return "", err
	}
	units := map[rrule.Frequency][2]string{
		rrule.YEARLY:   {"year", "years"},
		rrule.MONTHLY:  {"month", "months"},
		rrule.WEEKLY:   {"week", "weeks"},
		rrule.DAILY:    {"day", "days"},
		rrule.HOURLY:   {"hour", "hours"},
		rrule.MINUTELY: {"minute", "minutes"},
		rrule.SECONDLY: {"second", "seconds"},
	}
	unit := units[option.Freq]
	words := "every " + unit[0]
	if 1 < option.Interval {
		words = "every " + strconv.Itoa(option.Interval) + " " + unit[1]
	}
	if 0 < len(option.Byweekday) {
		plain := []time.Weekday{}
		named := []string{}
		for _, weekday := range option.Byweekday {
			day := calendarRecurrenceWeekdayOf(weekday)
			switch n := weekday.N(); {
			case n == 0:
				plain = append(plain, day)
				named = append(named, calendarRecurrenceWeekdayNames[day])
			case n == -1:
				named = append(named, "the last "+calendarRecurrenceWeekdayNames[day])
			case n < -1:
				named = append(named, "the "+calendarRecurrenceOrdinal(-n)+"-to-last "+calendarRecurrenceWeekdayNames[day])
			default:
				named = append(named, "the "+calendarRecurrenceOrdinal(n)+" "+calendarRecurrenceWeekdayNames[day])
			}
		}
		workdays := []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday}
		if len(plain) == len(option.Byweekday) && len(plain) == 5 && !slices.ContainsFunc(workdays, func(day time.Weekday) bool { return !slices.Contains(plain, day) }) {
			words += " on weekdays"
		} else {
			words += " on " + calendarRecurrenceList(named)
		}
	}
	if 0 < len(option.Bymonthday) {
		named := []string{}
		for _, day := range option.Bymonthday {
			switch {
			case day == -1:
				named = append(named, "the last day")
			case day < -1:
				named = append(named, "the "+calendarRecurrenceOrdinal(-day)+"-to-last day")
			default:
				named = append(named, "the "+calendarRecurrenceNumbered(day))
			}
		}
		words += " on " + calendarRecurrenceList(named)
	}
	if 0 < len(option.Bymonth) {
		named := []string{}
		for _, month := range option.Bymonth {
			named = append(named, time.Month(month).String())
		}
		words += " in " + calendarRecurrenceList(named)
	}
	for key := range parts {
		if !slices.Contains([]string{"FREQ", "INTERVAL", "COUNT", "UNTIL", "BYDAY", "BYMONTHDAY", "BYMONTH", "WKST"}, key) {
			words += ", with further rules"
			break
		}
	}
	switch {
	case option.Count == 1:
		words += ", once"
	case 1 < option.Count:
		words += ", " + strconv.Itoa(option.Count) + " times"
	case !option.Until.IsZero():
		// the option's UNTIL is the start's zone's wall clock already
		words += ", until " + option.Until.Format("2 January 2006")
	}
	return words, nil
}
