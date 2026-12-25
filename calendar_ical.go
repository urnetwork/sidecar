//go:build !ios_extension && !sidecar_http

// iCalendar for every calendar form (DESIGN-COMPUTE §23.7's iCalendar row, D-MAILCAL-1, MAILCAL-M13-02): the event model
// the four forms share, CalendarEvent, read from and written to VCALENDAR and VEVENT with emersion/go-ical.
//
// Reading. Calendar data comes from anyone: a feed, a shared calendar, an invitation. calendarIcsDecode reads it into
// go-ical's components under caps the caller passes from CalendarSettings (CalendarIcsCaps): the bytes, the events,
// the nesting, the components and properties, a content line's length and its parameters'. It reads each content line
// once, in time linear in its length, and refuses the whole input past any cap. go-ical's own Decoder is not used for
// this: it recurses once per BEGIN with no bound and builds each quoted parameter value a byte at a time, quadratic in
// its length, so a hostile invitation could cost a device seconds or its stack (a reading of §23.7's "parsed with
// emersion/go-ical": its types, its value parsers and its encoder, behind a reader of our own). Invalid UTF-8 is
// replaced, not refused, and an event that does not read (no DTSTART, a time that does not parse) is passed over and
// counted, so one bad event does not hide a calendar.
//
// Times. A TZID naming an IANA zone reads by the release's tzdata (time/tzdata, embedded below, so every platform has
// one); a TZID that is no IANA name, as Outlook's "Pacific Standard Time", reads by the offsets of the VTIMEZONE the
// same data carries, the time shown at its offset, with no zone name (a reading of §23.7); one with no VTIMEZONE at all
// takes the calendar's zone. Floating times take the calendar's zone, and all-day events stay dates: midnight in the
// calendar's zone, AllDay set. go-ical's DATE-TIME reader is not used, since it knows only IANA names.
//
// Writing. CalendarWriteIcs writes one event, its overrides beside it, with go-ical's encoder: every time with an IANA
// zone carries its TZID and a VTIMEZONE generated from the release's tzdata (calendarVtimezone), never a sender's for a
// zone the release has; an event read for a write keeps what its object held beyond the model, a sender's own zone with
// it (calendar_ical_rest.go); UTC times end in Z; a time at an offset with no zone name is written in UTC; all-day
// events are dates. Lines are folded at IcsFoldOctetCount octets (RFC 5545 §3.1), which go-ical's encoder leaves to its
// caller.
//
// Nothing here logs, and no error names a value read: each says what was refused.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode/utf8"

	"github.com/emersion/go-ical"
	"github.com/teambition/rrule-go"
)

// iCalendar's names: identifiers of the format.
const (
	// The PRODID every written VCALENDAR carries.
	calendarIcsProductId = "-//URnetwork//ur-calendar//EN"
	// RFC 5545's VERSION and CALSCALE.
	calendarIcsVersion       = "2.0"
	calendarIcsCalendarScale = "GREGORIAN"
	// RFC 5545's DATE and DATE-TIME forms.
	calendarIcsDateLayout     = "20060102"
	calendarIcsDateTimeLayout = "20060102T150405"
	calendarIcsUtcLayout      = "20060102T150405Z"
	// The ROLE of an attendee whose coming is not needed.
	calendarAttendeeOptional = "OPT-PARTICIPANT"
	// A CAL-ADDRESS's scheme.
	calendarIcsMailtoScheme = "mailto:"
	// The VALARM a reminder is written as.
	calendarIcsAlarmAction      = "DISPLAY"
	calendarIcsAlarmDescription = "Reminder"
	// A UTF-8 byte order mark, which some feeds start with.
	calendarIcsByteOrderMark = "\xef\xbb\xbf"
	// The year an observance with no transition starts at, as RFC 5545 generators write it.
	calendarIcsEpochYear = 1970
	// The years a DATE or DATE-TIME's four digits name (RFC 5545 §3.3.4).
	calendarIcsFirstYear = 1
	calendarIcsLastYear  = 9999
)

var (
	// Calendar data that is not iCalendar: no VCALENDAR, a component left open, a content line that does not parse.
	ErrCalendarIcsInvalid = errors.New("calendar data refused")
	// Calendar data past a cap its reader passed: its bytes, events, nesting, components, properties or a line.
	ErrCalendarIcsTooLarge = errors.New("calendar data past its caps")
	// An event that cannot be written as it stands, or a recurrence outside what a write takes (§23.8): the tools'
	// invalid_event.
	ErrCalendarEventInvalid = errors.New("calendar event refused")
)

// What a read of calendar data admits (CalendarSettings' caps; MAILCAL-M13-02 keeps no settings of its own).
type CalendarIcsCaps struct {
	// The input's bytes: a response's, an ICS file's or an invitation part's bound.
	MaxByteCount int
	// The VEVENTs one input holds, masters and overrides alike.
	MaxEventCount int
	// The structure: components nested, components and properties in all, an unfolded content line's bytes, and its
	// name and parameters' bytes.
	MaxComponentDepth      int
	MaxComponentCount      int
	MaxPropertyCount       int
	MaxLineByteCount       int
	MaxParametersByteCount int
	// A series' instances, and a rule's INTERVAL, wherever a read expands one (a VTIMEZONE's observances among them).
	MaxInstanceCount int
	MaxInterval      int
	// The days a rule's day filters are tried over (CalendarSettings.RecurrenceDayCycleCount).
	DayCycleCount int
}

// The caps a read takes from settings: maxByteCount and maxEventCount by what is read (ResponseMaxByteCount and
// ReadEventMaxCount for a provider's answer, IcsFileMaxByteCount for a feed, InvitationMaxByteCount and
// InvitationEventMaxCount for an invitation), every other the settings' own.
func NewCalendarIcsCaps(settings *CalendarSettings, maxByteCount int, maxEventCount int) *CalendarIcsCaps {
	return &CalendarIcsCaps{
		MaxByteCount:           maxByteCount,
		MaxEventCount:          maxEventCount,
		MaxComponentDepth:      settings.IcsComponentMaxDepth,
		MaxComponentCount:      settings.IcsComponentMaxCount,
		MaxPropertyCount:       settings.IcsPropertyMaxCount,
		MaxLineByteCount:       settings.IcsLineMaxByteCount,
		MaxParametersByteCount: settings.IcsParametersMaxByteCount,
		MaxInstanceCount:       settings.SeriesInstanceMaxCount,
		MaxInterval:            settings.RecurrenceIntervalMax,
		DayCycleCount:          settings.RecurrenceDayCycleCount,
	}
}

// One person on an event: an attendee or the organizer.
type CalendarAttendee struct {
	// The CAL-ADDRESS without its mailto: scheme.
	Address string
	// Its CN, the name shown.
	Name string
	// Its PARTSTAT, uppercase: ACCEPTED, TENTATIVE, DECLINED, NEEDS-ACTION, or empty where none is given.
	Answer string
	// Its ROLE, uppercase, empty where none is given.
	Role string
	// The ORGANIZER's SCHEDULE-AGENT a write carries (RFC 6638: SERVER where the server schedules); empty for none.
	ScheduleAgent string
	// What else a provider's API says of an attendee, which a change writes back with its list of them: Google's comment
	// and further guests, and Graph's kind of attendee; empty and 0 from calendar data and for none.
	Comment    string
	GuestCount int
	Kind       string
}

// The event model every form shares (§23.7): read from iCalendar or a provider's JSON, written as either. Times are
// instants in the event's zone; an all-day event's are midnights in the calendar's zone. Not safe for concurrent use.
type CalendarEvent struct {
	Uid   string
	Title string
	Start time.Time
	End   time.Time
	// The IANA zone the event's times name; UTC for a UTC time; empty for a time at an offset with no zone name.
	Zone        string
	AllDay      bool
	Location    string
	Description string
	// STATUS, uppercase: TENTATIVE, CONFIRMED, CANCELLED, or empty.
	Status string
	// The RRULE's value as the data gives it; empty for none.
	Recurrence string
	// RDATEs and EXDATEs: instants added to and taken from the series.
	RecurrenceDates []time.Time
	ExceptionDates  []time.Time
	// For an override, the start of the instance of its series it replaces (RECURRENCE-ID); zero for a series or a
	// single event.
	RecurrenceId time.Time
	// The overrides of this series the data carries, each a CalendarEvent with RecurrenceId set.
	Overrides []*CalendarEvent
	// Reminders, in minutes before the start, from each VALARM that triggers before its start.
	Reminders []int
	Attendees []*CalendarAttendee
	Organizer *CalendarAttendee
	// The person's own answer, the PARTSTAT of the attendee who is one of their addresses (CalendarParseArgs'), as
	// accepted, tentative, declined or needs-action; empty where the event names none of them.
	OwnAnswer string
	Sequence  int
	// The revision a provider gave, CalDAV's ETag, Google's etag or Graph's changeKey, and the event's resource
	// reference, its href relative to the collection, Google's id or Graph's: the transport's to set, empty from data.
	Revision string
	Ref      string

	// What its calendar object holds beyond these fields, read where a write may follow (CalendarParseArgs.KeepRest),
	// which the write leaves as it stands (calendar_ical_rest.go); nil for none.
	rest *calendarIcsRest
	// Google's reminders as read, which a change leaves as they stand unless it names others (calendar_google.go); nil
	// for none read.
	googleReminders *calendarGoogleReminders
}

// What a read takes beside the data.
type CalendarParseArgs struct {
	Caps *CalendarIcsCaps
	// The calendar's own zone, which floating times, all-day dates and an unresolvable TZID take; nil reads UTC.
	Zone *time.Location
	// The person's own addresses, whose attendee's answer is the event's OwnAnswer; none reads no answer.
	OwnAddresses []string
	// Whether each event keeps what the data says of it beyond the model, for a write over it (calendar_ical_rest.go).
	KeepRest bool
}

// What a read found: the data's METHOD and its events, each series with its overrides, sorted by start then uid, and
// how many VEVENTs were passed over as unreadable.
type CalendarIcs struct {
	Method  string
	Events  []*CalendarEvent
	Skipped int
}

// Reads calendar data: see the file header. ErrCalendarIcsTooLarge past a cap, ErrCalendarIcsInvalid for data that is
// not iCalendar.
func CalendarParseIcs(content []byte, args *CalendarParseArgs) (*CalendarIcs, error) {
	if args == nil || args.Caps == nil {
		return nil, errors.New("calendar data: a read without its caps")
	}
	calendar, err := calendarIcsDecode(content, args.Caps)
	if err != nil {
		return nil, err
	}
	zone := args.Zone
	if zone == nil {
		zone = time.UTC
	}
	reader := &calendarIcsTimeReader{calendarZone: zone, caps: args.Caps, customZones: map[string]*calendarIcsCustomZone{}}
	for _, child := range calendar.Children {
		if child.Name == ical.CompTimezone {
			reader.addVtimezone(child)
		}
	}
	ics := &CalendarIcs{Method: strings.ToUpper(strings.TrimSpace(calendarIcsPropValue(calendar.Props.Get(ical.PropMethod))))}
	read := []*CalendarEvent{}
	for _, child := range calendar.Children {
		if child.Name != ical.CompEvent {
			continue
		}
		event, err := reader.event(child, args.OwnAddresses)
		if err != nil {
			ics.Skipped += 1
			continue
		}
		if args.KeepRest {
			event.rest = reader.rest(child, event)
		}
		read = append(read, event)
	}
	if 0 < ics.Skipped {
		// a write over the object would leave out what did not read
		for _, event := range read {
			if event.rest != nil {
				event.rest.partial = true
			}
		}
	}
	ics.Events = calendarIcsGroup(read)
	for _, event := range ics.Events {
		if event.rest != nil && (1 < len(ics.Events) || !event.RecurrenceId.IsZero()) {
			// occurrences with no series beside them, or two series: an object whose write holds one event of them
			event.rest.partial = true
		}
	}
	return ics, nil
}

// Each override joined to its series by uid; an override whose series the data does not carry stands alone. Sorted by
// start, then uid, then recurrence id.
func calendarIcsGroup(read []*CalendarEvent) []*CalendarEvent {
	masters := map[string]*CalendarEvent{}
	for _, event := range read {
		if event.RecurrenceId.IsZero() && event.Uid != "" && masters[event.Uid] == nil {
			masters[event.Uid] = event
		}
	}
	events := []*CalendarEvent{}
	for _, event := range read {
		master := masters[event.Uid]
		switch {
		case !event.RecurrenceId.IsZero() && master != nil:
			master.Overrides = append(master.Overrides, event)
		case event.RecurrenceId.IsZero() && master != nil && master != event:
			// a second series under one uid: kept, since the data says so, but never joined
			events = append(events, event)
		default:
			events = append(events, event)
		}
	}
	order := func(a *CalendarEvent, b *CalendarEvent) int {
		if order := a.Start.Compare(b.Start); order != 0 {
			return order
		}
		if order := strings.Compare(a.Uid, b.Uid); order != 0 {
			return order
		}
		return a.RecurrenceId.Compare(b.RecurrenceId)
	}
	for _, event := range events {
		slices.SortFunc(event.Overrides, order)
	}
	slices.SortStableFunc(events, order)
	return events
}

// The value of prop, empty for none.
func calendarIcsPropValue(prop *ical.Prop) string {
	if prop == nil {
		return ""
	}
	return prop.Value
}

// Reads content into a VCALENDAR component: see the file header.
func calendarIcsDecode(content []byte, caps *CalendarIcsCaps) (*ical.Component, error) {
	if caps.MaxByteCount < len(content) {
		return nil, fmt.Errorf("%w: %d bytes, past %d", ErrCalendarIcsTooLarge, len(content), caps.MaxByteCount)
	}
	if !utf8.Valid(content) {
		content = bytes.ToValidUTF8(content, []byte("�"))
	}
	content = bytes.TrimPrefix(content, []byte(calendarIcsByteOrderMark))
	decoder := &calendarIcsDecoder{caps: caps}
	current := []byte{}
	started := false
	for len(content) > 0 {
		var raw []byte
		if newline := bytes.IndexByte(content, '\n'); 0 <= newline {
			raw, content = content[:newline], content[newline+1:]
		} else {
			raw, content = content, nil
		}
		raw = bytes.TrimSuffix(raw, []byte("\r"))
		if started && 0 < len(raw) && (raw[0] == ' ' || raw[0] == '\t') {
			if caps.MaxLineByteCount < len(current)+len(raw)-1 {
				return nil, fmt.Errorf("%w: a content line past %d bytes", ErrCalendarIcsTooLarge, caps.MaxLineByteCount)
			}
			current = append(current, raw[1:]...)
			continue
		}
		if started {
			if err := decoder.line(string(current)); err != nil {
				return nil, err
			}
		}
		if caps.MaxLineByteCount < len(raw) {
			return nil, fmt.Errorf("%w: a content line past %d bytes", ErrCalendarIcsTooLarge, caps.MaxLineByteCount)
		}
		current = append(current[:0], raw...)
		started = true
	}
	if started {
		if err := decoder.line(string(current)); err != nil {
			return nil, err
		}
	}
	return decoder.finish()
}

// The reader's state across content lines.
type calendarIcsDecoder struct {
	caps       *CalendarIcsCaps
	root       *ical.Component
	stack      []*ical.Component
	components int
	properties int
	events     int
	ended      bool
}

// Whether name is an iana-token or x-name (RFC 5545 §3.1): letters, digits and hyphens.
func calendarIcsNameValid(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range []byte(name) {
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// One unfolded content line: a component's BEGIN or END, or a property of the open component.
func (self *calendarIcsDecoder) line(line string) error {
	if strings.TrimSpace(line) == "" {
		return nil
	}
	if self.ended {
		return fmt.Errorf("%w: content after the calendar's end", ErrCalendarIcsInvalid)
	}
	prop, err := calendarIcsParseLine(line, self.caps)
	if err != nil {
		return err
	}
	switch prop.Name {
	case "BEGIN":
		name := strings.ToUpper(strings.TrimSpace(prop.Value))
		if !calendarIcsNameValid(name) {
			return fmt.Errorf("%w: a component with no valid name", ErrCalendarIcsInvalid)
		}
		if self.caps.MaxComponentDepth <= len(self.stack) {
			return fmt.Errorf("%w: components nested past %d", ErrCalendarIcsTooLarge, self.caps.MaxComponentDepth)
		}
		self.components += 1
		if self.caps.MaxComponentCount < self.components {
			return fmt.Errorf("%w: past %d components", ErrCalendarIcsTooLarge, self.caps.MaxComponentCount)
		}
		if name == ical.CompEvent {
			self.events += 1
			if self.caps.MaxEventCount < self.events {
				return fmt.Errorf("%w: past %d events", ErrCalendarIcsTooLarge, self.caps.MaxEventCount)
			}
		}
		component := ical.NewComponent(name)
		if len(self.stack) == 0 {
			if self.root != nil {
				return fmt.Errorf("%w: a second top-level component", ErrCalendarIcsInvalid)
			}
			self.root = component
		} else {
			parent := self.stack[len(self.stack)-1]
			parent.Children = append(parent.Children, component)
		}
		self.stack = append(self.stack, component)
	case "END":
		if len(self.stack) == 0 || !strings.EqualFold(strings.TrimSpace(prop.Value), self.stack[len(self.stack)-1].Name) {
			return fmt.Errorf("%w: an END that closes no open component", ErrCalendarIcsInvalid)
		}
		self.stack = self.stack[:len(self.stack)-1]
		if len(self.stack) == 0 {
			self.ended = true
		}
	default:
		if len(self.stack) == 0 {
			return fmt.Errorf("%w: a property outside every component", ErrCalendarIcsInvalid)
		}
		self.properties += 1
		if self.caps.MaxPropertyCount < self.properties {
			return fmt.Errorf("%w: past %d properties", ErrCalendarIcsTooLarge, self.caps.MaxPropertyCount)
		}
		self.stack[len(self.stack)-1].Props.Add(prop)
	}
	return nil
}

// The VCALENDAR read, once every component is closed.
func (self *calendarIcsDecoder) finish() (*ical.Component, error) {
	if self.root == nil || 0 < len(self.stack) {
		return nil, fmt.Errorf("%w: no calendar, or one left open", ErrCalendarIcsInvalid)
	}
	if self.root.Name != ical.CompCalendar {
		return nil, fmt.Errorf("%w: a top-level component that is no VCALENDAR", ErrCalendarIcsInvalid)
	}
	return self.root, nil
}

// One content line's name, parameters and value (RFC 5545 §3.1), read once from left to right: a parameter value
// quoted or not, several separated by commas, the name and parameters within MaxParametersByteCount.
func calendarIcsParseLine(line string, caps *CalendarIcsCaps) (*ical.Prop, error) {
	refuse := fmt.Errorf("%w: a content line that does not parse", ErrCalendarIcsInvalid)
	index := strings.IndexAny(line, ";:")
	if index <= 0 {
		return nil, refuse
	}
	name := strings.ToUpper(line[:index])
	if !calendarIcsNameValid(name) {
		return nil, refuse
	}
	params := ical.Params{}
	for index < len(line) && line[index] == ';' {
		index += 1
		equals := index
		for equals < len(line) && line[equals] != '=' && line[equals] != ';' && line[equals] != ':' {
			equals += 1
		}
		if equals == index || len(line) <= equals || line[equals] != '=' {
			return nil, refuse
		}
		paramName := strings.ToUpper(line[index:equals])
		if !calendarIcsNameValid(paramName) {
			return nil, refuse
		}
		index = equals + 1
		values := []string{}
		for {
			if index < len(line) && line[index] == '"' {
				end := strings.IndexByte(line[index+1:], '"')
				if end < 0 {
					return nil, refuse
				}
				values = append(values, line[index+1:index+1+end])
				index += end + 2
			} else {
				end := index
				for end < len(line) && line[end] != ';' && line[end] != ':' && line[end] != ',' && line[end] != '"' {
					end += 1
				}
				if end < len(line) && line[end] == '"' {
					return nil, refuse
				}
				values = append(values, line[index:end])
				index = end
			}
			if caps.MaxParametersByteCount < index {
				return nil, fmt.Errorf("%w: a property's parameters past %d bytes", ErrCalendarIcsTooLarge, caps.MaxParametersByteCount)
			}
			if index < len(line) && line[index] == ',' {
				index += 1
				continue
			}
			break
		}
		params[paramName] = append(params[paramName], values...)
	}
	if len(line) <= index || line[index] != ':' {
		return nil, refuse
	}
	if caps.MaxParametersByteCount < index {
		return nil, fmt.Errorf("%w: a property's parameters past %d bytes", ErrCalendarIcsTooLarge, caps.MaxParametersByteCount)
	}
	return &ical.Prop{Name: name, Params: params, Value: line[index+1:]}, nil
}

// A TEXT value unescaped (RFC 5545 §3.3.11), leniently: \\, \;, \, and \n as the RFC writes them, any other escaped
// character as itself, and an unescaped comma kept, since one-valued properties are read whole.
func calendarIcsText(value string) string {
	if !strings.Contains(value, `\`) {
		return value
	}
	var text strings.Builder
	text.Grow(len(value))
	for index := 0; index < len(value); index += 1 {
		c := value[index]
		if c != '\\' || index+1 == len(value) {
			text.WriteByte(c)
			continue
		}
		index += 1
		switch value[index] {
		case 'n', 'N':
			text.WriteByte('\n')
		default:
			text.WriteByte(value[index])
		}
	}
	return text.String()
}

// The text of a TEXT property, empty for none.
func calendarIcsPropText(prop *ical.Prop) string {
	if prop == nil {
		return ""
	}
	return calendarIcsText(prop.Value)
}

// A CAL-ADDRESS without its mailto: scheme.
func calendarIcsAddress(value string) string {
	value = strings.TrimSpace(value)
	if len(calendarIcsMailtoScheme) <= len(value) && strings.EqualFold(value[:len(calendarIcsMailtoScheme)], calendarIcsMailtoScheme) {
		return value[len(calendarIcsMailtoScheme):]
	}
	return value
}

// An IANA zone by name from the release's tzdata: never Local, which names the device's own zone, nor an empty name.
func calendarIcsIanaZone(name string) (*time.Location, error) {
	if name == "" || strings.EqualFold(name, "local") {
		return nil, fmt.Errorf("%w: no IANA zone", ErrCalendarIcsInvalid)
	}
	location, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("%w: no IANA zone", ErrCalendarIcsInvalid)
	}
	return location, nil
}

// The instant a wall-clock time (its fields read in UTC) names in location, as RFC 5545 §3.3.5 reads one: a time that
// occurs twice in an overlap is its first occurrence, which Go's time.Date already gives, and a time a gap skips is
// read at the offset before the gap, where Go's time.Date reads it at the offset after it (02:30 in New York's spring
// gap is 03:30 EDT here, 01:30 EST there).
func calendarIcsInZone(wall time.Time, location *time.Location) time.Time {
	at := time.Date(wall.Year(), wall.Month(), wall.Day(), wall.Hour(), wall.Minute(), wall.Second(), wall.Nanosecond(), location)
	if at.Year() == wall.Year() && at.Month() == wall.Month() && at.Day() == wall.Day() &&
		at.Hour() == wall.Hour() && at.Minute() == wall.Minute() && at.Second() == wall.Second() {
		return at
	}
	// Go's answer for a skipped time lands before the gap, at the offset before it
	_, before := at.Zone()
	return wall.Add(-time.Duration(before) * time.Second).In(location)
}

// A TZID as its property gives it: some writers prefix a globally unique id with a slash.
func calendarIcsTzid(prop *ical.Prop) string {
	return strings.TrimPrefix(strings.TrimSpace(prop.Params.Get(ical.ParamTimezoneID)), "/")
}

// What resolves a property's time: the calendar's zone, and the zones its VTIMEZONEs define that are no IANA names.
type calendarIcsTimeReader struct {
	calendarZone *time.Location
	caps         *CalendarIcsCaps
	customZones  map[string]*calendarIcsCustomZone
}

// One observance of a VTIMEZONE: its onset as wall-clock fields read in UTC, its offsets in seconds, and its rule,
// read once (nil for none, or one the guards refuse, which counts its onset alone), and dates of further onsets.
type calendarIcsObservance struct {
	onset      time.Time
	offsetFrom int
	offsetTo   int
	rule       *rrule.ROption
	dates      []time.Time
}

// A VTIMEZONE whose TZID names no IANA zone, read for its offsets, and as the sender wrote it for a write over an event
// whose times name it (calendar_ical_rest.go).
type calendarIcsCustomZone struct {
	observances []*calendarIcsObservance
	tzid        string
	component   *ical.Component
}

// A UTC-OFFSET value (RFC 5545 §3.3.14), ±HHMM or ±HHMMSS, in seconds.
func calendarIcsOffset(value string) (int, error) {
	value = strings.TrimSpace(value)
	if (len(value) != 5 && len(value) != 7) || (value[0] != '+' && value[0] != '-') {
		return 0, fmt.Errorf("%w: a UTC offset that does not parse", ErrCalendarIcsInvalid)
	}
	digits := value[1:]
	for _, c := range []byte(digits) {
		if c < '0' || '9' < c {
			return 0, fmt.Errorf("%w: a UTC offset that does not parse", ErrCalendarIcsInvalid)
		}
	}
	hours, _ := strconv.Atoi(digits[0:2])
	minutes, _ := strconv.Atoi(digits[2:4])
	seconds := 0
	if len(digits) == 6 {
		seconds, _ = strconv.Atoi(digits[4:6])
	}
	if 23 < hours || 59 < minutes || 59 < seconds {
		return 0, fmt.Errorf("%w: a UTC offset out of range", ErrCalendarIcsInvalid)
	}
	offset := hours*3600 + minutes*60 + seconds
	if value[0] == '-' {
		offset = -offset
	}
	return offset, nil
}

// Keeps a VTIMEZONE whose TZID names no IANA zone; one that names an IANA zone is read by the release's tzdata, and a
// sender's rules for it are never taken. An observance that does not read is passed over.
func (self *calendarIcsTimeReader) addVtimezone(component *ical.Component) {
	tzid := strings.TrimPrefix(strings.TrimSpace(calendarIcsPropValue(component.Props.Get(ical.PropTimezoneID))), "/")
	if tzid == "" {
		return
	}
	if _, err := calendarIcsIanaZone(tzid); err == nil {
		return
	}
	zone := &calendarIcsCustomZone{tzid: strings.TrimSpace(component.Props.Get(ical.PropTimezoneID).Value), component: component}
	for _, child := range component.Children {
		if child.Name != ical.CompTimezoneStandard && child.Name != ical.CompTimezoneDaylight {
			continue
		}
		onset, err := time.ParseInLocation(calendarIcsDateTimeLayout, strings.TrimSpace(calendarIcsPropValue(child.Props.Get(ical.PropDateTimeStart))), time.UTC)
		if err != nil {
			continue
		}
		from, errFrom := calendarIcsOffset(calendarIcsPropValue(child.Props.Get(ical.PropTimezoneOffsetFrom)))
		to, errTo := calendarIcsOffset(calendarIcsPropValue(child.Props.Get(ical.PropTimezoneOffsetTo)))
		if errFrom != nil || errTo != nil {
			continue
		}
		observance := &calendarIcsObservance{onset: onset, offsetFrom: from, offsetTo: to}
		if rule := child.Props.Get(ical.PropRecurrenceRule); rule != nil {
			if option, err := calendarRecurrenceOption(rule.Value, onset, false, self.caps); err == nil {
				observance.rule = option
			}
		}
		for _, prop := range child.Props.Values(ical.PropRecurrenceDates) {
			for _, value := range strings.Split(prop.Value, ",") {
				if date, err := time.ParseInLocation(calendarIcsDateTimeLayout, strings.TrimSpace(value), time.UTC); err == nil {
					observance.dates = append(observance.dates, date)
				}
			}
		}
		zone.observances = append(zone.observances, observance)
	}
	if 0 < len(zone.observances) {
		self.customZones[tzid] = zone
	}
}

// The offset in seconds of a wall-clock time (its fields read in UTC) under the zone: the offset an observance's
// latest onset at or before it sets, or before every onset the earliest observance's offset from. An observance's
// rule is expanded under the reader's caps; one that does not expand counts only its first onset and its dates.
func (self *calendarIcsCustomZone) offsetAt(wall time.Time, caps *CalendarIcsCaps) int {
	var latest *calendarIcsObservance
	var latestOnset time.Time
	var earliest *calendarIcsObservance
	for _, observance := range self.observances {
		if earliest == nil || observance.onset.Before(earliest.onset) {
			earliest = observance
		}
		onset := time.Time{}
		consider := func(candidate time.Time) {
			if !candidate.After(wall) && (onset.IsZero() || onset.Before(candidate)) {
				onset = candidate
			}
		}
		consider(observance.onset)
		for _, date := range observance.dates {
			consider(date)
		}
		if observance.rule != nil && !observance.onset.After(wall) {
			option := *observance.rule
			// a yearly observance from 1601 starts a few years before the time read, not four centuries
			calendarRecurrenceAdvance(&option, wall.AddDate(-2, 0, 0))
			calendarRecurrenceVisit(&option, caps.MaxInstanceCount, func(candidate time.Time) bool {
				if candidate.After(wall) {
					return false
				}
				consider(candidate)
				return true
			})
		}
		if !onset.IsZero() && (latest == nil || latestOnset.Before(onset)) {
			latest = observance
			latestOnset = onset
		}
	}
	if latest != nil {
		return latest.offsetTo
	}
	if earliest != nil {
		return earliest.offsetFrom
	}
	return 0
}

// One property's time: its instant, whether it is a date, and the zone it names (an IANA name, UTC, or empty for an
// offset with no zone name). See the file header for the rules.
func (self *calendarIcsTimeReader) read(prop *ical.Prop, value string) (time.Time, bool, string, error) {
	refuse := fmt.Errorf("%w: a time that does not parse", ErrCalendarIcsInvalid)
	value = strings.TrimSpace(value)
	valueType := strings.ToUpper(prop.Params.Get(ical.ParamValue))
	if valueType == string(ical.ValueDate) || (valueType == "" && len(value) == len(calendarIcsDateLayout)) {
		date, err := time.ParseInLocation(calendarIcsDateLayout, value, time.UTC)
		if err != nil {
			return time.Time{}, false, "", refuse
		}
		return calendarIcsInZone(date, self.calendarZone), true, self.calendarZone.String(), nil
	}
	if valueType != "" && valueType != string(ical.ValueDateTime) && valueType != string(ical.ValuePeriod) {
		return time.Time{}, false, "", refuse
	}
	if len(value) == len(calendarIcsUtcLayout) && strings.HasSuffix(value, "Z") {
		instant, err := time.ParseInLocation(calendarIcsUtcLayout, value, time.UTC)
		if err != nil {
			return time.Time{}, false, "", refuse
		}
		return instant, false, time.UTC.String(), nil
	}
	if len(value) != len(calendarIcsDateTimeLayout) {
		return time.Time{}, false, "", refuse
	}
	wall, err := time.ParseInLocation(calendarIcsDateTimeLayout, value, time.UTC)
	if err != nil {
		return time.Time{}, false, "", refuse
	}
	tzid := calendarIcsTzid(prop)
	if tzid != "" {
		if location, err := calendarIcsIanaZone(tzid); err == nil {
			return calendarIcsInZone(wall, location), false, location.String(), nil
		}
		if zone := self.customZones[tzid]; zone != nil {
			at := time.FixedZone("", zone.offsetAt(wall, self.caps))
			return time.Date(wall.Year(), wall.Month(), wall.Day(), wall.Hour(), wall.Minute(), wall.Second(), 0, at), false, "", nil
		}
	}
	// floating, or a TZID with neither an IANA name nor a VTIMEZONE: the calendar's zone
	return calendarIcsInZone(wall, self.calendarZone), false, self.calendarZone.String(), nil
}

// Every time a list-valued property (EXDATE, RDATE) gives, its PERIOD values read for their starts.
func (self *calendarIcsTimeReader) readList(props []ical.Prop) ([]time.Time, error) {
	times := []time.Time{}
	for index := range props {
		prop := &props[index]
		for _, value := range strings.Split(prop.Value, ",") {
			if start, _, found := strings.Cut(value, "/"); found {
				value = start
			}
			instant, _, _, err := self.read(prop, value)
			if err != nil {
				return nil, err
			}
			times = append(times, instant)
		}
	}
	return times, nil
}

// One VEVENT as a CalendarEvent; an error for one that does not read.
func (self *calendarIcsTimeReader) event(component *ical.Component, ownAddresses []string) (*CalendarEvent, error) {
	props := component.Props
	event := &CalendarEvent{
		Uid:         strings.TrimSpace(calendarIcsPropText(props.Get(ical.PropUID))),
		Title:       calendarIcsPropText(props.Get(ical.PropSummary)),
		Location:    calendarIcsPropText(props.Get(ical.PropLocation)),
		Description: calendarIcsPropText(props.Get(ical.PropDescription)),
		Status:      strings.ToUpper(strings.TrimSpace(calendarIcsPropText(props.Get(ical.PropStatus)))),
	}
	if sequence := props.Get(ical.PropSequence); sequence != nil {
		if value, err := strconv.Atoi(strings.TrimSpace(sequence.Value)); err == nil && 0 <= value {
			event.Sequence = value
		}
	}
	startProp := props.Get(ical.PropDateTimeStart)
	if startProp == nil {
		return nil, fmt.Errorf("%w: an event without its start", ErrCalendarIcsInvalid)
	}
	start, allDay, zone, err := self.read(startProp, startProp.Value)
	if err != nil {
		return nil, err
	}
	event.Start, event.AllDay, event.Zone = start, allDay, zone
	switch {
	case props.Get(ical.PropDateTimeEnd) != nil:
		endProp := props.Get(ical.PropDateTimeEnd)
		end, _, _, err := self.read(endProp, endProp.Value)
		if err != nil {
			return nil, err
		}
		event.End = end
	case props.Get(ical.PropDuration) != nil:
		duration, err := props.Get(ical.PropDuration).Duration()
		if err != nil || duration < 0 {
			return nil, fmt.Errorf("%w: a duration that does not parse", ErrCalendarIcsInvalid)
		}
		if allDay && duration%(24*time.Hour) == 0 {
			event.End = start.AddDate(0, 0, int(duration/(24*time.Hour)))
		} else {
			event.End = start.Add(duration)
		}
	case allDay:
		event.End = start.AddDate(0, 0, 1)
	default:
		event.End = start
	}
	if event.End.Before(event.Start) {
		event.End = event.Start
	}
	if calendarIcsLastYear < event.End.UTC().Year() || calendarIcsLastYear < event.End.Year() {
		return nil, fmt.Errorf("%w: an event that ends past the years iCalendar writes", ErrCalendarIcsInvalid)
	}
	if rule := props.Get(ical.PropRecurrenceRule); rule != nil {
		event.Recurrence = strings.TrimSpace(rule.Value)
	}
	if event.ExceptionDates, err = self.readList(props.Values(ical.PropExceptionDates)); err != nil {
		return nil, err
	}
	if event.RecurrenceDates, err = self.readList(props.Values(ical.PropRecurrenceDates)); err != nil {
		return nil, err
	}
	if recurrenceId := props.Get(ical.PropRecurrenceID); recurrenceId != nil {
		event.RecurrenceId, _, _, err = self.read(recurrenceId, recurrenceId.Value)
		if err != nil {
			return nil, err
		}
	}
	if organizer := props.Get(ical.PropOrganizer); organizer != nil {
		event.Organizer = &CalendarAttendee{
			Address: calendarIcsAddress(organizer.Value),
			Name:    organizer.Params.Get(ical.ParamCommonName),
		}
	}
	for _, attendee := range props.Values(ical.PropAttendee) {
		read := &CalendarAttendee{
			Address: calendarIcsAddress(attendee.Value),
			Name:    attendee.Params.Get(ical.ParamCommonName),
			Answer:  strings.ToUpper(attendee.Params.Get(ical.ParamParticipationStatus)),
			Role:    strings.ToUpper(attendee.Params.Get(ical.ParamRole)),
		}
		event.Attendees = append(event.Attendees, read)
		if event.OwnAnswer == "" && slices.ContainsFunc(ownAddresses, func(own string) bool { return strings.EqualFold(own, read.Address) }) {
			event.OwnAnswer = strings.ToLower(read.Answer)
			if event.OwnAnswer == "" {
				event.OwnAnswer = "needs-action"
			}
		}
	}
	for _, alarm := range component.Children {
		if alarm.Name != ical.CompAlarm {
			continue
		}
		if minutes, ok := self.reminder(alarm, event.Start); ok {
			event.Reminders = append(event.Reminders, minutes)
		}
	}
	slices.Sort(event.Reminders)
	return event, nil
}

// A VALARM's minutes before its event's start: a TRIGGER relative to the start, or an absolute one; none for one
// relative to the end, or after the start.
func (self *calendarIcsTimeReader) reminder(alarm *ical.Component, start time.Time) (int, bool) {
	trigger := alarm.Props.Get(ical.PropTrigger)
	if trigger == nil || strings.EqualFold(trigger.Params.Get(ical.ParamRelated), "END") {
		return 0, false
	}
	var before time.Duration
	if strings.EqualFold(trigger.Params.Get(ical.ParamValue), string(ical.ValueDateTime)) {
		at, _, _, err := self.read(trigger, trigger.Value)
		if err != nil {
			return 0, false
		}
		before = start.Sub(at)
	} else {
		duration, err := (&ical.Prop{Name: ical.PropDuration, Params: ical.Params{}, Value: trigger.Value}).Duration()
		if err != nil {
			return 0, false
		}
		before = -duration
	}
	if before < 0 {
		return 0, false
	}
	return int(before / time.Minute), true
}

// What a write takes beside the event.
type CalendarWriteArgs struct {
	// DTSTAMP, the time the data is written.
	Now time.Time
	// The VCALENDAR's METHOD; empty for none, as a CalDAV resource has.
	Method string
	// The VTIMEZONE window, the fold width and the caps a series' last instance is found under.
	Settings *CalendarSettings
}

// Writes one event and its overrides as a VCALENDAR: see the file header. ErrCalendarEventInvalid for an event with no
// uid or start, an end before its start, a zone that is no IANA zone, or a recurrence that does not expand.
func CalendarWriteIcs(event *CalendarEvent, args *CalendarWriteArgs) ([]byte, error) {
	if args == nil || args.Settings == nil {
		return nil, errors.New("calendar data: a write without its settings")
	}
	if event == nil || event.Uid == "" || event.Start.IsZero() || event.End.Before(event.Start) {
		return nil, fmt.Errorf("%w: an event without its uid or start, or ending before it starts", ErrCalendarEventInvalid)
	}
	if event.Recurrence != "" {
		if _, err := calendarRecurrenceOption(event.Recurrence, event.Start, event.AllDay, NewCalendarIcsCaps(args.Settings, 0, 0)); err != nil {
			return nil, fmt.Errorf("%w: a recurrence that does not expand", ErrCalendarEventInvalid)
		}
	}
	writer := &calendarIcsWriter{settings: args.Settings, zones: map[string]*calendarIcsZoneSpan{}, senderZones: map[string]*ical.Component{}}
	calendar := ical.NewCalendar()
	calendar.Props.SetText(ical.PropProductID, calendarIcsProductId)
	calendar.Props.SetText(ical.PropVersion, calendarIcsVersion)
	calendar.Props.SetText(ical.PropCalendarScale, calendarIcsCalendarScale)
	if args.Method != "" {
		calendar.Props.SetText(ical.PropMethod, strings.ToUpper(args.Method))
	}
	components := []*ical.Component{}
	for _, written := range append([]*CalendarEvent{event}, event.Overrides...) {
		if written == nil {
			continue
		}
		component, err := writer.event(written, event, args.Now)
		if err != nil {
			return nil, err
		}
		components = append(components, component)
	}
	if err := writer.spanSeries(event); err != nil {
		return nil, err
	}
	for _, tzid := range slices.Sorted(maps.Keys(writer.senderZones)) {
		calendar.Children = append(calendar.Children, calendarIcsComponentClone(writer.senderZones[tzid]))
	}
	names := []string{}
	for name := range writer.zones {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		span := writer.zones[name]
		calendar.Children = append(calendar.Children, calendarVtimezone(span.location, span.from, span.to))
	}
	calendar.Children = append(calendar.Children, components...)
	var out bytes.Buffer
	if err := ical.NewEncoder(&out).Encode(calendar); err != nil {
		return nil, fmt.Errorf("%w: the event does not encode", ErrCalendarEventInvalid)
	}
	return calendarIcsFold(out.Bytes(), args.Settings.IcsFoldOctetCount), nil
}

// The instants a zone's VTIMEZONE must cover.
type calendarIcsZoneSpan struct {
	location *time.Location
	from     time.Time
	to       time.Time
}

// A write's state: the zones its times named, and the VTIMEZONEs of those only a sender's names, by TZID.
type calendarIcsWriter struct {
	settings    *CalendarSettings
	zones       map[string]*calendarIcsZoneSpan
	senderZones map[string]*ical.Component
}

// The IANA zone a time is written in: the event's Zone where it names one, else the time's own location where that
// is an IANA zone; nil for UTC, which is written with Z, and for an offset with no zone name, written in UTC.
func (self *calendarIcsWriter) zoneOf(event *CalendarEvent, at time.Time) (*time.Location, error) {
	name := event.Zone
	if name == "" || name == time.UTC.String() {
		name = at.Location().String()
	}
	if name == "" || name == time.UTC.String() || strings.EqualFold(name, "local") {
		return nil, nil
	}
	location, err := calendarIcsIanaZone(name)
	if err != nil {
		if event.Zone != "" {
			return nil, fmt.Errorf("%w: a zone that is no IANA zone", ErrCalendarEventInvalid)
		}
		return nil, nil
	}
	return location, nil
}

// Notes that the zone's VTIMEZONE covers at.
func (self *calendarIcsWriter) cover(location *time.Location, at time.Time) {
	name := location.String()
	span := self.zones[name]
	if span == nil {
		self.zones[name] = &calendarIcsZoneSpan{location: location, from: at, to: at}
		return
	}
	if at.Before(span.from) {
		span.from = at
	}
	if span.to.Before(at) {
		span.to = at
	}
}

// A time property of the event: a date, a UTC time, or a time with its TZID, whose zone the write covers. A time whose
// year has no four digits, in any zone it is written in, is refused.
func (self *calendarIcsWriter) timeProp(name string, event *CalendarEvent, at time.Time) (*ical.Prop, error) {
	for _, year := range []int{at.Year(), at.UTC().Year()} {
		if year < calendarIcsFirstYear || calendarIcsLastYear < year {
			return nil, fmt.Errorf("%w: a time outside the years iCalendar writes", ErrCalendarEventInvalid)
		}
	}
	prop := ical.NewProp(name)
	if event.AllDay {
		prop.SetDate(at)
		return prop, nil
	}
	if zone := calendarIcsSenderZone(event); zone != nil {
		if wall, ok := zone.wallAt(at, NewCalendarIcsCaps(self.settings, 0, 0)); ok {
			prop.Params.Set(ical.ParamTimezoneID, zone.tzid)
			prop.Value = wall.Format(calendarIcsDateTimeLayout)
			self.senderZones[zone.tzid] = zone.component
			return prop, nil
		}
	}
	location, err := self.zoneOf(event, at)
	if err != nil {
		return nil, err
	}
	if location == nil {
		prop.SetDateTime(at.UTC())
		return prop, nil
	}
	self.cover(location, at)
	prop.SetDateTime(at.In(location))
	return prop, nil
}

// Text with every line break as \n, the one TEXT escape for one (go-ical refuses a CR).
func calendarIcsTextOut(text string) string {
	return strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
}

// A parameter value with no DQUOTE, CR or LF, which go-ical's encoder refuses.
func calendarIcsParamOut(text string) string {
	return strings.Map(func(r rune) rune {
		if r == '"' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, text)
}

// One VEVENT: the series or an override of series.
func (self *calendarIcsWriter) event(event *CalendarEvent, series *CalendarEvent, now time.Time) (*ical.Component, error) {
	if event.Start.IsZero() || event.End.Before(event.Start) {
		return nil, fmt.Errorf("%w: an override without its start, or ending before it starts", ErrCalendarEventInvalid)
	}
	component := ical.NewComponent(ical.CompEvent)
	component.Props.SetText(ical.PropUID, series.Uid)
	component.Props.SetDateTime(ical.PropDateTimeStamp, now.UTC())
	start, err := self.timeProp(ical.PropDateTimeStart, event, event.Start)
	if err != nil {
		return nil, err
	}
	component.Props.Set(start)
	end, err := self.timeProp(ical.PropDateTimeEnd, event, event.End)
	if err != nil {
		return nil, err
	}
	component.Props.Set(end)
	self.restProps(component, event)
	self.text(component, ical.PropSummary, event, event.Title)
	self.text(component, ical.PropLocation, event, event.Location)
	self.text(component, ical.PropDescription, event, event.Description)
	if event.Status != "" {
		component.Props.SetText(ical.PropStatus, strings.ToUpper(event.Status))
	}
	if 0 < event.Sequence {
		prop := ical.NewProp(ical.PropSequence)
		prop.Value = strconv.Itoa(event.Sequence)
		component.Props.Set(prop)
	}
	if event == series {
		if event.Recurrence != "" {
			prop := ical.NewProp(ical.PropRecurrenceRule)
			prop.Value = event.Recurrence
			component.Props.Set(prop)
		}
		for _, excluded := range event.ExceptionDates {
			prop, err := self.timeProp(ical.PropExceptionDates, event, excluded)
			if err != nil {
				return nil, err
			}
			component.Props.Add(prop)
		}
		for _, added := range event.RecurrenceDates {
			prop, err := self.timeProp(ical.PropRecurrenceDates, event, added)
			if err != nil {
				return nil, err
			}
			component.Props.Add(prop)
		}
	} else {
		if event.RecurrenceId.IsZero() {
			return nil, fmt.Errorf("%w: an override without the instance it replaces", ErrCalendarEventInvalid)
		}
		recurrenceId, err := self.timeProp(ical.PropRecurrenceID, series, event.RecurrenceId)
		if err != nil {
			return nil, err
		}
		component.Props.Set(recurrenceId)
	}
	if event.Organizer != nil && event.Organizer.Address != "" {
		prop := calendarIcsPersonProp(ical.PropOrganizer, event, event.Organizer.Address)
		if event.Organizer.Name != "" {
			prop.Params.Set(ical.ParamCommonName, calendarIcsParamOut(event.Organizer.Name))
		}
		if event.Organizer.ScheduleAgent != "" {
			prop.Params.Set("SCHEDULE-AGENT", calendarIcsParamOut(strings.ToUpper(event.Organizer.ScheduleAgent)))
		}
		component.Props.Set(prop)
	}
	for _, attendee := range event.Attendees {
		if attendee == nil || attendee.Address == "" {
			continue
		}
		prop := calendarIcsPersonProp(ical.PropAttendee, event, attendee.Address)
		if attendee.Name != "" {
			prop.Params.Set(ical.ParamCommonName, calendarIcsParamOut(attendee.Name))
		}
		answer := attendee.Answer
		if answer == "" {
			answer = "NEEDS-ACTION"
		}
		prop.Params.Set(ical.ParamParticipationStatus, calendarIcsParamOut(strings.ToUpper(answer)))
		role := attendee.Role
		if role == "" {
			role = "REQ-PARTICIPANT"
		}
		prop.Params.Set(ical.ParamRole, calendarIcsParamOut(strings.ToUpper(role)))
		component.Props.Add(prop)
	}
	for _, minutes := range event.Reminders {
		if minutes < 0 {
			return nil, fmt.Errorf("%w: a reminder after the start", ErrCalendarEventInvalid)
		}
	}
	component.Children = append(component.Children, calendarIcsAlarms(event)...)
	return component, nil
}

// Widens each zone's span to the window its VTIMEZONE covers: VtimezoneYearsBefore before the first time it names,
// and VtimezoneYearsAfter after the series' last instance, or after its start where the series has no end, the
// generated observances then carrying the zone's yearly rule on (calendarVtimezone).
func (self *calendarIcsWriter) spanSeries(event *CalendarEvent) error {
	if len(self.zones) == 0 {
		return nil
	}
	last := event.End
	for _, override := range event.Overrides {
		if override != nil && last.Before(override.End) {
			last = override.End
		}
	}
	if event.Recurrence != "" {
		caps := NewCalendarIcsCaps(self.settings, 0, 0)
		option, err := calendarRecurrenceOption(event.Recurrence, event.Start, event.AllDay, caps)
		if err != nil {
			return fmt.Errorf("%w: a recurrence that does not expand", ErrCalendarEventInvalid)
		}
		if 0 < option.Count || !option.Until.IsZero() {
			duration := event.End.Sub(event.Start)
			calendarRecurrenceVisit(option, caps.MaxInstanceCount, func(wall time.Time) bool {
				if end := calendarIcsInZone(wall, event.Start.Location()).Add(duration); last.Before(end) {
					last = end
				}
				return true
			})
		}
	}
	for _, added := range event.RecurrenceDates {
		if last.Before(added) {
			last = added
		}
	}
	for _, span := range self.zones {
		from := span.from.In(span.location)
		span.from = time.Date(max(calendarIcsFirstYear, from.Year()-max(0, self.settings.VtimezoneYearsBefore)), time.January, 1, 0, 0, 0, 0, span.location)
		to := last
		if to.Before(span.to) {
			to = span.to
		}
		to = to.In(span.location)
		span.to = time.Date(min(calendarIcsLastYear, to.Year()+max(0, self.settings.VtimezoneYearsAfter)), time.December, 31, 23, 59, 59, 0, span.location)
	}
	return nil
}

// One transition of a zone, as tzdata gives it.
type calendarIcsTransition struct {
	at         time.Time
	offsetFrom int
	offsetTo   int
	name       string
	daylight   bool
}

// The transitions of location after from and up to to, from the release's tzdata, read by ZoneBounds: each bound where
// the offset, the name or daylight time changes. Past tzdata's last explicit transition Go's rule extension also bounds
// each year's last zone at the year's start plus 365 days, which changes nothing, and in a leap year is the same bound
// on the next read too (time/zoneinfo.go's tzset), so a bound that is no change is passed over and one that does not
// move on is stepped past by a day.
func calendarIcsTransitions(location *time.Location, from time.Time, to time.Time) []*calendarIcsTransition {
	transitions := []*calendarIcsTransition{}
	at := from.In(location)
	for {
		_, end := at.ZoneBounds()
		if end.IsZero() || to.Before(end) {
			return transitions
		}
		if !end.After(at) {
			at = at.Add(24 * time.Hour)
			if to.Before(at) {
				return transitions
			}
			continue
		}
		before := end.Add(-time.Second).In(location)
		after := end.In(location)
		nameFrom, offsetFrom := before.Zone()
		name, offsetTo := after.Zone()
		if offsetFrom != offsetTo || nameFrom != name || before.IsDST() != after.IsDST() {
			transitions = append(transitions, &calendarIcsTransition{
				at:         after,
				offsetFrom: offsetFrom,
				offsetTo:   offsetTo,
				name:       name,
				daylight:   after.IsDST(),
			})
		}
		at = after
	}
}

// A UTC-OFFSET value: ±HHMM, or ±HHMMSS where the offset has seconds.
func calendarIcsOffsetText(offset int) string {
	sign := "+"
	if offset < 0 {
		sign, offset = "-", -offset
	}
	text := fmt.Sprintf("%s%02d%02d", sign, offset/3600, offset%3600/60)
	if offset%60 != 0 {
		text += fmt.Sprintf("%02d", offset%60)
	}
	return text
}

// An observance's DTSTART: the onset's wall-clock time at the offset it starts from (RFC 5545 §3.6.5).
func calendarIcsOnsetText(transition *calendarIcsTransition) string {
	return transition.at.UTC().Add(time.Duration(transition.offsetFrom) * time.Second).Format(calendarIcsDateTimeLayout)
}

// Where in its month a transition falls, for a yearly rule: its weekday, and its occurrence counted from the month's
// start (1 to 5) or, in the month's last seven days, -1.
func calendarIcsTransitionDay(transition *calendarIcsTransition) (time.Month, time.Weekday, int, int) {
	wall := transition.at.UTC().Add(time.Duration(transition.offsetFrom) * time.Second)
	daysInMonth := time.Date(wall.Year(), wall.Month()+1, 0, 0, 0, 0, 0, time.UTC).Day()
	occurrence := (wall.Day()-1)/7 + 1
	if daysInMonth < wall.Day()+7 {
		occurrence = -1
	}
	seconds := wall.Hour()*3600 + wall.Minute()*60 + wall.Second()
	return wall.Month(), wall.Weekday(), occurrence, seconds
}

// The VTIMEZONE of location from the release's tzdata, covering from to to: an observance of the offset at from, then
// each kind's transitions (standard, daylight) in runs: transitions of one kind in consecutive years on the same weekday
// rule of the same month, at the same wall time and between the same offsets, are one observance with a yearly RRULE,
// bounded by an UNTIL in UTC unless the run reaches the window's last year, where the zone's rule carries on past to; a
// transition in no run is an observance of its own. A zone with no transition is one STANDARD observance.
func calendarVtimezone(location *time.Location, from time.Time, to time.Time) *ical.Component {
	component := ical.NewComponent(ical.CompTimezone)
	component.Props.SetText(ical.PropTimezoneID, location.String())
	transitions := calendarIcsTransitions(location, from, to)
	start := from.In(location)
	startName, startOffset := start.Zone()
	base := &calendarIcsTransition{at: start, offsetFrom: startOffset, offsetTo: startOffset, name: startName, daylight: start.IsDST()}
	if len(transitions) == 0 {
		base.at = time.Date(calendarIcsEpochYear, time.January, 1, 0, 0, 0, 0, time.UTC).Add(-time.Duration(startOffset) * time.Second)
	}
	observances := []*ical.Component{calendarIcsObservanceComponent(base, "")}
	// whether a carries b's rule on, the year after it
	follows := func(a *calendarIcsTransition, b *calendarIcsTransition) bool {
		monthA, weekdayA, occurrenceA, secondsA := calendarIcsTransitionDay(a)
		monthB, weekdayB, occurrenceB, secondsB := calendarIcsTransitionDay(b)
		return b.at.Year() == a.at.Year()+1 && monthA == monthB && weekdayA == weekdayB && occurrenceA == occurrenceB &&
			secondsA == secondsB && a.offsetFrom == b.offsetFrom && a.offsetTo == b.offsetTo && a.name == b.name
	}
	for _, daylight := range []bool{false, true} {
		run := []*calendarIcsTransition{}
		flush := func() {
			if len(run) < 2 {
				for _, transition := range run {
					observances = append(observances, calendarIcsObservanceComponent(transition, ""))
				}
				return
			}
			first, last := run[0], run[len(run)-1]
			month, weekday, occurrence, _ := calendarIcsTransitionDay(first)
			rule := fmt.Sprintf("FREQ=YEARLY;BYMONTH=%d;BYDAY=%d%s", int(month), occurrence, calendarRecurrenceWeekdayCodes[weekday])
			if last.at.Year() < to.In(location).Year()-1 {
				// the rule ended inside the window: it stops at its last onset
				rule += ";UNTIL=" + last.at.UTC().Format(calendarIcsUtcLayout)
			}
			observances = append(observances, calendarIcsObservanceComponent(first, rule))
		}
		for _, transition := range transitions {
			if transition.daylight != daylight {
				continue
			}
			if 0 < len(run) && !follows(run[len(run)-1], transition) {
				flush()
				run = []*calendarIcsTransition{}
			}
			run = append(run, transition)
		}
		flush()
	}
	component.Children = observances
	return component
}

// One STANDARD or DAYLIGHT observance.
func calendarIcsObservanceComponent(transition *calendarIcsTransition, rule string) *ical.Component {
	name := ical.CompTimezoneStandard
	if transition.daylight {
		name = ical.CompTimezoneDaylight
	}
	observance := ical.NewComponent(name)
	onset := ical.NewProp(ical.PropDateTimeStart)
	onset.Value = calendarIcsOnsetText(transition)
	observance.Props.Set(onset)
	from := ical.NewProp(ical.PropTimezoneOffsetFrom)
	from.Value = calendarIcsOffsetText(transition.offsetFrom)
	observance.Props.Set(from)
	to := ical.NewProp(ical.PropTimezoneOffsetTo)
	to.Value = calendarIcsOffsetText(transition.offsetTo)
	observance.Props.Set(to)
	if transition.name != "" && !strings.HasPrefix(transition.name, "+") && !strings.HasPrefix(transition.name, "-") {
		observance.Props.SetText(ical.PropTimezoneName, transition.name)
	}
	if rule != "" {
		prop := ical.NewProp(ical.PropRecurrenceRule)
		prop.Value = rule
		observance.Props.Set(prop)
	}
	return observance
}

// content's lines folded at foldOctetCount octets (RFC 5545 §3.1), never inside a UTF-8 sequence, each continuation
// starting with one space. A non-positive width folds nothing.
func calendarIcsFold(content []byte, foldOctetCount int) []byte {
	if foldOctetCount <= 1 {
		return content
	}
	var out bytes.Buffer
	out.Grow(len(content) + len(content)/foldOctetCount*3)
	for _, line := range bytes.SplitAfter(content, []byte("\r\n")) {
		body := bytes.TrimSuffix(line, []byte("\r\n"))
		ending := line[len(body):]
		limit := foldOctetCount
		for limit < len(body) {
			cut := limit
			for 0 < cut && !utf8.RuneStart(body[cut]) {
				cut -= 1
			}
			if cut == 0 {
				cut = limit
			}
			out.Write(body[:cut])
			out.WriteString("\r\n ")
			body = body[cut:]
			// a continuation's space counts toward its octets
			limit = foldOctetCount - 1
		}
		out.Write(body)
		out.Write(ending)
	}
	return out.Bytes()
}
