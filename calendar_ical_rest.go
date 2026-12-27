//go:build !ios_extension && !sidecar_http

// What a calendar object says of an event beyond CalendarEvent's fields (DESIGN-COMPUTE §23.7's iCalendar row, §23.8,
// §23.9), which a change leaves as it stands. An approval shows the fields a change names, and iCalendar replaces an
// object whole, so what the model does not hold would otherwise be lost unseen: a meeting's link, its attachments, a
// private event's CLASS, the time it leaves free, an alarm that mails. CalendarParseIcs keeps it beside each event where
// CalendarParseArgs.KeepRest asks, as a read does whose event a write may follow, and CalendarWriteIcs writes it back:
//
//	properties  each the model reads none of, with its parameters, as it was. A property that says a field again in
//	            another form (X-ALT-DESC the description, GEO the location) goes where its field changed; one whose TZID
//	            names no IANA zone goes too, since a write carries no sender's VTIMEZONE; LAST-MODIFIED is the server's
//	texts       a title, location or description that did not change keeps its property, its language and links with it
//	people      an attendee's and the organizer's own parameters (RSVP, CUTYPE, SENT-BY, a delegate), the model's
//	            values over them; SCHEDULE-STATUS and SCHEDULE-FORCE-SEND, which are of one delivery (RFC 6638 §7), go
//	zone        an event whose times name a zone only its sender's VTIMEZONE defines, as Exchange's "W. Europe Standard
//	            Time", keeps it and that VTIMEZONE, so a series' later occurrences stay at the sender's hour
//	alarms      each that the model reads as a reminder still standing keeps its component, a set time following the
//	            event's new start; each the model reads none of (after the start, before the end) stays
//
// An object with a part that does not read, or that go-ical does not write, is marked partial: a change of it is refused
// rather than written without that part. Nothing here logs.

package sidecar

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-ical"
)

// The properties of a VEVENT the model holds or a write makes anew.
var calendarIcsModelProps = map[string]bool{
	ical.PropUID: true, ical.PropDateTimeStamp: true, ical.PropLastModified: true, ical.PropSequence: true,
	ical.PropDateTimeStart: true, ical.PropDateTimeEnd: true, ical.PropDuration: true,
	ical.PropSummary: true, ical.PropLocation: true, ical.PropDescription: true, ical.PropStatus: true,
	ical.PropRecurrenceRule: true, ical.PropRecurrenceDates: true, ical.PropExceptionDates: true, ical.PropRecurrenceID: true,
	ical.PropOrganizer: true, ical.PropAttendee: true,
}

// The properties a VEVENT holds once at most that the model holds none of (RFC 5545 §3.6.1): a second is no event's.
var calendarIcsRestSingleProps = map[string]bool{
	ical.PropClass: true, ical.PropCreated: true, ical.PropGeo: true, ical.PropPriority: true, ical.PropTransparency: true,
	ical.PropURL: true, ical.PropColor: true,
}

// The properties that say a field of the model again, by the field's own property.
var calendarIcsRestatements = map[string]string{
	"X-ALT-DESC":                          ical.PropDescription,
	ical.PropGeo:                          ical.PropLocation,
	"X-APPLE-STRUCTURED-LOCATION":         ical.PropLocation,
	"X-MICROSOFT-CDO-ALLDAYEVENT":         ical.PropDateTimeStart,
	"X-MICROSOFT-MSNCALENDAR-ALLDAYEVENT": ical.PropDateTimeStart,
}

// The parameters of a person's property that say how one delivery to them went (RFC 6638 §7.2, §7.3).
var calendarIcsDeliveryParams = []string{"SCHEDULE-STATUS", "SCHEDULE-FORCE-SEND"}

// An alarm as read: its component, the minutes before the start the model reads it as, and whether it reads it at all.
type calendarIcsRestAlarm struct {
	component *ical.Component
	minutes   int
	read      bool
}

// What one VEVENT holds beyond the model (the file's comment). Never changed once read, so the copies of an event share it.
type calendarIcsRest struct {
	props  []*ical.Prop
	alarms []*calendarIcsRestAlarm
	// the title's, location's and description's properties by name
	texts map[string]*ical.Prop
	// the attendees' properties by address, lowercase, and the organizer's
	attendees map[string]*ical.Prop
	organizer *ical.Prop
	start     time.Time
	allDay    bool
	// the sender's own zone its times name; nil for one the release has, or none
	zone *calendarIcsCustomZone
	// its object holds a part that no write would write back
	partial bool
}

// prop as a value of its own.
func calendarIcsPropClone(prop *ical.Prop) *ical.Prop {
	params := ical.Params{}
	for name, values := range prop.Params {
		params[name] = slices.Clone(values)
	}
	return &ical.Prop{Name: prop.Name, Params: params, Value: prop.Value}
}

// component as a value of its own.
func calendarIcsComponentClone(component *ical.Component) *ical.Component {
	clone := ical.NewComponent(component.Name)
	for _, props := range component.Props {
		for index := range props {
			clone.Props.Add(calendarIcsPropClone(&props[index]))
		}
	}
	for _, child := range component.Children {
		clone.Children = append(clone.Children, calendarIcsComponentClone(child))
	}
	return clone
}

// What component, the VEVENT event was read from, holds beyond the model.
func (self *calendarIcsTimeReader) rest(component *ical.Component, event *CalendarEvent) *calendarIcsRest {
	rest := &calendarIcsRest{texts: map[string]*ical.Prop{}, attendees: map[string]*ical.Prop{}, start: event.Start, allDay: event.AllDay}
	if event.Zone == "" {
		rest.zone = self.customZones[calendarIcsTzid(component.Props.Get(ical.PropDateTimeStart))]
	}
	for _, name := range slices.Sorted(maps.Keys(component.Props)) {
		props := component.Props[name]
		if calendarIcsModelProps[name] {
			continue
		}
		if calendarIcsRestSingleProps[name] {
			props = props[:min(1, len(props))]
		}
		for index := range props {
			kept := calendarIcsPropClone(&props[index])
			if tzid := calendarIcsTzid(kept); tzid != "" {
				location, err := calendarIcsIanaZone(tzid)
				if err != nil {
					continue
				}
				kept.Params.Set(ical.ParamTimezoneID, location.String())
			}
			rest.props = append(rest.props, kept)
		}
	}
	for _, name := range []string{ical.PropSummary, ical.PropLocation, ical.PropDescription} {
		if prop := component.Props.Get(name); prop != nil {
			rest.texts[name] = calendarIcsPropClone(prop)
		}
	}
	person := func(prop *ical.Prop) *ical.Prop {
		kept := calendarIcsPropClone(prop)
		for _, name := range calendarIcsDeliveryParams {
			kept.Params.Del(name)
		}
		return kept
	}
	for _, attendee := range component.Props.Values(ical.PropAttendee) {
		address := strings.ToLower(calendarIcsAddress(attendee.Value))
		if rest.attendees[address] == nil {
			rest.attendees[address] = person(&attendee)
		}
	}
	if organizer := component.Props.Get(ical.PropOrganizer); organizer != nil {
		rest.organizer = person(organizer)
	}
	for _, child := range component.Children {
		if child.Name != ical.CompAlarm {
			rest.partial = true
			continue
		}
		minutes, read := self.reminder(child, event.Start)
		rest.alarms = append(rest.alarms, &calendarIcsRestAlarm{component: calendarIcsComponentClone(child), minutes: minutes, read: read})
	}
	return rest
}

// The sender's own zone event's times are written in: the one it was read with, unless it names a zone since.
func calendarIcsSenderZone(event *CalendarEvent) *calendarIcsCustomZone {
	if event.Zone != "" || event.AllDay || event.rest == nil {
		return nil
	}
	return event.rest.zone
}

// The wall clock the zone shows at at, its fields in UTC; false for an instant it names no time of its own for, the
// second pass of an hour its clocks repeat.
func (self *calendarIcsCustomZone) wallAt(at time.Time, caps *CalendarIcsCaps) (time.Time, bool) {
	for _, observance := range self.observances {
		for _, offset := range []int{observance.offsetTo, observance.offsetFrom} {
			wall := at.UTC().Add(time.Duration(offset) * time.Second)
			if self.offsetAt(wall, caps) == offset {
				return wall, true
			}
		}
	}
	return time.Time{}, false
}

// Whether event still says what name's property said as read.
func (self *calendarIcsRest) unchanged(name string, event *CalendarEvent) bool {
	switch name {
	case ical.PropDescription:
		return calendarIcsPropText(self.texts[name]) == event.Description
	case ical.PropLocation:
		return calendarIcsPropText(self.texts[name]) == event.Location
	case ical.PropDateTimeStart:
		return self.allDay == event.AllDay
	}
	return true
}

// Writes into component, event's VEVENT, each property the model holds none of, its zone covered; a nil rest writes none.
func (self *calendarIcsWriter) restProps(component *ical.Component, event *CalendarEvent) {
	if event.rest == nil {
		return
	}
	for _, prop := range event.rest.props {
		if field, ok := calendarIcsRestatements[prop.Name]; ok && !event.rest.unchanged(field, event) {
			continue
		}
		if tzid := calendarIcsTzid(prop); tzid != "" {
			location, err := calendarIcsIanaZone(tzid)
			if err != nil {
				continue
			}
			self.cover(location, event.Start)
		}
		component.Props.Add(calendarIcsPropClone(prop))
	}
}

// Sets component's text property name to text, the property as it was read where it says text already; none for no text.
func (self *calendarIcsWriter) text(component *ical.Component, name string, event *CalendarEvent, text string) {
	if text == "" {
		return
	}
	if event.rest != nil {
		if kept := event.rest.texts[name]; kept != nil && calendarIcsPropText(kept) == text {
			component.Props.Set(calendarIcsPropClone(kept))
			return
		}
	}
	component.Props.SetText(name, calendarIcsTextOut(text))
}

// A person's property to write name and values over: the one event was read with for address, else a new one.
func calendarIcsPersonProp(name string, event *CalendarEvent, address string) *ical.Prop {
	if event.rest != nil {
		kept := event.rest.attendees[strings.ToLower(address)]
		if name == ical.PropOrganizer {
			kept = event.rest.organizer
			if kept != nil && !strings.EqualFold(calendarIcsAddress(kept.Value), address) {
				kept = nil
			}
		}
		if kept != nil {
			return calendarIcsPropClone(kept)
		}
	}
	prop := ical.NewProp(name)
	prop.Value = calendarIcsMailtoScheme + calendarIcsParamOut(address)
	return prop
}

// A TRIGGER minutes before the start.
func calendarIcsTrigger(minutes int) *ical.Prop {
	trigger := ical.NewProp(ical.PropTrigger)
	trigger.Value = "-PT" + strconv.Itoa(minutes) + "M"
	return trigger
}

// event's alarms: one for each of its reminders, the alarm it was read from where one stands, and each alarm the model
// holds none of.
func calendarIcsAlarms(event *CalendarEvent) []*ical.Component {
	alarms := []*ical.Component{}
	kept := []*calendarIcsRestAlarm{}
	if event.rest != nil {
		kept = slices.Clone(event.rest.alarms)
	}
	for _, minutes := range event.Reminders {
		index := slices.IndexFunc(kept, func(alarm *calendarIcsRestAlarm) bool { return alarm.read && alarm.minutes == minutes })
		if index < 0 {
			alarm := ical.NewComponent(ical.CompAlarm)
			alarm.Props.SetText(ical.PropAction, calendarIcsAlarmAction)
			alarm.Props.SetText(ical.PropDescription, calendarIcsAlarmDescription)
			alarm.Props.Set(calendarIcsTrigger(minutes))
			alarms = append(alarms, alarm)
			continue
		}
		alarm := calendarIcsComponentClone(kept[index].component)
		if trigger := alarm.Props.Get(ical.PropTrigger); trigger != nil && !event.Start.Equal(event.rest.start) &&
			strings.EqualFold(trigger.Params.Get(ical.ParamValue), string(ical.ValueDateTime)) {
			// a set time is that far from the start the event had
			alarm.Props.Set(calendarIcsTrigger(minutes))
		}
		alarms = append(alarms, alarm)
		kept = slices.Delete(kept, index, index+1)
	}
	for _, alarm := range kept {
		if !alarm.read {
			alarms = append(alarms, calendarIcsComponentClone(alarm.component))
		}
	}
	return alarms
}

// Whether event, as read with KeepRest, can be written over its object with nothing of it lost: neither it nor an
// override of it has a part no write writes back.
func calendarIcsRewritable(event *CalendarEvent) bool {
	whole := func(each *CalendarEvent) bool { return each == nil || each.rest == nil || !each.rest.partial }
	return whole(event) && !slices.ContainsFunc(event.Overrides, func(override *CalendarEvent) bool { return !whole(override) })
}
