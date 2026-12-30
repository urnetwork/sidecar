//go:build !ios_extension && !sidecar_http

// calendar_add, calendar_update and calendar_delete (DESIGN-COMPUTE §23.8, §23.9, §23.11; D-MAILCAL-6, D-MAILCAL-9,
// I-8, I-9, Q-MAILCAL-7, Q-CONN-14; MAILCAL-M13-05): up to WriteEventMaxCount events a call to one writable link, the
// calendar a call names or the default, each answered on its own: added with its uid, exists, updated, deleted,
// declined, pending, uncertain, or failed with §23.11's code.
//
//	link      none: no_link; only an ics link, or a collection the person may only read: read_only_link; either way an
//	          addition's events come back as proposals the person can add by hand
//	checks    field lengths; a tainted run's title, location or description within what the approval card shows
//	          whole (TaintedTextMaxCharacterCount), else invalid_event; §23.8's RRULE subset; reminders; attendees as
//	          addresses; a source refused as invalid_source unless the run read it (CalendarMailRunReads), and flagged
//	          where the event's title or a location URL is not in that message's text, nothing copied from it
//	defaults  no end: an hour, or a day for a date (EventDefaultDuration, EventDefaultAllDayCount); no zone: the
//	          calendar's; no reminders: the calendar's own, none written
//	add       each event's UID from the call's key and its index (CalendarEventUid); a duplicate, the same title case
//	          folded at the same start already there, answers exists and is not written
//	change    each event read first, its revision kept as the write's precondition; a recurring event's write names
//	          its occurrence (a RECURRENCE-ID override, an EXDATE for a removal) or series: true, else scope_required;
//	          an occurrence's write is checked, flagged and approved as that instance, as it leaves it and as it stood,
//	          and reaches people where its series or any override of it has attendees
//	tiers     in an untainted run with no attendee before or after the write: W, written at once through the link's
//	          client, each event one of the agent's AgentWriteMaxCount an AgentWriteWindow; in a tainted run, for any
//	          event with attendees in any run, and for a session's first change to an account whose service asks for the
//	          person's yes to it (calendar_session_yes.go): kind 25, its CanonicalAction built at version 5 (CalendarWriteAction)
//	          and filed through the run's gate before anything is written, a URL its text carries that §22.5's rule does
//	          not admit kept and flagged. A gate that answers at once, MCP's, leaves the batch pending under its
//	          request's id (approval_id), the same call again spending the decision. Its effect is the calendar
//	          component's (calendar_component.go), which writes each selected event under its receipt; a Sidecar with
//	          none writes nothing, so no event is sent unreceipted
//	earlier   before a write, the component settles what an earlier use left sending on the link and now may read, and a
//	          write to an event whose write waits on the person's answer, or an addition with its title and start,
//	          answers reconcile_required (§23.9)
//	disclosed a link reached through a connection is held to its service's disclosure before it is opened
//
// The model learns each event's state and code, never untrusted text: the result is trusted. The details for the UI are
// kind calendar_write, each event and its state, with the proposals and flags. Errors name no address or secret.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// The writes' descriptions, §23.8's text for calendar_add and its prose for the other two.
const (
	calendarAddDescription    = "Add events to the person's calendar. Name the mail message each event came from. The first change in a session may wait for approval, and once you have read mail or calendar events every batch does, before anything is written; an event with attendees always waits for approval, since the calendar sends them invitations."
	calendarUpdateDescription = "Change events in the person's calendar, each by its uid as calendar_list names it. For a recurring event name the occurrence (its start) or series: true for the whole series. The first change in a session may wait for approval, and once you have read mail or calendar events every batch does; a change to an event with attendees always waits, since the calendar mails them."
	calendarDeleteDescription = "Remove events from the person's calendar, each by its uid as calendar_list names it. For a recurring event name the occurrence (its start) or series: true for the whole series. The first change in a session may wait for approval, and once you have read mail or calendar events every batch does; removing an event with attendees always waits, since the calendar mails them."
)

// An event's fields in calendar_add's schema, §23.8's, which calendar_update's fields take too.
const calendarEventFieldsSchema = `"title":{"type":"string","maxLength":200},` +
	`"start":{"type":"string","description":"an RFC 3339 time with its offset, or a date for an all-day event"},` +
	`"end":{"type":"string","description":"as start; omitted, an hour later, or the next day for a date"},` +
	`"time_zone":{"type":"string","description":"an IANA zone; omitted, the calendar's"},` +
	`"location":{"type":"string","maxLength":500},` +
	`"description":{"type":"string","maxLength":4000},` +
	`"recurrence":{"type":"string","description":"an RRULE of FREQ, INTERVAL, COUNT or UNTIL, BYDAY and BYMONTHDAY"},` +
	`"reminders":{"type":"array","maxItems":3,"items":{"type":"integer","minimum":0,"maximum":40320},"description":"minutes before start"},` +
	`"attendees":{"type":"array","maxItems":20,"items":{"type":"string","description":"an email address"}},` +
	`"source":{"type":"string","description":"the id of a message you read in this run that the event came from, as mail_list names it"}`

// The writes' schemas: calendar_add's §23.8's, the other two its prose's.
var (
	calendarAddSchema = []byte(`{"type":"object","required":["events"],"properties":{` +
		`"calendar":{"type":"string","description":"a writable link's label; omitted, the default"},` +
		`"events":{"type":"array","minItems":1,"maxItems":20,"items":{"type":"object","required":["title","start"],"properties":{` +
		calendarEventFieldsSchema + `}}}}}`)
	calendarUpdateSchema = []byte(`{"type":"object","required":["changes"],"properties":{` +
		`"calendar":{"type":"string","description":"a writable link's label; omitted, the default"},` +
		`"changes":{"type":"array","minItems":1,"maxItems":20,"items":{"type":"object","required":["uid","fields"],"properties":{` +
		`"uid":{"type":"string"},` +
		`"occurrence":{"type":"string","description":"an occurrence's start, to change that one alone"},` +
		`"series":{"type":"boolean","description":"true to change the whole series of a recurring event"},` +
		`"fields":{"type":"object","properties":{` + calendarEventFieldsSchema + `}}}}}}}`)
	calendarDeleteSchema = []byte(`{"type":"object","required":["items"],"properties":{` +
		`"calendar":{"type":"string","description":"a writable link's label; omitted, the default"},` +
		`"items":{"type":"array","minItems":1,"maxItems":20,"items":{"type":"object","required":["uid"],"properties":{` +
		`"uid":{"type":"string"},` +
		`"occurrence":{"type":"string","description":"an occurrence's start, to remove that one alone"},` +
		`"series":{"type":"boolean","description":"true to remove the whole series of a recurring event"}}}}}}`)
)

// Each write's answer for one event: identifiers.
const (
	CalendarStateAdded     = "added"
	CalendarStateExists    = "exists"
	CalendarStateUpdated   = "updated"
	CalendarStateDeleted   = "deleted"
	CalendarStateDeclined  = "declined"
	CalendarStatePending   = "pending"
	CalendarStateUncertain = "uncertain"
	CalendarStateFailed    = "failed"
)

// Why an event is flagged on its card: identifiers.
const (
	// Its title is not in the text of the message it cites.
	CalendarFlagTitleNotInSource = "title_not_in_source"
	// A URL of its location is not in the text of the message it cites.
	CalendarFlagUrlNotInSource = "url_not_in_source"
	// A URL its text carries that §22.5's listed-URL rule does not admit, in a tainted run.
	CalendarFlagUnlistedUrl = "unlisted_url"
)

// An event's fields as a write takes them; nil for a field a change leaves as it was.
type calendarEventArgs struct {
	Title       *string  `json:"title,omitempty"`
	Start       *string  `json:"start,omitempty"`
	End         *string  `json:"end,omitempty"`
	TimeZone    *string  `json:"time_zone,omitempty"`
	Location    *string  `json:"location,omitempty"`
	Description *string  `json:"description,omitempty"`
	Recurrence  *string  `json:"recurrence,omitempty"`
	Reminders   *[]int   `json:"reminders,omitempty"`
	Attendees   []string `json:"attendees,omitempty"`
	Source      string   `json:"source,omitempty"`
}

// calendar_add's arguments.
type calendarAddArgs struct {
	Calendar string               `json:"calendar,omitempty"`
	Events   []*calendarEventArgs `json:"events"`
}

// One change or removal.
type calendarChangeArgs struct {
	Uid        string             `json:"uid"`
	Occurrence string             `json:"occurrence,omitempty"`
	Series     bool               `json:"series,omitempty"`
	Fields     *calendarEventArgs `json:"fields,omitempty"`
}

// calendar_update's arguments.
type calendarUpdateArgs struct {
	Calendar string                `json:"calendar,omitempty"`
	Changes  []*calendarChangeArgs `json:"changes"`
}

// calendar_delete's arguments.
type calendarDeleteArgs struct {
	Calendar string                `json:"calendar,omitempty"`
	Items    []*calendarChangeArgs `json:"items"`
}

// One event's answer.
type CalendarEventAnswer struct {
	Index int               `json:"index"`
	State string            `json:"state"`
	Uid   string            `json:"uid,omitempty"`
	Code  CalendarErrorCode `json:"code,omitempty"`
	// Why its card flags it.
	Flags []string `json:"flags,omitempty"`
	// The URLs a tainted run's text carries that the card shows whole, flagged.
	FlaggedUrls []string `json:"flagged_urls,omitempty"`
}

// An event the person can add by hand, where no link writes (§23.11's proposals).
type CalendarProposal struct {
	Index       int      `json:"index"`
	Title       string   `json:"title"`
	Start       string   `json:"start"`
	End         string   `json:"end"`
	Zone        string   `json:"zone,omitempty"`
	AllDay      bool     `json:"all_day,omitempty"`
	Location    string   `json:"location,omitempty"`
	Description string   `json:"description,omitempty"`
	Recurrence  string   `json:"recurrence,omitempty"`
	Reminders   []int    `json:"reminders,omitempty"`
	Attendees   []string `json:"attendees,omitempty"`
}

// What a write answers.
type CalendarWriteResult struct {
	Kind      string                 `json:"kind"`
	Tool      string                 `json:"tool"`
	Calendar  string                 `json:"calendar,omitempty"`
	Events    []*CalendarEventAnswer `json:"events"`
	Proposals []*CalendarProposal    `json:"proposals,omitempty"`
	// Kind 25's request was filed; the batch waits on, or came through, its approval.
	Outward bool `json:"outward,omitempty"`
	// The request a gate that answers at once filed (approval_pending): the batch's events are pending while the
	// person decides, and the same call again spends the decision. Empty where nothing waits.
	ApprovalId string `json:"approval_id,omitempty"`
}

// One event of the call as the write plans it.
type calendarWriteItem struct {
	index     int
	operation uint32
	args      *calendarEventArgs
	change    *calendarChangeArgs
	// what the write leaves, and a change's event as read
	event  *CalendarEvent
	before *CalendarEvent
	// the instance an occurrence write names, by its RECURRENCE-ID; as the write leaves it, or as a removal finds it;
	// and as a change finds it
	occurrence     time.Time
	instance       *CalendarEvent
	instanceBefore *CalendarEvent
	expected       string
	source         string
	answer         *CalendarEventAnswer
}

// The event an item's checks and card are of: an occurrence write's instance, else the whole event.
func (self *calendarWriteItem) shown() *CalendarEvent {
	if self.instance != nil {
		return self.instance
	}
	return self.event
}

// The item as its action carries it.
func (self *calendarWriteItem) actionEvent(ownAddresses []string) *CalendarActionEvent {
	event := &CalendarActionEvent{Operation: self.operation, Event: self.shown(), Before: self.before, Occurrence: self.occurrence,
		Attended: calendarEventAttended(self.event) || calendarEventAttended(self.before),
		Expected: self.expected, OwnAddresses: ownAddresses, Source: self.source}
	if self.instance != nil {
		event.Before = self.instanceBefore
		event.SeriesAllDay = self.before.AllDay
	}
	return event
}

// The answer an item takes where it is refused with code.
func (self *calendarWriteItem) fail(code CalendarErrorCode) {
	self.answer.State = CalendarStateFailed
	self.answer.Code = code
}

// Whether the item still goes to the provider.
func (self *calendarWriteItem) live() bool {
	return self.answer.State == ""
}

// The fields of a write's event held to §23.8's limits, in a tainted run to the card's whole-text limit.
func (self *CalendarTools) fieldsValid(args *calendarEventArgs, tainted bool) bool {
	length := func(text *string, limit int) bool {
		if text == nil {
			return true
		}
		count := utf8.RuneCountInString(*text)
		return utf8.ValidString(*text) && count <= limit && (!tainted || count <= self.settings.TaintedTextMaxCharacterCount)
	}
	if !length(args.Title, self.settings.EventTitleMaxCharacterCount) ||
		!length(args.Location, self.settings.EventLocationMaxCharacterCount) ||
		!length(args.Description, self.settings.EventDescriptionMaxCharacterCount) {
		return false
	}
	if args.Reminders != nil {
		if self.settings.EventReminderMaxCount < len(*args.Reminders) {
			return false
		}
		for _, minutes := range *args.Reminders {
			if minutes < 0 || self.settings.EventReminderMaxMinutes < minutes {
				return false
			}
		}
	}
	if self.settings.EventAttendeeMaxCount < len(args.Attendees) {
		return false
	}
	for _, attendee := range args.Attendees {
		if _, ok := calendarActionAddress(attendee); !ok {
			return false
		}
	}
	if args.Recurrence != nil && *args.Recurrence != "" {
		if err := CalendarRecurrenceWriteCheck(*args.Recurrence, self.settings); err != nil {
			return false
		}
	}
	return true
}

// args applied to event, a new one or a copy of one read: its times read in the named or the event's or the calendar's
// zone, an end defaulted, the attendees as addresses. False for times that do not read or an end before the start.
func (self *CalendarTools) applyFields(event *CalendarEvent, args *calendarEventArgs, calendarZone *time.Location) bool {
	zone := calendarZone
	// an event whose times name a zone only its sender defines keeps it, so a series' later occurrences stay at the
	// sender's hour, unless the change names another
	ofSender := calendarIcsSenderZone(event) != nil && (args.TimeZone == nil || *args.TimeZone == "")
	if event.Zone != "" {
		if loaded, err := time.LoadLocation(event.Zone); err == nil {
			zone = loaded
		}
	}
	if args.TimeZone != nil && *args.TimeZone != "" {
		loaded, err := time.LoadLocation(*args.TimeZone)
		if err != nil || strings.EqualFold(*args.TimeZone, "local") {
			return false
		}
		zone = loaded
	}
	if args.Title != nil {
		event.Title = strings.TrimSpace(*args.Title)
	}
	if args.Location != nil {
		event.Location = *args.Location
	}
	if args.Description != nil {
		event.Description = *args.Description
	}
	if args.Recurrence != nil {
		event.Recurrence = *args.Recurrence
	}
	if args.Reminders != nil {
		event.Reminders = slices.Clone(*args.Reminders)
	}
	if args.Attendees != nil {
		event.Attendees = []*CalendarAttendee{}
		for _, attendee := range args.Attendees {
			address, _ := calendarActionAddress(attendee)
			event.Attendees = append(event.Attendees, &CalendarAttendee{Address: address})
		}
	}
	duration := event.End.Sub(event.Start)
	if args.Start != nil {
		start, allDay, err := calendarToolTime(*args.Start, zone)
		if err != nil {
			return false
		}
		event.Start, event.AllDay = start.In(zone), allDay
		if args.End == nil {
			switch {
			case allDay:
				event.End = event.Start.AddDate(0, 0, max(1, self.settings.EventDefaultAllDayCount))
			case 0 < duration && event.Uid != "" && event.Ref != "":
				// a change that moves an event keeps its length
				event.End = event.Start.Add(duration)
			default:
				event.End = event.Start.Add(self.settings.EventDefaultDuration)
			}
		}
	}
	if args.End != nil {
		end, allDay, err := calendarToolTime(*args.End, zone)
		if err != nil || allDay != event.AllDay {
			return false
		}
		event.End = end.In(zone)
	}
	if event.AllDay || ofSender {
		event.Zone = ""
	} else {
		event.Zone = zone.String()
	}
	return event.Title != "" && !event.Start.IsZero() && !event.End.Before(event.Start)
}

// The source an item cites, checked: invalid_source where the run read no such message, else its flags where the
// event's title or a location URL is not in the message.
func (self *CalendarTools) checkSource(ctx context.Context, env *CalendarToolEnv, item *calendarWriteItem) {
	if item.source == "" {
		return
	}
	if self.mailReads == nil {
		item.fail(CalendarCodeInvalidSource)
		return
	}
	message, ok, err := self.mailReads.RunRead(ctx, env.RunId, item.source)
	if err != nil || !ok || message == nil {
		item.fail(CalendarCodeInvalidSource)
		return
	}
	text := strings.ToLower(message.Subject + "\n" + message.Text)
	if title := item.shown().Title; title != "" && !strings.Contains(text, strings.ToLower(title)) {
		item.answer.Flags = append(item.answer.Flags, CalendarFlagTitleNotInSource)
	}
	for _, found := range calendarTextUrls(item.shown().Location) {
		if !strings.Contains(text, strings.ToLower(found)) {
			item.answer.Flags = append(item.answer.Flags, CalendarFlagUrlNotInSource)
			break
		}
	}
}

// The calendar's zone, the link's own, else UTC.
func calendarToolZone(link *CalendarLink) *time.Location {
	if link.TimeZone != "" {
		if zone, err := time.LoadLocation(link.TimeZone); err == nil {
			return zone
		}
	}
	return time.UTC
}

// An addition as the person's proposal.
func calendarToolProposal(item *calendarWriteItem) *CalendarProposal {
	event := item.event
	proposal := &CalendarProposal{Index: item.index, Title: event.Title, Start: calendarActionTime(event.Start, event.AllDay),
		End: calendarActionTime(event.End, event.AllDay), Zone: event.Zone, AllDay: event.AllDay, Location: event.Location,
		Description: event.Description, Recurrence: event.Recurrence, Reminders: slices.Clone(event.Reminders)}
	proposal.Attendees = calendarActionAttendees(event)
	return proposal
}

// Reads a write's arguments into its items, refusing what does not hold to the schema.
func (self *CalendarTools) writeItems(tool string, raw []byte) (string, []*calendarWriteItem, error) {
	items := []*calendarWriteItem{}
	calendar := ""
	switch tool {
	case CalendarToolAdd:
		args := &calendarAddArgs{}
		if err := harnessToolArgs(raw, args); err != nil {
			return "", nil, ErrCalendarToolArgs
		}
		calendar = args.Calendar
		for i, event := range args.Events {
			if event == nil || event.Title == nil || event.Start == nil {
				return "", nil, ErrCalendarToolArgs
			}
			items = append(items, &calendarWriteItem{index: i, operation: approvalComputeEventOperationAdd, args: event,
				source: event.Source, answer: &CalendarEventAnswer{Index: i}})
		}
	case CalendarToolUpdate, CalendarToolDelete:
		changes := []*calendarChangeArgs{}
		if tool == CalendarToolUpdate {
			args := &calendarUpdateArgs{}
			if err := harnessToolArgs(raw, args); err != nil {
				return "", nil, ErrCalendarToolArgs
			}
			calendar, changes = args.Calendar, args.Changes
		} else {
			args := &calendarDeleteArgs{}
			if err := harnessToolArgs(raw, args); err != nil {
				return "", nil, ErrCalendarToolArgs
			}
			calendar, changes = args.Calendar, args.Items
		}
		for i, change := range changes {
			if change == nil || change.Uid == "" || (tool == CalendarToolUpdate && change.Fields == nil) ||
				(change.Occurrence != "" && change.Series) {
				return "", nil, ErrCalendarToolArgs
			}
			item := &calendarWriteItem{index: i, change: change, answer: &CalendarEventAnswer{Index: i, Uid: change.Uid}}
			if tool == CalendarToolUpdate {
				item.operation, item.args, item.source = approvalComputeEventOperationChange, change.Fields, change.Fields.Source
			} else {
				item.operation, item.args = approvalComputeEventOperationRemove, &calendarEventArgs{}
			}
			items = append(items, item)
		}
	default:
		return "", nil, ErrCalendarToolArgs
	}
	if len(items) == 0 || max(0, self.settings.WriteEventMaxCount) < len(items) {
		return "", nil, ErrCalendarToolArgs
	}
	return calendar, items, nil
}

// The instance of series an occurrence names, by the series' expansion around it, as it stands (calendarSeriesInstance);
// false where none starts there.
func (self *CalendarTools) occurrenceOf(series *CalendarEvent, text string, zone *time.Location) (*CalendarEvent, bool) {
	at, _, err := calendarToolTime(text, zone)
	if err != nil {
		return nil, false
	}
	expansion, err := CalendarExpand(series, &CalendarExpandArgs{Start: at.Add(-time.Second), End: at.Add(time.Second),
		Caps: NewCalendarIcsCaps(self.settings, 0, 0)})
	if err != nil {
		return nil, false
	}
	for _, instance := range expansion.Instances {
		if instance.Start.Equal(at) || instance.RecurrenceId.Equal(at) {
			return calendarSeriesInstance(series, instance.RecurrenceId, instance.End), true
		}
	}
	return nil, false
}

// series' instance at recurrenceId as it stands, alone: the override in its place, else the series' own values from
// recurrenceId to end, without the series' rule, dates and overrides.
func calendarSeriesInstance(series *CalendarEvent, recurrenceId time.Time, end time.Time) *CalendarEvent {
	instance := *series
	instance.Start, instance.End = recurrenceId, end
	for _, override := range series.Overrides {
		if override != nil && override.RecurrenceId.Equal(recurrenceId) {
			instance = *override
			break
		}
	}
	instance.Uid, instance.Ref, instance.Revision = series.Uid, series.Ref, series.Revision
	instance.Recurrence, instance.RecurrenceDates, instance.ExceptionDates, instance.Overrides = "", nil, nil, nil
	instance.RecurrenceId = recurrenceId
	return &instance
}

// series' overrides but the one in place of the instance at recurrenceId.
func calendarSeriesOtherOverrides(series *CalendarEvent, recurrenceId time.Time) []*CalendarEvent {
	return slices.DeleteFunc(slices.Clone(series.Overrides), func(override *CalendarEvent) bool {
		return override == nil || override.RecurrenceId.Equal(recurrenceId)
	})
}

// A client whose provider keeps one occurrence of a series as an event of its own, at a revision of its own (Google's
// instances), where CalDAV keeps it in its series, as an override or an EXDATE.
type calendarOccurrenceClient interface {
	// series around its instance at recurrenceId as it stands now, under that instance's reference and revision: the
	// instance its one override, or among its exceptions where it was removed.
	occurrence(ctx context.Context, series *CalendarEvent, recurrenceId time.Time) (*CalendarEvent, error)
}

// series as a write of its instance at recurrenceId finds it: as client's provider keeps the instance, else as read.
func calendarOccurrenceRead(ctx context.Context, client CalendarClient, series *CalendarEvent, recurrenceId time.Time) (*CalendarEvent, error) {
	if keeper, ok := client.(calendarOccurrenceClient); ok {
		return keeper.occurrence(ctx, series, recurrenceId)
	}
	return series, nil
}

// Writes one occurrence at the revision its read answered: instance itself, as a change leaves it or a removal finds
// it, where the provider keeps it alone, else series, which holds the override or the EXDATE.
func calendarOccurrenceWrite(ctx context.Context, client CalendarClient, operation uint32, series *CalendarEvent, instance *CalendarEvent, expected string) (*CalendarWritten, error) {
	if _, ok := client.(calendarOccurrenceClient); !ok {
		return client.Update(ctx, series, expected, nil)
	}
	if operation == approvalComputeEventOperationRemove {
		if err := client.Delete(ctx, instance, expected, nil); err != nil {
			return nil, err
		}
		return &CalendarWritten{Uid: instance.Uid}, nil
	}
	return client.Update(ctx, instance, expected, nil)
}

// A change or removal read and planned: the event read, its revision kept, the occurrence or the series it names, the
// event as the write leaves it.
func (self *CalendarTools) planChange(ctx context.Context, client CalendarClient, item *calendarWriteItem, zone *time.Location, tainted bool) {
	read, err := client.Get(ctx, item.change.Uid)
	if err != nil {
		item.fail(calendarErrorOf(err).Code)
		return
	}
	if (item.operation == approvalComputeEventOperationChange || item.change.Occurrence != "") && !calendarIcsRewritable(read) {
		// a write over its object would lose a part of it: refused before anybody is asked
		item.fail(CalendarCodeInvalidEvent)
		return
	}
	recurring := read.Recurrence != "" || 0 < len(read.RecurrenceDates) || 0 < len(read.Overrides)
	if recurring && item.change.Occurrence == "" && !item.change.Series {
		item.fail(CalendarCodeScopeRequired)
		return
	}
	var standing *CalendarEvent
	if item.change.Occurrence != "" {
		named, ok := self.occurrenceOf(read, item.change.Occurrence, zone)
		if !ok {
			item.fail(CalendarCodeNotFound)
			return
		}
		item.occurrence = named.RecurrenceId
		if read, err = calendarOccurrenceRead(ctx, client, read, item.occurrence); err != nil {
			item.fail(calendarErrorOf(err).Code)
			return
		}
		if slices.ContainsFunc(read.ExceptionDates, func(excluded time.Time) bool { return excluded.Equal(item.occurrence) }) {
			item.fail(CalendarCodeNotFound)
			return
		}
		standing = calendarSeriesInstance(read, item.occurrence, named.End)
	}
	item.expected = read.Revision
	item.before = read
	written := *read
	written.Overrides = slices.Clone(read.Overrides)
	if standing != nil {
		written.Overrides = calendarSeriesOtherOverrides(read, item.occurrence)
		if item.operation == approvalComputeEventOperationRemove {
			// an EXDATE in its series, and no override in its place
			written.ExceptionDates = append(slices.Clone(read.ExceptionDates), item.occurrence)
			item.event, item.instance = &written, standing
			return
		}
		// a RECURRENCE-ID override of that one instance, which takes no rule of its own
		instance := *standing
		if item.args.Recurrence != nil && *item.args.Recurrence != "" ||
			!self.fieldsValid(item.args, tainted) || !self.applyFields(&instance, item.args, zone) {
			item.fail(CalendarCodeInvalidEvent)
			return
		}
		written.Overrides = append(written.Overrides, &instance)
		item.event, item.instance, item.instanceBefore = &written, &instance, standing
		return
	}
	if item.operation == approvalComputeEventOperationChange {
		if !self.fieldsValid(item.args, tainted) || !self.applyFields(&written, item.args, zone) {
			item.fail(CalendarCodeInvalidEvent)
			return
		}
		calendarSeriesMove(read, &written, NewCalendarIcsCaps(self.settings, 0, 0))
	}
	item.event = &written
}

// Whether an addition repeats an event already there: the same title, case folded, at the same start (§23.8's
// Duplicates row). One under the addition's own UID is this very write's, from an earlier try of the call: its use's
// receipts answer it, so the same call builds the same action.
func calendarToolDuplicate(ctx context.Context, client CalendarClient, event *CalendarEvent) (bool, error) {
	listing, err := client.List(ctx, &CalendarListArgs{Start: event.Start.Add(-time.Second), End: event.Start.Add(time.Second)})
	if err != nil {
		return false, err
	}
	for _, standing := range listing.Events {
		if standing.Uid != event.Uid && standing.Start.Equal(event.Start) && strings.EqualFold(strings.TrimSpace(standing.Title), event.Title) {
			return true, nil
		}
	}
	return false, nil
}

// The effect of a Sidecar with no calendar component: a use that reached it writes nothing, so no event is sent
// without its receipt.
type calendarWriteEffect struct{}

// See SidecarEffect.
func (self *calendarWriteEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	return nil, errors.Join(ErrSidecarEffectNotDone, errors.New("calendar: no calendar component writes kind 25 here"))
}

// The effect a kind-25 write hands the gate: the calendar component's, which writes each selected event under its
// receipt (calendar_component.go), else one that writes nothing.
func (self *CalendarTools) writeEffect() SidecarEffect {
	if self.component != nil {
		if component, err := self.component(); err == nil && component != nil {
			return component.Effect()
		}
	}
	return &calendarWriteEffect{}
}

// The writes on the link repoId names that wait on the person's answer (§23.9), what an earlier use left sending there
// and a read may settle now settled first (the file header's earlier row); nil where no component reads them.
func (self *CalendarTools) reconcileWaits(ctx context.Context, repoId Id) *CalendarReconcileWaits {
	if self.component == nil {
		return nil
	}
	component, err := self.component()
	if err != nil || component == nil {
		return nil
	}
	component.SettleDue(ctx, repoId)
	return component.ReconcileWaits(repoId)
}

// Whether the event an item writes waits on the person's answer to an uncertain write: a write to its uid, or an
// addition with its title and start.
func calendarReconcileRequired(waits *CalendarReconcileWaits, item *calendarWriteItem) bool {
	waiting := &CalendarReconcileWaiting{Uid: item.event.Uid}
	if item.operation == approvalComputeEventOperationAdd {
		waiting.Title, waiting.Start = item.event.Title, item.event.Start
	}
	required, err := waits.Required(waiting)
	// a pending answer that does not read holds the write back, the closed reading
	return err != nil || required
}

// One write call (see the file header).
func (self *CalendarTools) Write(ctx context.Context, env *CalendarToolEnv, tool string, raw []byte) (*HarnessToolResult, error) {
	if env == nil || env.Taint == nil {
		return nil, errCalendarToolNoRun
	}
	if err := self.enabled(ctx); err != nil {
		return nil, err
	}
	calendar, items, err := self.writeItems(tool, raw)
	if err != nil {
		return nil, err
	}
	result := &CalendarWriteResult{Kind: "calendar_write", Tool: tool, Calendar: calendar}
	for _, item := range items {
		result.Events = append(result.Events, item.answer)
	}
	entries, chosen, links, err := self.entries(ctx)
	if err != nil {
		return nil, err
	}
	var entry *CalendarLinkEntry
	if calendar != "" {
		entry = CalendarLinkByLabel(entries, calendar)
	} else {
		entry = chosen
		if entry == nil && len(entries) == 1 {
			entry = entries[0]
		}
	}
	// no link that writes: an addition's events become proposals
	refusal := CalendarErrorCode("")
	switch {
	case entry == nil && (calendar != "" || len(entries) == 0):
		refusal = CalendarCodeNoLink
	case entry == nil:
		refusal = CalendarCodeNoLink
	case entry.Link.Form == CalendarLinkFormIcs || !entry.Link.Writable:
		refusal = CalendarCodeReadOnlyLink
	}
	if refusal != "" {
		for _, item := range items {
			item.fail(refusal)
			if item.operation == approvalComputeEventOperationAdd {
				event := &CalendarEvent{}
				if self.fieldsValid(item.args, env.Tainted) && self.applyFields(event, item.args, time.UTC) {
					item.event = event
					result.Proposals = append(result.Proposals, calendarToolProposal(item))
				}
			}
		}
		answer, err := calendarToolWriteResult(result)
		if err != nil {
			return nil, err
		}
		answer.calendarProposals = calendarProposalsOf(self, items, refusal)
		return answer, nil
	}
	result.Calendar = entry.Link.Label
	// a link reached through a connection waits on its service's disclosure before it is opened (§15.2, §25.12)
	if err := calendarToolDisclosed(ctx, env, entry); err != nil {
		return nil, err
	}
	transport, err := self.transport()
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	device, err := transport.Admit(ctx, &env.AgentId)
	if err != nil {
		return nil, err
	}
	defer device.end()
	ctx = device.context(ctx)
	call, err := calendarToolOpen(ctx, links, transport, entry, env.Ask)
	if err != nil {
		return nil, err
	}
	defer call.close()
	// a write reads the events it changes: a limited_use connection's run marked first (§25.13's Models row)
	if err := calendarToolMarked(ctx, env, call); err != nil {
		return nil, err
	}
	zone := calendarToolZone(entry.Link)
	key, err := CalendarWriteKey(env.RunId, env.ToolCallId)
	if err != nil {
		return nil, ErrCalendarToolArgs
	}
	waits := self.reconcileWaits(ctx, entry.RepoId)
	for _, item := range items {
		switch item.operation {
		case approvalComputeEventOperationAdd:
			event := &CalendarEvent{}
			if !self.fieldsValid(item.args, env.Tainted) || !self.applyFields(event, item.args, zone) {
				item.fail(CalendarCodeInvalidEvent)
				continue
			}
			uid, err := NewCalendarEventUid(key, item.index)
			if err != nil {
				item.fail(CalendarCodeInvalidEvent)
				continue
			}
			event.Uid = uid.Uid()
			item.event = event
			item.answer.Uid = event.Uid
		default:
			self.planChange(ctx, call.client, item, zone, env.Tainted)
		}
		if !item.live() {
			continue
		}
		self.checkSource(ctx, env, item)
		if !item.live() {
			continue
		}
		if calendarReconcileRequired(waits, item) {
			noteHeldWaitOf(ctx, &HarnessWait{Row: "K-71", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall, On: "your answer to an uncertain calendar write"})
			item.fail(CalendarCodeReconcileRequired)
			continue
		}
		if item.operation == approvalComputeEventOperationAdd {
			duplicate, err := calendarToolDuplicate(ctx, call.client, item.event)
			if err != nil {
				item.fail(calendarErrorOf(err).Code)
				continue
			}
			if duplicate {
				item.answer.State = CalendarStateExists
			}
		}
	}
	live := []*calendarWriteItem{}
	for _, item := range items {
		if item.live() {
			live = append(live, item)
		}
	}
	if len(live) == 0 {
		return calendarToolWriteResult(result)
	}
	actionEvents := []*CalendarActionEvent{}
	ownAddresses := []string{}
	if caldav, ok := call.client.(*CalendarCaldavClient); ok {
		if addresses, err := caldav.ownAddresses(ctx); err == nil {
			ownAddresses = addresses
		}
	}
	for _, item := range live {
		actionEvents = append(actionEvents, item.actionEvent(ownAddresses))
	}
	if env.readback != nil {
		defer func() {
			for i, item := range live {
				env.readback.calendar(ctx, call.client, zone, actionEvents[i], item.answer.State)
			}
		}()
	}
	if env.asksSessionYes(ctx, tool, call) {
		actions, err := calendarEventActions(actionEvents)
		if err != nil {
			return nil, err
		}
		if yes := self.sessionYesOf(env, entries, call); yes.presents(env, actions) {
			answers := []CalendarEventAnswer{}
			for _, item := range live {
				answers = append(answers, *item.answer)
			}
			answer, err := self.writeOutward(ctx, env, call, live, actionEvents, result, true, yes)
			if !errors.Is(err, ErrApprovalSessionYes) {
				return answer, err
			}
			// the person said yes meanwhile, to the change of another agent of the session: this one goes on as any other
			for i, item := range live {
				*item.answer = answers[i]
			}
			result.Outward = false
			env.Tainted = env.Tainted || env.taintedNow != nil && env.taintedNow()
		}
	}
	if env.Tainted || env.scheduledCalendarReview(ctx, tool, call) || calendarActionReachesPeople(actionEvents) || env.readerValues != nil && env.readerValues(call.entry.Link.Label, call.entry.RepoId.String(), call.host) {
		return self.writeOutward(ctx, env, call, live, actionEvents, result, false, nil)
	}
	if err := self.takeWrites(env.AgentId, len(live)); err != nil {
		for _, item := range live {
			item.fail(CalendarCodeRateLimited)
		}
		return calendarToolWriteResult(result)
	}
	for _, item := range live {
		self.writeNow(ctx, call.client, item)
	}
	return calendarToolWriteResult(result)
}

// One W write through the link's client.
func (self *CalendarTools) writeNow(ctx context.Context, client CalendarClient, item *calendarWriteItem) {
	switch item.operation {
	case approvalComputeEventOperationAdd:
		if _, err := client.Add(ctx, item.event, nil); err != nil {
			item.fail(calendarErrorOf(err).Code)
			return
		}
		item.answer.State = CalendarStateAdded
	case approvalComputeEventOperationChange:
		var err error
		if !item.occurrence.IsZero() {
			_, err = calendarOccurrenceWrite(ctx, client, item.operation, item.event, item.instance, item.expected)
		} else {
			_, err = client.Update(ctx, item.event, item.expected, nil)
		}
		if err != nil {
			item.fail(calendarErrorOf(err).Code)
			return
		}
		item.answer.State = CalendarStateUpdated
	case approvalComputeEventOperationRemove:
		var err error
		if !item.occurrence.IsZero() {
			_, err = calendarOccurrenceWrite(ctx, client, item.operation, item.event, item.instance, item.expected)
		} else {
			err = client.Delete(ctx, item.event, item.expected, nil)
		}
		if err != nil {
			item.fail(calendarErrorOf(err).Code)
			return
		}
		item.answer.State = CalendarStateDeleted
	}
}

// Kind 25: the action built and filed through the run's gate before anything is written; each event answered by the
// outcome the gate came to. first has it ask for the person's yes to the session's first change, which yes names to the
// gate: ErrApprovalSessionYes, with nothing written, where that was given already.
func (self *CalendarTools) writeOutward(ctx context.Context, env *CalendarToolEnv, call *calendarToolCall, live []*calendarWriteItem, actionEvents []*CalendarActionEvent, result *CalendarWriteResult,
	first bool, yes *calendarSessionYes) (*HarnessToolResult, error) {
	if env.Authorize == nil {
		return nil, errCalendarToolNoGate
	}
	if env.Tainted {
		for _, item := range live {
			shown := item.shown()
			item.answer.FlaggedUrls = CalendarFlaggedUrls(self.runUrls, env.RunId, shown.Title, shown.Location, shown.Description)
			if 0 < len(item.answer.FlaggedUrls) {
				item.answer.Flags = append(item.answer.Flags, CalendarFlagUnlistedUrl)
			}
		}
	}
	audience, err := call.client.Audience(ctx)
	if err != nil {
		return nil, err
	}
	calendarName := ""
	if info, err := call.client.Calendar(ctx); err == nil {
		calendarName = info.Name
	}
	secrets, _ := self.secrets()
	stored, err := CalendarWriteAction(&CalendarWriteActionArgs{
		Link:           call.entry.Link,
		RepoId:         call.entry.RepoId,
		Connection:     call.account,
		Host:           call.host,
		FirstInSession: first,
		Calendar:       calendarName,
		Audience:       audience,
		Events:         actionEvents,
		Secrets:        secrets,
		Safety:         self.safety,
	})
	if err != nil {
		return nil, err
	}
	risk := SidecarRiskNormal
	if calendarActionReachesPeople(actionEvents) {
		risk = SidecarRiskHigh
	}
	result.Outward = true
	for _, item := range live {
		item.answer.State = CalendarStatePending
	}
	effect := self.writeEffect()
	var nativeAdd bool
	var sidecar *Sidecar
	var nativeEffect *calendarNativeWriteEffect
	if result.Tool == CalendarToolAdd {
		sidecar, nativeAdd = calendarNativeAddSidecar(ctx, env)
		nativeEffect = newCalendarNativeWriteEffect(sidecar, effect)
		if nativeEffect != nil {
			effect = nativeEffect
		}
	}
	request := &HarnessAuthorizeRequest{
		Kind:           SidecarActionCalendarWrite,
		Action:         stored,
		PolicyRisk:     risk,
		AgentAskedRisk: risk,
		Effect:         effect,
	}
	if yes != nil {
		request.SessionYes = yes
	}
	outcome, err := env.Authorize(ctx, request)
	pending := &ApprovalPendingError{}
	if errors.As(err, &pending) {
		// a gate that answers at once (MCP's): the batch waits on the person, each event pending, nothing written; the
		// same call again builds the same action and spends the decision once it is made (DESIGN §16.6)
		result.ApprovalId = pending.ApprovalId.String()
		return calendarToolWriteResult(result)
	}
	if err != nil {
		return nil, err
	}
	// each event's answer from the use's receipts, as the component's dispatch left them (the action's events are the
	// live items, in order)
	var verified *CalendarWriteAnswers
	var approvalId Id
	var approver *calendarCardApprover
	if nativeAdd {
		if nativeEffect != nil {
			verified, approvalId, approver = self.verifiedCalendarWriteAnswers(sidecar, env, stored, outcome, nativeEffect)
		}
		if verified == nil {
			for _, item := range live {
				item.answer.State = CalendarStateUncertain
			}
			return calendarToolWriteResult(result)
		}
	}
	answers := verified
	if answers == nil {
		answers = calendarWriteAnswersOf(outcome, effect)
	}
	for i, item := range live {
		if answers != nil || (outcome != nil && len(outcome.EffectRef) != 0) {
			item.answer.State = CalendarStateUncertain
			if answers != nil && i < len(answers.Events) {
				answer := answers.Events[i]
				if answer != nil && answer.Index == uint32(i) && answer.Uid == item.shown().Uid {
					calendarApplyWriteAnswer(item, answer)
				}
			}
			continue
		}
		switch {
		case outcome == nil || outcome.State == ApprovalOutcomeUncertain:
			item.answer.State = CalendarStateUncertain
		case outcome.State == ApprovalOutcomeNotDone:
			item.fail(CalendarCodeUnreachable)
		default:
			switch item.operation {
			case approvalComputeEventOperationAdd:
				item.answer.State = CalendarStateAdded
			case approvalComputeEventOperationChange:
				item.answer.State = CalendarStateUpdated
			default:
				item.answer.State = CalendarStateDeleted
			}
		}
	}
	answer, err := calendarToolWriteResult(result)
	if err == nil && verified != nil {
		answer.calendarProposals = calendarDeclinesOf(self, stored, live, verified, approvalId, approver)
	}
	return answer, err
}

// The answers a use's dispatch left, from its outcome's reference or the effect this call ran; nil for none.
func calendarWriteAnswersOf(outcome *SidecarOutcome, effect SidecarEffect) *CalendarWriteAnswers {
	if ran, ok := effect.(*CalendarWriteEffect); ok {
		if answers := ran.Answers(); answers != nil {
			return answers
		}
	}
	if outcome == nil || len(outcome.EffectRef) == 0 {
		return nil
	}
	answers := &CalendarWriteAnswers{}
	if err := json.Unmarshal(outcome.EffectRef, answers); err != nil {
		return nil
	}
	return answers
}

// One event's answer from its receipt's: added, updated or deleted where done, declined where the decision left it
// out, pending where it still goes within its use's time, uncertain where unsettled, else failed with its code.
func calendarApplyWriteAnswer(item *calendarWriteItem, answer *CalendarWriteAnswer) {
	switch answer.State {
	case string(CalendarReceiptDone):
		switch item.operation {
		case approvalComputeEventOperationAdd:
			item.answer.State = CalendarStateAdded
		case approvalComputeEventOperationChange:
			item.answer.State = CalendarStateUpdated
		default:
			item.answer.State = CalendarStateDeleted
		}
	case calendarWriteDeclined:
		item.answer.State = CalendarStateDeclined
		item.answer.Code = CalendarCodeDeclined
	case calendarWriteUnsent:
		item.answer.State = CalendarStatePending
	case string(CalendarReceiptConflict):
		item.fail(CalendarCodeConflict)
	case string(CalendarReceiptNotDone):
		code := answer.Code
		if code == "" {
			// the approval's time ran out before it was sent
			code = CalendarCodeTimeout
		}
		item.fail(code)
	default:
		item.answer.State = CalendarStateUncertain
	}
}

// The result as the model and the UI read it: each event's state and code, the proposals and the flags; trusted,
// since it holds no text a calendar or a message gave.
func calendarToolWriteResult(result *CalendarWriteResult) (*HarnessToolResult, error) {
	data, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return &HarnessToolResult{Text: string(data), Details: data, Trust: HarnessToolTrusted}, nil
}
