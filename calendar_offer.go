//go:build !ios_extension && !sidecar_http

// An event that an agent wanted to add and no calendar took (§23.11), as the person decides on it later, on any of
// their devices: Add or No. It is made from the journaled result of the call, so a session read back tomorrow, or on
// another device, offers what the live card offered. The fields are the agent's words, and are checked again as the
// tool checked them. An offer adds nothing itself: it gives the event to the person's own calendar app, as an .ics file
// or as fields, and only they save it there.
//
// The event's UID is the call's own (calendar_uid.go), so a calendar app that opens the file twice changes the event it
// has and makes no second one.

package sidecar

import (
	"slices"
	"strings"
	"time"
)

// One proposed event. Immutable.
type CalendarOffer struct {
	// Its place in the agent's call, from 0.
	Index int
	// The same for this event of this call on every device: what an answer is kept under.
	Uid   string
	event *CalendarEvent
}

// The events of a finished calendar_add that no calendar took, in the call's order. One whose fields no longer hold is
// left out. A call that isn't one of these offers nothing.
func CalendarOffersOf(runId Id, toolCallId string, result *CalendarWriteResult) []*CalendarOffer {
	if result == nil || result.Kind != "calendar_write" || result.Tool != CalendarToolAdd {
		return nil
	}
	key, err := CalendarWriteKey(runId, toolCallId)
	if err != nil {
		return nil
	}
	tools := &CalendarTools{settings: DefaultCalendarSettings()}
	left := map[int]bool{}
	for _, answer := range result.Events {
		if answer != nil && answer.State == CalendarStateFailed && (answer.Code == CalendarCodeNoLink || answer.Code == CalendarCodeReadOnlyLink) {
			left[answer.Index] = true
		}
	}
	offers := []*CalendarOffer{}
	for _, proposal := range result.Proposals {
		if proposal == nil || !left[proposal.Index] || len(offers) == tools.settings.WriteEventMaxCount {
			continue
		}
		event, ok := tools.proposedEvent(proposal)
		if !ok {
			continue
		}
		uid, err := NewCalendarEventUid(key, proposal.Index)
		if err != nil {
			continue
		}
		// one event of the call is offered once
		delete(left, proposal.Index)
		event.Uid = uid.Uid()
		offers = append(offers, &CalendarOffer{Index: proposal.Index, Uid: event.Uid, event: event})
	}
	slices.SortFunc(offers, func(a *CalendarOffer, b *CalendarOffer) int { return a.Index - b.Index })
	return offers
}

// The proposal as an event, held to what the tool takes.
func (self *CalendarTools) proposedEvent(proposal *CalendarProposal) (*CalendarEvent, bool) {
	args := &calendarEventArgs{
		Title: &proposal.Title, Start: &proposal.Start, End: &proposal.End, TimeZone: &proposal.Zone, Location: &proposal.Location,
		Description: &proposal.Description, Recurrence: &proposal.Recurrence, Reminders: &proposal.Reminders, Attendees: proposal.Attendees,
	}
	if proposal.Start == "" || proposal.End == "" || !self.fieldsValid(args, false) {
		return nil, false
	}
	event := &CalendarEvent{}
	if !self.applyFields(event, args, time.UTC) || event.AllDay != proposal.AllDay {
		return nil, false
	}
	return event, true
}

// The event's fields, a copy of the caller's own.
func (self *CalendarOffer) Proposal() *CalendarProposal {
	return calendarToolProposal(&calendarWriteItem{index: self.Index, event: self.event})
}

// When it starts and ends: an all-day event's days, the end the day after its last, at midnight UTC.
func (self *CalendarOffer) Times() (time.Time, time.Time) {
	return self.event.Start, self.event.End
}

// The event as a file that a calendar app opens. The people the agent named aren't in it, so no app invites anybody
// when the person saves it: the card names them, and whoever they want there they invite themself.
func (self *CalendarOffer) Ics(now time.Time) ([]byte, error) {
	settings := DefaultCalendarSettings()
	event := *self.event
	event.Attendees = nil
	content, err := CalendarWriteIcs(&event, &CalendarWriteArgs{Now: now, Settings: settings})
	if err != nil {
		return nil, ErrCalendarEventInvalid
	}
	if settings.IcsFileMaxByteCount < len(content) {
		return nil, ErrCalendarIcsTooLarge
	}
	return content, nil
}

// How an event repeats, in the parts that a device's own event sheet takes.
type CalendarOfferRepeat struct {
	// RFC 5545's rule, without its RRULE name.
	Rule string
	// FREQ in small letters: "daily", "weekly", "monthly", "yearly", or a shorter one that no sheet takes.
	Every    string
	Interval int
	// 0 for a repeat that Until ends, or nothing does.
	Count int
	// Zero for none.
	Until time.Time
	// The parts above say the whole rule. Otherwise only the file does.
	Simple bool
}

// How the event repeats, nil for one that doesn't.
func (self *CalendarOffer) Repeat() *CalendarOfferRepeat {
	if self.event.Recurrence == "" {
		return nil
	}
	caps := NewCalendarIcsCaps(DefaultCalendarSettings(), 0, 0)
	parts, rule, err := calendarRecurrenceParts(self.event.Recurrence, caps.MaxLineByteCount)
	if err != nil {
		return nil
	}
	option, err := calendarRecurrenceOption(self.event.Recurrence, self.event.Start, self.event.AllDay, caps)
	if err != nil {
		return nil
	}
	repeat := &CalendarOfferRepeat{Rule: rule, Every: strings.ToLower(parts["FREQ"]), Interval: max(1, option.Interval), Count: option.Count,
		Until: option.Until, Simple: slices.Contains([]string{"daily", "weekly", "monthly", "yearly"}, strings.ToLower(parts["FREQ"]))}
	for name := range parts {
		if !slices.Contains([]string{"FREQ", "INTERVAL", "COUNT", "UNTIL"}, name) {
			repeat.Simple = false
		}
	}
	return repeat
}
