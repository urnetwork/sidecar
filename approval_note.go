//go:build !ios_extension

// What an approval page says in words of its own (owner decision 1161): each such sentence is an ApprovalNote, an id with
// the line it is about and its values, so that an app says it in the person's language. The English sentence beside it is
// what a terminal prints and what an app shows for an id it does not know.
//
// A value is one of two things. Ours stands in the sentence, by the name its words give it: {count}. Content is what the
// request holds or what came from outside, a link or a title: it keeps its exact text, already escaped, and stands on a
// line of its own under the sentence, so that nothing an agent or a sender wrote can pass for the page's words. An app's
// words for an id therefore name no content value. The rules (owner decision 1161):
//
//	ours      a time or an amount is ours only where our code measured it or our server signed it; one that a page, a
//	          mail or an agent claims is content. An amount carries its currency.
//	device    the person's own device, by its sidecar id: the app puts its name there, on one line, cut, with nothing in it
//	          that turns the sentence's direction. Another member's device is content: somebody else chose its name.
//	count     at most one a note, since the words of a language bend to it (the store's plurals)
//	one thing a note says one thing. What needs two pieces of content has two lines under it.
//	unknown   a note is never left out: an app without words for its id shows Text, and a reason it does not know still
//	          keeps Approve away
//
// An id is never used again for other words. Values nothing changes. Safe for concurrent use.

package sidecar

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// The ids of the notes, each one sentence of the page.
const (
	// The calendar's host does not convert to punycode: host.
	ApprovalNoteCalendarHost = "calendar_host"
	// The field of an event, or what it replaces, holds characters shown escaped.
	ApprovalNoteEventHidden       = "event_hidden"
	ApprovalNoteEventHiddenBefore = "event_hidden_before"
	// An address in the field, or in what it replaces, whose domain does not convert to punycode: address.
	ApprovalNoteEventAddress       = "event_address"
	ApprovalNoteEventAddressBefore = "event_address_before"
	// The event's text holds a link: url and the host it leads to; one whose host does not convert to punycode, and one
	// that names no host this device can read: url.
	ApprovalNoteEventLink        = "event_link"
	ApprovalNoteEventLinkHost    = "event_link_host"
	ApprovalNoteEventLinkUnknown = "event_link_unknown"
	// The message the agent cites: one this device could not read; one that does not hold the event's title, or a link its
	// location holds.
	ApprovalNoteEventSourceUnread   = "event_source_unread"
	ApprovalNoteEventSourceTitle    = "event_source_title"
	ApprovalNoteEventSourceLocation = "event_source_location"
)

// The lines a note is about, by the ids the page's own lines go by.
const (
	ApprovalFieldHost        = "host"
	ApprovalFieldEventId     = "event_id"
	ApprovalFieldOccurrence  = "occurrence"
	ApprovalFieldRevision    = "revision"
	ApprovalFieldTitle       = "title"
	ApprovalFieldStart       = "start"
	ApprovalFieldEnd         = "end"
	ApprovalFieldZone        = "zone"
	ApprovalFieldRecurrence  = "recurrence"
	ApprovalFieldLocation    = "location"
	ApprovalFieldReminders   = "reminders"
	ApprovalFieldAttendees   = "attendees"
	ApprovalFieldDescription = "description"
	ApprovalFieldMails       = "mails"
	ApprovalFieldSource      = "source"
	// what a note's value alone is: an address, a link found in a text
	ApprovalFieldAddress = "address"
	ApprovalFieldUrl     = "url"
)

// The kinds of a note's values (the file's header).
const (
	// What the request holds or what came from outside, escaped: on its own line, never in the sentence.
	ApprovalValueContent = "content"
	// Number, a count.
	ApprovalValueCount = "count"
	// Number, unix milliseconds.
	ApprovalValueTime = "time"
	// Number, in billionths of the currency Text names by its ISO 4217 code: USD.
	ApprovalValueAmount = "amount"
	// Text, the sidecar id of a device of the person's own, which an app shows by its name.
	ApprovalValueDevice = "device"
)

// One value of a note.
type ApprovalNoteValue struct {
	// The name the note's words give it: count. For content the line it stands on, an ApprovalField* id: url, host.
	Id string `json:"id"`
	// An ApprovalValue* kind.
	Kind   string `json:"kind_id"`
	Text   string `json:"text,omitempty"`
	Number int64  `json:"number,omitempty"`
}

// One sentence of an approval page.
type ApprovalNote struct {
	// An ApprovalNote* id.
	Id string `json:"id"`
	// The number of the calendar event it is about, counted from 1; 0 for the whole request.
	Event uint64 `json:"event_number,omitempty"`
	// The line it is about, an ApprovalField* id; empty for none.
	Field  string               `json:"field_id,omitempty"`
	Values []*ApprovalNoteValue `json:"values,omitempty"`
	// The sentence in English, its values in it.
	Text string `json:"text"`
}

// The currency of every amount this build measures.
const approvalCurrencyUsd = "USD"

// The English sentences by id: {event} is the event's number, {field} the line's name, any other name a value's.
var approvalNoteSentences = map[string]string{
	ApprovalNoteCalendarHost:        "the calendar's host {host} does not convert to punycode",
	ApprovalNoteEventHidden:         `event {event}'s {field} holds characters shown escaped as \u{...}`,
	ApprovalNoteEventHiddenBefore:   `event {event}'s {field} before holds characters shown escaped as \u{...}`,
	ApprovalNoteEventAddress:        "event {event}'s {field} names {address}, whose domain does not convert to punycode",
	ApprovalNoteEventAddressBefore:  "event {event}'s {field} before names {address}, whose domain does not convert to punycode",
	ApprovalNoteEventLink:           "event {event}'s text holds the link {url}, to host {host}, which the calendar's apps may show as a link",
	ApprovalNoteEventLinkHost:       "event {event}'s text holds the link {url}, whose host does not convert to punycode",
	ApprovalNoteEventLinkUnknown:    "event {event}'s text holds the link {url}, which names no host this device can read",
	ApprovalNoteEventSourceUnread:   "event {event} cites a message this device could not read",
	ApprovalNoteEventSourceTitle:    "event {event}'s title is not in the message the agent cites",
	ApprovalNoteEventSourceLocation: "event {event}'s location holds a link that is not in the message the agent cites",
}

// The English names of the lines whose id is not one.
var approvalFieldNames = map[string]string{
	ApprovalFieldEventId:  "uid",
	ApprovalFieldRevision: "expected revision",
	ApprovalFieldMails:    "mail",
}

// A value the request holds, already escaped.
func approvalContent(id string, text string) *ApprovalNoteValue {
	return &ApprovalNoteValue{Id: id, Kind: ApprovalValueContent, Text: text}
}

// The note of id about event's field, its English sentence made from the same values.
func newApprovalNote(id string, event uint64, field string, values ...*ApprovalNoteValue) *ApprovalNote {
	note := &ApprovalNote{Id: id, Event: event, Field: field, Values: values}
	note.Text = note.sentence()
	return note
}

// Adds note to notes once, and its English sentence to flags, which a reader that predates the notes shows.
func addApprovalNote(notes *[]*ApprovalNote, flags *[]string, note *ApprovalNote) {
	// a sentence holds every value, so two that read the same say the same
	if !slices.ContainsFunc(*notes, func(held *ApprovalNote) bool { return held.Id == note.Id && held.Text == note.Text }) {
		*notes = append(*notes, note)
		*flags = append(*flags, note.Text)
	}
}

// The English sentence. Only the sentence's own names are replaced, once: a value that holds {host} stays as it is.
func (self *ApprovalNote) sentence() string {
	names := map[string]string{"event": strconv.FormatUint(self.Event, 10), "field": self.Field}
	if name, ok := approvalFieldNames[self.Field]; ok {
		names["field"] = name
	}
	for _, value := range self.Values {
		names[value.Id] = value.english()
	}
	text, rest := strings.Builder{}, approvalNoteSentences[self.Id]
	for {
		before, after, found := strings.Cut(rest, "{")
		text.WriteString(before)
		if !found {
			return text.String()
		}
		name, tail, closed := strings.Cut(after, "}")
		if value, known := names[name]; closed && known {
			text.WriteString(value)
			rest = tail
		} else {
			text.WriteString("{")
			rest = after
		}
	}
}

// The value as the English sentence shows it.
func (self *ApprovalNoteValue) english() string {
	switch self.Kind {
	case ApprovalValueCount:
		return strconv.FormatInt(self.Number, 10)
	case ApprovalValueTime:
		return time.UnixMilli(self.Number).UTC().Format(time.RFC3339)
	case ApprovalValueAmount:
		if self.Text != approvalCurrencyUsd {
			return strings.TrimPrefix(approvalComputeUsd(uint64(self.Number)), "$") + " " + self.Text
		}
		return approvalComputeUsd(uint64(self.Number))
	}
	return self.Text
}
