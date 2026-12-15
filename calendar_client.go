//go:build !ios_extension && !sidecar_http

// What every calendar link form implements (DESIGN-COMPUTE §23.7; D-MAILCAL-5; MAILCAL-M13-03): CalendarClient, over
// one link opened for one call (CalendarLinkOpened) and its transport (CalendarHttp). The caldav and ics forms are this
// task's (calendar_caldav.go, calendar_ics.go); google and microsoft are MAILCAL-M13-12's (calendar_google.go,
// calendar_graph.go), on connections (§25.13), opened through their connection (calendar_oauth_link.go) and never
// through NewCalendarClient, which answers them unreachable.
//
//	Calendar  the calendar the link names, as its provider reports it now: its name, zone and whether the person may
//	          write it (CalDAV's current-user-privilege-set, RFC 3744)
//	Audience  the sharing and publishing its provider reports (kind 25's field 52, the recheck at dispatch); unreported
//	          where the provider says nothing, as an ics feed never does
//	List      the instances overlapping a window, each one CalendarEvent, recurring series expanded by the server where
//	          it does (RFC 4791 §9.6.5) and by CalendarExpand otherwise, at most ReadEventMaxCount
//	Get       one event by its uid, the series with its overrides, its revision and its resource reference
//	Add       a new event only where its uid is absent (If-None-Match: *); conflict where one stands
//	Update    an event replaced only at the revision expected (If-Match); conflict where it moved
//	Delete    an event removed only at the revision expected, Schedule-Reply: F where the options say
//
// A write to one occurrence is the tools': a RECURRENCE-ID override or an EXDATE written into the series, which Update
// replaces at the series' revision (§23.8). Every error is a *CalendarError (§23.11). Not safe for concurrent use: each
// call opens its own.

package sidecar

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

// What a form the build cannot reach yet answers: google and microsoft until MAILCAL-M13-12.
var errCalendarFormUnbuilt = errors.New("calendar: the link's form is not built yet")

// The calendar a link names, as its provider reports it now.
type CalendarInfo struct {
	// The display name.
	Name string `json:"name"`
	// The calendar's own IANA zone; empty where it reports none, or one that is no IANA name.
	TimeZone string `json:"time_zone,omitempty"`
	// Whether the person may add, change and remove events there.
	Writable bool `json:"writable"`
	// Whether it holds events (CalDAV's supported-calendar-component-set names VEVENT, or names none).
	Events bool `json:"events"`
}

// One person a calendar is shared with, as its provider reports them.
type CalendarSharee struct {
	// Their address without mailto:, or a principal's href.
	Address string `json:"address"`
	// Whether they may write it too.
	Writes bool `json:"writes"`
}

// The sharing and publishing a calendar's provider reports (§23.9's field 52).
type CalendarAudience struct {
	// Whether the provider reports either: false where it says nothing, which a card reads as "anyone who can see this
	// calendar will see this text".
	Reported bool              `json:"reported"`
	Sharees  []*CalendarSharee `json:"sharees,omitempty"`
	// Whether it is published, read-only to anyone with its link.
	Published bool `json:"published"`
}

// Field 52's text: what the audience reports, empty where it reports neither sharing nor publishing.
func (self *CalendarAudience) Text() string {
	if self == nil || !self.Reported {
		return ""
	}
	parts := []string{}
	if 0 < len(self.Sharees) {
		people := "person"
		if 1 < len(self.Sharees) {
			people = "people"
		}
		parts = append(parts, "shared with "+strconv.Itoa(len(self.Sharees))+" "+people)
	}
	if self.Published {
		parts = append(parts, "published to anyone with its link")
	}
	return strings.Join(parts, ", ")
}

// A List's window: the instances that start before End and end after Start.
type CalendarListArgs struct {
	Start time.Time
	End   time.Time
}

// What a List found.
type CalendarListing struct {
	// Each instance overlapping the window as one event, sorted by start then uid: a single event as it stands; an
	// instance of a series with its RecurrenceId, its own start and end, and the series' Recurrence where the read
	// carried the rule (a server's expansion carries none).
	Events []*CalendarEvent
	// More instances than ReadEventMaxCount overlapped the window: the rest are left out.
	Truncated bool
	// Objects the provider answered that did not read, passed over.
	Skipped int
}

// What a write takes beside the event.
type CalendarWriteOptions struct {
	// A removal of an invitation the person received sends its organizer no decline: CalDAV's Schedule-Reply: F
	// (RFC 6638 §8.1), only where the action says so.
	ScheduleReplyFalse bool
}

// What a write left: the revision the provider gave it and its resource reference.
type CalendarWritten struct {
	Uid string
	// CalDAV's ETag; empty where the provider answered none, which a later write reads again.
	Revision string
	// The resource's href relative to the collection.
	Ref string
}

// See the file header.
type CalendarClient interface {
	Calendar(ctx context.Context) (*CalendarInfo, error)
	Audience(ctx context.Context) (*CalendarAudience, error)
	List(ctx context.Context, args *CalendarListArgs) (*CalendarListing, error)
	Get(ctx context.Context, uid string) (*CalendarEvent, error)
	Add(ctx context.Context, event *CalendarEvent, options *CalendarWriteOptions) (*CalendarWritten, error)
	Update(ctx context.Context, event *CalendarEvent, expected string, options *CalendarWriteOptions) (*CalendarWritten, error)
	Delete(ctx context.Context, event *CalendarEvent, expected string, options *CalendarWriteOptions) error
}

// The client of opened's form over its transport: caldav's and ics's; google and microsoft, which a connection carries
// (CalendarTransport.openOauth), answer unreachable here.
func NewCalendarClient(http *CalendarHttp, opened *CalendarLinkOpened) (CalendarClient, error) {
	if http == nil || opened == nil || opened.Link == nil {
		return nil, calendarRefusal(CalendarCodeNoLink, nil)
	}
	switch opened.Link.Form {
	case CalendarLinkFormCaldav:
		return NewCalendarCaldavClient(http, opened.Link)
	case CalendarLinkFormIcs:
		return NewCalendarIcsClient(http, opened)
	}
	return nil, calendarRefusal(CalendarCodeUnreachable, errCalendarFormUnbuilt)
}
