//go:build !ios_extension && !sidecar_http

// Google Calendar on a connection (DESIGN-COMPUTE §23.7's google row, §23.9's Google row, §25.13; D-MAILCAL-4,
// R-CONN-11; MAILCAL-M13-12): CalendarGoogleClient, the Calendar API v3 as plain JSON with no SDK, each request sent
// through the call's CalendarOauthDoer, which carries the connection's token through its one exit:
//
//	Calendar  calendarList.list's entry of the link's calendar id (calendar.calendarlist.readonly): its summary, zone
//	          and access role, owner and writer writing
//	Audience  unreported: the calendar feature's scopes read no ACL, so a card says that anyone who can see the
//	          calendar will see the text (§23.9's field 52)
//	List      events.list with singleEvents, ordered by start, over the window (timeMin, timeMax), paged by pageToken
//	          up to ReadEventMaxCount
//	Get       events.get by the uid's digits for an event the daemon made (its client-chosen id), else events.list by
//	          iCalUID; a cancelled event, as Google keeps a removed one, reads not_found
//	Add       events.insert with the client-chosen id, the uid's digits (CalendarEventUid.GoogleId), so an insert sent
//	          again answers 409 duplicate, read as conflict; Google makes its own iCalUID, so an event whose id is
//	          the daemon's digits reads back under the daemon's uid
//	Update    events.patch at the etag expected (If-Match): 412 conflict, 410 deleted; an occurrence is its instance,
//	          <series id>_<start in UTC>, Google's own form, an all-day one's by its date
//	occurrence  events.get of that instance, for a write of it alone at its own etag, which its series' does not follow
//	          once it was moved: a change is the instance's patch and a removal the instance's delete, its series and
//	          its other instances left as they stand
//	Delete    events.delete at the etag expected: 412 conflict, 410 deleted
//	settle    after a lost answer (§23.9's Google row): an addition is found by events.get at its id, a cancelled one
//	          too, as applied; a change or removal reads as CalDAV's does, a cancelled event gone
//
// Every write to an event with attendees sends sendUpdates=all, since Google mails them only so, and every other
// none. Google's refusals map to §23.11's codes, none echoing a body: a 401 link_rejected (the doer refreshed once
// already); a 403 or 429 for a usage limit rate_limited with its Retry-After, never link_rejected;
// forbiddenForNonOrganizer not_organizer; requiredAccessLevel read_only_link; 404 not_found; 409 and 412 conflict; 410
// deleted; any other 4xx a refusal that wrote nothing (unreachable); a 5xx or a lost answer unreachable, which a
// write's dispatch keeps sending.
//
// A reminder is a popup of the event's own in place of the calendar's; a change that names those standing leaves
// Google's as they are, its mailed ones too. A patch joins a time to the one standing, so a write clears the form it
// does not take, a date's or an instant's. A write to a series sets its recurrence whole, so a series reads with every
// date its EXDATE and RDATE lines give, in whatever zone each names, and one with a date that does not read does not
// read. An override's own fields when a series is read whole are not read yet, so a moved occurrence is named by the
// start it had, as a listing's occurrence gives it. Not safe for concurrent use: each call opens its own.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-ical"

	"github.com/urnetwork/sidecar/protocol"
)

// One request of an OAuth form's client, sent through its connection: the connection's access token in its
// Authorization, through its one exit (§25.8), refreshed once where the provider answered 401 (§25.7). A 401 that
// still comes back reaches the client, which answers link_rejected.
type CalendarOauthDoer interface {
	Do(request *http.Request) (*http.Response, error)
}

// Google's words: identifiers of its API.
const (
	calendarGoogleDateLayout     = "2006-01-02"
	calendarGoogleInstanceLayout = "20060102T150405Z"
	// an all-day occurrence's
	calendarGoogleInstanceDateLayout = "20060102"
	calendarGoogleCancelled          = "cancelled"
	calendarGoogleSendAll            = "all"
	calendarGoogleSendNone           = "none"
	// a reminder's way: shown on the person's devices
	calendarGooglePopup       = "popup"
	calendarGoogleUsageLimits = "usageLimits"
)

// What a Google client is built on.
type CalendarGoogleClientArgs struct {
	// The Calendar API's base, its service definition's (https://www.googleapis.com/calendar/v3). Required.
	Base string
	// The connection's calls. Required.
	Doer CalendarOauthDoer
	// The link: its calendar's id, and the account it is on. Required.
	Link *CalendarLink
	// Nil takes DefaultCalendarSettings.
	Settings *CalendarSettings
	// Nil reads real time.
	Clock Clock
}

// See the file header.
type CalendarGoogleClient struct {
	base       *url.URL
	doer       CalendarOauthDoer
	calendarId string
	settings   *CalendarSettings
	clock      Clock
	// the calendar's zone, read with Calendar or a listing, which all-day dates take
	zone *time.Location
}

var _ CalendarClient = (*CalendarGoogleClient)(nil)

// A client over args.
func NewCalendarGoogleClient(args *CalendarGoogleClientArgs) (*CalendarGoogleClient, error) {
	if args == nil || args.Doer == nil || args.Link == nil || args.Link.Calendar == nil || args.Link.Calendar.Id == "" {
		return nil, calendarRefusal(CalendarCodeNoLink, nil)
	}
	base, err := url.Parse(strings.TrimSuffix(args.Base, "/") + "/")
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return nil, calendarRefusal(CalendarCodeUnreachable, errors.New("calendar: a google API base that is no https URL"))
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultCalendarSettings()
	}
	zone := time.UTC
	if args.Link.TimeZone != "" {
		if loaded, err := time.LoadLocation(args.Link.TimeZone); err == nil {
			zone = loaded
		}
	}
	return &CalendarGoogleClient{base: base, doer: args.Doer, calendarId: args.Link.Calendar.Id, settings: settings,
		clock: clockOrReal(args.Clock), zone: zone}, nil
}

// An event time as Google writes it: a date, or a date-time with an offset and its zone's name.
type calendarGoogleTime struct {
	Date     string `json:"date,omitempty"`
	DateTime string `json:"dateTime,omitempty"`
	TimeZone string `json:"timeZone,omitempty"`
}

// An event's organizer as Google writes it: its address, name and whether it is the account itself.
type calendarGooglePerson struct {
	Email       string `json:"email,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
	Self        bool   `json:"self,omitempty"`
}

// One attendee as Google writes it, its answer in Google's words.
type calendarGoogleAttendee struct {
	Email          string `json:"email"`
	DisplayName    string `json:"displayName,omitempty"`
	Self           bool   `json:"self,omitempty"`
	Organizer      bool   `json:"organizer,omitempty"`
	ResponseStatus string `json:"responseStatus,omitempty"`
	// what the tools do not show and a change writes back
	Optional         bool   `json:"optional,omitempty"`
	Comment          string `json:"comment,omitempty"`
	AdditionalGuests int    `json:"additionalGuests,omitempty"`
}

// One reminder of an event's own: popup or email, and its minutes before the start.
type calendarGoogleReminder struct {
	Method  string `json:"method"`
	Minutes int    `json:"minutes"`
}

// An event's reminders as Google writes them: the calendar's, or its own.
type calendarGoogleReminders struct {
	UseDefault bool                      `json:"useDefault"`
	Overrides  []*calendarGoogleReminder `json:"overrides"`
}

// The minutes of the event's own reminders, each once, in order; none where it takes the calendar's.
func (self *calendarGoogleReminders) minutes() []int {
	minutes := []int{}
	if self == nil || self.UseDefault {
		return minutes
	}
	for _, reminder := range self.Overrides {
		if reminder != nil && !slices.Contains(minutes, reminder.Minutes) {
			minutes = append(minutes, reminder.Minutes)
		}
	}
	slices.Sort(minutes)
	return minutes
}

// Google's event resource, the fields the client reads.
type calendarGoogleEvent struct {
	Id                string                    `json:"id"`
	Etag              string                    `json:"etag"`
	Status            string                    `json:"status"`
	Summary           string                    `json:"summary"`
	Description       string                    `json:"description"`
	Location          string                    `json:"location"`
	Organizer         *calendarGooglePerson     `json:"organizer"`
	Start             *calendarGoogleTime       `json:"start"`
	End               *calendarGoogleTime       `json:"end"`
	Recurrence        []string                  `json:"recurrence"`
	RecurringEventId  string                    `json:"recurringEventId"`
	OriginalStartTime *calendarGoogleTime       `json:"originalStartTime"`
	ICalUid           string                    `json:"iCalUID"`
	Sequence          int                       `json:"sequence"`
	Attendees         []*calendarGoogleAttendee `json:"attendees"`
	Reminders         *calendarGoogleReminders  `json:"reminders"`
}

// A page of events.list.
type calendarGoogleEvents struct {
	Items         []*calendarGoogleEvent `json:"items"`
	NextPageToken string                 `json:"nextPageToken"`
}

// A page of calendarList.list.
type calendarGoogleCalendars struct {
	Items []*struct {
		Id         string `json:"id"`
		Summary    string `json:"summary"`
		TimeZone   string `json:"timeZone"`
		AccessRole string `json:"accessRole"`
		Primary    bool   `json:"primary"`
	} `json:"items"`
	NextPageToken string `json:"nextPageToken"`
}

// One calendar an OAuth form's account holds, as a link's save shows it.
type CalendarOauthCalendar struct {
	// The provider's calendar id.
	Id   string
	Name string
	// Its IANA zone; empty where it names none Go reads.
	TimeZone string
	Writable bool
	// The account's primary (Google) or default (Graph) calendar.
	Default bool
}

// Google's error body, its first error's reason and domain.
type calendarGoogleErrorBody struct {
	Error struct {
		Errors []struct {
			Domain string `json:"domain"`
			Reason string `json:"reason"`
		} `json:"errors"`
	} `json:"error"`
}

// A provider's refusal as §23.11's code (see the file header), its body read for its reason only.
func (self *CalendarGoogleClient) refusal(response *http.Response) *CalendarError {
	body := &calendarGoogleErrorBody{}
	json.NewDecoder(io.LimitReader(response.Body, calendarHttpErrorBodyByteCount)).Decode(body)
	reason, domain := "", ""
	if errs := body.Error.Errors; 0 < len(errs) {
		reason, domain = errs[0].Reason, errs[0].Domain
	}
	retryAfter := func() time.Duration {
		seconds, err := strconv.ParseInt(strings.TrimSpace(response.Header.Get("Retry-After")), 10, 64)
		if err != nil || seconds < 0 {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	switch status := response.StatusCode; {
	case status == http.StatusUnauthorized:
		return calendarRefusal(CalendarCodeLinkRejected, errCalendarHttpRefused)
	case (status == http.StatusForbidden || status == http.StatusTooManyRequests) &&
		(domain == calendarGoogleUsageLimits || status == http.StatusTooManyRequests):
		return &CalendarError{Code: CalendarCodeRateLimited, RetryAfter: retryAfter(), cause: errCalendarHttpRefused}
	case reason == "forbiddenForNonOrganizer":
		return calendarRefusal(CalendarCodeNotOrganizer, errCalendarHttpRefused)
	case reason == "requiredAccessLevel":
		return calendarRefusal(CalendarCodeReadOnlyLink, errCalendarHttpRefused)
	case status == http.StatusNotFound:
		return calendarRefusal(CalendarCodeNotFound, errCalendarHttpRefused)
	case status == http.StatusConflict, status == http.StatusPreconditionFailed:
		return calendarRefusal(CalendarCodeConflict, errCalendarHttpRefused)
	case status == http.StatusGone:
		return calendarRefusal(CalendarCodeDeleted, errCalendarHttpRefused)
	case status == http.StatusRequestEntityTooLarge:
		return calendarRefusal(CalendarCodeTooLarge, errCalendarHttpRefused)
	case status == http.StatusBadRequest:
		return calendarRefusal(CalendarCodeInvalidEvent, errCalendarHttpRefused)
	case http.StatusBadRequest <= status && status < http.StatusInternalServerError && status != http.StatusRequestTimeout:
		return calendarRefusal(CalendarCodeUnreachable, errCalendarHttpRefused)
	}
	// a 5xx or a timeout: the answer may have been lost
	return calendarRefusal(CalendarCodeUnreachable, nil)
}

// Sends one request, method on path under the base with query, body as JSON where set and If-Match where set; the
// answer's body decoded into into where set. A refusal as refusal makes it.
func (self *CalendarGoogleClient) exchange(ctx context.Context, method string, path string, query url.Values, body any,
	ifMatch string, into any) error {
	_, err := waitForWork(ctx, nil, calendarAnswerWait(RealClock{}, self.settings), func(callCtx context.Context) (struct{}, error) {
		return struct{}{}, self.exchangeWithin(callCtx, ctx, method, path, query, body, ifMatch, into)
	})
	return err
}

// The exchange within callCtx, which ends at the request's time or with ctx, its caller's.
func (self *CalendarGoogleClient) exchangeWithin(callCtx context.Context, ctx context.Context, method string, path string, query url.Values, body any,
	ifMatch string, into any) error {
	target := self.base.JoinPath(path)
	target.RawQuery = query.Encode()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return calendarRefusal(CalendarCodeInvalidEvent, err)
		}
		reader = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(callCtx, method, target.String(), reader)
	if err != nil {
		return calendarRefusal(CalendarCodeUnreachable, err)
	}
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if ifMatch != "" {
		request.Header.Set("If-Match", ifMatch)
	}
	response, err := self.doer.Do(request)
	if err != nil {
		if code := CalendarErrorCodeOf(err); code != "" {
			return err
		}
		if callCtx.Err() != nil && ctx.Err() == nil {
			return calendarRefusal(CalendarCodeTimeout, err)
		}
		return calendarRefusal(CalendarCodeUnreachable, err)
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || http.StatusMultipleChoices <= response.StatusCode {
		return self.refusal(response)
	}
	if into == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, int64(self.settings.ResponseMaxByteCount)+1))
	if err != nil {
		return calendarRefusal(CalendarCodeUnreachable, err)
	}
	if self.settings.ResponseMaxByteCount < len(data) {
		return calendarRefusal(CalendarCodeTooLarge, errCalendarHttpTooLarge)
	}
	if err := json.Unmarshal(data, into); err != nil {
		return calendarRefusal(CalendarCodeUnreachable, err)
	}
	return nil
}

// The path of the link's calendar's events, and of one of them.
func (self *CalendarGoogleClient) eventsPath(eventId string) string {
	path := "calendars/" + url.PathEscape(self.calendarId) + "/events"
	if eventId != "" {
		path += "/" + url.PathEscape(eventId)
	}
	return path
}

// See CalendarClient.
func (self *CalendarGoogleClient) Calendar(ctx context.Context) (*CalendarInfo, error) {
	query := url.Values{"maxResults": {strconv.Itoa(max(1, self.settings.OauthListPageCount))}}
	for range max(1, self.settings.OauthListPageMaxCount) {
		page := &calendarGoogleCalendars{}
		if err := self.exchange(ctx, http.MethodGet, "users/me/calendarList", query, nil, "", page); err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			if item == nil || item.Id != self.calendarId {
				continue
			}
			info := &CalendarInfo{Name: item.Summary, Writable: item.AccessRole == "owner" || item.AccessRole == "writer", Events: true}
			if loaded, err := time.LoadLocation(item.TimeZone); err == nil && item.TimeZone != "" {
				info.TimeZone, self.zone = item.TimeZone, loaded
			}
			return info, nil
		}
		if page.NextPageToken == "" {
			break
		}
		query.Set("pageToken", page.NextPageToken)
	}
	return nil, calendarRefusal(CalendarCodeNotFound, nil)
}

// The account's calendars (calendarList.list, calendar.calendarlist.readonly), for a link's save to pick from: at most
// ReadEventMaxCount of them.
func (self *CalendarGoogleClient) Calendars(ctx context.Context) ([]*CalendarOauthCalendar, error) {
	query := url.Values{"maxResults": {strconv.Itoa(max(1, self.settings.OauthListPageCount))}}
	calendars := []*CalendarOauthCalendar{}
	// at most OauthListPageMaxCount pages, whatever the provider's tokens say
	for pages := 1; ; pages += 1 {
		page := &calendarGoogleCalendars{}
		if err := self.exchange(ctx, http.MethodGet, "users/me/calendarList", query, nil, "", page); err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			if item == nil || item.Id == "" || max(0, self.settings.ReadEventMaxCount) <= len(calendars) {
				continue
			}
			calendar := &CalendarOauthCalendar{Id: item.Id, Name: item.Summary, Default: item.Primary,
				Writable: item.AccessRole == "owner" || item.AccessRole == "writer"}
			if _, err := time.LoadLocation(item.TimeZone); err == nil && item.TimeZone != "" {
				calendar.TimeZone = item.TimeZone
			}
			calendars = append(calendars, calendar)
		}
		if page.NextPageToken == "" || max(0, self.settings.ReadEventMaxCount) <= len(calendars) ||
			max(1, self.settings.OauthListPageMaxCount) <= pages {
			return calendars, nil
		}
		query.Set("pageToken", page.NextPageToken)
	}
}

// See CalendarClient: unreported (see the file header).
func (self *CalendarGoogleClient) Audience(ctx context.Context) (*CalendarAudience, error) {
	return &CalendarAudience{Reported: false}, nil
}

// A time Google wrote, in the client's zone where it is a date: the instant, whether a date, and its zone's name.
func (self *CalendarGoogleClient) timeOf(value *calendarGoogleTime) (time.Time, bool, string, error) {
	if value == nil {
		return time.Time{}, false, "", errors.New("calendar: a google event without its time")
	}
	if value.Date != "" {
		at, err := time.ParseInLocation(calendarGoogleDateLayout, value.Date, self.zone)
		return at, true, "", err
	}
	at, err := time.Parse(time.RFC3339, value.DateTime)
	if err != nil {
		return time.Time{}, false, "", err
	}
	zone := ""
	if loaded, err := time.LoadLocation(value.TimeZone); err == nil && value.TimeZone != "" {
		at, zone = at.In(loaded), value.TimeZone
	}
	return at, false, zone, nil
}

// The uid an event of Google's reads under: the daemon's, for one whose id (or whose series' id) is the daemon's
// digits; Google's iCalUID for any other.
func calendarGoogleUid(event *calendarGoogleEvent) string {
	id := event.Id
	if event.RecurringEventId != "" {
		id = event.RecurringEventId
	}
	if digits, ok := CalendarEventUidDigits(id + calendarEventUidDomain); ok {
		return digits + calendarEventUidDomain
	}
	return event.ICalUid
}

// Google's answer word in the tools' (CalendarAttendee.Answer's uppercase).
func calendarGoogleAnswer(status string) string {
	switch status {
	case "accepted":
		return "ACCEPTED"
	case "tentative":
		return "TENTATIVE"
	case "declined":
		return "DECLINED"
	case "needsAction":
		return "NEEDS-ACTION"
	}
	return ""
}

// One line of an event's recurrence as the iCalendar property it is, its name and its parameters' names uppercase.
func calendarGoogleRecurrenceProp(line string) *ical.Prop {
	name, value, _ := strings.Cut(line, ":")
	params := strings.Split(name, ";")
	prop := &ical.Prop{Name: strings.ToUpper(strings.TrimSpace(params[0])), Params: ical.Params{}, Value: strings.TrimSpace(value)}
	for _, param := range params[1:] {
		key, text, _ := strings.Cut(param, "=")
		prop.Params.Set(strings.ToUpper(key), strings.Trim(text, `"`))
	}
	return prop
}

// The line of event's recurrence that name's dates make, each a date for an all-day event, else in UTC.
func calendarGoogleRecurrenceLine(name string, event *CalendarEvent, dates []time.Time) string {
	texts := []string{}
	for _, at := range dates {
		if event.AllDay {
			texts = append(texts, at.Format(calendarGoogleInstanceDateLayout))
		} else {
			texts = append(texts, at.UTC().Format(calendarGoogleInstanceLayout))
		}
	}
	if event.AllDay {
		name += ";VALUE=DATE"
	}
	return name + ":" + strings.Join(texts, ",")
}

// An event of Google's as the tools read one, false where it does not read.
func (self *CalendarGoogleClient) eventOf(google *calendarGoogleEvent) (*CalendarEvent, bool) {
	if google == nil || google.Id == "" {
		return nil, false
	}
	start, allDay, zone, err := self.timeOf(google.Start)
	if err != nil {
		return nil, false
	}
	end, _, _, err := self.timeOf(google.End)
	if err != nil || end.Before(start) {
		return nil, false
	}
	event := &CalendarEvent{Uid: calendarGoogleUid(google), Title: google.Summary, Start: start, End: end, Zone: zone,
		AllDay: allDay, Location: google.Location, Description: google.Description, Status: strings.ToUpper(google.Status),
		Sequence: google.Sequence, Revision: google.Etag, Ref: google.Id, Reminders: google.Reminders.minutes(),
		googleReminders: google.Reminders}
	if event.Uid == "" {
		return nil, false
	}
	// a time with no zone of its own is the event's, a date its calendar's
	dates := &calendarIcsTimeReader{calendarZone: start.Location()}
	for _, line := range google.Recurrence {
		prop := calendarGoogleRecurrenceProp(line)
		var err error
		var read []time.Time
		switch prop.Name {
		case ical.PropRecurrenceRule:
			event.Recurrence = prop.Value
		case ical.PropExceptionDates:
			read, err = dates.readList([]ical.Prop{*prop})
			event.ExceptionDates = append(event.ExceptionDates, read...)
		case ical.PropRecurrenceDates:
			read, err = dates.readList([]ical.Prop{*prop})
			event.RecurrenceDates = append(event.RecurrenceDates, read...)
		}
		if err != nil {
			return nil, false
		}
	}
	if google.OriginalStartTime != nil {
		if at, _, _, err := self.timeOf(google.OriginalStartTime); err == nil {
			event.RecurrenceId = at
		}
	}
	for _, attendee := range google.Attendees {
		if attendee == nil || attendee.Email == "" {
			continue
		}
		read := &CalendarAttendee{Address: attendee.Email, Name: attendee.DisplayName, Answer: calendarGoogleAnswer(attendee.ResponseStatus),
			Comment: attendee.Comment, GuestCount: attendee.AdditionalGuests}
		if attendee.Optional {
			read.Role = calendarAttendeeOptional
		}
		event.Attendees = append(event.Attendees, read)
		if attendee.Self {
			event.OwnAnswer = strings.ToLower(read.Answer)
		}
	}
	if google.Organizer != nil && google.Organizer.Email != "" {
		event.Organizer = &CalendarAttendee{Address: google.Organizer.Email, Name: google.Organizer.DisplayName}
	}
	return event, true
}

// See CalendarClient.
func (self *CalendarGoogleClient) List(ctx context.Context, args *CalendarListArgs) (*CalendarListing, error) {
	if args == nil || !args.Start.Before(args.End) {
		return nil, ErrCalendarToolArgs
	}
	query := url.Values{
		"singleEvents": {"true"},
		"orderBy":      {"startTime"},
		"timeMin":      {args.Start.UTC().Format(time.RFC3339)},
		"timeMax":      {args.End.UTC().Format(time.RFC3339)},
		"maxResults":   {strconv.Itoa(max(1, self.settings.OauthListPageCount))},
	}
	listing := &CalendarListing{Events: []*CalendarEvent{}}
	// at most OauthListPageMaxCount pages, whatever the provider's tokens say: past them the listing reads truncated
	for pages := 1; ; pages += 1 {
		page := &calendarGoogleEvents{}
		if err := self.exchange(ctx, http.MethodGet, self.eventsPath(""), query, nil, "", page); err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			if item != nil && item.Status == calendarGoogleCancelled {
				continue
			}
			event, ok := self.eventOf(item)
			if !ok {
				listing.Skipped += 1
				continue
			}
			if max(0, self.settings.ReadEventMaxCount) <= len(listing.Events) {
				listing.Truncated = true
				break
			}
			listing.Events = append(listing.Events, event)
		}
		if listing.Truncated || page.NextPageToken == "" {
			break
		}
		if max(1, self.settings.OauthListPageMaxCount) <= pages {
			listing.Truncated = true
			break
		}
		query.Set("pageToken", page.NextPageToken)
	}
	slices.SortStableFunc(listing.Events, func(a *CalendarEvent, b *CalendarEvent) int {
		if c := a.Start.Compare(b.Start); c != 0 {
			return c
		}
		return strings.Compare(a.Uid, b.Uid)
	})
	return listing, nil
}

// See calendarSettleReader (§23.9's Google row): an addition read by events.get at its client-chosen id, a cancelled one
// too, since Google keeps a removed event and the addition applied; a change or removal by Get, a cancelled event
// counting as gone.
func (self *CalendarGoogleClient) settleRead(ctx context.Context, event *protocol.CalendarEventAction, zone *time.Location) (*CalendarEvent, error) {
	if event.GetOperation() != approvalComputeEventOperationAdd {
		read, err := self.Get(ctx, event.GetUid())
		if err != nil || event.GetOccurrence() == "" {
			return read, err
		}
		occurrence, ok := calendarOccurrenceAt(event.GetOccurrence(), zone)
		if !ok {
			return read, nil
		}
		return self.occurrence(ctx, read, occurrence)
	}
	digits, ok := CalendarEventUidDigits(event.GetUid())
	if !ok {
		return nil, calendarRefusal(CalendarCodeNotFound, nil)
	}
	google := &calendarGoogleEvent{}
	if err := self.exchange(ctx, http.MethodGet, self.eventsPath(digits), nil, nil, "", google); err != nil {
		return nil, err
	}
	read, ok := self.eventOf(google)
	if !ok {
		return nil, calendarRefusal(CalendarCodeNotFound, nil)
	}
	return read, nil
}

// See calendarSettleReader: Google holds a patch or removal to its etag.
func (self *CalendarGoogleClient) conditionalWrites() bool {
	return true
}

// See CalendarClient.
func (self *CalendarGoogleClient) Get(ctx context.Context, uid string) (*CalendarEvent, error) {
	google := &calendarGoogleEvent{}
	if digits, ok := CalendarEventUidDigits(uid); ok {
		if err := self.exchange(ctx, http.MethodGet, self.eventsPath(digits), nil, nil, "", google); err != nil {
			return nil, err
		}
	} else {
		page := &calendarGoogleEvents{}
		query := url.Values{"iCalUID": {uid}, "maxResults": {strconv.Itoa(max(1, self.settings.OauthListPageCount))}}
		if err := self.exchange(ctx, http.MethodGet, self.eventsPath(""), query, nil, "", page); err != nil {
			return nil, err
		}
		google = nil
		for _, item := range page.Items {
			// the series, not an exception of it
			if item != nil && item.RecurringEventId == "" {
				google = item
				break
			}
		}
	}
	if google == nil || google.Status == calendarGoogleCancelled {
		return nil, calendarRefusal(CalendarCodeNotFound, nil)
	}
	event, ok := self.eventOf(google)
	if !ok || event.Uid != uid {
		return nil, calendarRefusal(CalendarCodeNotFound, nil)
	}
	return event, nil
}

// See calendarOccurrenceClient.
func (self *CalendarGoogleClient) occurrence(ctx context.Context, series *CalendarEvent, recurrenceId time.Time) (*CalendarEvent, error) {
	id, err := self.idOf(ctx, &CalendarEvent{Uid: series.Uid, Ref: series.Ref, AllDay: series.AllDay, RecurrenceId: recurrenceId})
	if err != nil {
		return nil, err
	}
	google := &calendarGoogleEvent{}
	if err := self.exchange(ctx, http.MethodGet, self.eventsPath(id), nil, nil, "", google); err != nil {
		return nil, err
	}
	at := *series
	at.Ref, at.Revision = google.Id, google.Etag
	at.Overrides = calendarSeriesOtherOverrides(series, recurrenceId)
	if google.Status == calendarGoogleCancelled {
		at.ExceptionDates = append(slices.Clone(series.ExceptionDates), recurrenceId)
		return &at, nil
	}
	instance, ok := self.eventOf(google)
	if !ok || instance.Uid != series.Uid {
		return nil, calendarRefusal(CalendarCodeNotFound, nil)
	}
	instance.RecurrenceId = recurrenceId
	at.Overrides = append(at.Overrides, instance)
	return &at, nil
}

// A time as Google takes it: a date for an all-day event, else the instant with its zone, UTC where it names none; the
// other form null, which a patch of an event that had it clears.
func calendarGoogleTimeOf(at time.Time, allDay bool, zone string) map[string]any {
	if allDay {
		return map[string]any{"date": at.Format(calendarGoogleDateLayout), "dateTime": nil, "timeZone": nil}
	}
	if zone == "" {
		zone = "UTC"
	}
	return map[string]any{"date": nil, "dateTime": at.Format(time.RFC3339), "timeZone": zone}
}

// The reminders a write of event sets, false for none: those it was read with stand where it names the same minutes, and
// an addition that names none takes the calendar's. One it was read with keeps its way, any other is a popup.
func calendarGoogleRemindersOf(event *CalendarEvent) (*calendarGoogleReminders, bool) {
	minutes := slices.Clone(event.Reminders)
	slices.Sort(minutes)
	minutes = slices.Compact(minutes)
	if slices.Equal(minutes, event.googleReminders.minutes()) {
		return nil, false
	}
	written := &calendarGoogleReminders{Overrides: []*calendarGoogleReminder{}}
	if event.googleReminders != nil && !event.googleReminders.UseDefault {
		for _, standing := range event.googleReminders.Overrides {
			if standing != nil && slices.Contains(minutes, standing.Minutes) {
				written.Overrides = append(written.Overrides, standing)
			}
		}
	}
	for _, each := range minutes {
		if !slices.ContainsFunc(written.Overrides, func(kept *calendarGoogleReminder) bool { return kept.Minutes == each }) {
			written.Overrides = append(written.Overrides, &calendarGoogleReminder{Method: calendarGooglePopup, Minutes: each})
		}
	}
	return written, true
}

// The fields a write sets, every one the tools manage, an empty one clearing the provider's.
func calendarGoogleBody(event *CalendarEvent) map[string]any {
	attendees := []*calendarGoogleAttendee{}
	for _, attendee := range event.Attendees {
		written := &calendarGoogleAttendee{Email: attendee.Address, DisplayName: attendee.Name,
			Optional: strings.EqualFold(attendee.Role, calendarAttendeeOptional), Comment: attendee.Comment, AdditionalGuests: attendee.GuestCount}
		switch attendee.Answer {
		case "ACCEPTED":
			written.ResponseStatus = "accepted"
		case "TENTATIVE":
			written.ResponseStatus = "tentative"
		case "DECLINED":
			written.ResponseStatus = "declined"
		}
		attendees = append(attendees, written)
	}
	recurrence := []string{}
	if event.Recurrence != "" {
		recurrence = append(recurrence, ical.PropRecurrenceRule+":"+event.Recurrence)
	}
	if 0 < len(event.RecurrenceDates) {
		recurrence = append(recurrence, calendarGoogleRecurrenceLine(ical.PropRecurrenceDates, event, event.RecurrenceDates))
	}
	if 0 < len(recurrence) && 0 < len(event.ExceptionDates) {
		recurrence = append(recurrence, calendarGoogleRecurrenceLine(ical.PropExceptionDates, event, event.ExceptionDates))
	}
	body := map[string]any{
		"summary":     event.Title,
		"description": event.Description,
		"location":    event.Location,
		"start":       calendarGoogleTimeOf(event.Start, event.AllDay, event.Zone),
		"end":         calendarGoogleTimeOf(event.End, event.AllDay, event.Zone),
		"attendees":   attendees,
	}
	if event.RecurrenceId.IsZero() {
		// an instance has no rule of its own, and Google leaves the field out of one
		body["recurrence"] = recurrence
	}
	if reminders, ok := calendarGoogleRemindersOf(event); ok {
		body["reminders"] = reminders
	}
	return body
}

// The query a write to event sends: sendUpdates all where it has attendees, else none (see the file header).
func calendarGoogleWriteQuery(event *CalendarEvent) url.Values {
	if 0 < len(event.Attendees) {
		return url.Values{"sendUpdates": {calendarGoogleSendAll}}
	}
	return url.Values{"sendUpdates": {calendarGoogleSendNone}}
}

// The id a write to event names: an occurrence's instance, else its reference, else the daemon's digits or the
// standing event's id read by its uid.
func (self *CalendarGoogleClient) idOf(ctx context.Context, event *CalendarEvent) (string, error) {
	id := event.Ref
	if id == "" {
		if digits, ok := CalendarEventUidDigits(event.Uid); ok {
			id = digits
		} else {
			standing, err := self.Get(ctx, event.Uid)
			if err != nil {
				return "", err
			}
			id = standing.Ref
		}
	}
	if !event.RecurrenceId.IsZero() {
		// the instance of its series, by the series' id, which may hold an underscore of its own, and the occurrence's
		// original start, a date for an all-day series. An id that ends so already is the instance's, whatever the
		// write makes of its day.
		at, day := "_"+event.RecurrenceId.UTC().Format(calendarGoogleInstanceLayout), "_"+event.RecurrenceId.Format(calendarGoogleInstanceDateLayout)
		switch {
		case strings.HasSuffix(id, at), strings.HasSuffix(id, day):
		case event.AllDay:
			id += day
		default:
			id += at
		}
	}
	return id, nil
}

// See CalendarClient.
func (self *CalendarGoogleClient) Add(ctx context.Context, event *CalendarEvent, options *CalendarWriteOptions) (*CalendarWritten, error) {
	digits, ok := CalendarEventUidDigits(event.Uid)
	if !ok {
		// an addition always carries a uid the daemon made, whose digits are its id here
		return nil, calendarRefusal(CalendarCodeInvalidEvent, errCalendarHttpRefused)
	}
	body := calendarGoogleBody(event)
	body["id"] = digits
	google := &calendarGoogleEvent{}
	if err := self.exchange(ctx, http.MethodPost, self.eventsPath(""), calendarGoogleWriteQuery(event), body, "", google); err != nil {
		return nil, err
	}
	return &CalendarWritten{Uid: event.Uid, Revision: google.Etag, Ref: google.Id}, nil
}

// See CalendarClient.
func (self *CalendarGoogleClient) Update(ctx context.Context, event *CalendarEvent, expected string, options *CalendarWriteOptions) (*CalendarWritten, error) {
	id, err := self.idOf(ctx, event)
	if err != nil {
		return nil, err
	}
	google := &calendarGoogleEvent{}
	if err := self.exchange(ctx, http.MethodPatch, self.eventsPath(id), calendarGoogleWriteQuery(event), calendarGoogleBody(event),
		expected, google); err != nil {
		return nil, err
	}
	return &CalendarWritten{Uid: event.Uid, Revision: google.Etag, Ref: google.Id}, nil
}

// See CalendarClient.
func (self *CalendarGoogleClient) Delete(ctx context.Context, event *CalendarEvent, expected string, options *CalendarWriteOptions) error {
	id, err := self.idOf(ctx, event)
	if err != nil {
		return err
	}
	return self.exchange(ctx, http.MethodDelete, self.eventsPath(id), calendarGoogleWriteQuery(event), nil, expected, nil)
}
