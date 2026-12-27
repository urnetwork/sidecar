//go:build !ios_extension && !sidecar_http

// Calendars' settings, DESIGN-COMPUTE §23's, which MAILCAL's tasks fill. Every limit, size, count, time, interval,
// threshold, retry or budget the component reads is a field here, its default set only in DefaultCalendarSettings,
// protocol and format limits included; only identifiers stay constants (QD-702). The struct is created by the compute
// skeleton (CARCH-M11-01, CONTRACTS C-38), so no later task edits settings.go: SidecarSettings holds it, and
// DefaultSidecarSettings sets it from DefaultCalendarSettings. MAILCAL-M13-01 filled it once with every limit §23 names,
// at its design default, so the later tasks only read it (MAILCAL-M13-02 to -13): the link store's, the transport's,
// the tools', the mail tools' in the Harness and the iCalendar parser's, which takes each of its caps as a parameter
// from here (MAILCAL-M13-02 has no settings of its own).
//
// A link keeps one exit as a connection does (§23.7, "as a connection's is"), so its egress rule is OauthSettings'
// ServiceEgressSettings, carried here from its one default rather than as a second copy of the numbers. The seal of a
// link's secret is the keeper's (OauthSettings.Seal), which the store seals and opens with, so the two never disagree
// on a record's bounds.
//
// Only the legs that run compute build this file. The forwarding leg, which runs only IP and port forwarding (owner
// decision 197), and the page Worker's sidecar_http leg, which gets no compute surface (DESIGN-COMPUTE §15.4), declare
// an empty stand-in instead (sidecar_compute_leg.go).

package sidecar

import (
	"time"
)

// DESIGN-COMPUTE §23, mail and calendar for agents: calendar links, CalDAV, ICS, Google and Microsoft, the four
// calendar tools and the Harness's mail tools.
type CalendarSettings struct {
	// The links a member keeps (§23.6): at most 8, each its own secret repo. A ninth is refused at save.
	MemberLinkMaxCount int
	// How long a save waits to hear whether the network can keep a link: 10 s, OauthSettings.ConnectionGateWaitMax's
	// reason. Zero asks once.
	LinkGateWaitMax time.Duration
	// The most of the member's secret repos a listing of links reads, in id order: 64, past the 16 connections, 8 links,
	// the cache's and the ACME key's repos a member holds at most (DeviceSealSettings.RepoScanMaxCount's reading).
	// Non-positive reads none.
	LinkRepoScanMaxCount int
	// A link's label (§23.6), [a-z0-9][a-z0-9-]{0,31}: at most 32 bytes, a format limit.
	LinkLabelMaxByteCount int
	// link.json as the store reads and writes it: at most 4 MiB, room for a secret sealed to 256 devices, the keeper's
	// own record bound (DeviceSealSettings.RecordMaxByteCount). A larger one is refused.
	LinkRecordMaxByteCount int
	// How many times a write that lost to another device's, each held to the version it read (EvsPathWrite.IfVersion),
	// reads link.json again and reapplies: 3, the keeper's count. Past it the write answers its conflict. Negative counts
	// as 0.
	LinkWriteRetryCount int
	// How long a listing of the member's links waits before it reads their repos again where another of the person's
	// devices is making or deleting one at that moment, and how many times it does before it ends with the repo's error:
	// a quarter of a second and 40, ten seconds in all, as a listing of their connections does. settings:"zero": a zero
	// count waits never.
	LinkListRepoWait      time.Duration
	LinkListRepoWaitCount int `settings:"zero"`
	// The longest URL a link keeps, its collection's or its principal's: 2,048 bytes, a reading (§23.6 bounds none),
	// past what a CalDAV server's paths take.
	LinkUrlMaxByteCount int
	// The longest user name, calendar id, display name, account or time zone a link keeps: 1 KiB, a reading.
	LinkFieldMaxByteCount int

	// calendar_list's window (§23.8): its end at most 92 days after its start.
	ListWindowMax time.Duration
	// calendar_list's query (§23.8's schema): at most 200 characters.
	QueryMaxCharacterCount int
	// The events a write call takes (§23.8's schema, §23.7's caps): 20; and a read returns: 500.
	WriteEventMaxCount int
	ReadEventMaxCount  int
	// The events, or calendars, one page of Google's events.list and calendarList.list or Graph's calendarView asks
	// for (MAILCAL-M13-12): 250, Google's default page size, well under Graph's 1,000; a read pages on to
	// ReadEventMaxCount. Non-positive asks for one a page.
	OauthListPageCount int
	// The most pages one such read takes: 8, 2,000 events or calendars at the page size, past ReadEventMaxCount's 500,
	// so a provider whose pages never end stops the read, which answers what it has, truncated. Non-positive reads one.
	OauthListPageMaxCount int
	// The seven small fields of a native calendar notice, in bytes. A non-positive cap disables publication.
	ProposalNoticeMaxByteCount int
	// An event as calendar_add takes it (§23.8's schema): a title at most 200 characters, a location 500 and a
	// description 4,000; at most 3 reminders, each 0 to 40,320 minutes (four weeks) before its start; at most 20
	// attendees.
	EventTitleMaxCharacterCount       int
	EventLocationMaxCharacterCount    int
	EventDescriptionMaxCharacterCount int
	EventReminderMaxCount             int
	EventReminderMaxMinutes           int
	EventAttendeeMaxCount             int
	// An event written with no end (§23.8's Defaults): an hour later for a time, the next day for a date.
	EventDefaultDuration    time.Duration
	EventDefaultAllDayCount int
	// In a tainted run a title, location or description longer than the approval card shows whole is refused as
	// invalid_event (§23.8's Limits, §23.9): 1,000 characters.
	TaintedTextMaxCharacterCount int
	// What calendar_list gives the model of an event's description (§23.8's To the model): its first 1,000 characters.
	ModelDescriptionMaxCharacterCount int

	// A response, as the transport reads it (§23.7's caps): at most 4 MiB; an ICS file at most 10 MiB; each request
	// within 20 s.
	ResponseMaxByteCount int
	IcsFileMaxByteCount  int
	RequestTimeout       time.Duration
	// How long an ics link's file is kept in memory for the next read (§23.7's ics row): 15 minutes.
	IcsCacheDuration time.Duration
	// The calendar tools' rates (§23.7): 20 calls a minute per agent and 5 a second per device, as fetch's.
	AgentCallMaxCount  int
	AgentCallWindow    time.Duration
	DeviceCallMaxCount int
	DeviceCallWindow   time.Duration
	// How a call waits at the device's rate (DESIGN-THIRD-PASS §53.6). Nil takes DefaultDeviceLimitSettings.
	DeviceLimit *DeviceLimitSettings
	// Writes an agent makes in untainted runs (§23.8's Limits): 60 an hour, each event written counting one.
	AgentWriteMaxCount int
	AgentWriteWindow   time.Duration
	// A kind-25 receipt still sending is settled by a read no sooner than 20 s after it was sent (§23.9), so a write in
	// flight is not read as lost.
	SendingReceiptReadAfter time.Duration
	// How many lost answers one write call waits out and settles by a read before it answers: 1, a reading, so a call
	// waits at most once; past it the event answers uncertain and a later call, a restart or the person settles it.
	SendingSettleMaxCount int
	// How long an approver's device reads one message a kind-25 event cites for its card: 5 s, a reading, past any read
	// of a message the device holds; past it the card says the message was not read.
	ApprovalSourceReadTimeout time.Duration
	// The transport's own bounds (MAILCAL-M13-03), each a reading §23.7 leaves open. The redirects one request follows,
	// each checked again against the registrable domain the person gave: 5, as fetch's FetchRedirectMaxCount; past them
	// the call answers unreachable. Negative follows none.
	RedirectMaxCount int
	// The collections a home set's listing reads at save: 64, past any person's calendars; the rest are left out.
	HomeCollectionMaxCount int
	// The addresses a principal's calendar-user-address-set is read for: 16, past any account's aliases.
	AddressSetMaxCount int
	// The ics files a device keeps in memory at once, each for IcsCacheDuration: 8, one per link a member keeps; the
	// oldest goes first.
	IcsCacheMaxCount int

	// The iCalendar parser's caps (§23.7, MAILCAL-M13-02), which every caller passes from here. A recurring series
	// expands to at most 10,000 instances (§23.7: rrule-go "run under a cap of 10,000 instances a series").
	SeriesInstanceMaxCount int
	// The structure a parse admits before any value is read, each a reading: components nested at most 3 deep, RFC
	// 5545's VCALENDAR, a component and its VALARM or observance; at most 4,096 components and 65,536 properties a
	// parse; an unfolded content line at most 1 MiB; a property's name and parameters at most 4 KiB. Past any of them
	// the input is refused whole.
	IcsComponentMaxDepth      int
	IcsComponentMaxCount      int
	IcsPropertyMaxCount       int
	IcsLineMaxByteCount       int
	IcsParametersMaxByteCount int
	// The events one invitation's text/calendar part is read for (§23.4's Attachments, Q-MAILCAL-14): at most 20, a
	// write call's count, as the fields of each are what the model reads; and the part itself at most 1 MiB, a reading
	// past any invitation a calendar sends.
	InvitationEventMaxCount int
	InvitationMaxByteCount  int
	// A recurrence's INTERVAL: at most 100,000, a reading (RFC 5545 bounds none) far below any arithmetic overflow and
	// past any calendar's use; a rule with a larger one is refused as invalid.
	RecurrenceIntervalMax int
	// The days a daily or sub-daily rule's day filters are tried over before it is expanded, to refuse one no date ever
	// matches (rrule-go would otherwise iterate to the year 9999 looking): 731, a leap year and a common year, which name
	// every month, day of the month and day of the year a filter can; a weekday never decides it, since every date falls
	// on every weekday within the Gregorian 400-year cycle.
	RecurrenceDayCycleCount int
	// Written iCalendar's content lines are folded at 75 octets (RFC 5545 §3.1).
	IcsFoldOctetCount int
	// The window a written VTIMEZONE spans (§23.7: every written TZID carries one from the release's tzdata): from a
	// year before the event's start to 2 years after its end or its series' last instance, a reading, so a reader
	// that expands the series finds each transition it meets.
	VtimezoneYearsBefore int
	VtimezoneYearsAfter  int

	// The Harness's mail tools (§23.4): mail_read gives 16,000 characters at a time, with the total and where to read
	// on; a summary covers at most 50 messages, which skill.mail_summary_max sets between 10 and 200; and a run reads
	// at most 200 messages.
	MailReadChunkMaxCharacterCount int
	MailSummaryMaxCount            int
	MailSummaryMaxCountLow         int
	MailSummaryMaxCountHigh        int
	MailRunReadMaxCount            int
	// The runs whose mail reads the Harness keeps (MAILCAL-M13-08), for the caps above and calendar_add's sources: 1,024,
	// a reading; the oldest run's are dropped first, its sources then refused. And the messages kept of one run, which an
	// MCP session's listings add to without the caps above: 4,096, a reading; the oldest are dropped first, likewise.
	MailRunStateMaxCount   int
	MailRunMessageMaxCount int

	// The one exit a link's calls leave by (§23.7, as a connection's), from its one default.
	Egress *ServiceEgressSettings
}

// The component's defaults, the only place one is set.
func DefaultCalendarSettings() *CalendarSettings {
	return &CalendarSettings{
		MemberLinkMaxCount:     8,
		LinkGateWaitMax:        10 * time.Second,
		LinkRepoScanMaxCount:   64,
		LinkLabelMaxByteCount:  32,
		LinkRecordMaxByteCount: 4 * 1024 * 1024,
		LinkWriteRetryCount:    3,
		LinkListRepoWait:       250 * time.Millisecond,
		LinkListRepoWaitCount:  40,
		LinkUrlMaxByteCount:    2048,
		LinkFieldMaxByteCount:  1024,

		ListWindowMax:                     92 * 24 * time.Hour,
		QueryMaxCharacterCount:            200,
		WriteEventMaxCount:                20,
		ReadEventMaxCount:                 500,
		OauthListPageCount:                250,
		OauthListPageMaxCount:             8,
		ProposalNoticeMaxByteCount:        512,
		EventTitleMaxCharacterCount:       200,
		EventLocationMaxCharacterCount:    500,
		EventDescriptionMaxCharacterCount: 4000,
		EventReminderMaxCount:             3,
		EventReminderMaxMinutes:           40320,
		EventAttendeeMaxCount:             20,
		EventDefaultDuration:              time.Hour,
		EventDefaultAllDayCount:           1,
		TaintedTextMaxCharacterCount:      1000,
		ModelDescriptionMaxCharacterCount: 1000,

		ResponseMaxByteCount:    4 * 1024 * 1024,
		IcsFileMaxByteCount:     10 * 1024 * 1024,
		RequestTimeout:          20 * time.Second,
		IcsCacheDuration:        15 * time.Minute,
		AgentCallMaxCount:       20,
		AgentCallWindow:         time.Minute,
		DeviceCallMaxCount:      5,
		DeviceCallWindow:        time.Second,
		DeviceLimit:             DefaultDeviceLimitSettings(),
		AgentWriteMaxCount:      60,
		AgentWriteWindow:        time.Hour,
		SendingReceiptReadAfter: 20 * time.Second,
		SendingSettleMaxCount:   1,

		ApprovalSourceReadTimeout: 5 * time.Second,

		RedirectMaxCount:       5,
		HomeCollectionMaxCount: 64,
		AddressSetMaxCount:     16,
		IcsCacheMaxCount:       8,

		SeriesInstanceMaxCount:    10000,
		IcsComponentMaxDepth:      3,
		IcsComponentMaxCount:      4096,
		IcsPropertyMaxCount:       65536,
		IcsLineMaxByteCount:       1024 * 1024,
		IcsParametersMaxByteCount: 4 * 1024,
		InvitationEventMaxCount:   20,
		InvitationMaxByteCount:    1024 * 1024,
		RecurrenceIntervalMax:     100000,
		RecurrenceDayCycleCount:   731,
		IcsFoldOctetCount:         75,
		VtimezoneYearsBefore:      1,
		VtimezoneYearsAfter:       2,

		MailReadChunkMaxCharacterCount: 16000,
		MailSummaryMaxCount:            50,
		MailSummaryMaxCountLow:         10,
		MailSummaryMaxCountHigh:        200,
		MailRunReadMaxCount:            200,
		MailRunStateMaxCount:           1024,
		MailRunMessageMaxCount:         4096,

		Egress: DefaultServiceEgressSettings(),
	}
}
