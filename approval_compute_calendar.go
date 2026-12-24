//go:build !ios_extension

// Kind 25's approver (DESIGN-COMPUTE §23.9's One approval a call, §16.3's kind 25 row; R-MAILCAL-6, D-MAILCAL-9,
// D-MCP-17; MAILCAL-M13-06): how an approver's device shows a calendar write, checks the link it names against the
// device's own copy, and signs the events the person leaves on.
//
//	cards     one card per event, in the call's order and by its index there, each with its switch, every switch on:
//	          its operation, uid, occurrence, the revision a change or removal expects, title, start and end with zone,
//	          all-day, recurrence, location, reminders, attendees with their domains in punycode, what the provider
//	          will mail and to whom, its whole description line by line, a change's values before it, and the message
//	          the agent cites, shown as the agent's claim; every string escaped as untrusted text
//	          (ApprovalUntrustedText), so no agent's or sender's text passes for the daemon's, and no description rides
//	          in the 2 KiB preview; a write to one occurrence shows that instance, under its start
//	source    the cited message's sender, subject and snippet as this device reads them from its own copy of the member's
//	          mail (ApprovalCalendarSources; calendar_approve_sources.go), on the app's card alone: the text a terminal
//	          prints names the message by its id; and a flag, naming none of the message's words, where the event's
//	          title or a link of its location is not in the message, or where this device read none
//	calendar  the link's label, the provider's host and the calendar's name as the action names them, the account this
//	          device reads from its own copy of the link, and the audience: field 52's sharing or publishing, else that
//	          anyone who can see this calendar will see this text
//	target    the device reads the link field 54 names from its own copy of the member's links (ApprovalCalendarTargets,
//	          CalendarLinkStore on the legs that keep links, calendar_approve_links.go) and recomputes its target: where
//	          the link is gone, the device reads none, or the target is not field 55's, the cards say the link changed,
//	          the request lists deny alone and an approval is refused (ErrApprovalCalendarLinkChanged), as the listen and
//	          sealed-detail checks refuse
//	flags     every URL an event's title, location or description holds, shown whole with its host in punycode, since
//	          this device cannot apply the run's listed-URL rule (§22.5) and the provider's apps render event text as
//	          links; an attendee whose domain does not convert; a value holding characters shown escaped
//	selected  the decision names the indexes approved (ApprovalDecision.selected, decision version 2): every event as
//	          shown where the person turned none off, or the ones they left on; an empty selection approves none and is
//	          refused, a deny remaining; a selection of any other kind, or on a deny, is refused (ErrApprovalSelected)
//
// An approver that predates CanonicalAction version 5 refuses the action whole by its request's parse (D-MCP-17,
// CACL's check). An event's index is its place in the call as made, from 0, as the decision, the tool's answers and the
// receipts hold it. A person reads and types its number, one more: the first event is event 1 in every sentence here, in
// ur approve --events and in ur calendar reconcile (calendarEventNumber, §15.1). The cards are values nothing changes.
// Package-level functions are safe for concurrent use. On every leg but the ios_extension legs, as the approval render
// is, so the file is named in the approval family, not the calendar's, which the extension's Worker (sidecar_http) does
// not compile (DESIGN-COMPUTE §15.4): a leg that keeps no calendar links reads none, so kind 25 lists deny alone there.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	// The link a kind-25 request names is gone from this device, this device reads none, or its target is not the
	// action's: the device signs no approval of it (§23.9). It wraps ErrApprovalUnshown, as what the device could not
	// check is what it did not show.
	ErrApprovalCalendarLinkChanged = fmt.Errorf("%w: the calendar link the request names is gone or points at another calendar or account on this device", ErrApprovalUnshown)
	// A selection of events outside a calendar write's approval, one naming none, or an index past the action's
	// events (§23.9).
	ErrApprovalSelected = errors.New("a selection of events is a calendar write's approval alone, naming at least one of its events")
	// No link of the member's stands under the repo id a kind-25 request names on this device.
	ErrCalendarApproveLinkGone = errors.New("the calendar link the request names is not among this device's")
	// The device's own mail did not answer within ApprovalSourceReadTimeout: a render asks it for no more messages.
	ErrApprovalCalendarSourceTimeout = errors.New("the mail the request cites did not answer in time")
)

// The message a kind-25 event cites, as an approver's device reads it from its own copy of the member's mail (§23.8's
// Sources).
type ApprovalCalendarSource struct {
	// The From value, the subject and the snippet a card shows.
	Sender  string
	Subject string
	Snippet string
	// The message's whole text, which the event's title and its location's links are looked for in; never shown.
	Text string
}

// What reads the messages kind-25 events cite on an approver's device: the device's own copy of the member's mail. Safe
// for concurrent use.
type ApprovalCalendarSources interface {
	// The message messageId names, as mail_list names it; an error where this device reads none,
	// ErrApprovalCalendarSourceTimeout where the mail did not answer in time.
	ApprovalCalendarSource(ctx context.Context, messageId string) (*ApprovalCalendarSource, error)
}

// What builds a Sidecar's ApprovalCalendarSources: the mail's file registers one from an init function on the legs that
// keep mail. Nil until it does, and on the legs that keep none.
var approvalCalendarSourcesSource func(sidecar *Sidecar) ApprovalCalendarSources

// Registers what reads a Sidecar's mail for its approver's calendar cards, from an init function. A second
// registration, or a nil one, is a build error, which panics.
func registerApprovalCalendarSources(source func(sidecar *Sidecar) ApprovalCalendarSources) {
	if source == nil || approvalCalendarSourcesSource != nil {
		panic("approval calendar sources registered twice or as nil")
	}
	approvalCalendarSourcesSource = source
}

// This sidecar's mail as its approver's calendar cards read it, nil where this leg keeps none.
func (self *Sidecar) approvalCalendarSources() ApprovalCalendarSources {
	if self == nil || approvalCalendarSourcesSource == nil {
		return nil
	}
	return approvalCalendarSourcesSource(self)
}

// The reasons a kind-25 card takes no approval, the person's words for each (§23.9's "saying that the link changed").
const (
	calendarApproveNoLinks     = "this device reads no calendar links, so it cannot check the calendar link this request names"
	calendarApproveLinkGone    = "the calendar link this request names is gone from this device: it was removed, or this device is not one of the member's"
	calendarApproveLinkChanged = "the calendar link changed since the request was made: it now points at another calendar or account"
	calendarApproveLinkUnread  = "this device could not read the calendar link this request names"
	// field 52 empty (§23.9)
	calendarApproveAnyone = "anyone who can see this calendar will see this text"
)

// The number a person reads and types for the event at index of a calendar write: they count from 1.
func calendarEventNumber(index uint32) uint64 {
	return uint64(index) + 1
}

// The names of field 53's operations on a card.
var calendarApproveOperations = map[uint32]string{
	approvalComputeEventOperationAdd:    "add",
	approvalComputeEventOperationChange: "change",
	approvalComputeEventOperationRemove: "remove",
}

// What a kind-25 request's link reads as on an approver's device: its own copy of the member's link.
type ApprovalCalendarLink struct {
	// CalendarLinkTarget over the device's own copy, 32 bytes.
	Target []byte
	// The account the link writes as, as the device's copy names it: caldav's principal URL; an OAuth form's
	// connection's account name.
	Account string
}

// What reads the link a kind-25 request names on an approver's device (§23.9): the device's own copy of the member's
// links. Safe for concurrent use.
type ApprovalCalendarTargets interface {
	// The link repoId names among the member's, ErrCalendarApproveLinkGone where none stands under it.
	ApprovalCalendarLink(ctx context.Context, repoId Id) (*ApprovalCalendarLink, error)
}

// What builds a Sidecar's ApprovalCalendarTargets: the links' file registers one from an init function on the legs
// that keep calendar links. Nil until it does, and on the legs that keep none.
var approvalCalendarTargetsSource func(sidecar *Sidecar) ApprovalCalendarTargets

// Registers what reads a Sidecar's calendar links for its approver, from an init function. A second registration, or
// a nil one, is a build error, which panics as registerComputeComponent does.
func registerApprovalCalendarTargets(source func(sidecar *Sidecar) ApprovalCalendarTargets) {
	if source == nil || approvalCalendarTargetsSource != nil {
		panic("approval calendar targets registered twice or as nil")
	}
	approvalCalendarTargetsSource = source
}

// This sidecar's calendar links as its approver reads them, nil where this leg keeps none.
func (self *Sidecar) approvalCalendarTargets() ApprovalCalendarTargets {
	if self == nil || approvalCalendarTargetsSource == nil {
		return nil
	}
	return approvalCalendarTargetsSource(self)
}

// A change's values before it, on its card.
type CalendarActionCardBefore struct {
	Title       string   `json:"title,omitempty"`
	Start       string   `json:"start,omitempty"`
	End         string   `json:"end,omitempty"`
	Zone        string   `json:"zone,omitempty"`
	AllDay      bool     `json:"all_day,omitempty"`
	Recurrence  string   `json:"recurrence,omitempty"`
	Location    string   `json:"location,omitempty"`
	Reminders   []string `json:"reminders,omitempty"`
	Attendees   []string `json:"attendees,omitempty"`
	Description []string `json:"description,omitempty"`
}

// One event's card: every string escaped as untrusted text, an address's domain in punycode, the description whole
// line by line.
type CalendarActionCard struct {
	// The event's index in the call as made, which the decision's selection names.
	Index uint32 `json:"index"`
	// The switch, on until the person turns it off.
	On bool `json:"on"`
	// add, change or remove.
	Operation  string `json:"operation"`
	Uid        string `json:"uid"`
	Occurrence string `json:"occurrence,omitempty"`
	// The revision a change or removal expects.
	Expected   string   `json:"expected,omitempty"`
	Title      string   `json:"title"`
	Start      string   `json:"start,omitempty"`
	End        string   `json:"end,omitempty"`
	Zone       string   `json:"zone,omitempty"`
	AllDay     bool     `json:"all_day,omitempty"`
	Recurrence string   `json:"recurrence,omitempty"`
	Location   string   `json:"location,omitempty"`
	Reminders  []string `json:"reminders,omitempty"`
	Attendees  []string `json:"attendees,omitempty"`
	// What the provider will mail, and to whom.
	Mails       []string                  `json:"mails,omitempty"`
	Description []string                  `json:"description,omitempty"`
	Before      *CalendarActionCardBefore `json:"before,omitempty"`
	// The message the agent says the event came from: its claim.
	Source string `json:"source,omitempty"`
	// That message's sender, subject and snippet as this device read them; empty where it read none.
	SourceSender  string `json:"source_sender,omitempty"`
	SourceSubject string `json:"source_subject,omitempty"`
	SourceSnippet string `json:"source_snippet,omitempty"`
	// What the person should notice on this card, each a sentence.
	Flags []string `json:"flags,omitempty"`
}

// Kind 25's cards on an approver's device (see the file header).
type CalendarActionCards struct {
	// The link's label, the provider's host and the calendar's name, as the action names them, escaped.
	Label string `json:"label"`
	Host  string `json:"host"`
	Name  string `json:"name"`
	// The account this device reads from its own copy of the link; empty where it reads none.
	Account string `json:"account,omitempty"`
	// Who will see the events: field 52's sharing or publishing, else that anyone who can see the calendar will.
	Audience string `json:"audience"`
	// Why this device signs nothing (the link changed, or it reads none); empty where the link checked.
	Changed string                `json:"changed,omitempty"`
	Events  []*CalendarActionCard `json:"events"`
	// What the person should notice of the calendar itself, each a sentence.
	Flags []string `json:"flags,omitempty"`
}

// The indexes of the events the cards' switches leave on, ascending.
func (self *CalendarActionCards) Selected() []uint32 {
	selected := []uint32{}
	for _, card := range self.Events {
		if card.On {
			selected = append(selected, card.Index)
		}
	}
	return selected
}

// A string as a card shows it, flagging one that held characters it escaped.
func calendarApproveText(flags *[]string, what string, text string) string {
	if ApprovalUntrustedHidden(text) {
		calendarApproveFlag(flags, "%s holds characters shown escaped as \\u{...}", what)
	}
	return ApprovalUntrustedText(text)
}

// Adds a flag once.
func calendarApproveFlag(flags *[]string, format string, a ...any) {
	flag := fmt.Sprintf(format, a...)
	if !slices.Contains(*flags, flag) {
		*flags = append(*flags, flag)
	}
}

// Addresses as a card shows them: the local part escaped, the domain in punycode, a domain that does not convert
// shown escaped and flagged.
func calendarApproveAddresses(flags *[]string, what string, addresses []string) []string {
	shown := []string{}
	for _, address := range addresses {
		text, ok := ApprovalUntrustedAddress(address)
		if !ok {
			calendarApproveFlag(flags, "%s names %s, whose domain does not convert to punycode", what, text)
		}
		shown = append(shown, text)
	}
	return shown
}

// What the provider will mail as a card shows it: what goes, then its recipient's address with the domain in punycode.
func calendarApproveMails(flags *[]string, what string, mails []string) []string {
	shown := []string{}
	for _, mail := range mails {
		cut := strings.LastIndexByte(mail, ' ')
		if cut < 0 {
			shown = append(shown, calendarApproveText(flags, what, mail))
			continue
		}
		address := calendarApproveAddresses(flags, what, []string{mail[cut+1:]})
		shown = append(shown, calendarApproveText(flags, what, mail[:cut])+" "+address[0])
	}
	return shown
}

// Flags each URL texts hold, whole with its host in punycode (§23.9's Text from a tainted run).
func calendarApproveUrls(flags *[]string, what string, texts ...string) {
	for _, text := range texts {
		for _, found := range calendarApproveUrlsIn(text) {
			host, ok := ApprovalUntrustedUrlHost(found)
			switch {
			case host == "":
				calendarApproveFlag(flags, "%s holds the link %s, which names no host this device can read", what, ApprovalUntrustedText(found))
			case !ok:
				calendarApproveFlag(flags, "%s holds the link %s, whose host does not convert to punycode", what, ApprovalUntrustedText(found))
			default:
				calendarApproveFlag(flags, "%s holds the link %s, to host %s, which the calendar's apps may show as a link", what,
					ApprovalUntrustedText(found), host)
			}
		}
	}
}

// A URL in event text, as calendar_action.go reads one: http or https up to the first space, quote or bracket.
var calendarApproveUrlPattern = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'()\[\]{}]+`)

// The URLs in text, each once, in order.
func calendarApproveUrlsIn(text string) []string {
	urls := []string{}
	for _, found := range calendarApproveUrlPattern.FindAllString(text, -1) {
		found = strings.TrimRight(found, ".,;:!?")
		if !slices.Contains(urls, found) {
			urls = append(urls, found)
		}
	}
	return urls
}

// Kind 25's cards for action, every switch on, before this device checks the link: see the file header. An action of
// another kind has none.
func NewCalendarActionCards(action *StoredCanonicalAction) *CalendarActionCards {
	if action == nil || action.Action == nil || SidecarActionKind(action.Action.GetKind()) != SidecarActionCalendarWrite {
		return nil
	}
	fields := action.Action
	cards := &CalendarActionCards{
		Label:    ApprovalUntrustedText(fields.GetCalendarLabel()),
		Name:     ApprovalUntrustedText(fields.GetCalendarName()),
		Audience: calendarApproveAnyone,
		Events:   []*CalendarActionCard{},
	}
	host, ok := ApprovalUntrustedHost(fields.GetCalendarHost())
	cards.Host = host
	if !ok {
		calendarApproveFlag(&cards.Flags, "the calendar's host %s does not convert to punycode", host)
	}
	if audience := fields.GetCalendarAudience(); audience != "" {
		cards.Audience = ApprovalUntrustedText(audience)
	}
	for i, event := range fields.GetCalendarEvents() {
		what := fmt.Sprintf("event %d", calendarEventNumber(uint32(i)))
		card := &CalendarActionCard{Index: uint32(i), On: true, Operation: calendarApproveOperations[event.GetOperation()]}
		flags := &card.Flags
		if card.Operation == "" {
			card.Operation = "operation " + strconv.FormatUint(uint64(event.GetOperation()), 10)
		}
		card.Uid = calendarApproveText(flags, what+"'s uid", event.GetUid())
		card.Occurrence = calendarApproveText(flags, what+"'s occurrence", event.GetOccurrence())
		card.Expected = calendarApproveText(flags, what+"'s expected revision", event.GetExpected())
		card.Title = calendarApproveText(flags, what+"'s title", event.GetTitle())
		card.Start = calendarApproveText(flags, what+"'s start", event.GetStart())
		card.End = calendarApproveText(flags, what+"'s end", event.GetEnd())
		card.Zone = calendarApproveText(flags, what+"'s zone", event.GetZone())
		card.AllDay = event.GetAllDay()
		card.Recurrence = calendarApproveText(flags, what+"'s recurrence", event.GetRecurrence())
		card.Location = calendarApproveText(flags, what+"'s location", event.GetLocation())
		for _, reminder := range event.GetReminders() {
			card.Reminders = append(card.Reminders, calendarApproveText(flags, what+"'s reminders", reminder))
		}
		card.Attendees = calendarApproveAddresses(flags, what+"'s attendees", event.GetAttendees())
		card.Mails = calendarApproveMails(flags, what+"'s mail", event.GetMails())
		if description := event.GetDescription(); description != "" {
			if ApprovalUntrustedHidden(strings.ReplaceAll(description, "\n", "")) {
				calendarApproveFlag(flags, "%s's description holds characters shown escaped as \\u{...}", what)
			}
			card.Description = ApprovalUntrustedLines(description)
		}
		calendarApproveUrls(flags, what+"'s text", event.GetTitle(), event.GetLocation(), event.GetDescription())
		if before := event.GetBefore(); before != nil {
			card.Before = &CalendarActionCardBefore{
				Title:      calendarApproveText(flags, what+"'s title before", before.GetTitle()),
				Start:      calendarApproveText(flags, what+"'s start before", before.GetStart()),
				End:        calendarApproveText(flags, what+"'s end before", before.GetEnd()),
				Zone:       calendarApproveText(flags, what+"'s zone before", before.GetZone()),
				AllDay:     before.GetAllDay(),
				Recurrence: calendarApproveText(flags, what+"'s recurrence before", before.GetRecurrence()),
				Location:   calendarApproveText(flags, what+"'s location before", before.GetLocation()),
				Attendees:  calendarApproveAddresses(flags, what+"'s attendees before", before.GetAttendees()),
			}
			for _, reminder := range before.GetReminders() {
				card.Before.Reminders = append(card.Before.Reminders, calendarApproveText(flags, what+"'s reminders before", reminder))
			}
			if description := before.GetDescription(); description != "" {
				card.Before.Description = ApprovalUntrustedLines(description)
			}
		}
		card.Source = calendarApproveText(flags, what+"'s source", event.GetSource())
		cards.Events = append(cards.Events, card)
	}
	return cards
}

// Checks cards' link against targets, this device's own copy of the member's links: the account where it checks, the
// reason it changed where it does not.
func (self *CalendarActionCards) check(ctx context.Context, targets ApprovalCalendarTargets, action *StoredCanonicalAction) {
	if targets == nil {
		self.Changed = calendarApproveNoLinks
		return
	}
	repoId, err := IdFromBytes(action.Action.GetCalendarLink())
	if err != nil {
		self.Changed = calendarApproveLinkGone
		return
	}
	link, err := targets.ApprovalCalendarLink(ctx, repoId)
	switch {
	case errors.Is(err, ErrCalendarApproveLinkGone):
		self.Changed = calendarApproveLinkGone
	case err != nil || link == nil:
		self.Changed = calendarApproveLinkUnread
	case len(link.Target) == 0 || !bytes.Equal(link.Target, action.Action.GetCalendarTarget()):
		self.Changed = calendarApproveLinkChanged
	default:
		self.Account = ApprovalUntrustedText(link.Account)
	}
}

// A sender's From value as a card shows it: escaped, an address it ends in between < and >, or is whole, with its domain
// in punycode.
func calendarApproveSender(from string) string {
	name, address := "", strings.TrimSpace(from)
	open := strings.LastIndexByte(address, '<')
	closed := 0 <= open && strings.HasSuffix(address, ">")
	if closed {
		name, address = address[:open], address[open+1:len(address)-1]
	}
	if !strings.Contains(address, "@") || strings.ContainsAny(address, " \t") {
		return ApprovalUntrustedText(from)
	}
	shown, _ := ApprovalUntrustedAddress(address)
	if closed {
		return ApprovalUntrustedText(name) + "<" + shown + ">"
	}
	return shown
}

// The message each event cites, read once from sources and shown on its card, with the flags its text gives the event
// (the file header's source row). Once the mail does not answer in time no more of it is read, so a render waits out one
// timeout at most.
func (self *CalendarActionCards) cite(ctx context.Context, sources ApprovalCalendarSources, action *StoredCanonicalAction) {
	read, timedOut := map[string]*ApprovalCalendarSource{}, false
	for i, event := range action.Action.GetCalendarEvents() {
		messageId := event.GetSource()
		if messageId == "" {
			continue
		}
		source, known := read[messageId]
		if !known && sources != nil && !timedOut {
			found, err := sources.ApprovalCalendarSource(ctx, messageId)
			if err == nil {
				source = found
			}
			timedOut = errors.Is(err, ErrApprovalCalendarSourceTimeout)
			read[messageId] = source
		}
		card, what := self.Events[i], fmt.Sprintf("event %d", calendarEventNumber(uint32(i)))
		if source == nil {
			calendarApproveFlag(&card.Flags, "%s cites a message this device could not read", what)
			continue
		}
		card.SourceSender = calendarApproveSender(source.Sender)
		card.SourceSubject, card.SourceSnippet = ApprovalUntrustedText(source.Subject), ApprovalUntrustedText(source.Snippet)
		text := strings.ToLower(source.Subject + "\n" + source.Text)
		if title := event.GetTitle(); title != "" && !strings.Contains(text, strings.ToLower(title)) {
			calendarApproveFlag(&card.Flags, "%s's title is not in the message the agent cites", what)
		}
		for _, found := range calendarApproveUrlsIn(event.GetLocation()) {
			if !strings.Contains(text, strings.ToLower(found)) {
				calendarApproveFlag(&card.Flags, "%s's location holds a link that is not in the message the agent cites", what)
				break
			}
		}
	}
}

// Takes the cited messages' words off every card, for a caller that may not read them.
func (self *CalendarActionCards) withoutSources() *CalendarActionCards {
	if self == nil {
		return nil
	}
	cards := *self
	cards.Events = []*CalendarActionCard{}
	for _, card := range self.Events {
		copied := *card
		copied.SourceSender, copied.SourceSubject, copied.SourceSnippet = "", "", ""
		cards.Events = append(cards.Events, &copied)
	}
	return &cards
}

// Whether any card shows a cited message's words.
func (self *CalendarActionCards) showsSources() bool {
	return self != nil && slices.ContainsFunc(self.Events, func(card *CalendarActionCard) bool {
		return card.SourceSender != "" || card.SourceSubject != "" || card.SourceSnippet != ""
	})
}

// One card as one line of text: its number and switch, then the event as it will stand.
func (self *CalendarActionCard) line() string {
	// the title is escaped already, so it is quoted as it stands
	parts := []string{fmt.Sprintf("event %d, its switch on: %s \"%s\"", calendarEventNumber(self.Index), self.Operation, self.Title)}
	when := self.Start
	if self.End != "" {
		when += " to " + self.End
	}
	if self.AllDay {
		when += ", all day"
	} else if self.Zone != "" {
		when += " (" + self.Zone + ")"
	}
	if strings.TrimSpace(when) != "" {
		parts = append(parts, when)
	}
	if self.Occurrence != "" {
		parts = append(parts, "the occurrence at "+self.Occurrence)
	}
	if self.Recurrence != "" {
		parts = append(parts, "repeating "+self.Recurrence)
	}
	if self.Location != "" {
		parts = append(parts, "at "+self.Location)
	}
	if 0 < len(self.Attendees) {
		parts = append(parts, "attendees "+strings.Join(self.Attendees, ", "))
	}
	if 0 < len(self.Mails) {
		parts = append(parts, "the calendar mails "+strings.Join(self.Mails, ", "))
	} else {
		parts = append(parts, "the calendar mails no one")
	}
	if self.Source != "" {
		parts = append(parts, "the agent says it came from message "+self.Source)
	}
	return strings.Join(parts, "; ")
}

// The cards as an approver's render shows them, into render (an approval's render of a kind-25 action, at version 5):
// the generic withholding of version 5's render replaced by what the cards found, the calendar's account and audience
// and each card's line among the fields, the descriptions whole in their own sections (the render's own), the flags,
// and a meaning around the daemon-built fields.
func (self *CalendarActionCards) into(render *ApprovalRender) {
	if render == nil || render.Compute == nil {
		return
	}
	render.Compute.Withheld = slices.DeleteFunc(render.Compute.Withheld, func(reason string) bool {
		return reason == approvalComputeCalendarCardsWithheld
	})
	if self.Changed != "" && !slices.Contains(render.Compute.Withheld, self.Changed) {
		render.Compute.Withheld = append(render.Compute.Withheld, self.Changed)
	}
	account := "(not read on this device)"
	if self.Account != "" {
		account = self.Account + ", as this device's own copy of the link names it"
	}
	render.Fields = append(render.Fields,
		&ApprovalRenderField{Name: "calendar.account", Value: account},
		&ApprovalRenderField{Name: "calendar.audience", Value: self.Audience},
	)
	flags := slices.Clone(self.Flags)
	for _, card := range self.Events {
		render.Fields = append(render.Fields, &ApprovalRenderField{Name: fmt.Sprintf("calendar_events[%d].card", calendarEventNumber(card.Index)), Value: card.line()})
		flags = append(flags, card.Flags...)
	}
	for _, flag := range flags {
		if !slices.Contains(render.Compute.Flags, flag) {
			render.Compute.Flags = append(render.Compute.Flags, flag)
		}
	}
	render.Meaning = fmt.Sprintf("Write %d events to calendar %s at %s through link %s, each event on its own card with its switch, every switch on: an approval writes the events left on and answers declined for the rest",
		len(self.Events), self.Name, self.Host, self.Label)
	render.Unshown = 0 < len(render.Compute.Withheld)
}

// Kind 25's cards for request on this device, the link checked against targets and each cited message read from
// sources, folded into render; nil for a request of another kind, which render keeps as it is.
func approvalCalendarRender(ctx context.Context, targets ApprovalCalendarTargets, sources ApprovalCalendarSources,
	request *StoredApprovalRequest, render *ApprovalRender) *CalendarActionCards {
	cards := NewCalendarActionCards(request.Action)
	if cards == nil {
		return nil
	}
	cards.check(ctx, targets, request.Action)
	cards.cite(ctx, sources, request.Action)
	cards.into(render)
	return cards
}

// The events an approval of request signs (ApprovalDecision.selected), ascending and each once: nil for a request of
// another kind or a denial, which select none; for a calendar write's approval the person's selection, or every event
// as shown where they gave none. ErrApprovalSelected for a selection on another kind or a denial, an empty one, or an
// index past the action's events.
func approvalDecisionSelected(request *StoredApprovalRequest, decision *SidecarRequestDecision) ([]uint32, error) {
	action := request.Action.Action
	calendar := SidecarActionKind(action.GetKind()) == SidecarActionCalendarWrite
	if decision.Selected != nil && (!calendar || decision.Decision != SidecarDecisionApprove) {
		return nil, fmt.Errorf("%w: a selection on a %s of kind %d", ErrApprovalSelected, decision.Decision, action.GetKind())
	}
	if !calendar || decision.Decision != SidecarDecisionApprove {
		return nil, nil
	}
	eventCount := len(action.GetCalendarEvents())
	if decision.Selected == nil {
		selected := []uint32{}
		for i := range eventCount {
			selected = append(selected, uint32(i))
		}
		return selected, nil
	}
	selected := slices.Clone(decision.Selected)
	slices.Sort(selected)
	selected = slices.Compact(selected)
	if len(selected) == 0 {
		// an empty list approves none, which no device signs (§23.9): the person denies instead
		return nil, fmt.Errorf("%w: it selects no event", ErrApprovalSelected)
	}
	if eventCount <= int(selected[len(selected)-1]) {
		return nil, fmt.Errorf("%w: event %d of an action holding %d", ErrApprovalSelected,
			calendarEventNumber(selected[len(selected)-1]), eventCount)
	}
	return selected, nil
}
