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
//	          that turns the sentence's direction. One it has no name for is said by the first characters of its id, never by
//	          an empty line. Another member's device is content: somebody else chose its name.
//	member    a member of the network, by id, on a line and never in a sentence: the member chose the name an app has for
//	          it. The app shows that name beside the id cut short, and the id alone where it has none.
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
	// Some text of the request holds characters shown escaped.
	ApprovalNoteRequestHidden = "request_hidden"
	// It counts as high risk, by the network's rules or by what asks.
	ApprovalNoteRequestHighRisk = "request_high_risk"
	// What asks had read content from outside: a page, a mail, another member's file.
	ApprovalNoteRequestReadOutside = "request_read_outside"
	// A host whose name is written in punycode: host.
	ApprovalNoteHostInternational = "host_international"
)

// The ids of what may already have been done where a session went on, and that the act may repeat (approval_earlier_act.go): this same act, or
// one of its kind, begun by device at time. An app that shows none of them takes no approval of such a request.
const (
	// Its result isn't in the record.
	ApprovalNoteActUnconfirmed        = "act_unconfirmed"
	ApprovalNoteActUnconfirmedSimilar = "act_unconfirmed_similar"
	// It was tried, and it isn't certain that it failed.
	ApprovalNoteActUncertain        = "act_uncertain"
	ApprovalNoteActUncertainSimilar = "act_uncertain_similar"
	// It was done, before the session went on on another device.
	ApprovalNoteActDone        = "act_done"
	ApprovalNoteActDoneSimilar = "act_done_similar"
	// Only device is known, which was offline when the session went on without it.
	ApprovalNoteActOffline = "act_offline"
)

// The ids of what approving a request exposes, beyond the act itself.
const (
	// Whoever holds the machine could read what the person's devices hold; an indexer's, every member's mail.
	ApprovalNoteHolderReads     = "holder_reads"
	ApprovalNoteHolderReadsMail = "holder_reads_mail"
	// Cathedral's machine: who can run commands inside, and who can read an indexer's mail.
	ApprovalNoteCathedralCommands  = "cathedral_commands"
	ApprovalNoteCathedralReadsMail = "cathedral_reads_mail"
	// An indexer reads every member's incoming mail.
	ApprovalNoteIndexerReadsMail = "indexer_reads_mail"
	// A schedule's runs spend a person's own plan with nobody watching.
	ApprovalNoteRunsUnwatched = "runs_unwatched"
	// Who reads a message to URnetwork's support: support and its subprocessors; a person; a person, the AI agent and its
	// model's provider.
	ApprovalNoteSupportReaders       = "support_readers"
	ApprovalNoteSupportReadersPerson = "support_readers_person"
	ApprovalNoteSupportReadersTriage = "support_readers_triage"
	ApprovalNoteSupportReadersOwn    = "support_readers_own"
	// An import's network, and what it can read.
	ApprovalNoteImportOffline    = "import_offline"
	ApprovalNoteImportOnline     = "import_online"
	ApprovalNoteImportReadsAll   = "import_reads_all"
	ApprovalNoteImportReadsRepos = "import_reads_repos"
	// What its model costs by this device's own list, price, and that this device can't read it.
	ApprovalNoteImportPrice       = "import_price"
	ApprovalNoteImportPriceUnread = "import_price_unread"
)

// The ids of the notes that say why this device takes no approval of a request, each a warning of its own.
const (
	// A text or a list of it is longer than the render shows whole.
	ApprovalNoteRequestLong = "request_long"
	// It holds a field, or is a form, this build does not show.
	ApprovalNoteRequestNewer = "request_newer"
	// Its sealed detail did not open here.
	ApprovalNoteRequestSealed = "request_sealed"
	// What it holds or names could not be read here: a body, the held versions of a release.
	ApprovalNoteRequestUnread = "request_unread"
	// What it shows is not what it holds: lines that differ from their body, a host that is not its URL's.
	ApprovalNoteRequestMismatch = "request_mismatch"
	// A listen's socket name could not be read, or names another socket.
	ApprovalNoteRequestName = "request_name"
	// A disclosure it rests on does not render here.
	ApprovalNoteDisclosureMissing = "disclosure_missing"
	// Its URL's host does not convert to punycode; its URL names no host this device can read.
	ApprovalNoteLinkHost    = "link_host"
	ApprovalNoteLinkUnknown = "link_unknown"
	// The files of a support message, which only the conversation's card shows.
	ApprovalNoteSupportFiles = "support_files"
	// A file of it is an image, whose hidden parts go too.
	ApprovalNoteSupportImage = "support_image"
	// The calendar link a write names: this device reads none, or could not read it; it is gone; it leads elsewhere now.
	ApprovalNoteCalendarLinkUnread  = "calendar_link_unread"
	ApprovalNoteCalendarLinkGone    = "calendar_link_gone"
	ApprovalNoteCalendarLinkChanged = "calendar_link_changed"
	// What helps where this device takes no yes (ApprovalPage.Instead): to an outside repository; to a change of the file
	// that tells agents what to do; to a higher budget; to a new repository.
	ApprovalNoteInsteadGitList    = "instead_git_list"
	ApprovalNoteInsteadRulesFile  = "instead_rules_file"
	ApprovalNoteInsteadBudget     = "instead_budget"
	ApprovalNoteInsteadRepository = "instead_repository"
)

// The ids of why the automatic check left a request to the person (approval_auto_card.go): that it did, then a sentence for
// each of its rules that held and for its reason.
const (
	ApprovalNoteCheckAsks = "check_asks"
	// What it reaches: another member's agent, enclave or inbox; other people; a place not used before; a target that may
	// have been copied from content of others.
	ApprovalNoteCheckMember         = "check_member"
	ApprovalNoteCheckPeople         = "check_people"
	ApprovalNoteCheckNewDestination = "check_new_destination"
	ApprovalNoteCheckCopied         = "check_copied"
	// A service's call that no rule of its definition names, and one of a definition the person made.
	ApprovalNoteCheckUnclassified  = "check_unclassified"
	ApprovalNoteCheckOwnDefinition = "check_own_definition"
	// It starts a session to type into; goes on with an earlier run; moves data between the person's own and an enclave;
	// gives work to a harness attached from a device.
	ApprovalNoteCheckSession   = "check_session"
	ApprovalNoteCheckContinues = "check_continues"
	ApprovalNoteCheckCrosses   = "check_crosses"
	ApprovalNoteCheckAttached  = "check_attached"
	// Its budget is above what the check may approve.
	ApprovalNoteCheckBudget = "check_budget"
	// What it holds: what looks like a secret, hidden characters, instructions hidden for the agent, a file.
	ApprovalNoteCheckSecret       = "check_secret"
	ApprovalNoteCheckHidden       = "check_hidden"
	ApprovalNoteCheckInstructions = "check_instructions"
	ApprovalNoteCheckFile         = "check_file"
	// The calendar is shared, or may be; a link of an event is flagged.
	ApprovalNoteCheckCalendarShared = "check_calendar_shared"
	ApprovalNoteCheckEventLink      = "check_event_link"
	// Private data to support; a message to support where the person or the team lets an agent work under TEE only.
	ApprovalNoteCheckSupportPrivate = "check_support_private"
	ApprovalNoteCheckSupportTee     = "check_support_tee"
	// This device no longer holds all the run read.
	ApprovalNoteCheckReadMissing = "check_read_missing"
	// Requests like it always come to the person; the check's limit is reached; it asked in this run before; it does not run
	// here; the person has not acknowledged its disclosure; the person said of an act of this run, or of one like it, that it
	// should have been asked.
	ApprovalNoteCheckAlways          = "check_always"
	ApprovalNoteCheckLimit           = "check_limit"
	ApprovalNoteCheckAskedBefore     = "check_asked_before"
	ApprovalNoteCheckUnavailable     = "check_unavailable"
	ApprovalNoteCheckNotAcknowledged = "check_not_acknowledged"
	ApprovalNoteCheckMarked          = "check_marked"
	// A rule or a reason this build does not name, by its number.
	ApprovalNoteCheckOther = "check_other"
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
	// Number, unix milliseconds of which only the day counts; Text says it in English.
	ApprovalValueDay = "day"
	// Number, in billionths of the currency Text names by its ISO 4217 code: USD.
	ApprovalValueAmount = "amount"
	// Number, bytes.
	ApprovalValueSize = "size"
	// Text, the sidecar id of a device of the person's own, which an app shows by its name.
	ApprovalValueDevice = "device"
	// Text, a member's id.
	ApprovalValueMember = "member"
)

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

// The note of id, whose English sentence is text: one that tells a terminal more than the id's words, the field by its
// record.proto name or what it does not match.
func approvalNoteSaying(id string, text string, values ...*ApprovalNoteValue) *ApprovalNote {
	return &ApprovalNote{Id: id, Values: values, Text: text}
}

// The notes with note after them, once by its English sentence.
func approvalNotesWith(notes []*ApprovalNote, note *ApprovalNote) []*ApprovalNote {
	if slices.Contains(approvalNoteTexts(notes), note.Text) {
		return notes
	}
	return append(notes, note)
}

// Each note's English sentence.
func approvalNoteTexts(notes []*ApprovalNote) []string {
	texts := make([]string, 0, len(notes))
	for _, note := range notes {
		texts = append(texts, note.Text)
	}
	return texts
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
	case ApprovalValueSize:
		return strconv.FormatInt(self.Number, 10) + " bytes"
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

// The notice of who reads a message to support by its id, nil for readers it does not name.
func supportReaderNote(readers uint32) *ApprovalNote {
	switch readers {
	case supportReaderPerson:
		return approvalNoteSaying(ApprovalNoteSupportReadersPerson, supportReaderNotice(readers))
	case supportReaderTriage:
		return approvalNoteSaying(ApprovalNoteSupportReadersTriage, supportReaderNotice(readers))
	case supportReaderOwn:
		return approvalNoteSaying(ApprovalNoteSupportReadersOwn, supportReaderNotice(readers))
	}
	return nil
}
