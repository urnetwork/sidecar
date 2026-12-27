//go:build !ios_extension && !sidecar_http

// mail_read as an agent reads it (DESIGN-COMPUTE §23.4's What the model gets, Length and Attachments rows; R-MAILCAL-1,
// R-MAILCAL-2, D-MAILCAL-1, Q-MAILCAL-14; MAILCAL-M13-08): MailClient.ReadForAgent, a method this file adds so
// mail_read.go stays as it is, over MailClient.Read's message and one bounded walk of its parts:
//
//	body         the first text/plain part, decoded, where it holds any text; else the first text/html part rendered to
//	             text by §22's extractor (FetchExtract), which loads nothing remote, runs no script and leaves out what a
//	             page hides
//	window       from start, max_chars characters, with the total and where to read on (next_start), as web_fetch's
//	             text is read; max_chars 0 reads to the end
//	once         a message is read from the store into a blob and parsed there, never held whole. What an agent's read
//	             needs of it is kept briefly for the next one, under the device's memory limit (mail_read_kept.go)
//	attachments  by name, type and size, never their bytes (MailClient.Read's)
//	invitation   the first text/calendar part, parsed on the device by the calendar's reader under its caps
//	             (CalendarParseInvitation), as each event's method, title, start, end, zone, all-day, location,
//	             recurrence in words, organizer and number of attendees; never the part's bytes, and a part the
//	             reader refuses is said to be unread
//
// The walk takes the mail parse's bounds (MailParseSettings: depth, parts, header bytes, decoded bytes) and an
// invitation part's own (CalendarSettings.InvitationMaxByteCount); a bound stops only what it bounds. Nothing here sets
// a flag: an agent's read leaves the message unread (Q-MAILCAL-3), and no read loads a remote resource. Trust, taint
// and fencing are the tools' (harness_mail.go, mcp/tools_mail.go). Safe for concurrent use, as MailClient is.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/textproto"
	"strings"
	"time"
	"unicode/utf8"
)

// What an agent's read takes.
type HarnessMailReadArgs struct {
	Month MailYearMonth
	Id    Id
	// The window: from character Start, at most MaxChars characters; MaxChars 0 reads to the end.
	Start    int
	MaxChars int
	// The calendar's caps an invitation is read under, and the person's zone; nil reads the defaults and UTC.
	Calendar *CalendarSettings
	Zone     *time.Location
	// The extractor's caps for an HTML body; nil reads the defaults.
	Fetch *FetchExtractSettings
	// Reads the body whole before the window is cut from it, since a value the person hid shows in a part of it as none
	// (§37.8); nil for none.
	Checked func(text string) string
}

// A message as an agent reads it.
type HarnessMailRead struct {
	// MailClient.Read's: the header fields, the entry, the flags, the trust and label, the attachments.
	*MailReadResult
	// The body: the first text/plain part, else the HTML part's text. FromHtml says which.
	Body     string
	FromHtml bool
	// The window of Body read: its text, the characters it starts at, the body's total and where to read on, 0 where
	// the window reaches the end.
	Window     string
	Start      int
	TotalChars int
	NextStart  int
	// The first text/calendar part's invitation; nil for none. InvitationUnread where a part stood that the reader
	// refused.
	Invitation       *CalendarInvitation
	InvitationUnread bool
}

// The parts a walk found: each decoded, within its bound.
type harnessMailParts struct {
	plain    []byte
	html     []byte
	calendar []byte
	// a text/calendar part stood past its bound
	calendarCut bool
}

// One walk of message (see the file header): the first text/plain, text/html and text/calendar parts, decoded. A header
// section past the parse's bound gives none.
func harnessMailWalk(message *mailParseSource, parse *MailParseSettings, calendarMaxByteCount int) *harnessMailParts {
	parts := &harnessMailParts{}
	message.limit(parse.HeaderMaxByteCount, 1)
	reader := textproto.NewReader(bufio.NewReaderSize(message, mailParseBufferByteCount))
	header, err := reader.ReadMIMEHeader()
	cut := message.limited
	message.unlimit()
	if cut || (err != nil && len(header) == 0) {
		return parts
	}
	visited := 0
	var entity func(header textproto.MIMEHeader, body io.Reader, depth int)
	entity = func(header textproto.MIMEHeader, body io.Reader, depth int) {
		visited += 1
		if parse.MaxPartCount < visited {
			return
		}
		mediaType, params := mailMediaType(header.Get("Content-Type"), "text/plain")
		if strings.HasPrefix(mediaType, "multipart/") {
			boundary := params["boundary"]
			if boundary == "" || mailBoundaryMaxByteCount < len(boundary) || parse.MaxDepth <= depth {
				return
			}
			multipartReader := multipart.NewReader(body, boundary)
			for {
				part, err := multipartReader.NextRawPart()
				if err != nil {
					return
				}
				entity(part.Header, part, depth+1)
				part.Close()
				if parse.MaxPartCount < visited {
					return
				}
			}
		}
		disposition := strings.ToLower(header.Get("Content-Disposition"))
		if strings.HasPrefix(disposition, "attachment") && mediaType != "text/calendar" {
			return
		}
		decode := func(maxByteCount int) ([]byte, bool) {
			decoded := mailTransferDecoder(strings.ToLower(strings.TrimSpace(header.Get("Content-Transfer-Encoding"))), body)
			data, _ := io.ReadAll(io.LimitReader(decoded, int64(maxByteCount)+1))
			cut := maxByteCount < len(data)
			if cut {
				data = data[:maxByteCount]
			}
			return data, cut
		}
		switch {
		case mediaType == "text/plain" && parts.plain == nil:
			data, _ := decode(parse.DecodedMaxByteCount)
			parts.plain = mailDecodeCharset(params["charset"], data)
		case mediaType == "text/html" && parts.html == nil:
			data, _ := decode(parse.DecodedMaxByteCount)
			parts.html = mailDecodeCharset(params["charset"], data)
		case mediaType == "text/calendar" && parts.calendar == nil && !parts.calendarCut:
			data, cut := decode(calendarMaxByteCount)
			if cut {
				parts.calendarCut = true
				return
			}
			parts.calendar = data
		}
	}
	entity(header, reader.R, 0)
	return parts
}

// Gives read the parts as an agent's read uses them: the plain part's text, else the HTML part's.
func (self *harnessMailParts) fill(read *mailMessageRead, fetch *FetchExtractSettings) {
	read.calendar, read.calendarCut = self.calendar, self.calendarCut
	switch {
	case 0 < len(bytes.TrimSpace(self.plain)) || (self.plain != nil && self.html == nil):
		read.body, read.hasBody = mailCleanText(self.plain, len(self.plain)), true
	case self.html != nil:
		read.hasBody = true
		if page, err := FetchExtract(self.html, "text/html", "", fetch); err == nil {
			read.body, read.fromHtml = page.Text, true
		}
	}
}

// text's window from start, at most maxChars characters, 0 reading to the end: its text, its total in characters and
// where to read on, 0 where it reaches the end.
func harnessMailWindow(text string, start int, maxChars int) (string, int, int) {
	runes := []rune(text)
	total := len(runes)
	start = min(max(0, start), total)
	end := total
	if 0 < maxChars {
		end = min(total, start+maxChars)
	}
	next := 0
	if end < total {
		next = end
	}
	return string(runes[start:end]), total, next
}

// A message as an agent reads it (see the file header). The read sets no flag.
func (self *MailClient) ReadForAgent(ctx context.Context, args *HarnessMailReadArgs) (*HarnessMailRead, error) {
	if args == nil {
		return nil, ErrMailClientInvalid
	}
	calendar := args.Calendar
	if calendar == nil {
		calendar = DefaultCalendarSettings()
	}
	readArgs := &MailReadArgs{Month: args.Month, Id: args.Id}
	load := func(ctx context.Context, repoId Id) (*mailMessageRead, error) {
		return self.readMessage(ctx, repoId, readArgs, func(message *mailParseSource, read *mailMessageRead) {
			harnessMailWalk(message, self.parseSettings(), calendar.InvitationMaxByteCount).fill(read, args.Fetch)
		})
	}
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return nil, err
	}
	var read *MailReadResult
	var message *mailMessageRead
	if remote != nil {
		// the receiver's answer, its parts read here
		if read, err = remote.readMessage(ctx, readArgs); err != nil {
			return nil, err
		}
		message, err = load(ctx, read.RepoId)
	} else {
		// the entry first, for every call: an erased message gives nothing, kept or not
		var viewEntry *MailViewEntry
		if viewEntry, err = self.readEntry(ctx, readArgs); err != nil {
			return nil, err
		}
		key := mailReadKey{repoId: viewEntry.RepoId, month: args.Month, id: args.Id,
			calendarMaxByteCount: calendar.InvitationMaxByteCount, extract: args.Fetch}
		message, err = self.messageReads().read(ctx, key, func(ctx context.Context) (*mailMessageRead, error) {
			return load(ctx, viewEntry.RepoId)
		})
		if err == nil {
			read, err = self.readResult(readArgs, viewEntry, message)
		}
	}
	if err != nil {
		return nil, err
	}
	agent := &HarnessMailRead{MailReadResult: read, Body: message.body, FromHtml: message.fromHtml}
	if !message.hasBody {
		// a body the walk did not reach: MailClient.Read's own text
		agent.Body = read.Text
	}
	if !utf8.ValidString(agent.Body) {
		agent.Body = strings.ToValidUTF8(agent.Body, "�")
	}
	body := agent.Body
	if args.Checked != nil {
		body = args.Checked(body)
	}
	agent.Window, agent.TotalChars, agent.NextStart = harnessMailWindow(body, args.Start, args.MaxChars)
	agent.Start = min(max(0, args.Start), agent.TotalChars)
	if message.calendar != nil || message.calendarCut {
		caps := NewCalendarIcsCaps(calendar, calendar.InvitationMaxByteCount, calendar.InvitationEventMaxCount)
		invitation, err := CalendarParseInvitation(message.calendar, &CalendarInvitationArgs{Caps: caps, Zone: args.Zone})
		if err != nil || message.calendarCut {
			agent.InvitationUnread = true
		} else {
			agent.Invitation = invitation
		}
	}
	return agent, nil
}
