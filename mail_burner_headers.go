//go:build !ios_extension

// BURNER's header rules (§15.10's step 3, §14.4's step 3, §15.9's replies; R-MAIL-6, D-MAIL-7, I-8; MAIL-M9-03): what a
// burner's reply or forward looks like once it leaves the device, so it reveals no device, client or timezone.
//
//	received  every Received field removed, and none added
//	date      Date rewritten to UTC at minute precision: the message's own instant where it parses, else the send's
//	client    User-Agent, X-Mailer and every client X-* field stripped; the forward's own X-UR-Forwarded is added after
//	          these rules by its writer (mail_forward.go), so a client's X-UR-Forwarded never survives
//	ids       the Message-ID regenerated under <blabel>.<net>.<root>, the send's MailOutboxMessageId; every MIME
//	          boundary regenerated, in the header that declares it and on each delimiter line, nested parts included,
//	          so a client's boundary, which often names it or its clock, is gone
//	kept      every other field byte for byte, folding included, and every body byte but the delimiter lines
//
// A message past HeaderMaxByteCount's header, PartMaxDepth's nesting or PartMaxCount's parts is refused, never sent
// with a rule half applied. The rules stream (ApplyTo; R-EVS-14, owner decision 815): the header is held whole and the
// body passes a line at a time, a part's header gathered within the same bound. Pure and on every leg but the extension's, so the vectors run everywhere
// (testdata/mail/burner_headers.yml). Nothing here logs a field or a byte of a message (I-13).

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"strings"
	"time"
)

// The rules met a message they cannot apply whole: no header end, a header or a nesting past its bound, a boundary
// with no closing delimiter. Nothing was sent.
var ErrMailBurnerHeaders = errors.New("mail burner headers: a message the rules cannot apply to")

// The Date layout of a rewritten field: RFC 5322's, at UTC, its seconds 00.
const mailBurnerDateLayout = "Mon, 02 Jan 2006 15:04:00 +0000"

// What the rules are held to. Every value must be positive.
type MailBurnerHeadersSettings struct {
	// The most bytes of one entity's header: 256 KiB, as ingest's walk reads (MailParseSettings).
	HeaderMaxByteCount int
	// The deepest nesting of multiparts whose boundaries are regenerated: 16, deeper than any client writes.
	PartMaxDepth int
	// The most parts over the whole message: 512.
	PartMaxCount int
}

// The one default.
func DefaultMailBurnerHeadersSettings() *MailBurnerHeadersSettings {
	return &MailBurnerHeadersSettings{
		HeaderMaxByteCount: 256 * 1024,
		PartMaxDepth:       16,
		PartMaxCount:       512,
	}
}

// What one application of the rules names.
type MailBurnerHeadersArgs struct {
	// The new Message-ID's addr-spec, without brackets: MailOutboxMessageId under <blabel>.<net>.<root>.
	MessageId string
	// The send's time, the Date of a message whose own does not parse.
	Now time.Time
	// The nth boundary the rules draw, from 0: nil draws each at random. The vectors fix it.
	Boundary func(index int) string
}

// The rules. See the file header.
type MailBurnerHeaders struct {
	settings *MailBurnerHeadersSettings
}

// The rules on settings, nil taking the defaults.
func NewMailBurnerHeaders(settings *MailBurnerHeadersSettings) *MailBurnerHeaders {
	if settings == nil {
		settings = DefaultMailBurnerHeadersSettings()
	}
	return &MailBurnerHeaders{settings: settings}
}

// The rules a client applies to its burners' replies.
func (self *MailClient) burnerHeaders() *MailBurnerHeaders {
	return NewMailBurnerHeaders(nil)
}

// One header field as written: its name and its whole text, folding and line end included.
type mailBurnerField struct {
	name string
	raw  []byte
}

// An entity's header taken apart at its end, from prefix, the entity's first bytes, whole where whole is set: its
// fields, the line end it uses, and the offset its body starts at.
func mailBurnerSplitHead(prefix []byte, whole bool, maxByteCount int) ([]*mailBurnerField, []byte, int, error) {
	// the line end the entity's first line uses, CRLF as RFC 5322 has it or a client's bare LF
	lineEnd := []byte("\r\n")
	if first := bytes.IndexByte(prefix, '\n'); 0 <= first && (first == 0 || prefix[first-1] != '\r') {
		lineEnd = []byte("\n")
	}
	if bytes.HasPrefix(prefix, lineEnd) {
		// an entity with an empty header
		return []*mailBurnerField{}, lineEnd, len(lineEnd), nil
	}
	headerEnd := bytes.Index(prefix, append(bytes.Clone(lineEnd), lineEnd...))
	if headerEnd < 0 && whole {
		return nil, nil, 0, fmt.Errorf("%w: no header end", ErrMailBurnerHeaders)
	}
	if headerEnd < 0 || maxByteCount < headerEnd {
		// a prefix holds maxByteCount and two line ends: a header end past it is past the bound
		return nil, nil, 0, fmt.Errorf("%w: a header past its bound", ErrMailBurnerHeaders)
	}
	fields, err := mailBurnerFields(prefix[:headerEnd+len(lineEnd)], lineEnd)
	if err != nil {
		return nil, nil, 0, err
	}
	return fields, lineEnd, headerEnd + 2*len(lineEnd), nil
}

// A header's fields, its lines split at lineEnd, a line that starts with a space or a tab folded into the field before.
func mailBurnerFields(header []byte, lineEnd []byte) ([]*mailBurnerField, error) {
	fields := []*mailBurnerField{}
	for 0 < len(header) {
		line := header
		if index := bytes.Index(header, lineEnd); 0 <= index {
			line = header[:index+len(lineEnd)]
		}
		header = header[len(line):]
		if 0 < len(fields) && (line[0] == ' ' || line[0] == '\t') {
			fields[len(fields)-1].raw = append(fields[len(fields)-1].raw, line...)
			continue
		}
		name, _, found := bytes.Cut(line, []byte(":"))
		if !found {
			return nil, fmt.Errorf("%w: a header line with no name", ErrMailBurnerHeaders)
		}
		fields = append(fields, &mailBurnerField{name: strings.ToLower(strings.TrimSpace(string(name))), raw: bytes.Clone(line)})
	}
	return fields, nil
}

// A field's value, unfolded and trimmed.
func (self *mailBurnerField) value() string {
	_, value, _ := bytes.Cut(self.raw, []byte(":"))
	unfolded := strings.NewReplacer("\r\n", "", "\n", "").Replace(string(value))
	return strings.TrimSpace(unfolded)
}

// Whether the rules strip a field of this name (the file header's received and client rows).
func mailBurnerStripped(name string) bool {
	return name == "received" || name == "user-agent" || name == "x-mailer" || strings.HasPrefix(name, "x-")
}

// The state of one application: the boundaries drawn so far and the parts met.
type mailBurnerApply struct {
	settings  *MailBurnerHeadersSettings
	args      *MailBurnerHeadersArgs
	drawn     int
	partCount int
}

// The next boundary.
func (self *mailBurnerApply) boundary() string {
	index := self.drawn
	self.drawn += 1
	if self.args.Boundary != nil {
		return self.args.Boundary(index)
	}
	random := NewEvsRandomToken()
	return "b" + mailBinaryName(random[:])
}

// Applies the rules to message (see the file header), answering the message as it is to leave.
func (self *MailBurnerHeaders) Apply(message []byte, args *MailBurnerHeadersArgs) ([]byte, error) {
	out := &bytes.Buffer{}
	if err := self.ApplyTo(out, bytes.NewReader(message), args); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Apply as a stream (R-EVS-14, owner decision 815): message read at offsets, the message as it is to leave written to
// out as it is made. The header, at most HeaderMaxByteCount, is held to be rewritten; the body passes a line at a
// time, a line held only while it may still be a delimiter and a part's header while it is found, each within
// HeaderMaxByteCount, so a body of any size streams. A refusal can come after out took part of the result, which the
// caller drops whole. A delimiter line followed by more than HeaderMaxByteCount of spaces and tabs is refused, where
// the rules applied to a message whole would take it.
func (self *MailBurnerHeaders) ApplyTo(out io.Writer, message BlobSource, args *MailBurnerHeadersArgs) error {
	if args == nil || args.MessageId == "" || strings.ContainsAny(args.MessageId, "<>\r\n \t") {
		return fmt.Errorf("%w: no message id", ErrMailBurnerHeaders)
	}
	apply := &mailBurnerApply{settings: self.settings, args: args}
	prefix, err := mailSourcePrefix(message, self.settings.HeaderMaxByteCount+4)
	if err != nil {
		return err
	}
	fields, lineEnd, bodyAt, err := mailBurnerSplitHead(prefix, int64(len(prefix)) == message.Size(), self.settings.HeaderMaxByteCount)
	if err != nil {
		return err
	}
	// the header's lines in order, the Content-Type's slot filled once its boundary is drawn
	lines := [][]byte{}
	contentTypeSlot := -1
	sawDate, sawMessageId := false, false
	var contentType *mailBurnerField
	for _, field := range fields {
		switch {
		case mailBurnerStripped(field.name):
			continue
		case field.name == "date":
			if sawDate {
				continue
			}
			sawDate = true
			lines = append(lines, append([]byte("Date: "+mailBurnerDate(field.value(), args.Now)), lineEnd...))
		case field.name == "message-id":
			if sawMessageId {
				continue
			}
			sawMessageId = true
			lines = append(lines, append([]byte("Message-ID: <"+args.MessageId+">"), lineEnd...))
		case field.name == "content-type" && contentType == nil:
			contentType = field
			contentTypeSlot = len(lines)
			lines = append(lines, nil)
		default:
			lines = append(lines, field.raw)
		}
	}
	if !sawDate {
		lines = append(lines, append([]byte("Date: "+mailBurnerDate("", args.Now)), lineEnd...))
	}
	if !sawMessageId {
		lines = append(lines, append([]byte("Message-ID: <"+args.MessageId+">"), lineEnd...))
	}
	contentTypeLine, body, err := apply.entity(contentType, lineEnd, out, 0)
	if err != nil {
		return err
	}
	if 0 <= contentTypeSlot {
		lines[contentTypeSlot] = contentTypeLine
	}
	if _, err := out.Write(append(bytes.Join(lines, nil), lineEnd...)); err != nil {
		return err
	}
	rest := NewBlobReader(mailSourceFrom(message, int64(bodyAt)))
	defer rest.Close()
	if body == nil {
		_, err := io.Copy(out, rest)
		return err
	}
	if _, err := io.Copy(body, rest); err != nil {
		return err
	}
	return body.end()
}

// The Date the rules write: value's instant at UTC, at minute precision, or now's where value does not parse.
func mailBurnerDate(value string, now time.Time) string {
	moment := now
	if value != "" {
		if parsed, err := mail.ParseDate(value); err == nil {
			moment = parsed
		}
	}
	return moment.UTC().Truncate(time.Minute).Format(mailBurnerDateLayout)
}

// An entity's Content-Type field, and the writer of its body that writes it to out with its boundaries regenerated: a
// multipart's boundary drawn anew, each delimiter line rewritten and each part done the same, depth deep. A field
// that is no multipart is kept as written, and its body, nil here, passes as it is.
func (self *mailBurnerApply) entity(contentType *mailBurnerField, lineEnd []byte, out io.Writer, depth int) ([]byte, *mailBurnerBody, error) {
	if contentType == nil {
		return nil, nil, nil
	}
	mediaType, params, err := mime.ParseMediaType(contentType.value())
	if err != nil || !strings.HasPrefix(mediaType, "multipart/") || params["boundary"] == "" {
		return contentType.raw, nil, nil
	}
	if self.settings.PartMaxDepth <= depth {
		return nil, nil, fmt.Errorf("%w: parts nested past their bound", ErrMailBurnerHeaders)
	}
	oldBoundary := params["boundary"]
	newBoundary := self.boundary()
	params["boundary"] = newBoundary
	formatted := mime.FormatMediaType(mediaType, params)
	if formatted == "" {
		return nil, nil, fmt.Errorf("%w: a content type that does not format", ErrMailBurnerHeaders)
	}
	field := append([]byte("Content-Type: "+formatted), lineEnd...)
	open := []byte("--" + oldBoundary)
	return field, &mailBurnerBody{
		apply:    self,
		out:      out,
		lineEnd:  lineEnd,
		depth:    depth,
		open:     open,
		close:    append(bytes.Clone(open), '-', '-'),
		boundary: newBoundary,
	}, nil
}

// A delimiter line's match so far (mailBurnerBody.state): 0 and up, the bytes of the close delimiter matched; then its
// trailing spaces and tabs, its trailing line-end bytes, and a line that can be no delimiter.
const (
	mailBurnerLineSpace = -1
	mailBurnerLineEnd   = -2
	mailBurnerLineNone  = -3
)

// A multipart's body as its bytes arrive (the file header's ids row): the preamble kept, each delimiter line under the
// new boundary and each part between them done by a mailBurnerPart, then the close delimiter, after which the
// epilogue is kept as it is. Lines split at lineEnd; a line is held only while it may still be a delimiter, which a
// line is when, its line-end bytes and then its spaces and tabs trimmed, it is the old delimiter or its close.
type mailBurnerBody struct {
	apply    *mailBurnerApply
	out      io.Writer
	lineEnd  []byte
	depth    int
	open     []byte
	close    []byte
	boundary string
	// the part between delimiters, nil in the preamble
	part   *mailBurnerPart
	closed bool
	// the line so far while it may be a delimiter, and its match
	line  []byte
	state int
	// the line so far is no delimiter: its bytes pass on as they come, to its end
	passing bool
	// the line's last byte was a CR, which a CRLF line end's LF follows
	cr bool
}

// The next match of a line that may be a delimiter, past c.
func (self *mailBurnerBody) next(state int, c byte) int {
	space := c == ' ' || c == '\t'
	end := c == '\r' || c == '\n'
	switch {
	case 0 <= state && state < len(self.close) && c == self.close[state]:
		return state + 1
	case (state == len(self.open) || state == len(self.close)) && space:
		return mailBurnerLineSpace
	case (state == len(self.open) || state == len(self.close) || state == mailBurnerLineSpace) && end:
		return mailBurnerLineEnd
	case state == mailBurnerLineSpace && space:
		return mailBurnerLineSpace
	case state == mailBurnerLineEnd && end:
		return mailBurnerLineEnd
	}
	return mailBurnerLineNone
}

// Where the line that is passing on ends in p, just past its line end; -1 where it runs past p.
func (self *mailBurnerBody) passingEnd(p []byte) int {
	for at := 0; at < len(p); {
		index := bytes.IndexByte(p[at:], '\n')
		if index < 0 {
			return -1
		}
		index += at
		if len(self.lineEnd) == 1 || (0 < index && p[index-1] == '\r') || (index == 0 && self.cr) {
			return index + 1
		}
		at = index + 1
	}
	return -1
}

// Takes the body's next bytes. See mailBurnerBody.
func (self *mailBurnerBody) Write(p []byte) (int, error) {
	written := len(p)
	for 0 < len(p) {
		if self.closed {
			// the epilogue, kept
			if _, err := self.out.Write(p); err != nil {
				return 0, err
			}
			return written, nil
		}
		if self.passing {
			end := self.passingEnd(p)
			taken := end
			if end < 0 {
				taken = len(p)
			}
			if err := self.forward(p[:taken]); err != nil {
				return 0, err
			}
			self.cr = p[taken-1] == '\r'
			if 0 <= end {
				// the line passed on whole: the next starts its match afresh, as endLine starts a held line's
				self.passing, self.cr, self.state = false, false, 0
			}
			p = p[taken:]
			continue
		}
		c := p[0]
		p = p[1:]
		self.line = append(self.line, c)
		ended := c == '\n' && (len(self.lineEnd) == 1 || self.cr)
		self.cr = c == '\r'
		self.state = self.next(self.state, c)
		switch {
		case ended:
			if err := self.endLine(); err != nil {
				return 0, err
			}
		case self.state == mailBurnerLineNone:
			// no delimiter: what was held passes on, and the rest of the line as it comes
			if err := self.forward(self.line); err != nil {
				return 0, err
			}
			self.line, self.passing = self.line[:0], true
		case self.apply.settings.HeaderMaxByteCount < len(self.line):
			return 0, fmt.Errorf("%w: a delimiter line past its bound", ErrMailBurnerHeaders)
		}
	}
	return written, nil
}

// A line's bytes that are no delimiter: the part's, or the preamble's, kept.
func (self *mailBurnerBody) forward(p []byte) error {
	if self.part != nil {
		return self.part.write(p)
	}
	_, err := self.out.Write(p)
	return err
}

// The line held, whole, as the rules read it: a delimiter, the close, or a line of the preamble or of a part.
func (self *mailBurnerBody) endLine() error {
	line := self.line
	self.state, self.cr = 0, false
	// the line's bytes are copied wherever they go, so its buffer serves the next
	defer func() { self.line = line[:0] }()
	content := bytes.TrimRight(line, "\r\n")
	trimmed := bytes.TrimRight(content, " \t")
	switch {
	case bytes.Equal(trimmed, self.open):
		if err := self.endPart(); err != nil {
			return err
		}
		if _, err := self.out.Write(append([]byte("--"+self.boundary), line[len(content):]...)); err != nil {
			return err
		}
		self.part = &mailBurnerPart{apply: self.apply, out: self.out, depth: self.depth}
	case bytes.Equal(trimmed, self.close):
		if err := self.endPart(); err != nil {
			return err
		}
		if _, err := self.out.Write(append([]byte("--"+self.boundary+"--"), line[len(content):]...)); err != nil {
			return err
		}
		self.closed = true
	default:
		return self.forward(line)
	}
	return nil
}

// The part being read ends at a delimiter: counted, and done.
func (self *mailBurnerBody) endPart() error {
	part := self.part
	if part == nil {
		return nil
	}
	self.part = nil
	self.apply.partCount += 1
	if self.apply.settings.PartMaxCount < self.apply.partCount {
		return fmt.Errorf("%w: parts past their bound", ErrMailBurnerHeaders)
	}
	return part.end()
}

// The body's end: its last line, which no line end closes, read as the rules read any, and a multipart that never
// closed refused.
func (self *mailBurnerBody) end() error {
	if !self.closed && !self.passing && 0 < len(self.line) {
		if err := self.endLine(); err != nil {
			return err
		}
	}
	if !self.closed {
		return fmt.Errorf("%w: a multipart with no closing delimiter", ErrMailBurnerHeaders)
	}
	return nil
}

// One part of a multipart as its bytes arrive (the file header's ids row): its header gathered, at most
// HeaderMaxByteCount and its blank line, kept, and its own Content-Type's boundaries regenerated through a
// mailBurnerBody. A part with no header end within the bound, or a header line with no name, is body alone and passes
// as it is. The line end before the next delimiter belongs to the delimiter (RFC 2046 §5.1.1), and stays where it
// was, the part's last bytes.
type mailBurnerPart struct {
	apply *mailBurnerApply
	out   io.Writer
	// its multipart's depth
	depth int
	// the part's bytes so far, while its header is not yet found, and how far the search for its end has looked
	head     []byte
	searched int
	// the header is found, or the part passes as it is
	started bool
	// the body's writer once the header is found, nil where it passes as it is
	body *mailBurnerBody
}

// Takes the part's next bytes.
func (self *mailBurnerPart) write(p []byte) error {
	if self.started {
		if self.body != nil {
			_, err := self.body.Write(p)
			return err
		}
		_, err := self.out.Write(p)
		return err
	}
	self.head = append(self.head, p...)
	return self.findHeader(false)
}

// Looks for the part's header end in what it holds: once found, its header is written and its body begins; once it
// cannot be within the bound, or ended is set and the part has ended, the part passes as it is.
func (self *mailBurnerPart) findHeader(ended bool) error {
	maxByteCount := self.apply.settings.HeaderMaxByteCount
	first := bytes.IndexByte(self.head, '\n')
	if first < 0 {
		if ended || maxByteCount+4 < len(self.head) {
			return self.passAsIs()
		}
		return nil
	}
	lineEnd := []byte("\r\n")
	if first == 0 || self.head[first-1] != '\r' {
		lineEnd = []byte("\n")
	}
	var fields []*mailBurnerField
	bodyAt := len(lineEnd)
	if bytes.HasPrefix(self.head, lineEnd) {
		// a part with an empty header
		fields = []*mailBurnerField{}
	} else {
		from := max(self.searched-2*len(lineEnd), 0)
		headerEnd := bytes.Index(self.head[from:], append(bytes.Clone(lineEnd), lineEnd...))
		self.searched = len(self.head)
		if headerEnd < 0 {
			if ended || maxByteCount+2*len(lineEnd) < len(self.head) {
				return self.passAsIs()
			}
			return nil
		}
		headerEnd += from
		if maxByteCount < headerEnd {
			return self.passAsIs()
		}
		var err error
		if fields, err = mailBurnerFields(self.head[:headerEnd+len(lineEnd)], lineEnd); err != nil {
			// a part whose header does not split is body alone
			return self.passAsIs()
		}
		bodyAt = headerEnd + 2*len(lineEnd)
	}
	lines := [][]byte{}
	contentTypeSlot := -1
	var contentType *mailBurnerField
	for _, field := range fields {
		if field.name == "content-type" && contentType == nil {
			contentType = field
			contentTypeSlot = len(lines)
			lines = append(lines, nil)
			continue
		}
		lines = append(lines, field.raw)
	}
	contentTypeLine, body, err := self.apply.entity(contentType, lineEnd, self.out, self.depth+1)
	if err != nil {
		return err
	}
	if 0 <= contentTypeSlot {
		lines[contentTypeSlot] = contentTypeLine
	}
	if _, err := self.out.Write(append(bytes.Join(lines, nil), lineEnd...)); err != nil {
		return err
	}
	rest := self.head[bodyAt:]
	self.head, self.started, self.body = nil, true, body
	return self.write(rest)
}

// The part is body alone: what it holds goes out, and every later byte as it comes.
func (self *mailBurnerPart) passAsIs() error {
	head := self.head
	self.head, self.started = nil, true
	_, err := self.out.Write(head)
	return err
}

// The part's end, at its multipart's next delimiter: a header still sought is sought in what the part held, and a
// multipart body that never closed is refused.
func (self *mailBurnerPart) end() error {
	if !self.started {
		if err := self.findHeader(true); err != nil {
			return err
		}
	}
	if self.body != nil {
		return self.body.end()
	}
	return nil
}
