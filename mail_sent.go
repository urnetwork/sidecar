//go:build !ios_extension && !sidecar_http

// A message as it was sent, for the person's screen (DESIGN-UI.md B12, Q-UI-21; R-MAIL-13, I-13): MailClient.ReadSent
// makes plain blocks of its HTML, which each app draws with its own text styles, so no app holds a web view and no
// markup, script, style, form or font of a sender's reaches one. ReadMessage's text stands beside it, for a message
// with no HTML, and for one whose HTML this device does not read to its end.
//
//	parts     the HTML body parts, in the message's order, and of a multipart/alternative its last part with HTML; a
//	          text part between them, such as a mailing list's footer, as preformatted paragraphs. The walk is the mail
//	          parse's own under its bounds (mailParseVisit)
//	blocks    mail_sent_html.go's: headings, paragraphs, list items, preformatted text, rules and places of pictures,
//	          their text with bold, italic, code and links alone
//	links     http, https and mailto (mail_sent_link.go), each with the host it opens in ASCII, and marked where its
//	          words name another. A mailto link is what it asks to be written, never sent by itself
//	pictures  by number. One inside the message (cid:, data:) is read by ReadSentPicture, decoded here and written
//	          anew, so the system's decoder never sees a sender's bytes (mail_sent_picture.go); one from the web is a
//	          place with its host, which nothing asks for until the person does (mail_sent_web.go)
//	files     every attachment with its size as it is saved and what its first bytes say it is (mail_file.go), the ones
//	          whose picture shows among them, so a person can save each
//	left out  counted by kind, so the page says in one line that something is missing
//	broken    HTML nested past DepthMaxCount or read past Duration gives no blocks: the text stands for it
//	stored    nothing: each read makes it again from the message, whose repo's erasures are read afresh
//	          (MailView.Entry), so nothing of an erased message is left here. A paired device keeps the receiver's answer
//	          sealed as it keeps the message's text (mail_remote_cache.go)
//	memory    one read at a time on the device, whoever asks: MailSentSettings' HtmlMaxByteCount and the blocks of it,
//	          or one picture (MailSentPictureSettings), beside the few from the web on their way (MailSentWebSettings)
//
// An agent never reads this: mail_read's text is MailClient.Read's (harness_mail_read.go), and no tool names a picture.
// Nothing here logs an address, a host or a byte of a message. Safe for concurrent use.

package sidecar

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
)

// The kinds of a block. Format values: the sdk and the apps read them.
const (
	MailSentBlockHeading   = "heading"
	MailSentBlockParagraph = "paragraph"
	// A list's item. A paragraph after it with the same List is the same item's.
	MailSentBlockItem = "item"
	// Its spaces and line breaks stand as sent.
	MailSentBlockPre     = "pre"
	MailSentBlockRule    = "rule"
	MailSentBlockPicture = "picture"
)

// One block of a message, in the order it is read.
type MailSentBlock struct {
	Kind string `json:"kind"`
	// A heading's, 1 to 6.
	Level int `json:"level,omitempty"`
	// How many quotes and lists it is inside.
	Quote int `json:"quote,omitempty"`
	List  int `json:"list,omitempty"`
	// An item's number in a numbered list, 0 in any other.
	Number int             `json:"number,omitempty"`
	Spans  []*MailSentSpan `json:"spans,omitempty"`
	// A picture's place in Pictures, from 1, and the link it opens, as a span's.
	Picture int `json:"picture,omitempty"`
	Link    int `json:"link,omitempty"`
}

// A piece of a block's text. Line breaks are its own.
type MailSentSpan struct {
	Text   string `json:"text"`
	Bold   bool   `json:"bold,omitempty"`
	Italic bool   `json:"italic,omitempty"`
	Strike bool   `json:"strike,omitempty"`
	Code   bool   `json:"code,omitempty"`
	// Its link's place in Links, from 1; 0 for none.
	Link int `json:"link,omitempty"`
}

// An address a message's words or pictures open. Ask before it opens, with Url and Host both.
type MailSentLink struct {
	// http or https, its host in ASCII. "" for a new message.
	Url  string `json:"url,omitempty"`
	Host string `json:"host,omitempty"`
	// The words it stands under name another host than the one it opens: this one, in ASCII. "" where they name none, or
	// the same.
	OtherHost string `json:"other_host,omitempty"`
	// What a mailto link asks to be written, nil for any other. The link's words, not the person's: a page says so, and
	// nothing is sent without them.
	MailTo *MailSentMailTo `json:"mail_to,omitempty"`
}

// A new message as a link fills it in. A Bcc or a file the link names is dropped.
type MailSentMailTo struct {
	To      []string `json:"to"`
	Cc      []string `json:"cc,omitempty"`
	Subject string   `json:"subject,omitempty"`
	Text    string   `json:"text,omitempty"`
}

// One picture's place.
type MailSentPicture struct {
	// The words that stand for it, "" for none.
	Text string `json:"text,omitempty"`
	// The size the message gives it, 0 where it says none: a guess at the room it takes, not the picture's own.
	Width  int `json:"width,omitempty"`
	Height int `json:"height,omitempty"`
	// It came inside the message, and ReadSentPicture reads it.
	Inside bool `json:"inside,omitempty"`
	// Its place in Files from 1, where it is one of them.
	Attachment int `json:"attachment,omitempty"`
	// For one from the web, the host it would be asked from, in ASCII.
	Host string `json:"host,omitempty"`

	// what ReadSentPicture reads: the leaf it came in, or its data: address
	leafNumber int
	data       string
	// what LoadSentPictures asks the web for: no app and no paired device is told it
	address string
}

// What a message has that its blocks do not, by kind.
type MailSentLeftOut struct {
	// Fields and buttons of forms.
	Forms int `json:"forms,omitempty"`
	// Parts the sender hid, mostly the line a list of messages shows.
	Hidden int `json:"hidden,omitempty"`
	// Drawings, frames, sound and video.
	Embeds int `json:"embeds,omitempty"`
	// Pictures too small to see, which tell a sender that a message was opened.
	Trackers int `json:"trackers,omitempty"`
	// Pictures that are nowhere: named, and neither in the message nor on the web.
	Pictures int `json:"pictures,omitempty"`
	// Links to anything but the web and mail, whose words stand.
	Links int `json:"links,omitempty"`
	// The end is missing: the message passes what this device shows.
	End bool `json:"end,omitempty"`
}

// A message as it was sent.
type MailSentMessage struct {
	// It has HTML. Where it has none, ReadMessage's text is the message as it was sent.
	Html bool `json:"html"`
	// It has HTML that this device does not show: Blocks is empty, and the text stands for it.
	Broken   bool               `json:"broken,omitempty"`
	Blocks   []*MailSentBlock   `json:"blocks"`
	Links    []*MailSentLink    `json:"links"`
	Pictures []*MailSentPicture `json:"pictures"`
	// The files it carries, at most MailSentSettings.FileMaxCount of FileCount, whether or not it has HTML.
	Files     []*MailSentFile  `json:"files"`
	FileCount int              `json:"file_count"`
	LeftOut   *MailSentLeftOut `json:"left_out"`
	// As MailInboxMessage.Trust: whoever puts it before anything but the person's own screen reads it.
	Trust MailTrust `json:"trust"`
}

// The sent settings, the default where none is set.
func (self *MailClient) sentSettings() *MailSentSettings {
	if self.settings.Sent == nil {
		return DefaultMailSentSettings()
	}
	return self.settings.Sent
}

// A message's body as its HTML parts and the text between them.
type mailSentSection struct {
	html bool
	data []byte
}

// One walk for a message as it was sent: its sections, and the leaf each Content-ID names.
type mailSentWalk struct {
	maxByteCount int
	// the bytes kept so far, those an alternative dropped among them
	byteCount int
	cut       bool
	// the sections of each multipart open, the message itself first
	open  []*mailSentMultipart
	parts map[string]*mailSentPart
	// the message's files, at most fileMaxCount of them
	fileMaxCount int
	fileCount    int
	files        []*MailSentFile
}

// One multipart open in the walk.
type mailSentMultipart struct {
	alternative bool
	sections    []mailSentSection
}

// A leaf a cid: address may name.
type mailSentPart struct {
	leafNumber int
	attachment int
}

// The most bytes of a Content-ID a picture is found by.
const mailSentPartNameMaxByteCount = 256

// Starts a walk of a sent message's parts, under the settings' limits.
func newMailSentWalk(settings *MailSentSettings) *mailSentWalk {
	return &mailSentWalk{
		maxByteCount: settings.HtmlMaxByteCount,
		fileMaxCount: settings.FileMaxCount,
		open:         []*mailSentMultipart{{}},
		parts:        map[string]*mailSentPart{},
	}
}

// See mailParseVisitor.
func (self *mailSentWalk) multipart(mediaType string) {
	self.open = append(self.open, &mailSentMultipart{alternative: mediaType == "multipart/alternative"})
}

// See mailParseVisitor: an alternative gives the one of its parts it chose.
func (self *mailSentWalk) multipartEnd() {
	ended := self.open[len(self.open)-1]
	self.open = self.open[:len(self.open)-1]
	self.add(ended.sections)
}

// Adds sections to the multipart open: of an alternative's parts the last with HTML stays, else the last.
func (self *mailSentWalk) add(sections []mailSentSection) {
	into := self.open[len(self.open)-1]
	if !into.alternative {
		into.sections = append(into.sections, sections...)
		return
	}
	if len(sections) != 0 && (mailSentHasHtml(sections) || !mailSentHasHtml(into.sections)) {
		into.sections = sections
	}
}

// Whether any section is HTML.
func mailSentHasHtml(sections []mailSentSection) bool {
	return slices.ContainsFunc(sections, func(section mailSentSection) bool { return section.html })
}

// See mailParseVisitor.
func (self *mailSentWalk) leaf(leaf *mailParseLeaf) bool {
	if name := strings.Trim(strings.TrimSpace(leaf.get("Content-Id")), "<>"); name != "" && len(name) <= mailSentPartNameMaxByteCount {
		if self.parts[name] == nil {
			part := &mailSentPart{leafNumber: leaf.number}
			if leaf.attachment <= self.fileMaxCount {
				// past it the file is not listed
				part.attachment = leaf.attachment
			}
			self.parts[name] = part
		}
	}
	if leaf.attachment != 0 {
		self.fileCount += 1
		if len(self.files) < self.fileMaxCount {
			// its bytes go nowhere, so nothing can fail
			file, _ := mailFileRead(leaf, nil)
			self.files = append(self.files, file)
		}
		return true
	}
	remaining := self.maxByteCount - self.byteCount
	// one byte past what is left tells a cut from an end
	data, _ := io.ReadAll(io.LimitReader(mailTransferDecoder(leaf.get("Content-Transfer-Encoding"), leaf.body), int64(remaining)+1))
	if remaining < len(data) {
		data = data[:remaining]
		self.cut = true
	}
	self.byteCount += len(data)
	self.add([]mailSentSection{{html: leaf.mediaType == "text/html", data: mailDecodeCharset(leaf.params["charset"], data)}})
	return true
}

// One message as it was sent (the file header). It reads the message whatever its flags and changes none.
func (self *MailClient) ReadSent(ctx context.Context, ref MailMessageRef) (*MailSentMessage, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.readSent(ctx, ref)
	}
	if err := self.takeSentTurn(ctx); err != nil {
		return nil, err
	}
	defer self.endSentTurn()
	message, _, err := self.readSentLocal(ctx, ref)
	return message, err
}

// Waits for this device's one turn at what a sender sent: its HTML or one of its pictures.
func (self *MailClient) takeSentTurn(ctx context.Context) error {
	select {
	case self.sentTurn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Gives the turn back.
func (self *MailClient) endSentTurn() {
	<-self.sentTurn
}

// The message where this device holds its mail, and the repo it is in.
func (self *MailClient) readSentLocal(ctx context.Context, ref MailMessageRef) (*MailSentMessage, Id, error) {
	entry, err := self.readEntry(ctx, &MailReadArgs{Month: ref.Month, Id: ref.Id})
	if err != nil {
		return nil, Id{}, err
	}
	settings := self.sentSettings()
	walk := newMailSentWalk(settings)
	if err := self.visitMessage(ctx, entry.RepoId, ref, walk); err != nil {
		return nil, Id{}, err
	}
	message := mailSentMessageOf(ctx, walk, settings)
	if err := ctx.Err(); err != nil {
		return nil, Id{}, err
	}
	message.Files, message.FileCount = append(message.Files, walk.files...), walk.fileCount
	message.Trust = MailTrustMember
	if MailEntryUntrusted(entry.Entry) {
		message.Trust = MailTrustUntrusted
	}
	return message, entry.RepoId, nil
}

// One walk of the stored message by visitor.
func (self *MailClient) visitMessage(ctx context.Context, repoId Id, ref MailMessageRef, visitor mailParseVisitor) error {
	_, parts, err := self.bound()
	if err != nil {
		return err
	}
	content, _, err := parts.store(repoId).ReadBlob(ctx, MailMessagePath(ref.Month, ref.Id), int64(self.settings.ReadMaxByteCount))
	if err != nil {
		return err
	}
	defer content.Close()
	reader := content.Reader()
	defer reader.Close()
	_, err = mailParseVisit(reader, self.parseSettings(), visitor)
	return err
}

// The message a walk's sections give, within settings.
func mailSentMessageOf(ctx context.Context, walk *mailSentWalk, settings *MailSentSettings) *MailSentMessage {
	sections := walk.open[0].sections
	if !mailSentHasHtml(sections) {
		return newMailSentMessage()
	}
	htmlCtx, cancel := context.WithTimeout(ctx, settings.Duration)
	defer cancel()
	builder := newMailSentBuilder(htmlCtx, settings, walk.parts)
	for _, section := range sections {
		if section.html {
			builder.html(section.data)
		} else {
			builder.plain(section.data)
		}
	}
	builder.end()
	message := builder.message
	message.LeftOut.End = message.LeftOut.End || walk.cut
	if builder.broken || !builder.shows() {
		// the text stands for it, and the page says that it does
		leftOut := message.LeftOut
		message = newMailSentMessage()
		message.Broken, message.LeftOut = true, leftOut
	}
	message.Html = true
	return message
}

// A message with nothing in it.
func newMailSentMessage() *MailSentMessage {
	return &MailSentMessage{
		Blocks: []*MailSentBlock{}, Links: []*MailSentLink{}, Pictures: []*MailSentPicture{}, Files: []*MailSentFile{}, LeftOut: &MailSentLeftOut{},
	}
}

// The message has no picture of that number, or it did not come inside it.
var errMailSentPictureAbsent = fmt.Errorf("%w: no picture inside the message has that number", ErrMailClientInvalid)

// One picture that came inside the message, written anew by this device: number as Pictures counts it, from 1. An
// ErrMailSentPicture for bytes this device does not show.
func (self *MailClient) ReadSentPicture(ctx context.Context, ref MailMessageRef, number int) (*MailSentImage, error) {
	if number <= 0 {
		return nil, errMailSentPictureAbsent
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.readSentPicture(ctx, ref, number)
	}
	if err := self.takeSentTurn(ctx); err != nil {
		return nil, err
	}
	defer self.endSentTurn()
	// the number is the message's own order, worked out again: nothing of a read is kept
	message, repoId, err := self.readSentLocal(ctx, ref)
	if err != nil {
		return nil, err
	}
	if len(message.Pictures) < number || !message.Pictures[number-1].Inside {
		return nil, errMailSentPictureAbsent
	}
	picture := message.Pictures[number-1]
	settings := self.sentSettings().Picture
	var data []byte
	if picture.data != "" {
		data = mailSentDataPicture(picture.data, settings.MaxByteCount)
	} else {
		reader := &mailSentPictureReader{leafNumber: picture.leafNumber, maxByteCount: settings.MaxByteCount}
		if err := self.visitMessage(ctx, repoId, ref, reader); err != nil {
			return nil, err
		}
		data = reader.data
	}
	image, err := mailSentImageOf(ctx, data, settings)
	if err != nil {
		return nil, err
	}
	image.Trust = message.Trust
	return image, nil
}

// The decoded bytes of one leaf, none where they pass maxByteCount.
type mailSentPictureReader struct {
	leafNumber   int
	maxByteCount int
	data         []byte
}

// See mailParseVisitor.
func (self *mailSentPictureReader) multipart(mediaType string) {}

// See mailParseVisitor.
func (self *mailSentPictureReader) multipartEnd() {}

// See mailParseVisitor: every other leaf is read through and not decoded.
func (self *mailSentPictureReader) leaf(leaf *mailParseLeaf) bool {
	if leaf.number != self.leafNumber {
		return true
	}
	data, _ := io.ReadAll(io.LimitReader(mailTransferDecoder(leaf.get("Content-Transfer-Encoding"), leaf.body), int64(self.maxByteCount)+1))
	if len(data) <= self.maxByteCount {
		self.data = data
	}
	return true
}
