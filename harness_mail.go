//go:build !ios_extension && !sidecar_http

// Mail in the native Harness (DESIGN-COMPUTE §23.4, §23.8, §23.11; R-MAILCAL-1, R-MAILCAL-2, R-MAILCAL-8,
// D-MAILCAL-1, D-MAILCAL-8, I-9, D-MAIL-8; MAILCAL-M13-08 and MAILCAL-M14-01): mail_list and mail_read run in process,
// as §7.5 runs the evs tools, at tier R, over the network's MailClient (HarnessMailTools, a compute component):
//
//	mail_list    mail_list(alias?, unread?, cursor?): the member's mailbox and the group inboxes it reads, newest first,
//	             trash left out, unread leaving out what a flag marks seen; per message its id, sender, subject, time,
//	             snippet, attachment count, seen, flagged and spam marks, labels, trust and TLS label. A prompt's pages
//	             end at the summary cap (MailSummaryMaxCount, §23.4's skill.mail_summary_max): once its calls have listed
//	             that many messages, a page lists no more and names no next cursor, so the cap holds whatever the model
//	             does; the person's next prompt asks for another summary
//	mail_read    mail_read(id or hit, start?, max_chars?): a message by the id mail_list names, or by a mail document's
//	             search hit of this run's own search, standing alone (DESIGN §16.10's open row), which opens only the
//	             message the hit names in the repo it names; MailClient.ReadForAgent's header fields, its body's window
//	             from start (MailReadChunkMaxCharacterCount at most, 16,000 characters), the total and where to read on,
//	             attachments by name, type and size, never their bytes, and an invitation's events parsed; at most
//	             MailRunReadMaxCount reads a run, shared by its agents and growing with them
//	             (harness_run_allowance.go). The read's text leaves out the message's flags and the person's spam
//	             verdict, which change, so the call re-renders exactly from the mailbox while the message stands (§23.11)
//	taint        a page or message holding outside mail taints the run, write-ahead, fsynced, before any of it is
//	             returned, and its JSON goes between the untrusted-data markers; member mail (D-MAIL-8) does not
//	seen         no read sets a flag, and no tool marks, files or deletes mail (Q-MAILCAL-3, Q-MAILCAL-4): mail the
//	             person has not looked at stays unread
//	sign-in      a sign-in message's snippet and text are withheld in the result (harness_mail_signin.go), its sender,
//	             subject and time kept with any repeat of its code or link masked, unless the person's sign_in_mail is
//	             allow, whatever the run's model (QD-1630)
//	records      each result's details carry its mail_reference, the mailbox (a read's, the mailbox or the group repo its
//	             message is in), the messages and the call's start and max_chars and whether sign-in mail was withheld,
//	             which the recorder keeps in place of the text (HarnessMailReference, harness_mail_reference.go)
//	reads        HarnessMailRunReads: the messages a run listed or read, by id, which calendar_add's source names
//	             (calendar_tool_write.go), MCP's reads among them (NoteRead); each is read again from the mailbox when
//	             asked, so nothing of a message's text is kept in memory, and sign-in mail is withheld in it as in the
//	             results, since an event's flags, which its call's result carries, say what the message holds
//
// The per-run state is kept for at most MailRunStateMaxCount runs and MailRunMessageMaxCount messages of one, the oldest
// dropped first; what is dropped then answers as not read, so a source naming it is refused (invalid_source), the closed
// reading. Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// The tools' names, DESIGN §16.5's.
const (
	HarnessToolMailList = "mail_list"
	HarnessToolMailRead = "mail_read"
)

// The component's name (compute_sidecar.go).
const harnessMailComponentName = "harness-mail"

// The tools' descriptions, fixed by the build.
const (
	harnessMailListDescription = "Lists the member's mail newest first, or one address's: each message's id, sender, subject, snippet, flags and label. unread leaves out what is marked read. Outside mail comes back marked untrusted, and listing it taints the run. Reading mail never marks it read."
	harnessMailReadDescription = "Reads one message by the id mail_list names, or the message a search hit names by its hit id: its header fields, a window of its text from start, at most max_chars characters, with total_chars and next_start to read on, its attachments by name and size, and an invitation's events. Outside mail comes back marked untrusted, and reading it taints the run. Reading mail never marks it read."
)

// The tools' schemas.
var (
	harnessMailListSchema = []byte(`{"type":"object","properties":{` +
		`"alias":{"type":"string","description":"One of this network's addresses; omitted, the member's mail."},` +
		`"unread":{"type":"boolean","description":"Leaves out the messages marked read."},` +
		`"cursor":{"type":"string","description":"An earlier page's next_cursor."}},` +
		`"additionalProperties":false}`)
	harnessMailReadSchema = []byte(`{"type":"object","properties":{` +
		`"id":{"type":"string","description":"A message's id as mail_list names it, <yyyymm>/<message id>."},` +
		`"hit":{"type":"string","description":"A mail document's search hit, its hit_id, in place of id."},` +
		`"start":{"type":"integer","minimum":0,"description":"The character to read from; omitted, 0."},` +
		`"max_chars":{"type":"integer","minimum":1,"description":"How many characters to read; omitted, 16000."}},` +
		`"additionalProperties":false}`)
)

var (
	// Arguments that do not hold to the tool's schema; the text names none of them.
	errHarnessMailArgs = errors.New("mail: the arguments do not hold to the tool's schema: id is <yyyymm>/<message id> as mail_list names it, or a hit stands in its place")
	// The run read its MailRunReadMaxCount messages.
	errHarnessMailReadsSpent = errors.New("mail: this run has read the most messages a run reads")
	// The network's mail is not ready on this device.
	errHarnessMailUnavailable = errors.New("mail: this network's mail isn't ready on this device. Nothing was looked through")
	// A tool reached outside a run.
	errHarnessMailNoRun = errors.New("mail: the tool runs only in a run")
)

// What the tools are built on, each read at use.
type HarnessMailToolsArgs struct {
	// Nil takes DefaultCalendarSettings.
	Settings *CalendarSettings
	// The network's mail. Required.
	Mail func() (*MailClient, error)
	// The person's sign_in_mail switch; nil, or an answer that does not read, withholds.
	SignInMail func(ctx context.Context) HarnessSignInMail
	// The member's mailbox, which a reference names; nil names none.
	MailboxId func() (Id, error)
	// What the answers call a message's repo; nil calls each by its id.
	Places func(ctx context.Context) *EvsPlaces
	// The zone that the answers' times are in; nil writes them in UTC.
	Zone func() *TimeZone
}

// See the file header.
type HarnessMailTools struct {
	settings   *CalendarSettings
	mail       func() (*MailClient, error)
	signInMail func(ctx context.Context) HarnessSignInMail
	mailboxId  func() (Id, error)
	places     func(ctx context.Context) *EvsPlaces
	zone       func() *TimeZone

	stateLock sync.Mutex
	// each run's reads, the oldest run first in order
	runIdReads map[Id]*harnessMailRun
	order      []Id
}

// One run's mail: how many messages it listed and read, and each message it listed or read by id.
type harnessMailRun struct {
	// one page at a time, held across its read, so calls side by side list no more than the cap between them
	listLock sync.Mutex

	// the prompt its calls last ran in, and the messages they listed in it
	prompt uint64
	listed int
	reads  int
	// id as mail_list names it, to whether the run read its whole text (else its list entry alone); and the ids, the
	// oldest first
	messages map[string]bool
	order    []string
}

// One call as the tools see it: its run, the run's taint, write-ahead, and the hits its own searches gave.
type HarnessMailEnv struct {
	RunId Id
	// Where the run's reads count, and by how much their allowance has grown; the zero value is the run's own.
	Allowance RunAllowance
	// Which of the run's prompts the call runs in (HarnessRun.PromptCount): the summary cap is one prompt's.
	Prompt uint64
	// Taints the run, fsynced before it returns. Required.
	Taint func(ctx context.Context) error
	// The mail document a hit id of the run's own search names; nil opens none.
	OpenHit func(hitId string) (*SearchHitRef, error)
}

// The tools over args.
func NewHarnessMailTools(args *HarnessMailToolsArgs) (*HarnessMailTools, error) {
	if args == nil || args.Mail == nil {
		return nil, errors.New("harness mail: a mail client")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultCalendarSettings()
	}
	signInMail := args.SignInMail
	if signInMail == nil {
		signInMail = func(ctx context.Context) HarnessSignInMail { return HarnessSignInMailWithhold }
	}
	mailboxId := args.MailboxId
	if mailboxId == nil {
		mailboxId = func() (Id, error) { return Id{}, errHarnessMailUnavailable }
	}
	places := args.Places
	if places == nil {
		places = func(ctx context.Context) *EvsPlaces { return NewEvsPlaces(&EvsPlacesArgs{}) }
	}
	zone := args.Zone
	if zone == nil {
		zone = func() *TimeZone { return nil }
	}
	return &HarnessMailTools{settings: settings, mail: args.Mail, signInMail: signInMail, mailboxId: mailboxId, places: places, zone: zone,
		runIdReads: map[Id]*harnessMailRun{}}, nil
}

// Registers the component and the two Harness tools.
func init() {
	registerComputeComponent(harnessMailComponentName, newSidecarHarnessMailTools, nil)
	RegisterHarnessTool(&HarnessToolSpec{Name: HarnessToolMailList, Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}, BuiltIn: true, New: newHarnessMailListTool})
	RegisterHarnessTool(&HarnessToolSpec{Name: HarnessToolMailRead, Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}, BuiltIn: true, New: newHarnessMailReadTool})
}

// The tools over sidecar's mail and the person's models key.
func newSidecarHarnessMailTools(sidecar *Sidecar) (*HarnessMailTools, error) {
	var settings *CalendarSettings
	if sidecar.settings != nil {
		settings = sidecar.settings.Calendar
	}
	return NewHarnessMailTools(&HarnessMailToolsArgs{
		Settings: settings,
		Mail:     sidecar.Mail,
		Zone:     sidecar.TimeZone,
		Places: func(ctx context.Context) *EvsPlaces {
			return harnessPlacesOf(ctx, &harnessSidecarNetwork{sidecar: sidecar}, sidecar.clock.Now())
		},
		SignInMail: func(ctx context.Context) HarnessSignInMail {
			read, err := sidecar.ModelsKey(ctx)
			if err != nil || read == nil || read.Unreadable || read.Key == nil {
				return HarnessSignInMailWithhold
			}
			return read.Key.SignInMailMode()
		},
		MailboxId: func() (Id, error) {
			client, err := sidecar.Mail()
			if err != nil {
				return Id{}, err
			}
			// the one its lists and reads answer from, on an agents' enclave its sponsor's
			return client.readMailboxId()
		},
	})
}

// This Sidecar's Harness mail tools (§23.4), or an error wrapping ErrComputeComponentUnavailable.
func (self *Sidecar) HarnessMailTools() (*HarnessMailTools, error) {
	return sidecarComputeComponent[HarnessMailTools](self, harnessMailComponentName)
}

// runId's state, made where it holds none, the oldest run's dropped past MailRunStateMaxCount. With the lock held.
func (self *HarnessMailTools) runWithLock(runId Id) *harnessMailRun {
	run := self.runIdReads[runId]
	if run != nil {
		return run
	}
	run = &harnessMailRun{messages: map[string]bool{}}
	self.runIdReads[runId] = run
	self.order = append(self.order, runId)
	for max(1, self.settings.MailRunStateMaxCount) < len(self.order) {
		delete(self.runIdReads, self.order[0])
		self.order = self.order[1:]
	}
	return run
}

// One message as mail_list gives it to the model.
type harnessMailListed struct {
	Id   string `json:"id"`
	Repo string `json:"repo"`
	// The record's and the card's, in the details. The model reads time.
	TimeMillis      uint64   `json:"time_millis,omitempty"`
	Time            string   `json:"time,omitempty"`
	From            string   `json:"from"`
	Subject         string   `json:"subject"`
	Snippet         string   `json:"snippet"`
	AttachmentCount int      `json:"attachment_count"`
	Seen            bool     `json:"seen"`
	Flagged         bool     `json:"flagged"`
	Spam            bool     `json:"spam"`
	Labels          []string `json:"labels"`
	Trust           string   `json:"trust"`
	TlsLabel        string   `json:"tls_label"`
	// code or link where the message is sign-in mail, its snippet withheld.
	SignIn string `json:"sign_in,omitempty"`
	// The address it landed at, in a read's details alone, for the run's card (DESIGN-UI.md Q-UI-147).
	Address string `json:"address,omitempty"`
}

// The message as the model reads it: with its time and its repo as every tool writes them (CO-253).
func (self *harnessMailListed) shown(places *EvsPlaces, zone *TimeZone) *harnessMailListed {
	shown := *self
	shown.TimeMillis, shown.Time = 0, zone.MillisText(int64(self.TimeMillis))
	if repoId, err := ParseId(self.Repo); err == nil {
		shown.Repo = places.Repo(repoId)
	}
	return &shown
}

// mail_list's result.
type harnessMailListOut struct {
	Messages   []*harnessMailListed `json:"messages"`
	NextCursor string               `json:"next_cursor,omitempty"`
	// The prompt has listed the summary cap's messages: no page lists more until the person's next.
	CapReached bool `json:"cap_reached,omitempty"`
	// Why there is no message in it.
	Note string `json:"note,omitempty"`
}

// Why a page that ends the list has none of the messages asked for.
func (self *harnessMailListIn) note(page *MailListPage) string {
	switch count := len(page.Entries); {
	case self.Cursor != "" || page.Next != nil || count != 0 && !self.Unread:
		return ""
	case count != 0:
		return "none of its " + harnessCounted(count, "message", "messages") + " is unread"
	case self.Alias != "":
		return "no message came to this address"
	}
	return "the mailbox is empty: 0 messages"
}

// err in words that nobody takes for a mailbox without news.
func harnessMailAbsent(err error) error {
	switch err {
	case ErrMailUnbound:
		return refusalSaying(err, "mail isn't ready on this device. Nothing was looked through")
	case ErrMailNoMailbox:
		return refusalSaying(err, "there is no mailbox here, so there is no mail to look in")
	case ErrMailNoConfig:
		return refusalSaying(err, "this network has no mailbox, so there is no mail to look in")
	}
	return err
}

// mail_read's arguments: a message's id, or a search hit standing for it.
type harnessMailReadIn struct {
	Id string `json:"id,omitempty"`
	// Taken and not declared (harnessToolTaken).
	Repo     string `json:"repo,omitempty"`
	Hit      string `json:"hit,omitempty"`
	Start    int    `json:"start,omitempty"`
	MaxChars int    `json:"max_chars,omitempty"`
}

// One header field.
type harnessMailHeaderOut struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// One attachment, never its bytes.
type harnessMailAttachmentOut struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Size uint64 `json:"size"`
}

// mail_read's result: what the model reads, none of it a mark that changes.
type harnessMailReadOut struct {
	Id      string                  `json:"id"`
	Repo    string                  `json:"repo"`
	Time    string                  `json:"time"`
	Headers []*harnessMailHeaderOut `json:"headers"`
	// The window of the body read.
	Text       string `json:"text"`
	Start      int    `json:"start"`
	TotalChars int    `json:"total_chars"`
	NextStart  int    `json:"next_start,omitempty"`
	// The body is the HTML part's text, the message having no text part.
	FromHtml        bool                        `json:"from_html,omitempty"`
	Attachments     []*harnessMailAttachmentOut `json:"attachments"`
	AttachmentCount int                         `json:"attachment_count"`
	Trust           string                      `json:"trust"`
	TlsLabel        string                      `json:"tls_label"`
	Invitation      *CalendarInvitation         `json:"invitation,omitempty"`
	// The message carries an invitation the calendar's reader could not read.
	InvitationUnread bool `json:"invitation_unread,omitempty"`
	// code or link where the message is sign-in mail, its text withheld.
	SignIn string `json:"sign_in,omitempty"`
	// the address it landed at, its repo and its time, for the details alone
	address    string
	repoId     Id
	timeMillis uint64
}

// The reference a result's details carry (§23.11), which the recorder keeps in place of its text.
type harnessMailReferenceOut struct {
	RepoId         string   `json:"repo_id"`
	MessageIds     []string `json:"message_ids"`
	Start          int      `json:"start"`
	MaxChars       int      `json:"max_chars"`
	SignInWithheld bool     `json:"sign_in_withheld"`
}

// A result's details: its reference, and for the UI the messages it listed or read.
type harnessMailDetails struct {
	Kind          string                   `json:"kind"`
	MailReference *harnessMailReferenceOut `json:"mail_reference"`
	Messages      []*harnessMailListed     `json:"messages,omitempty"`
}

// The result of value: its JSON, between the untrusted-data markers where untrusted.
func harnessMailResult(value any, untrusted bool, details *harnessMailDetails) (*HarnessToolResult, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	detailsData, err := json.Marshal(details)
	if err != nil {
		return nil, err
	}
	result := &HarnessToolResult{Text: string(data), Details: detailsData, Trust: HarnessToolTrusted}
	if untrusted {
		result.Text = HarnessUntrustedText("the person's mail", string(data))
		result.Trust = HarnessToolUntrusted
	}
	return result, nil
}

// What mail_list gave as text for a script, a line for each message, and what there is to say of the list. ok is false for
// an answer that isn't one.
func harnessMailListText(result *HarnessToolResult) (text string, note string, ok bool) {
	out := &harnessMailListOut{}
	if json.Unmarshal([]byte(harnessWithoutMarks(result.Text)), out) != nil {
		return "", "", false
	}
	lines, isOneRepo := &strings.Builder{}, !slices.ContainsFunc(out.Messages, func(listed *harnessMailListed) bool { return listed.Repo != out.Messages[0].Repo })
	for _, listed := range out.Messages {
		parts := []string{listed.Id, listed.Time}
		if !listed.Seen {
			parts = append(parts, "unread")
		}
		if listed.Spam {
			parts = append(parts, "spam")
		}
		if !isOneRepo {
			parts = append(parts, "in "+listed.Repo)
		}
		parts = append(parts, "from "+listed.From, strconv.Quote(listed.Subject))
		if listed.SignIn != "" {
			parts = append(parts, "(sign-in mail)")
		}
		if listed.Snippet != "" {
			parts = append(parts, strconv.Quote(listed.Snippet))
		}
		if listed.AttachmentCount != 0 {
			parts = append(parts, "("+harnessCounted(listed.AttachmentCount, "attachment", "attachments")+")")
		}
		lines.WriteString(HarnessSanitizeLine(strings.Join(parts, "  ")) + "\n")
	}
	switch {
	case out.Note != "":
		note = out.Note
	case out.CapReached && len(out.Messages) == 0:
		note = "No more mail is listed for this request"
	case out.CapReached:
		note = "The list ends at " + harnessCounted(len(out.Messages), "message", "messages") + ". There may be older ones, which weren't gone through"
	case out.NextCursor != "":
		note = "There are older messages, which weren't gone through: ur mail list --cursor " + out.NextCursor
	}
	return lines.String(), note, true
}

// The withholding a call applies: true unless the person's switch is allow (the file header's sign-in row).
func (self *HarnessMailTools) withholds(ctx context.Context) bool {
	return self.signInMail(ctx) != HarnessSignInMailAllow
}

// The mailbox a reference names, in hex; empty where none reads.
func (self *HarnessMailTools) mailboxHex() string {
	mailboxId, err := self.mailboxId()
	if err != nil {
		return ""
	}
	return hex.EncodeToString(mailboxId[:])
}

// One page of mail_list in env's run (see the file header's mail_list and taint rows).
func (self *HarnessMailTools) List(ctx context.Context, env *HarnessMailEnv, raw []byte) (*HarnessToolResult, error) {
	if env == nil || env.Taint == nil {
		return nil, errHarnessMailNoRun
	}
	in := &harnessMailListIn{}
	if err := harnessToolArgs(raw, in); err != nil {
		return nil, refusalSaying(errHarnessMailArgs, err.Error())
	}
	client, err := self.mail()
	if err != nil {
		return nil, errHarnessMailUnavailable
	}
	listLock := func() *sync.Mutex {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return &self.runWithLock(env.RunId).listLock
	}()
	listLock.Lock()
	defer listLock.Unlock()
	remaining := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		run := self.runWithLock(env.RunId)
		if run.prompt < env.Prompt {
			run.prompt, run.listed = env.Prompt, 0
		}
		return max(0, self.settings.MailSummaryMaxCount) - run.listed
	}()
	reference := &harnessMailReferenceOut{RepoId: self.mailboxHex(), MessageIds: []string{}}
	out := &harnessMailListOut{Messages: []*harnessMailListed{}}
	listedMessages := []*harnessMailListed{}
	places := self.places(ctx)
	if remaining <= 0 {
		out.CapReached = true
		return harnessMailResult(out, false, &harnessMailDetails{Kind: HarnessToolMailList, MailReference: reference})
	}
	args := &MailListArgs{Folder: MailFolderAll, Limit: remaining}
	if in.Cursor != "" {
		cursor, err := harnessMailParseCursor(in.Cursor)
		if err != nil {
			return nil, refusalNaming(errHarnessMailArgs, err, "cursor", "an earlier page's next_cursor")
		}
		args.After = cursor
	}
	var page *MailListPage
	if in.Alias != "" {
		page, err = client.ListAddress(ctx, in.Alias, args)
	} else {
		page, err = client.List(ctx, args)
	}
	if err != nil {
		return nil, harnessMailAbsent(err)
	}
	entries := []*MailViewEntry{}
	for _, entry := range page.Entries {
		if entry == nil || entry.Entry == nil || (in.Unread && entry.Flags != nil && entry.Flags.Seen) {
			continue
		}
		entries = append(entries, entry)
	}
	entries = entries[:min(len(entries), remaining)]
	untrusted := slices.ContainsFunc(entries, func(entry *MailViewEntry) bool { return MailEntryUntrusted(entry.Entry) })
	if untrusted {
		// taint before data: fsynced before any outside words are put in the result
		if err := env.Taint(ctx); err != nil {
			return nil, err
		}
	}
	withholds, zone := self.withholds(ctx), self.zone()
	for _, entry := range entries {
		signIn := MailSignInClassify(entry.Entry.GetFrom(), entry.Entry.GetSubject(), entry.Entry.GetSnippet(), entry.Entry.GetOneTimeCode())
		if signIn.Class != MailSignInNone && withholds {
			withheld := *entry
			withheld.Entry = MailSignInWithholdEntry(entry.Entry, signIn)
			entry = &withheld
			reference.SignInWithheld = true
		}
		listed := harnessMailListedOf(entry)
		listed.SignIn = string(signIn.Class)
		out.Messages = append(out.Messages, listed.shown(places, zone))
		listedMessages = append(listedMessages, listed)
		reference.MessageIds = append(reference.MessageIds, listed.Id)
	}
	if len(out.Messages) == 0 {
		out.Note = in.note(page)
	}
	capped := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		state := self.runWithLock(env.RunId)
		state.listed += len(out.Messages)
		for _, listed := range out.Messages {
			state.note(self.settings, listed.Id, false)
		}
		return max(0, self.settings.MailSummaryMaxCount) <= state.listed
	}()
	switch {
	case capped:
		out.CapReached = true
	case page.Next != nil:
		out.NextCursor = harnessMailCursorText(page.Next)
	}
	return harnessMailResult(out, untrusted, &harnessMailDetails{Kind: HarnessToolMailList, MailReference: reference, Messages: listedMessages})
}

// mail_list's arguments, as MCP's mail_list takes them.
type harnessMailListIn struct {
	Alias  string `json:"alias,omitempty"`
	Unread bool   `json:"unread,omitempty"`
	Cursor string `json:"cursor,omitempty"`
}

// A label's name, as §15.5 states it.
func harnessMailTlsLabelName(entry *protocol.IndexEntry) string {
	switch entry.GetTlsLabel() {
	case protocol.MailTlsLabel_MAIL_TLS_VALIDATED:
		return "validated"
	case protocol.MailTlsLabel_MAIL_TLS_OPPORTUNISTIC:
		return "opportunistic"
	case protocol.MailTlsLabel_MAIL_TLS_MEMBER_SIGNED:
		return "member-signed"
	}
	return "no label"
}

// One message of a list as the model reads it, its marks as the list read them.
func harnessMailListedOf(viewEntry *MailViewEntry) *harnessMailListed {
	entry := viewEntry.Entry
	messageId, _ := IdFromBytes(entry.GetId())
	listed := &harnessMailListed{
		Id:              MailYearMonthOf(entry.GetTime()).String() + "/" + messageId.String(),
		Repo:            viewEntry.RepoId.String(),
		TimeMillis:      entry.GetTime(),
		From:            entry.GetFrom(),
		Subject:         entry.GetSubject(),
		Snippet:         entry.GetSnippet(),
		AttachmentCount: len(entry.GetAttachments()),
		Spam:            viewEntry.Spam,
		Labels:          []string{},
		Trust:           string(MailTrustMember),
		TlsLabel:        harnessMailTlsLabelName(entry),
	}
	if flags := viewEntry.Flags; flags != nil {
		listed.Seen, listed.Flagged = flags.Seen, flags.Flagged
		listed.Labels = append(listed.Labels, flags.Labels...)
	}
	if MailEntryUntrusted(entry) {
		listed.Trust = string(MailTrustUntrusted)
	}
	return listed
}

// One message of mail_read in env's run (see the file header's mail_read, taint and sign-in rows).
func (self *HarnessMailTools) Read(ctx context.Context, env *HarnessMailEnv, raw []byte) (*HarnessToolResult, error) {
	if env == nil || env.Taint == nil {
		return nil, errHarnessMailNoRun
	}
	in := &harnessMailReadIn{}
	if err := harnessToolArgs(raw, in); err != nil {
		return nil, refusalSaying(errHarnessMailArgs, err.Error())
	}
	if in.Start < 0 || in.MaxChars < 0 {
		return nil, refusalSaying(errHarnessMailArgs, "start takes 0 or more, and max_chars 1 or more")
	}
	month, messageId, namedRepoId, err := self.readOf(ctx, env, in)
	if err != nil {
		return nil, err
	}
	maxChars := in.MaxChars
	if maxChars == 0 || self.settings.MailReadChunkMaxCharacterCount < maxChars {
		maxChars = self.settings.MailReadChunkMaxCharacterCount
	}
	spent := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		allowance := env.Allowance.of(env.RunId)
		state := self.runWithLock(allowance.RunId)
		if max(0, allowance.MaxCount(self.settings.MailRunReadMaxCount)) <= state.reads {
			return true
		}
		state.reads += 1
		return false
	}()
	if spent {
		return nil, errHarnessMailReadsSpent
	}
	client, err := self.mail()
	if err != nil {
		return nil, errHarnessMailUnavailable
	}
	out, untrusted, withheld, err := self.renderAs(ctx, client, month, messageId, in.Start, maxChars, self.withholds)
	if err != nil {
		return nil, harnessMailAbsent(err)
	}
	if namedRepoId != nil && out.repoId != *namedRepoId {
		// the member's mail holds the id in another repo than the one named: nothing of it is shown
		if in.Hit == "" {
			return nil, refusalOfMember(errHarnessMailArgs, "repo", MailTakesRepo)
		}
		return nil, errHarnessHitUnknown
	}
	if untrusted {
		// taint before data: fsynced before any of the message is returned
		if err := env.Taint(ctx); err != nil {
			return nil, err
		}
	}
	self.NoteRead(env.RunId, out.Id, true)
	// the repo the message is in, the mailbox's or a group's
	repoHex := self.mailboxHex()
	if out.repoId != (Id{}) {
		repoHex = hex.EncodeToString(out.repoId[:])
	}
	reference := &harnessMailReferenceOut{RepoId: repoHex, MessageIds: []string{out.Id}, Start: in.Start, MaxChars: maxChars,
		SignInWithheld: withheld}
	// for the UI, and the summary card (harness_mail_summary.go): the message as a list names it, its sender, subject,
	// time and trust, and where it landed, but no flag or label, which a read leaves out
	read := &harnessMailListed{Id: out.Id, Repo: out.repoId.String(), TimeMillis: out.timeMillis, Labels: []string{}, Trust: out.Trust,
		TlsLabel: out.TlsLabel, SignIn: out.SignIn, Address: out.address}
	for _, header := range out.Headers {
		switch {
		case strings.EqualFold(header.Name, "From") && read.From == "":
			read.From = header.Value
		case strings.EqualFold(header.Name, "Subject") && read.Subject == "":
			read.Subject = header.Value
		}
	}
	return harnessMailResult(out, untrusted, &harnessMailDetails{Kind: HarnessToolMailRead, MailReference: reference,
		Messages: []*harnessMailListed{read}})
}

// What mail_read says of a repo that the message isn't in.
const MailTakesRepo = "the repository that mail_list has beside the message's id, or nothing"

// The message a mail_read names, by id or by hit: its month and id, and the repo that the call or its hit names.
func (self *HarnessMailTools) readOf(ctx context.Context, env *HarnessMailEnv, in *harnessMailReadIn) (MailYearMonth, Id, *Id, error) {
	if in.Hit == "" {
		month, messageId, err := harnessMailParseId(self.NotedId(env.RunId, in.Id))
		if err != nil {
			return month, messageId, nil, refusalNaming(errHarnessMailArgs, err, "id", "a message's id as mail_list wrote it, <yyyymm>/<id>, or give hit, a search hit of mail")
		}
		if in.Repo == "" {
			return month, messageId, nil, nil
		}
		repoId, err := self.places(ctx).RepoId(in.Repo)
		if err != nil {
			return month, messageId, nil, refusalOfMember(errHarnessMailArgs, "repo", MailTakesRepo)
		}
		return month, messageId, &repoId, nil
	}
	if in.Id != "" || in.Repo != "" {
		return 0, Id{}, nil, errHarnessHitAlone
	}
	if env.OpenHit == nil {
		return 0, Id{}, nil, errHarnessHitUnknown
	}
	ref, err := env.OpenHit(in.Hit)
	if err != nil {
		return 0, Id{}, nil, err
	}
	month, messageId, ok := ParseMailMessagePath(ref.Path)
	if !ok || ref.RefName != "" {
		return 0, Id{}, nil, errHarnessHitKind
	}
	return month, messageId, &ref.RepoId, nil
}

// One message read and rendered as mail_read gives it, sign-in mail withheld where withhold says: the result, whether
// it is untrusted, and whether sign-in mail was withheld. It taints nothing: Read taints the run before it returns the
// result, and a re-render returns none to a model.
func (self *HarnessMailTools) renderAs(ctx context.Context, client *MailClient, month MailYearMonth, messageId Id, start int, maxChars int,
	withhold func(ctx context.Context) bool) (*harnessMailReadOut, bool, bool, error) {
	read, err := client.ReadForAgent(ctx, &HarnessMailReadArgs{Month: month, Id: messageId, Start: start, MaxChars: maxChars,
		Calendar: self.settings, Checked: harnessRunOf(ctx).checkedText})
	if err != nil {
		return nil, false, false, err
	}
	untrusted := read.Trust != MailTrustMember || MailEntryUntrusted(read.Entry)
	withheld := false
	signIn := MailSignInClassify(read.Entry.GetFrom(), read.Entry.GetSubject(), read.Body, read.Entry.GetOneTimeCode())
	if signIn.Class != MailSignInNone && withhold(ctx) {
		read, withheld = MailSignInWithholdRead(read, signIn), true
	}
	out := &harnessMailReadOut{
		Id:               month.String() + "/" + messageId.String(),
		Repo:             self.places(ctx).Repo(read.RepoId),
		Time:             self.zone().MillisText(int64(read.Entry.GetTime())),
		repoId:           read.RepoId,
		timeMillis:       read.Entry.GetTime(),
		Headers:          []*harnessMailHeaderOut{},
		Text:             read.Window,
		Start:            read.Start,
		TotalChars:       read.TotalChars,
		NextStart:        read.NextStart,
		FromHtml:         read.FromHtml,
		Attachments:      []*harnessMailAttachmentOut{},
		AttachmentCount:  read.AttachmentCount,
		Trust:            string(MailTrustMember),
		TlsLabel:         read.Label,
		Invitation:       read.Invitation,
		InvitationUnread: read.InvitationUnread,
		SignIn:           string(signIn.Class),
		address:          read.Entry.GetAddress(),
	}
	if untrusted {
		out.Trust = string(MailTrustUntrusted)
	}
	for _, header := range read.Headers {
		if header != nil {
			out.Headers = append(out.Headers, &harnessMailHeaderOut{Name: header.Name, Value: header.Value})
		}
	}
	for _, attachment := range read.Attachments {
		if attachment != nil {
			out.Attachments = append(out.Attachments, &harnessMailAttachmentOut{Name: attachment.Name, Type: attachment.Type,
				Size: attachment.ByteCount})
		}
	}
	return out, untrusted, withheld, nil
}

// A next_cursor as MCP's mail_list writes it: <time ms>.<message id>.
func harnessMailCursorText(cursor *MailListCursor) string {
	return strconv.FormatUint(cursor.Time, 10) + "." + cursor.Id.String()
}

// The cursor a next_cursor names.
func harnessMailParseCursor(text string) (*MailListCursor, error) {
	timeText, idText, ok := strings.Cut(text, ".")
	if !ok {
		return nil, errHarnessMailArgs
	}
	timeMillis, err := strconv.ParseUint(timeText, 10, 64)
	if err != nil {
		return nil, errHarnessMailArgs
	}
	messageId, err := ParseId(idText)
	if err != nil {
		return nil, errHarnessMailArgs
	}
	return &MailListCursor{Time: timeMillis, Id: messageId}, nil
}

// The month and message id of an id mail_list named.
func harnessMailParseId(text string) (MailYearMonth, Id, error) {
	monthText, idText, ok := strings.Cut(text, "/")
	if !ok {
		return 0, Id{}, errHarnessMailArgs
	}
	month, ok := ParseMailYearMonth(monthText)
	if !ok {
		return 0, Id{}, errHarnessMailArgs
	}
	messageId, err := ParseToolId(idText)
	if err != nil {
		return 0, Id{}, errHarnessMailArgs
	}
	return month, messageId, nil
}

// The whole id of a message of runId's that text gives without its month, where one message the run listed or read has it.
// Any other text stays.
func (self *HarnessMailTools) NotedId(runId Id, text string) string {
	messageId, err := ParseToolId(text)
	if err != nil {
		return text
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runIdReads[runId]
	if run == nil {
		return text
	}
	found := ""
	for id := range run.messages {
		if strings.HasSuffix(id, "/"+messageId.String()) {
			if found != "" {
				return text
			}
			found = id
		}
	}
	if found == "" {
		return text
	}
	return found
}

// Keeps a message the run listed, or whole where it read its text, the oldest dropped past MailRunMessageMaxCount.
func (self *harnessMailRun) note(settings *CalendarSettings, messageId string, whole bool) {
	if kept, ok := self.messages[messageId]; ok {
		self.messages[messageId] = kept || whole
		return
	}
	self.messages[messageId] = whole
	self.order = append(self.order, messageId)
	for max(1, settings.MailRunMessageMaxCount) < len(self.order) {
		delete(self.messages, self.order[0])
		self.order = self.order[1:]
	}
}

// Keeps a message runId listed, or read whole, by its id as mail_list names it, for an event's source: the tools' own
// calls, and MCP's, whose sessions' runs read mail through its tools.
func (self *HarnessMailTools) NoteRead(runId Id, messageId string, whole bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.runWithLock(runId).note(self.settings, messageId, whole)
}

// HarnessMailRunReads: a message runId listed or read, by id, read again from the mailbox for an event's source, sign-in
// mail withheld as the tools' results withhold it; false where the run did neither, or its state was dropped.
func (self *HarnessMailTools) RunRead(ctx context.Context, runId Id, messageId string) (*CalendarSourceMessage, bool, error) {
	whole, ok := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		run := self.runIdReads[runId]
		if run == nil {
			return false, false
		}
		whole, ok := run.messages[messageId]
		return whole, ok
	}()
	if !ok {
		return nil, false, nil
	}
	month, id, err := harnessMailParseId(messageId)
	if err != nil {
		return nil, false, nil
	}
	client, err := self.mail()
	if err != nil {
		return nil, false, err
	}
	read, err := client.ReadForAgent(ctx, &HarnessMailReadArgs{Month: month, Id: id, Calendar: self.settings})
	if err != nil {
		return nil, false, err
	}
	signIn := MailSignInClassify(read.Entry.GetFrom(), read.Entry.GetSubject(), read.Body, read.Entry.GetOneTimeCode())
	if signIn.Class != MailSignInNone && self.withholds(ctx) {
		// the model learns by a flag whether a title it wrote is in the text: the text it was given, or a code withheld
		// from it could be found a character at a time
		read = MailSignInWithholdRead(read, signIn)
	}
	source := &CalendarSourceMessage{Sender: read.Entry.GetFrom(), Subject: read.Entry.GetSubject(), Snippet: read.Entry.GetSnippet()}
	source.Text = source.Snippet
	if whole {
		source.Text = read.Body
	}
	return source, true, nil
}

var _ CalendarMailRunReads = (*HarnessMailTools)(nil)

// One of the two tools as the Harness runs it, over its Sidecar's component.
type harnessMailTool struct {
	name        string
	description string
	schema      []byte
	tools       func() (*HarnessMailTools, error)
	hosted      *Sidecar
	// what the run's hits are opened through
	network harnessDesignNetwork
}

// mail_list for harness.
func newHarnessMailListTool(harness *Harness) (HarnessTool, error) {
	hosted, err := harnessMailCalendarSidecar(harness)
	if err != nil {
		return nil, err
	}
	return &harnessMailTool{name: HarnessToolMailList, description: harnessMailListDescription, schema: harnessMailListSchema,
		tools: hosted.HarnessMailTools, hosted: hosted}, nil
}

// mail_read for harness.
func newHarnessMailReadTool(harness *Harness) (HarnessTool, error) {
	hosted, err := harnessMailCalendarSidecar(harness)
	if err != nil {
		return nil, err
	}
	return &harnessMailTool{name: HarnessToolMailRead, description: harnessMailReadDescription, schema: harnessMailReadSchema,
		tools: hosted.HarnessMailTools, hosted: hosted, network: harness.network}, nil
}

// See HarnessTool.
func (self *harnessMailTool) Name() string {
	return self.name
}

// See HarnessTool.
func (self *harnessMailTool) Description() string {
	return self.description
}

// See HarnessTool.
func (self *harnessMailTool) Schema() []byte {
	return self.schema
}

// See HarnessTool: reads run side by side.
func (self *harnessMailTool) Mode() string {
	return HarnessToolParallel
}

// See HarnessTool: R, as DESIGN §16.5's.
func (self *harnessMailTool) Tier() string {
	return HarnessToolTierRead
}

// See HarnessTool.
func (self *harnessMailTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil {
		return nil, errHarnessMailNoRun
	}
	if err := harnessMailCalendarUse(ctx, call, self.hosted); err != nil {
		if (call.Profile() == HarnessProfileEnclave || errors.Is(err, errHarnessMailCalendarEnclaveProfile)) &&
			self.hosted != nil && self.hosted.settings != nil {
			SupportLogOrNone(self.hosted.settings.SupportLog).Event(SupportLogCodeMailEnclaveAccessRefused)
		}
		return nil, err
	}
	tools, err := self.tools()
	if err != nil {
		return nil, errHarnessMailUnavailable
	}
	run := call.Run()
	if call.agent != nil {
		call.agent.runMemory(run.Id()).lookedIn(harnessLookedMail)
	}
	env := &HarnessMailEnv{RunId: run.Id(), Allowance: run.Allowance(), Prompt: run.PromptCount(), Taint: func(ctx context.Context) error {
		return run.Taint(ctx, RunTaintUntrustedData)
	}}
	if self.name == HarnessToolMailList {
		return tools.List(ctx, env, args)
	}
	if self.network != nil {
		env.OpenHit = func(hitId string) (*SearchHitRef, error) {
			return harnessHitOfKind(self.network, call, hitId, IndexDocMail)
		}
	}
	return tools.Read(ctx, env, args)
}

// The calendar tools' reads of a run's mail on a Sidecar (CalendarMailRunReads): its Harness mail tools', read at use;
// none where it has none, so every source is refused.
type calendarSidecarMailReads struct {
	sidecar *Sidecar
}

// See CalendarMailRunReads.
func (self *calendarSidecarMailReads) RunRead(ctx context.Context, runId Id, messageId string) (*CalendarSourceMessage, bool, error) {
	tools, err := self.sidecar.HarnessMailTools()
	if err != nil {
		return nil, false, nil
	}
	return tools.RunRead(ctx, runId, messageId)
}
