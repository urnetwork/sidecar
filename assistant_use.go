//go:build !ios_extension

// What an assistant outside URnetwork, such as Claude or ChatGPT, may do through one computer of the person's, and the
// action a person's yes to it is given for (DESIGN-MCP.md §51.9; owner decisions 1593, 1596 and 1597). Kind 35 is a device
// action of version 5 (QD-1675), as a git repository's use is (approval_git_host.go):
//
//	who     the person alone, on an approval-capable device or by their presence, for this one assistant: never the safety
//	        classifier, a harness's own prompt, a schedule's standing approval or a rule
//	what    the assistant's name, which it chose itself and nobody checked, the site its sign-in returns to, the computer,
//	        the rights, the end, and the code that the browser shows too, so that a request somebody else started is told
//	        from the person's own
//	lasts   until its end, or until any device of the person's takes it back, or until the computer stops serving
//
// The body is the record itself in canonical JSON; the title, target and lines follow from it, so every device derives the
// card anew and withholds one that says anything else.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const assistantUseTool = "assistant_use"

// One part of a person's data and devices that an assistant may be let into. A tool belongs to exactly one, or is no
// outside assistant's at all (mcp's assistant_rights.go).
type AssistantArea string

const (
	// The repositories and their files, their history, and search over them.
	AssistantAreaFiles AssistantArea = "files"
	// Mail and the calendar.
	AssistantAreaMail AssistantArea = "mail"
	// Sessions and what they said, the record, and the agents that run.
	AssistantAreaSessions AssistantArea = "sessions"
	// The person's devices, their addresses and names, and the network's people.
	AssistantAreaNetwork AssistantArea = "network"
)

// Every area, in the order in which a page and a card name them.
var AssistantAreas = []AssistantArea{AssistantAreaFiles, AssistantAreaMail, AssistantAreaSessions, AssistantAreaNetwork}

// What each area lets an assistant read, as the card and the page say it.
var assistantAreaWords = map[AssistantArea]string{
	AssistantAreaFiles:    "Files and repositories",
	AssistantAreaMail:     "Mail and calendar",
	AssistantAreaSessions: "Sessions and agents",
	AssistantAreaNetwork:  "Devices and network",
}

// The labels, the choices and the sentences of kind 35's card, by which an app says them in the reader's language
// (approval_lines.go, approval_meaning.go).
const (
	ApprovalLineAssistant        = "assistant"
	ApprovalLineAssistantSite    = "assistant_site"
	ApprovalLineAssistantCode    = "assistant_code"
	ApprovalLineAssistantReads   = "assistant_reads"
	ApprovalLineAssistantChanges = "assistant_changes"
	ApprovalLineAssistantDays    = "assistant_days"
	ApprovalLineAssistantAddress = "assistant_address"

	ApprovalWordAssistantFiles     = "assistant_files"
	ApprovalWordAssistantMail      = "assistant_mail"
	ApprovalWordAssistantSessions  = "assistant_sessions"
	ApprovalWordAssistantNetwork   = "assistant_network"
	ApprovalWordAssistantReadsOnly = "assistant_reads_only"
	ApprovalWordAssistantChanges   = "assistant_also_changes"

	ApprovalNoteDoesAssistantRead   = "does_assistant_read"
	ApprovalNoteDoesAssistantChange = "does_assistant_change"
	// Whoever has the address can ask at the same time, under the same name and site: the code alone tells them apart.
	ApprovalNoteDoesAssistantCode = "does_assistant_code"

	// Of the request for a cloud computer's address (acl_assistant_publish.go), which that computer files itself: the
	// approver's own device says them, by the address alone, and so also where it doesn't know who runs the computer.
	ApprovalNoteDoesAssistantsOpen = "does_assistants_open"
	ApprovalNoteDoesAssistantsWho  = "does_assistants_provider"
)

// Each area's choice on the card.
var assistantAreaWordIds = map[AssistantArea]string{
	AssistantAreaFiles:    ApprovalWordAssistantFiles,
	AssistantAreaMail:     ApprovalWordAssistantMail,
	AssistantAreaSessions: ApprovalWordAssistantSessions,
	AssistantAreaNetwork:  ApprovalWordAssistantNetwork,
}

// The bounds of what an assistant may ask for.
type AssistantUseSettings struct {
	// The days an assistant may be let in for, the shortest first, and the one that a page has chosen already.
	Days       []int
	DefaultDay int
	// The longest name and site shown.
	NameCharCount int
	SiteByteCount int
	// The digits of the code that the browser and the card both show.
	CodeCharCount int
}

// The terms offered for a new assistant: the days it may be let in for, and the limits on what it says about itself.
func DefaultAssistantUseSettings() *AssistantUseSettings {
	return &AssistantUseSettings{Days: []int{1, 7, 30, 90}, DefaultDay: 30, NameCharCount: 64, SiteByteCount: 253, CodeCharCount: 6}
}

var (
	// An assistant's request that isn't whole, or that asks for what no assistant gets.
	ErrAssistantUseInvalid = errors.New("assistants: this request can't be asked")
)

// What one assistant asks to do, as the person is asked about it.
type AssistantUse struct {
	// Names the request, and nothing else has it.
	RequestId Id `json:"request_id"`
	// As the assistant calls itself. Text from outside.
	Name string `json:"name"`
	// Where the browser returns to with the answer: a site, "this computer" for a program on the person's own, or an
	// installed app's scheme.
	Site string `json:"site"`
	// The computer that serves it.
	SidecarId Id     `json:"sidecar_id"`
	Address   string `json:"address"`
	// In AssistantAreas' order, one at least.
	Areas []AssistantArea `json:"areas"`
	// It may also change things in these areas. What reaches other people or the outside still asks each time.
	Change bool `json:"change"`
	// It is over this many days after the yes.
	Days int `json:"days"`
	// What the browser shows beside the request.
	Code string `json:"code"`
}

// An assistant on the person's own computer has no site.
const AssistantSiteThisComputer = "this computer"

// An installed app takes the answer under a scheme of its own (RFC 8252 §7.1), which stands for its site: cursor://.
const assistantAppSiteEnd = "://"

// The schemes that a browser, or the system, acts on by itself, and that are no installed app's.
var assistantRefusedSchemes = []string{
	"about", "blob", "chrome", "data", "edge", "file", "filesystem", "ftp", "http", "https", "intent", "javascript", "jar", "mailto",
	"ms-msdt", "search-ms", "sms", "tel", "vbscript", "view-source", "ws", "wss",
}

// The site of a redirect as a card shows it, an error for one that no answer may go to: https on a public name, a port of
// the computer that the browser runs on, or an installed app.
func AssistantRedirectSite(redirectUri string, settings *AssistantUseSettings) (string, error) {
	parsed, err := url.Parse(redirectUri)
	if err != nil || parsed.User != nil || parsed.Fragment != "" || parsed.Opaque != "" || strings.ContainsFunc(redirectUri, unicode.IsControl) {
		return "", ErrAssistantUseInvalid
	}
	host := strings.ToLower(parsed.Hostname())
	switch {
	case parsed.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1"):
		return AssistantSiteThisComputer, nil
	case parsed.Scheme == "https" && assistantSiteHolds(host, settings):
		return host, nil
	case assistantAppSiteHolds(parsed.Scheme + assistantAppSiteEnd):
		return parsed.Scheme + assistantAppSiteEnd, nil
	}
	return "", ErrAssistantUseInvalid
}

// Whether host is a public name as a card can show it: letters, digits, dots and hyphens, so what looks like another
// name is told from it by its xn-- form.
func assistantSiteHolds(host string, settings *AssistantUseSettings) bool {
	if host == "" || settings.SiteByteCount < len(host) || !strings.Contains(host, ".") || strings.Trim(host, "0123456789.") == "" {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !isScreenLabel(label) {
			return false
		}
	}
	return true
}

// Whether site stands for an installed app: a scheme of its own, in small letters.
func assistantAppSiteHolds(site string) bool {
	scheme, ok := strings.CutSuffix(site, assistantAppSiteEnd)
	if !ok || len(scheme) < 2 || 64 < len(scheme) || slices.Contains(assistantRefusedSchemes, scheme) || scheme[0] < 'a' || 'z' < scheme[0] {
		return false
	}
	return strings.Trim(scheme, "abcdefghijklmnopqrstuvwxyz0123456789+-.") == ""
}

// The name an assistant gave itself as it may be kept and shown: one line, no hidden signs, cut to the bound. "" where
// nothing is left.
func AssistantNameOf(text string, settings *AssistantUseSettings) string {
	if !utf8.ValidString(text) {
		return ""
	}
	kept := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if approvalUntrustedEscaped(r) || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, text)
	runes := []rune(strings.Join(strings.Fields(kept), " "))
	return strings.TrimSpace(string(runes[:min(len(runes), settings.NameCharCount)]))
}

// Whether the record holds.
func (self *AssistantUse) check(settings *AssistantUseSettings) error {
	if self == nil || self.RequestId == (Id{}) || self.SidecarId == (Id{}) || self.Name == "" || AssistantNameOf(self.Name, settings) != self.Name ||
		self.Site != AssistantSiteThisComputer && !assistantSiteHolds(self.Site, settings) && !assistantAppSiteHolds(self.Site) ||
		!slices.Contains(settings.Days, self.Days) || len(self.Code) != settings.CodeCharCount || strings.Trim(self.Code, "0123456789") != "" {
		return ErrCanonicalActionInvalid
	}
	address, err := url.Parse(self.Address)
	if err != nil || address.Scheme != "https" || address.Path != AssistantMcpPath || self.Address != "https://"+address.Host+AssistantMcpPath {
		return ErrCanonicalActionInvalid
	}
	host, _, _ := strings.Cut(address.Host, ".")
	if !IsAssistantLabel(host) || settings.SiteByteCount < len(address.Host) {
		return ErrCanonicalActionInvalid
	}
	last := -1
	for _, area := range self.Areas {
		index := slices.Index(AssistantAreas, area)
		if index <= last {
			// not one of them, twice, or out of order
			return ErrCanonicalActionInvalid
		}
		last = index
	}
	if last < 0 {
		return ErrCanonicalActionInvalid
	}
	return nil
}

// When a yes that took effect at startMs ends.
func assistantUseEnd(use *AssistantUse, startMs int64) int64 {
	return startMs + int64(use.Days)*(24*time.Hour).Milliseconds()
}

// Whether the yes covers area, and changes in it where change is asked.
func (self *AssistantUse) Lets(area AssistantArea, change bool) bool {
	return self != nil && slices.Contains(self.Areas, area) && (self.Change || !change)
}

// The areas as the card names them.
func (self *AssistantUse) areaWords() string {
	words := []string{}
	for _, area := range self.Areas {
		words = append(words, assistantAreaWords[area])
	}
	return strings.Join(words, ", ")
}

// The card's lines, the same on the device that asks and the one that answers.
func (self *AssistantUse) Lines() []string {
	lines := []string{
		"Assistant " + self.Name + ", as it calls itself",
		"Returns to " + self.Site,
		"Reads " + self.areaWords(),
	}
	if self.Change {
		lines = append(lines, "Also changes things there. What reaches other people still asks you each time")
	}
	ends := fmt.Sprintf("Ends after %d days", self.Days)
	if self.Days == 1 {
		ends = "Ends after 1 day"
	}
	return append(lines, ends, "Code "+self.Code+". Approve only if your browser shows the same", "Address "+self.Address)
}

// The action a device is asked to approve: letting an assistant in.
func (self *AssistantUse) deviceAction() (*protocol.DeviceActionFields, error) {
	if err := self.check(DefaultAssistantUseSettings()); err != nil {
		return nil, err
	}
	return gitHostDeviceAction(assistantUseTool, "Connect an assistant", self.Name, self.Lines(), self)
}

// The action a person's yes to an assistant is given for.
func NewAssistantUseAction(use *AssistantUse) (*StoredCanonicalAction, error) {
	device, err := use.deviceAction()
	if err != nil {
		return nil, err
	}
	return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionAssistantUse), Version: canonicalActionVersionCompute, DeviceAction: device})
}

// Reads an assistant's use back, refusing one whose words don't follow from its body.
func parseAssistantUse(action *protocol.DeviceActionFields) (*AssistantUse, error) {
	use := &AssistantUse{}
	if action == nil || programActionDecode(action.GetBody(), use) != nil {
		return nil, ErrCanonicalActionInvalid
	}
	if expected, err := use.deviceAction(); err != nil || !proto.Equal(action, expected) {
		return nil, ErrCanonicalActionInvalid
	}
	return use, nil
}

// The card's fields in the reader's own words. The name and the site are the assistant's.
func (self *AssistantUse) pageLines() []*ApprovalLine {
	said := &approvalBodyLines{}
	said.text(ApprovalLineAssistant, "assistant.name", self.Name).Outside = true
	said.text(ApprovalLineAssistantSite, "assistant.site", self.Site).Outside = true
	said.text(ApprovalLineAssistantCode, "assistant.code", self.Code)
	areas := []*ApprovalNoteValue{}
	for _, area := range self.Areas {
		areas = append(areas, &ApprovalNoteValue{Id: assistantAreaWordIds[area], Kind: ApprovalValueWord, Text: assistantAreaWords[area]})
	}
	said.add(ApprovalLineAssistantReads, "assistant.areas", areas...)
	change := ApprovalWordAssistantReadsOnly
	text := "Only reads"
	if self.Change {
		change, text = ApprovalWordAssistantChanges, "Also changes things"
	}
	said.word(ApprovalLineAssistantChanges, "assistant.change", change, text)
	said.count(ApprovalLineAssistantDays, "assistant.days", self.Days)
	said.text(ApprovalLineAssistantAddress, "assistant.address", self.Address)
	return said.lines
}

// The run of an outside assistant: what it writes and asks is text from outside, whatever it read here.
const RunTaintOutsideAssistant RunTaintReason = "outside_assistant"

// The key under which a call's context says that an outside assistant makes it.
type outsideAssistantContextKey struct{}

// Marks what is done under ctx as an outside assistant's: the person answers each of its actions that the gate is asked
// about, and no standing grant, no rule and no classifier answers for them (record_gate.go).
func WithOutsideAssistant(ctx context.Context) context.Context {
	return context.WithValue(ctx, outsideAssistantContextKey{}, true)
}

// Whether the call of this context comes from an assistant outside URnetwork.
func outsideAssistantAsks(ctx context.Context) bool {
	asks, _ := ctx.Value(outsideAssistantContextKey{}).(bool)
	return asks
}
