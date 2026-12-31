//go:build !ios_extension

// Kinds 28 and 29's bodies and their cards for approvers (PROG-M13-12; DESIGN-COMPUTE §29.10, §29.11; QD-1511,
// QD-1675). Each kind is QD-1675's generic device action: kind 29's tool program.schedule, its body the standing
// approval's scope, and kind 28's tool program.share, its body the share's what, who and link, each as RFC 8785 JSON
// that body_sha256 binds and whose members carry QD-1511's field names. The action's lines are what the daemon
// derives from the body. An approver's device reads the body back under its tool and derives the lines again, and
// takes no approval where they differ, where the body does not read, where a host or domain is not in punycode, or,
// for kind 29, where a disclosure the approval acknowledges does not render on this device. Every line, name,
// description and goal renders as untrusted text (approval_compute_render.go). A device action of either kind whose
// tool is neither shows as the generic card alone, which its effect then refuses.
//
// Package-level functions are safe for concurrent use, and a parsed body is a value nothing here changes. On every leg
// but the ios_extension legs, as the render is.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// QD-1675's tool of kind 29's device action.
	ProgramScheduleTool = "program.schedule"
	// QD-1675's tool of kind 28's device action.
	ProgramShareTool = "program.share"
	// The format both bodies carry.
	programActionFormat = 1
	// §6.3's label of a provider whose model runs outside any TEE, whose disclosure a standing approval acknowledges.
	programStandingLabelNone = "none"
)

// What a share holds (QD-1511's piece).
const (
	ProgramSharePieceWhole uint32 = 1
	ProgramSharePieceGoal  uint32 = 2
)

// Who signs in to a share's graph and file (QD-1511's audience): anyone with a URnetwork account, or the network's
// members (§29.12).
const (
	ProgramShareAudienceAnyone uint32 = 1
	ProgramShareAudienceTeam   uint32 = 2
)

// A program kind's body that does not read: not the canonical JSON of its format, a member it does not know, or a
// value outside its bounds or forms. Never repeats the value it refused.
var ErrProgramActionInvalid = errors.New("program action invalid")

// Bounds of the program kinds' bodies, which the daemon builds and an approver's device reads back (QD-702). The
// render reads DefaultProgramActionSettings(), as it reads DefaultApprovalComputeRenderSettings(); threading each
// device's own instance through is the review phase's settings sweep (QD-706). A body is held to 32 KiB beside these
// by CanonicalActionSettings.DeviceActionBodyMaxByteCount.
type ProgramActionSettings struct {
	// The most bytes one string of a body may hold: 4 KiB, more than a program's 2,000-character description. A
	// longer one does not read.
	TextMaxByteCount int
	// The most entries one list of a body may hold: 256, the render's ListMaxCount, so a card shows every one.
	ListMaxCount int
	// The most characters a share id may hold: 64, past QD-1514's 26.
	ShareIdMaxCharCount int
	// The lowercase base32 characters after the share label's programs- prefix (§29.11).
	HostHashCharCount int
	// The same where the host also names the island it was made on, whose Genesis a member's device chooses: 26, 130 bits,
	// past any search for one that meets a colleague's host (QD-1984).
	IslandHostHashCharCount int
	// The fewest whole hours an "every" trigger may name: §29.10's 1. A runner can narrow the range in
	// ProgramSettings, never widen it.
	TriggerEveryMinHours int
	// The most whole hours an "every" trigger may name: §29.10's 24.
	TriggerEveryMaxHours int
}

// The bounds' defaults, the only place one is set.
func DefaultProgramActionSettings() *ProgramActionSettings {
	return &ProgramActionSettings{
		TextMaxByteCount:    4 * 1024,
		ListMaxCount:        256,
		ShareIdMaxCharCount: 64,
		HostHashCharCount:   8,

		IslandHostHashCharCount: 26,

		TriggerEveryMinHours: 1,
		TriggerEveryMaxHours: 24,
	}
}

// A SHA-256 as a body writes it: 64 lowercase hex digits.
type ProgramSha256 [sha256.Size]byte

// The hex digits.
func (self ProgramSha256) String() string {
	return hex.EncodeToString(self[:])
}

// The hex digits as a JSON string.
func (self ProgramSha256) MarshalJSON() ([]byte, error) {
	return json.Marshal(self.String())
}

// Reads a JSON string of exactly 64 lowercase hex digits, refusing any other form of the same bytes.
func (self *ProgramSha256) UnmarshalJSON(src []byte) error {
	var text string
	if err := json.Unmarshal(src, &text); err != nil {
		return fmt.Errorf("%w: a SHA-256 that is not a string", ErrProgramActionInvalid)
	}
	decoded, err := hex.DecodeString(text)
	if err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != text {
		return fmt.Errorf("%w: a SHA-256 that is not 64 lowercase hex digits", ErrProgramActionInvalid)
	}
	*self = ProgramSha256(decoded)
	return nil
}

// The standing approval of one program's schedule (§29.10): kind 29's body, QD-1511's fields 100 to 105 by their
// names, beside the version of the program the person reviewed, which binds the approval to the program's history
// from that version on (program_standing.go). Lists are sorted and hold no entry twice, so the same choices are the
// same bytes.
type ProgramStandingApproval struct {
	// An install or update binds the exact preview to the schedule (§41.7).
	Template *ProgramTemplateApproval `json:"template,omitempty"`
	Format   int                      `json:"format"`
	// Field 100.
	Schedule ProgramStandingSchedule `json:"schedule"`
	// Field 101: each agent of the program, by name.
	Agents []*ProgramStandingAgent `json:"agents"`
	// Field 102: the tools the agents may use.
	Tools []string `json:"tools"`
	// Field 103: the outward scope.
	Scope ProgramStandingScope `json:"scope"`
	// Fields 104 and 105: the budget per run (period 3) and per month (period 2), within the person's ceilings.
	RunBudget   ProgramStandingBudget `json:"run_budget"`
	MonthBudget ProgramStandingBudget `json:"month_budget"`
	// What this approval covers that the one it replaces did not, in the daemon's words, each a line of its card;
	// empty for a first approval.
	Widens []string `json:"widens,omitempty"`
}

// The install details rendered by every kind 29 approver, including those without a local runner.
type ProgramTemplateApproval struct {
	DraftChange   bool                       `json:"draft_change,omitempty"`
	Drafts        *ProgramTemplateDraftQuote `json:"drafts,omitempty"`
	Id            string                     `json:"id"`
	Version       string                     `json:"version"`
	Sha256        ProgramSha256              `json:"sha256"`
	PreviewSha256 ProgramSha256              `json:"preview_sha256"`
	Repository    string                     `json:"repository"`
	Prefix        string                     `json:"prefix"`
	Files         []string                   `json:"files"`
	Update        bool                       `json:"update"`
	// The eval suite writes a first skill for this library, with the model of Drafts (§54.6). "" for none.
	Library string `json:"library,omitempty"`
	// It drafts practice tasks for this skill with that model, and measures it (§60.5). "" for none.
	Practice string `json:"practice,omitempty"`
}

// The program and its schedule (QD-1511's ProgramScheduleFields), and the version reviewed.
type ProgramStandingSchedule struct {
	ProgramId Id `json:"program_id"`
	// The program version the person reviewed: the entry the approval's history begins at.
	ProgramEntryId Id `json:"program_entry_id"`
	// The person's own text.
	Name string `json:"name"`
	// QD-1514's manifest hash of that version.
	ManifestSha256 ProgramSha256 `json:"manifest_sha256"`
	// §29.10's trigger and its IANA zone, as the person picked them.
	Trigger string `json:"trigger"`
	Zone    string `json:"zone"`
	// The device or enclave that runs it, and the name the person knows it by.
	RunnerSidecarId Id     `json:"runner_sidecar_id"`
	RunnerName      string `json:"runner_name"`
	// Minutes: a due run's catch-up window, and how long a paused run waits for a person.
	CatchUpMinutes    uint32 `json:"catch_up_minutes"`
	PauseLimitMinutes uint32 `json:"pause_limit_minutes"`
	// QD-2181. The exact reviewed schedule may wait for a verified
	// discount inside its signed deadline. On time omits this field.
	CheapestBy bool `json:"cheapest_by,omitempty"`
	// The schedule's own id, which its kind-59 versions carry.
	ScheduleId Id `json:"schedule_id"`
}

// One agent (QD-1511's ProgramAgentFields): its model and label, and for a `none`-labeled provider the disclosure
// this approval acknowledges for these runs alone (§2.8).
type ProgramStandingAgent struct {
	Reviewer ProgramStandingReviewer `json:"reviewer,omitzero"`
	Name     string                  `json:"name"`
	Model    string                  `json:"model"`
	// none, AP, A1, A2 or local (§6.3's labels).
	Label             string `json:"label"`
	DisclosureId      string `json:"disclosure_id,omitempty"`
	DisclosureVersion uint32 `json:"disclosure_version,omitempty"`
	// The model it moves to when its checks keep failing, where the program names one.
	Fallback ProgramStandingFallback `json:"fallback,omitzero"`
}

// The outward scope (QD-1511's ProgramScopeFields): who the agents may mail, which calendars they may write, which
// connections by method, and which hosts they may fetch from. Domains and hosts in punycode.
type ProgramStandingScope struct {
	// QD-2072. Omit for every existing approval. Presence names each permitted source branch and its exact effect.
	FinishThreads []ProgramStandingFinish `json:"finish_threads,omitempty"`
	// local@domain.
	MailRecipients []string `json:"mail_recipients"`
	// Any address at these.
	MailDomains []string                     `json:"mail_domains"`
	Calendars   []*ProgramStandingCalendar   `json:"calendars"`
	Connections []*ProgramStandingConnection `json:"connections"`
	FetchHosts  []string                     `json:"fetch_hosts"`
	// The outside git repositories the person chose for its runs, by name (GitHostAddress.Name). Omitted for none, as in
	// every approval from before them.
	GitRepositories []string `json:"git_repositories,omitempty"`
}

// A calendar by its link and target (§23.6's calendar_target), and the label the person knows it by.
type ProgramStandingCalendar struct {
	Link   Id            `json:"link"`
	Target ProgramSha256 `json:"target"`
	Label  string        `json:"label"`
}

// A connection by its label and the HTTP methods its calls may use (§25.10).
type ProgramStandingConnection struct {
	Label   string   `json:"label"`
	Methods []string `json:"methods"`
}

// A budget (QD-1511's BudgetFields): its period, 3 a run or 2 a month, and its amount in nano-USD.
type ProgramStandingBudget struct {
	Period uint32 `json:"period"`
	Amount uint64 `json:"amount"`
}

// What a share holds and who sees what (§29.11; QD-1511's ProgramShareFields): kind 28's body.
type ProgramShareApproval struct {
	Format    int `json:"format"`
	ProgramId Id  `json:"program_id"`
	// The person's own text.
	Name           string        `json:"name"`
	ManifestSha256 ProgramSha256 `json:"manifest_sha256"`
	// ProgramSharePieceWhole, or ProgramSharePieceGoal with the goal the piece is for, the person's text.
	Piece uint32 `json:"piece"`
	Goal  string `json:"goal"`
	// Whether the share carries the program's history.
	History bool `json:"history"`
	// The person's text. Anyone with the link sees it, as they see the name.
	Description string `json:"description"`
	// What the share holds, each category's count, by category.
	Counts []*ProgramShareCount `json:"counts"`
	// How many items the review sheet replaced with `[removed]`.
	Removed uint32 `json:"removed"`
	// ProgramShareAudienceAnyone or ProgramShareAudienceTeam.
	Audience uint32 `json:"audience"`
	// https://programs-<h>.<net>.<root>/<share id>, its host in punycode.
	Link    string `json:"link"`
	ShareId string `json:"share_id"`
	// The frozen .agentx's SHA-256.
	AgentxSha256 ProgramSha256 `json:"agentx_sha256"`
}

// One category of what a share holds, and its count.
type ProgramShareCount struct {
	Category string `json:"category"`
	Count    uint32 `json:"count"`
}

// The HTTP methods a connection's scope may name, which are identifiers.
func programConnectionMethodKnown(method string) bool {
	switch method {
	case "DELETE", "GET", "HEAD", "PATCH", "POST", "PUT":
		return true
	}
	return false
}

// §6.3's labels, which a standing approval names an agent's model by.
func programStandingLabelKnown(label string) bool {
	switch label {
	case "none", "AP", "A1", "A2", "local":
		return true
	}
	return false
}

// text held to the bounds: valid UTF-8 within TextMaxByteCount, empty only where empty is allowed, and on one line
// with no control character unless multiline.
func programActionText(name string, text string, settings *ProgramActionSettings, empty bool, multiline bool) error {
	switch {
	case text == "" && !empty:
		return fmt.Errorf("%w: %s is empty", ErrProgramActionInvalid, name)
	case settings.TextMaxByteCount < len(text):
		return fmt.Errorf("%w: %s holds %d bytes, more than %d", ErrProgramActionInvalid, name, len(text), settings.TextMaxByteCount)
	case !utf8.ValidString(text):
		return fmt.Errorf("%w: %s is not utf-8", ErrProgramActionInvalid, name)
	}
	for _, r := range text {
		if unicode.IsControl(r) && !(multiline && r == '\n') {
			return fmt.Errorf("%w: %s holds a control character", ErrProgramActionInvalid, name)
		}
	}
	return nil
}

// Whether values are sorted and hold no entry twice.
func programActionSorted(values []string) bool {
	for i := 1; i < len(values); i += 1 {
		if values[i] <= values[i-1] {
			return false
		}
	}
	return true
}

// A list held to its bound, sorted, unique and each entry valid.
func programActionList(name string, values []string, settings *ProgramActionSettings, valid func(value string) error) error {
	if settings.ListMaxCount < len(values) {
		return fmt.Errorf("%w: %s holds %d entries, more than %d", ErrProgramActionInvalid, name, len(values), settings.ListMaxCount)
	}
	if !programActionSorted(values) {
		return fmt.Errorf("%w: %s is not sorted or holds an entry twice", ErrProgramActionInvalid, name)
	}
	for _, value := range values {
		if err := valid(value); err != nil {
			return err
		}
	}
	return nil
}

// Whether a domain is in the one form a body writes: lowercase punycode labels with no trailing dot.
func programActionDomain(name string, domain string, settings *ProgramActionSettings) error {
	if settings.TextMaxByteCount < len(domain) || !canonicalActionDomainForm(domain) {
		return fmt.Errorf("%w: %s holds a domain that is not lowercase punycode", ErrProgramActionInvalid, name)
	}
	return nil
}

// Whether name is an outside git repository's, in its one form (GitHostAddress.Name).
func programActionGitRepository(name string) error {
	if !gitHostNameHolds(name, DefaultGitHostSettings()) {
		return fmt.Errorf("%w: the git repositories hold a name that is none", ErrProgramActionInvalid)
	}
	return nil
}

// Whether an address is local@domain, its local part RFC 5322's dot-atom text and its domain in punycode.
func programActionAddress(name string, address string, settings *ProgramActionSettings) error {
	at := strings.LastIndexByte(address, '@')
	if at <= 0 || settings.TextMaxByteCount < len(address) {
		return fmt.Errorf("%w: %s holds an address that is not local@domain", ErrProgramActionInvalid, name)
	}
	for i := 0; i < at; i += 1 {
		c := address[i]
		if c <= ' ' || 0x7f <= c || strings.IndexByte("\"(),:;<>@[\\]", c) != -1 {
			return fmt.Errorf("%w: %s holds an address whose local part is not dot-atom text", ErrProgramActionInvalid, name)
		}
	}
	return programActionDomain(name, address[at+1:], settings)
}

// Whether a tool's name is [a-z0-9_.:-]+.
func programActionTool(tool string, settings *ProgramActionSettings) error {
	if tool == "" || settings.TextMaxByteCount < len(tool) || !isDnsLowerBytes(tool, "_.:-") {
		return fmt.Errorf("%w: a tool whose name is not [a-z0-9_.:-]+", ErrProgramActionInvalid)
	}
	return nil
}

// The JSON of value in RFC 8785's canonical form.
func programActionCanonical(value any) ([]byte, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProgramActionInvalid, err)
	}
	canonical, err := CanonicalJson(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProgramActionInvalid, err)
	}
	return canonical, nil
}

// Reads body into value strictly: one JSON value, no member value does not declare, and nothing after it.
func programActionDecode(body []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return fmt.Errorf("%w: the body does not read", ErrProgramActionInvalid)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("%w: bytes after the body", ErrProgramActionInvalid)
	}
	return nil
}

// A copy whose nil lists are empty, so the JSON writes [] where a list is empty.
func (self *ProgramStandingApproval) normalized() *ProgramStandingApproval {
	copied := *self
	orEmpty := func(values []string) []string {
		if values == nil {
			return []string{}
		}
		return values
	}
	if copied.Agents == nil {
		copied.Agents = []*ProgramStandingAgent{}
	}
	copied.Tools = orEmpty(copied.Tools)
	copied.Scope.MailRecipients = orEmpty(copied.Scope.MailRecipients)
	copied.Scope.MailDomains = orEmpty(copied.Scope.MailDomains)
	if copied.Scope.Calendars == nil {
		copied.Scope.Calendars = []*ProgramStandingCalendar{}
	}
	// a copy of the list, so the caller's never changes
	copied.Scope.Connections = slices.Clone(copied.Scope.Connections)
	if copied.Scope.Connections == nil {
		copied.Scope.Connections = []*ProgramStandingConnection{}
	}
	for i, connection := range copied.Scope.Connections {
		if connection != nil && connection.Methods == nil {
			withMethods := *connection
			withMethods.Methods = []string{}
			copied.Scope.Connections[i] = &withMethods
		}
	}
	copied.Scope.FetchHosts = orEmpty(copied.Scope.FetchHosts)
	copied.Scope.FinishThreads = slices.Clone(copied.Scope.FinishThreads)
	if len(copied.Scope.GitRepositories) == 0 {
		copied.Scope.GitRepositories = nil
	}
	if len(copied.Widens) == 0 {
		copied.Widens = nil
	}
	return &copied
}

// Holds the approval to its format, bounds and forms, as the file header says.
func (self *ProgramStandingApproval) check(settings *ProgramActionSettings) error {
	schedule := &self.Schedule
	switch {
	case self.Format != programActionFormat:
		return fmt.Errorf("%w: format %d", ErrProgramActionInvalid, self.Format)
	case schedule.ProgramId == (Id{}) || schedule.ProgramEntryId == (Id{}) || schedule.ScheduleId == (Id{}) ||
		schedule.RunnerSidecarId == (Id{}):
		return fmt.Errorf("%w: a schedule missing its program, version, id or runner", ErrProgramActionInvalid)
	case self.RunBudget.Period != approvalComputeBudgetPeriodRun || self.MonthBudget.Period != approvalComputeBudgetPeriodMonth:
		return fmt.Errorf("%w: a budget of another period than a run's and a month's", ErrProgramActionInvalid)
	case self.MonthBudget.Amount < self.RunBudget.Amount:
		return fmt.Errorf("%w: a run's budget above the month's", ErrProgramActionInvalid)
	case len(self.Agents) == 0 || settings.ListMaxCount < len(self.Agents):
		return fmt.Errorf("%w: %d agents", ErrProgramActionInvalid, len(self.Agents))
	case settings.ListMaxCount < len(self.Widens):
		return fmt.Errorf("%w: %d widening lines", ErrProgramActionInvalid, len(self.Widens))
	}
	for _, text := range []struct {
		name  string
		value string
		empty bool
	}{
		{name: "the program's name", value: schedule.Name, empty: true},
		{name: "the trigger", value: schedule.Trigger},
		{name: "the time zone", value: schedule.Zone},
		{name: "the runner's name", value: schedule.RunnerName},
	} {
		if err := programActionText(text.name, text.value, settings, text.empty, false); err != nil {
			return err
		}
	}
	timing, err := parseProgramTriggerForm(schedule.Trigger, schedule.Zone, settings.TriggerEveryMinHours, settings.TriggerEveryMaxHours)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrProgramActionInvalid, err)
	}
	if template := self.Template; template != nil {
		if drafts := template.Drafts; drafts != nil {
			if drafts.check(template.Id, drafts.Model, settings) != nil || drafts.ExtraNanoUsd > min(self.RunBudget.Amount, self.MonthBudget.Amount) {
				return fmt.Errorf("%w: draft recipient or budget", ErrProgramActionInvalid)
			}
		}
		if template.Library != "" && (template.Id != "evals" || template.Drafts == nil || programActionText("library", template.Library, settings, false, false) != nil) {
			return fmt.Errorf("%w: a library to teach", ErrProgramActionInvalid)
		}
		if template.Practice != "" && (template.Id != "evals" || template.Drafts == nil || template.Library != "" || programActionText("skill", template.Practice, settings, false, false) != nil) {
			return fmt.Errorf("%w: a skill to practice", ErrProgramActionInvalid)
		}
		if template.Prefix != "ur/"+template.Id+"/" || strings.Contains(template.Id, "/") ||
			template.Sha256 == (ProgramSha256{}) || template.PreviewSha256 == (ProgramSha256{}) ||
			template.DraftChange && (template.Id != "evals" || template.Update || template.Files != nil) ||
			!template.DraftChange && len(template.Files) == 0 ||
			len(self.Scope.MailRecipients)+len(self.Scope.MailDomains)+len(self.Scope.Calendars)+len(self.Scope.Connections)+len(self.Scope.FetchHosts)+len(self.Scope.GitRepositories) != 0 {
			return fmt.Errorf("%w: template scope", ErrProgramActionInvalid)
		}
		for _, value := range []string{template.Id, template.Version, template.Repository} {
			if !fs.ValidPath(value) || value == "." || strings.ContainsAny(value, "\\:") || programActionText("template", value, settings, false, false) != nil {
				return ErrProgramActionInvalid
			}
		}
		if err := programActionList("install files", template.Files, settings, func(file string) error {
			if !fs.ValidPath(file) || file == "." || strings.ContainsAny(file, "\\:") {
				return ErrProgramActionInvalid
			}
			for part := range strings.SplitSeq(file, "/") {
				if strings.EqualFold(part, ".git") {
					return ErrProgramActionInvalid
				}
			}
			return programActionText("file", file, settings, false, false)
		}); err != nil {
			return err
		}
	}
	if schedule.CheapestBy && timing.window <= 0 {
		return fmt.Errorf("%w: Cheapest by requires a signed deadline", ErrProgramActionInvalid)
	}
	reviewRoom := min(self.RunBudget.Amount, self.MonthBudget.Amount)
	if self.Template != nil && self.Template.Drafts != nil {
		reviewRoom -= self.Template.Drafts.ExtraNanoUsd
	}
	for i, agent := range self.Agents {
		if agent == nil {
			return fmt.Errorf("%w: an empty agent", ErrProgramActionInvalid)
		}
		if err := programActionText("an agent's name", agent.Name, settings, false, false); err != nil {
			return err
		}
		if err := programActionText("an agent's model", agent.Model, settings, false, false); err != nil {
			return err
		}
		switch {
		case 0 < i && agent.Name <= self.Agents[i-1].Name:
			return fmt.Errorf("%w: agents not sorted by name, or one twice", ErrProgramActionInvalid)
		case !programStandingLabelKnown(agent.Label):
			return fmt.Errorf("%w: an agent's label has the wrong form", ErrProgramActionInvalid)
		case (agent.Label == programStandingLabelNone) != (agent.DisclosureId != ""):
			return fmt.Errorf("%w: a disclosure named for a model not labeled none, or none for one that is", ErrProgramActionInvalid)
		case (agent.DisclosureId != "") != (agent.DisclosureVersion != 0):
			return fmt.Errorf("%w: a disclosure without its version", ErrProgramActionInvalid)
		}
		if err := agent.Fallback.check(agent.Model, settings); err != nil {
			return err
		}
		if err := agent.Reviewer.check(settings); err != nil {
			return err
		}
		if agent.Reviewer.WorstCaseNanoUsd > reviewRoom/2 {
			return fmt.Errorf("%w: the two independent checks do not fit in this run", ErrProgramActionInvalid)
		}
		reviewRoom -= 2 * agent.Reviewer.WorstCaseNanoUsd
		if err := programActionText("a disclosure id", agent.DisclosureId, settings, true, false); err != nil {
			return err
		}
	}
	if err := programActionList("the tools", self.Tools, settings, func(tool string) error {
		return programActionTool(tool, settings)
	}); err != nil {
		return err
	}
	scope := &self.Scope
	if err := programActionList("the mail recipients", scope.MailRecipients, settings, func(address string) error {
		return programActionAddress("the mail recipients", address, settings)
	}); err != nil {
		return err
	}
	if err := programActionList("the mail domains", scope.MailDomains, settings, func(domain string) error {
		return programActionDomain("the mail domains", domain, settings)
	}); err != nil {
		return err
	}
	if err := programActionList("the fetch hosts", scope.FetchHosts, settings, func(host string) error {
		return programActionDomain("the fetch hosts", host, settings)
	}); err != nil {
		return err
	}
	if err := programActionList("the git repositories", scope.GitRepositories, settings, programActionGitRepository); err != nil {
		return err
	}
	if len(scope.FinishThreads) > settings.ListMaxCount {
		return fmt.Errorf("%w: too many Finish grants", ErrProgramActionInvalid)
	}
	for i, row := range scope.FinishThreads {
		if !row.valid(settings) || i > 0 && programStandingFinishOrder(scope.FinishThreads[i-1], row) >= 0 {
			return fmt.Errorf("%w: invalid or duplicate program branch", ErrProgramActionInvalid)
		}
	}
	if settings.ListMaxCount < len(scope.Calendars) || settings.ListMaxCount < len(scope.Connections) {
		return fmt.Errorf("%w: more calendars or connections than %d", ErrProgramActionInvalid, settings.ListMaxCount)
	}
	for i, calendar := range scope.Calendars {
		if calendar == nil || calendar.Link == (Id{}) {
			return fmt.Errorf("%w: a calendar with no link", ErrProgramActionInvalid)
		}
		if 0 < i && programStandingCalendarCmp(scope.Calendars[i-1], calendar) >= 0 {
			return fmt.Errorf("%w: calendars not sorted by link and target, or one twice", ErrProgramActionInvalid)
		}
		if err := programActionText("a calendar's label", calendar.Label, settings, false, false); err != nil {
			return err
		}
	}
	for i, connection := range scope.Connections {
		if connection == nil {
			return fmt.Errorf("%w: an empty connection", ErrProgramActionInvalid)
		}
		if err := programActionText("a connection's label", connection.Label, settings, false, false); err != nil {
			return err
		}
		if 0 < i && connection.Label <= scope.Connections[i-1].Label {
			return fmt.Errorf("%w: connections not sorted by label, or one twice", ErrProgramActionInvalid)
		}
		if len(connection.Methods) == 0 {
			return fmt.Errorf("%w: a connection with no method", ErrProgramActionInvalid)
		}
		if err := programActionList("a connection's methods", connection.Methods, settings, func(method string) error {
			if !programConnectionMethodKnown(method) {
				return fmt.Errorf("%w: a connection's method that is not an HTTP method's name", ErrProgramActionInvalid)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	for _, widens := range self.Widens {
		if err := programActionText("a widening line", widens, settings, false, false); err != nil {
			return err
		}
	}
	return nil
}

// Orders calendars by link, then target.
func programStandingCalendarCmp(a *ProgramStandingCalendar, b *ProgramStandingCalendar) int {
	if c := a.Link.Cmp(b.Link); c != 0 {
		return c
	}
	return bytes.Compare(a.Target[:], b.Target[:])
}

// The body kind 29 carries: the approval checked, as RFC 8785 JSON.
func (self *ProgramStandingApproval) Body(settings *ProgramActionSettings) ([]byte, error) {
	if settings == nil {
		settings = DefaultProgramActionSettings()
	}
	normalized := self.normalized()
	if err := normalized.check(settings); err != nil {
		return nil, err
	}
	return programActionCanonical(normalized)
}

// The standing approval body holds, which must be exactly its canonical body.
func ParseProgramStandingBody(body []byte, settings *ProgramActionSettings) (*ProgramStandingApproval, error) {
	if settings == nil {
		settings = DefaultProgramActionSettings()
	}
	approval := &ProgramStandingApproval{}
	if err := programActionDecode(body, approval); err != nil {
		return nil, err
	}
	canonical, err := approval.Body(settings)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, body) {
		return nil, fmt.Errorf("%w: the body is not its canonical form", ErrProgramActionInvalid)
	}
	return approval, nil
}

// "none" for an empty list, else its entries joined.
func programActionJoin(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, ", ")
}

// A reserved personal model namespace, a plan's or a provider key's (DESIGN-THIRD-PASS §56.10), must be recognized even
// when the account is disconnected. This check also runs on the HTTP card renderer.
func ProgramPlanModel(model string) bool {
	provider, modelId, ok := strings.Cut(model, "-")
	return ok && modelId != "" && (provider == "chatgpt" || provider == "grok" || ProviderKeySlug(provider))
}

// Whether model is on one of the person's provider keys, which costs them money at its provider.
func programKeyModel(model string) bool {
	provider, modelId, ok := strings.Cut(model, "-")
	return ok && modelId != "" && ProviderKeySlug(provider)
}

// The companies of the listed providers' keys by their slugs, here because the HTTP card renderer has no definitions
// (provider_key_definition.go).
var programKeyCompanies = map[string]string{
	"anthropickey": "Anthropic", "openaikey": "OpenAI", "geminikey": "Google", "xaikey": "xAI", "openrouterkey": "OpenRouter",
}

// The additional line on a kind-29 card for the key that model is on; empty for a model on none.
func ProgramKeyScheduleWarning(model string) string {
	if !programKeyModel(model) {
		return ""
	}
	slug, _, _ := strings.Cut(model, "-")
	key := programKeyCompanies[slug]
	if key == "" {
		key = `"` + strings.TrimSuffix(slug, providerKeySlugSuffix) + `"`
	}
	return "Nobody is watching these runs. They spend from your " + key + " key."
}

// The exact additional line on a kind-29 card (§30.11).
const ProgramPlanScheduleWarning = "Nobody is watching these runs. Your plan's terms apply, and following them is up to you."

// The lines kind 29's card shows, in order, derived from the body alone: the program and version, the schedule, the
// runner, the windows, each agent with its model, label and disclosure, the tools, each line of the outward scope,
// the budgets and what widens.
func (self *ProgramStandingApproval) Lines() []string {
	schedule := &self.Schedule
	lines := []string{
		fmt.Sprintf("Program %s (%s) at version %s, manifest SHA-256 %s", schedule.Name, schedule.ProgramId,
			schedule.ProgramEntryId, schedule.ManifestSha256),
		fmt.Sprintf("Runs %s in time zone %s, schedule %s", schedule.Trigger, schedule.Zone, schedule.ScheduleId),
		fmt.Sprintf("Runner %s (%s)", schedule.RunnerName, schedule.RunnerSidecarId),
		fmt.Sprintf("Catch-up window %d minutes, pause limit %d minutes", schedule.CatchUpMinutes, schedule.PauseLimitMinutes),
	}
	settings := DefaultProgramActionSettings()
	if trigger, err := parseProgramTriggerForm(schedule.Trigger, schedule.Zone, settings.TriggerEveryMinHours, settings.TriggerEveryMaxHours); err == nil && trigger.window > 0 {
		if schedule.CheapestBy {
			lines = append(lines, "Cheapest by the deadline. A verified discount can delay independent work.")
		}
		lines = append(lines, fmt.Sprintf("Each run is due %d minutes after it starts", trigger.window/time.Minute))
	}
	if template := self.Template; template != nil {
		if template.DraftChange {
			if self.changesDraftsAlone() {
				lines = append(lines, fmt.Sprintf("Change eval drafts for %s %s, SHA-256 %s", template.Id, template.Version, template.Sha256),
					fmt.Sprintf("Repository %s, preview SHA-256 %s", template.Repository, template.PreviewSha256),
					"Keep this schedule. No installation, branch, pull request or immediate run.")
			} else {
				lines = append(lines, fmt.Sprintf("Template %s %s, SHA-256 %s", template.Id, template.Version, template.Sha256),
					fmt.Sprintf("Repository %s, own pull requests under %s only, never the default branch", template.Repository, template.Prefix),
					fmt.Sprintf("No installation or immediate run, preview SHA-256 %s", template.PreviewSha256))
			}
			if template.Drafts == nil {
				lines = append(lines, "Drafts off")
			}
		} else {
			verb := "Install"
			if template.Update {
				verb = "Update"
			}
			lines = append(lines, fmt.Sprintf("%s template %s %s, SHA-256 %s", verb, template.Id, template.Version, template.Sha256),
				fmt.Sprintf("Repository %s, own pull requests under %s only, never the default branch", template.Repository, template.Prefix),
				fmt.Sprintf("First run in the enclave, preview SHA-256 %s", template.PreviewSha256))
		}
		if template.Drafts != nil {
			lines = append(lines, template.Drafts.line(template.Library, template.Practice))
		}
		for _, file := range template.Files {
			lines = append(lines, "File "+file)
		}
	}
	if slices.ContainsFunc(self.Agents, func(agent *ProgramStandingAgent) bool {
		return agent != nil && ProgramPlanModel(agent.Model) && !programKeyModel(agent.Model)
	}) {
		lines = append(lines, ProgramPlanScheduleWarning)
	}
	for _, agent := range self.Agents {
		if agent == nil {
			continue
		}
		if warning := ProgramKeyScheduleWarning(agent.Model); warning != "" && !slices.Contains(lines, warning) {
			lines = append(lines, warning)
		}
	}
	for _, agent := range self.Agents {
		line := fmt.Sprintf("Agent %s: model %s, label %s", agent.Name, agent.Model, agent.Label)
		if agent.DisclosureId != "" {
			line += fmt.Sprintf(", acknowledging disclosure %s version %d for these runs alone", agent.DisclosureId, agent.DisclosureVersion)
		}
		lines = append(lines, line)
		if fallback := agent.Fallback.line(agent.Name); fallback != "" {
			lines = append(lines, fallback)
		}
		if review := agent.Reviewer.line(); review != "" {
			lines = append(lines, review)
		}
	}
	calendars := []string{}
	for _, calendar := range self.Scope.Calendars {
		calendars = append(calendars, fmt.Sprintf("%s (link %s, calendar %s)", calendar.Label, calendar.Link, calendar.Target))
	}
	connections := []string{}
	for _, connection := range self.Scope.Connections {
		connections = append(connections, fmt.Sprintf("%s (%s)", connection.Label, strings.Join(connection.Methods, " ")))
	}
	lines = append(lines,
		"Tools: "+programActionJoin(self.Tools),
		"Mail to: "+programActionJoin(self.Scope.MailRecipients),
		"Mail to any address at: "+programActionJoin(self.Scope.MailDomains),
		"Calendars: "+programActionJoin(calendars),
		"Connections: "+programActionJoin(connections),
		"Fetch from hosts: "+programActionJoin(self.Scope.FetchHosts),
		fmt.Sprintf("Budget %s a run and %s a month", approvalComputeUsd(self.RunBudget.Amount), approvalComputeUsd(self.MonthBudget.Amount)),
	)
	for _, grant := range self.Scope.FinishThreads {
		lines = append(lines, grant.line())
	}
	if 0 < len(self.Scope.GitRepositories) {
		lines = append(lines, "Git repositories: "+programActionJoin(self.Scope.GitRepositories)+". Each push still asks you")
	}
	for _, widens := range self.Widens {
		lines = append(lines, "Widens: "+widens)
	}
	return lines
}

// Kind 29's title: the daemon's words around the person's name for the program.
func programStandingTitle(approval *ProgramStandingApproval) string {
	if approval.Schedule.Name == "" {
		return "Schedule a program"
	}
	return "Schedule program " + approval.Schedule.Name
}

// Kind 28's title, in the same way.
func programShareTitle(share *ProgramShareApproval) string {
	if share.Name == "" {
		return "Share a program"
	}
	return "Share program " + share.Name
}

// The line of an agent that no earlier approval held as it is.
func (self *ProgramStandingAgent) widening() string {
	line := fmt.Sprintf("agent %s with model %s, label %s", self.Name, self.Model, self.Label)
	if self.DisclosureId != "" {
		line += fmt.Sprintf(", acknowledging disclosure %s version %d", self.DisclosureId, self.DisclosureVersion)
	}
	if fallback := self.Fallback.line(self.Name); fallback != "" {
		line += ". " + fallback
	}
	if review := self.Reviewer.line(); review != "" {
		line += ". " + review
	}
	return line
}

// The domains and hosts the approval names, each with what it is.
func (self *ProgramStandingApproval) domains() map[string]string {
	domains := map[string]string{}
	for _, address := range self.Scope.MailRecipients {
		domains[address[strings.LastIndexByte(address, '@')+1:]] = "a mail recipient's domain"
	}
	for _, domain := range self.Scope.MailDomains {
		domains[domain] = "a mail domain"
	}
	for _, host := range self.Scope.FetchHosts {
		domains[host] = "a fetch host"
	}
	for _, name := range self.Scope.GitRepositories {
		if address := gitHostNameAddress(name, DefaultGitHostSettings()); address != nil {
			domains[address.Host] = "a git host"
		}
	}
	return domains
}

// Whether the outward scope covers mail to address: listed, or at a listed domain. address as a body writes it.
func (self *ProgramStandingApproval) CoversMailRecipient(address string) bool {
	at := strings.LastIndexByte(address, '@')
	return slices.Contains(self.Scope.MailRecipients, address) ||
		(0 < at && slices.Contains(self.Scope.MailDomains, address[at+1:]))
}

// Whether the outward scope covers writing the calendar at link and target.
func (self *ProgramStandingApproval) CoversCalendar(link Id, target [sha256.Size]byte) bool {
	return slices.ContainsFunc(self.Scope.Calendars, func(calendar *ProgramStandingCalendar) bool {
		return calendar.Link == link && calendar.Target == ProgramSha256(target)
	})
}

// Whether the outward scope covers a call through the connection labeled label with method.
func (self *ProgramStandingApproval) CoversConnection(label string, method string) bool {
	return slices.ContainsFunc(self.Scope.Connections, func(connection *ProgramStandingConnection) bool {
		return connection.Label == label && slices.Contains(connection.Methods, method)
	})
}

// Whether the outward scope covers a fetch from host, in punycode.
func (self *ProgramStandingApproval) CoversFetchHost(host string) bool {
	return slices.Contains(self.Scope.FetchHosts, host)
}

// Whether the person chose the outside git repository called name for the program's runs.
func (self *ProgramStandingApproval) CoversGitRepository(name string) bool {
	return slices.Contains(self.Scope.GitRepositories, name)
}

// Whether the agents may use tool.
func (self *ProgramStandingApproval) CoversTool(tool string) bool {
	return slices.Contains(self.Tools, tool)
}

// A copy whose nil lists are empty.
func (self *ProgramShareApproval) normalized() *ProgramShareApproval {
	copied := *self
	if copied.Counts == nil {
		copied.Counts = []*ProgramShareCount{}
	}
	return &copied
}

// The share's link as its parts: an https URL whose host is in punycode, whose path is the share id alone, with no
// user, port, query or fragment.
func (self *ProgramShareApproval) linkHost(settings *ProgramActionSettings) (string, error) {
	parsed, err := url.Parse(self.Link)
	if err != nil || settings.TextMaxByteCount < len(self.Link) || parsed.Scheme != "https" || parsed.User != nil ||
		parsed.Port() != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" ||
		parsed.Path != "/"+self.ShareId || parsed.RawPath != "" || self.Link != "https://"+parsed.Host+parsed.Path {
		return "", fmt.Errorf("%w: a link that is not https://<host>/<share id>", ErrProgramActionInvalid)
	}
	if err := programActionDomain("the link's host", parsed.Host, settings); err != nil {
		return "", err
	}
	return parsed.Host, nil
}

// Holds the share to its format, bounds and forms.
func (self *ProgramShareApproval) check(settings *ProgramActionSettings) error {
	switch {
	case self.Format != programActionFormat:
		return fmt.Errorf("%w: format %d", ErrProgramActionInvalid, self.Format)
	case self.ProgramId == (Id{}):
		return fmt.Errorf("%w: a share of no program", ErrProgramActionInvalid)
	case self.Piece != ProgramSharePieceWhole && self.Piece != ProgramSharePieceGoal:
		return fmt.Errorf("%w: piece %d", ErrProgramActionInvalid, self.Piece)
	case (self.Piece == ProgramSharePieceGoal) != (self.Goal != ""):
		return fmt.Errorf("%w: a goal for the whole program, or none for a piece", ErrProgramActionInvalid)
	case self.Audience != ProgramShareAudienceAnyone && self.Audience != ProgramShareAudienceTeam:
		return fmt.Errorf("%w: audience %d", ErrProgramActionInvalid, self.Audience)
	case self.ShareId == "" || settings.ShareIdMaxCharCount < len(self.ShareId) || !isDnsLowerBytes(self.ShareId, ""):
		return fmt.Errorf("%w: a share id that is not lowercase base32", ErrProgramActionInvalid)
	case settings.ListMaxCount < len(self.Counts):
		return fmt.Errorf("%w: %d counts", ErrProgramActionInvalid, len(self.Counts))
	}
	for _, c := range self.ShareId {
		if '0' <= c && c <= '9' && (c < '2' || '7' < c) {
			return fmt.Errorf("%w: a share id that is not lowercase base32", ErrProgramActionInvalid)
		}
	}
	if err := programActionText("the program's name", self.Name, settings, true, false); err != nil {
		return err
	}
	if err := programActionText("the goal", self.Goal, settings, true, true); err != nil {
		return err
	}
	if err := programActionText("the description", self.Description, settings, true, true); err != nil {
		return err
	}
	for i, count := range self.Counts {
		if count == nil {
			return fmt.Errorf("%w: an empty count", ErrProgramActionInvalid)
		}
		if err := programActionText("a count's category", count.Category, settings, false, false); err != nil {
			return err
		}
		if 0 < i && count.Category <= self.Counts[i-1].Category {
			return fmt.Errorf("%w: counts not sorted by category, or one twice", ErrProgramActionInvalid)
		}
	}
	_, err := self.linkHost(settings)
	return err
}

// The body kind 28 carries: the share checked, as RFC 8785 JSON.
func (self *ProgramShareApproval) Body(settings *ProgramActionSettings) ([]byte, error) {
	if settings == nil {
		settings = DefaultProgramActionSettings()
	}
	normalized := self.normalized()
	if err := normalized.check(settings); err != nil {
		return nil, err
	}
	return programActionCanonical(normalized)
}

// The share body holds, which must be exactly its canonical body.
func ParseProgramShareBody(body []byte, settings *ProgramActionSettings) (*ProgramShareApproval, error) {
	if settings == nil {
		settings = DefaultProgramActionSettings()
	}
	share := &ProgramShareApproval{}
	if err := programActionDecode(body, share); err != nil {
		return nil, err
	}
	canonical, err := share.Body(settings)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, body) {
		return nil, fmt.Errorf("%w: the body is not its canonical form", ErrProgramActionInvalid)
	}
	return share, nil
}

// The lines kind 28's card shows, in order, derived from the body alone: the program, what the share holds, with
// each count and every `[removed]`, who sees what, and the link.
func (self *ProgramShareApproval) Lines() []string {
	lines := []string{fmt.Sprintf("Program %s (%s), manifest SHA-256 %s", self.Name, self.ProgramId, self.ManifestSha256)}
	if self.Piece == ProgramSharePieceGoal {
		lines = append(lines, "Shares the part of the program for the goal: "+self.Goal)
	} else {
		lines = append(lines, "Shares the whole program")
	}
	if self.History {
		lines = append(lines, "With the program's history")
	} else {
		lines = append(lines, "Without the program's history")
	}
	description := self.Description
	if description == "" {
		description = "none"
	}
	counts := []string{}
	for _, count := range self.Counts {
		counts = append(counts, fmt.Sprintf("%s %d", count.Category, count.Count))
	}
	lines = append(lines,
		"Description: "+description,
		"Holds: "+programActionJoin(counts),
		fmt.Sprintf("Shown as [removed]: %d", self.Removed),
	)
	// what the page shows before a sign-in (program_share_serve.go's /<id>), then who may sign in
	lines = append(lines, "Anyone with the link sees the name, the description, the number of agents, when it was shared and the network's name")
	if self.Audience == ProgramShareAudienceTeam {
		lines = append(lines, "Only the network's members, signed in, see the graph and the file")
	} else {
		lines = append(lines, "Anyone signed in with a URnetwork account, in any network, sees the graph and the file")
		lines = append(lines, self.StrangerLines()...)
	}
	return append(lines, "Link: "+self.Link, "File SHA-256: "+self.AgentxSha256.String())
}

// What an account of another network reads in the file (program.go's manifest and, with the history, its sessions):
// nothing where the share is for the network's members. The scans take out credentials and secrets alone
// (program_export.go), so the last line says what stays.
func (self *ProgramShareApproval) StrangerLines() []string {
	if self.Audience != ProgramShareAudienceAnyone {
		return []string{}
	}
	lines := []string{"They read the program's name, description, id, source and the date it was made, each agent's name, role, model, tools, budget and " +
		"full instructions, the first prompt, what its inputs ask, its time limits and the steps of its plan"}
	if self.History {
		count := map[string]uint32{}
		for _, held := range self.Counts {
			count[held.Category] = held.Count
		}
		lines = append(lines, fmt.Sprintf("They read its history too: %s and %s",
			programShareCountText(count["sessions"], "session", "sessions"), programShareCountText(count["files"], "file", "files")))
	}
	return append(lines, "The file is shared as written. Names, addresses, folder names and notes in it are not removed")
}

// A count with its word: 1 session, 2 sessions.
func programShareCountText(count uint32, one string, many string) string {
	if count == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", count, many)
}

// Kinds 28 and 29's card, as the file header says: the body read back under its tool, its lines derived again, each
// domain and host held to punycode, and kind 29's disclosures by id from this device's source. A device action with
// another tool shows as the generic card alone.
func (self *approvalComputeRenderer) renderDeviceActionCard(disclosures ApprovalComputeDisclosureLines) {
	device := self.action.GetDeviceAction()
	if device == nil {
		self.withhold(ApprovalNoteRequestMismatch, "the action holds no device action")
		return
	}
	settings := DefaultProgramActionSettings()
	kind := SidecarActionKind(self.action.GetKind())
	var lines []string
	var said []*ApprovalLine
	var title string
	var domains map[string]string
	switch {
	case kind == SidecarActionThreadsFinish:
		plan, err := readThreadFinishAction(device)
		if err != nil {
			self.withhold(ApprovalNoteRequestMismatch, "the Finish preview does not match its action")
			return
		}
		// the read held the title to the body too
		lines, said, title = plan.Lines(), plan.pageLines(), device.GetTitle()
	case kind == SidecarActionProgramSchedule && device.GetTool() == ProgramScheduleTool:
		approval, err := ParseProgramStandingBody(device.GetBody(), settings)
		if err != nil {
			self.withhold(ApprovalNoteRequestUnread, "its body is not a standing approval this device reads")
			return
		}
		self.programStanding = approval
		lines, said, title = approval.Lines(), approval.pageLines(), programStandingTitle(approval)
		domains = approval.domains()
		self.deviceActionDisclosures(approval, disclosures)
	case kind == SidecarActionProgramShare && device.GetTool() == ProgramShareTool:
		share, err := ParseProgramShareBody(device.GetBody(), settings)
		if err != nil {
			self.withhold(ApprovalNoteRequestUnread, "its body is not a share this device reads")
			return
		}
		self.programShare = share
		lines, said, title = share.Lines(), share.pageLines(), programShareTitle(share)
		host, _ := share.linkHost(settings)
		domains = map[string]string{host: "the link's host"}
	default:
		return
	}
	if slices.Contains(lines, ProgramPlanScheduleWarning) {
		self.expose(approvalNoteSaying(ApprovalNoteRunsUnwatched, ProgramPlanScheduleWarning))
	}
	if !slices.Equal(device.GetLines(), lines) {
		self.withhold(ApprovalNoteRequestMismatch, "its lines differ from what its body holds")
	} else {
		self.programLines(said, title)
	}
	for _, domain := range slices.Sorted(maps.Keys(domains)) {
		// every label is lowercase punycode already (the body's check); an internationalized one is named here
		if strings.HasPrefix(domain, "xn--") || strings.Contains(domain, ".xn--") {
			self.compute.Flags = approvalNotesWith(self.compute.Flags, approvalNoteSaying(ApprovalNoteHostInternational,
				fmt.Sprintf("%s %s is an internationalized name, shown in punycode", domains[domain], domain),
				approvalContent(ApprovalFieldHost, domain)))
		}
	}
}

// Kind 29's disclosures, one field each, by id, from this device's source: the summary line of the newest verified
// policy's text the approval acknowledges for these runs. One that does not render takes no approval.
func (self *approvalComputeRenderer) deviceActionDisclosures(approval *ProgramStandingApproval, disclosures ApprovalComputeDisclosureLines) {
	seen := map[string]uint32{}
	render := func(id string, version uint32) {
		if id == "" {
			return
		}
		if prior, ok := seen[id]; ok {
			if version != prior {
				self.withhold(ApprovalNoteRequestMismatch, "conflicting disclosure versions on a standing approval")
			}
			return
		}
		seen[id] = version
		if disclosures == nil {
			self.withhold(ApprovalNoteDisclosureMissing, "the disclosures this approval acknowledges do not render on this device")
			return
		}
		line, err := disclosures.ApprovalDisclosureLine(id)
		if err != nil || line == "" {
			self.withhold(ApprovalNoteDisclosureMissing, "disclosure %s, which this approval acknowledges, does not render on this device", self.text("disclosure", id))
			return
		}
		name := fmt.Sprintf("disclosure[%d]", len(seen)-1)
		shown := fmt.Sprintf("%s version %d: %s", self.text(name, id), version, self.text(name, line))
		self.fieldSaying(ApprovalLineDisclosure, name, shown, approvalContent(ApprovalLineDisclosure, shown))
	}
	for _, agent := range approval.Agents {
		render(agent.DisclosureId, agent.DisclosureVersion)
		render(agent.Fallback.DisclosureId, agent.Fallback.DisclosureVersion)
		render(agent.Reviewer.DisclosureId, agent.Reviewer.DisclosureVersion)
	}
	if approval.Template != nil && approval.Template.Drafts != nil {
		quote := approval.Template.Drafts
		render(quote.DisclosureId, quote.DisclosureVersion)
	}
}

// Kinds 28 and 29's sentence from the body read back, never from the requester's title; false where no body read.
func (self *approvalComputeRenderer) deviceActionMeaning() (string, bool) {
	if approval := self.programStanding; approval != nil {
		schedule := &approval.Schedule
		return fmt.Sprintf("Give program %s standing approval: it runs %s in time zone %s on %s with no one asked, its agents held to the tools, outward scope and budgets below, until the program changes",
			self.text("schedule.name", schedule.Name), self.text("schedule.trigger", schedule.Trigger),
			self.text("schedule.zone", schedule.Zone), self.text("schedule.runner_name", schedule.RunnerName)), true
	}
	if share := self.programShare; share != nil {
		what := "the whole of program"
		if share.Piece == ProgramSharePieceGoal {
			what = "a part of program"
		}
		history := "without its history"
		if share.History {
			history = "with its history"
		}
		audience := "the network's members"
		if share.Audience == ProgramShareAudienceAnyone {
			audience = "anyone with a URnetwork account, in any network"
		}
		return fmt.Sprintf("Share %s %s with %s, %s, frozen as it is now, at %s", what, self.text("share.name", share.Name), audience, history,
			self.text("share.link", share.Link)), true
	}
	return "", false
}
