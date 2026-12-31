//go:build !ios_extension && !sidecar_http

// The picker and harness_models are views of the same admitted device files.
// No label or id supplied by a caller confers the right to start a task.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// The current release's complete notice, including both lists of facts.
type attachedNotice struct {
	Id           string `json:"id"`
	Version      uint32 `json:"version"`
	Locale       string `json:"locale"`
	Revision     uint32 `json:"revision"`
	Text         string `json:"text"`
	Acknowledged bool   `json:"acknowledged"`
	// It asks nothing itself: the send waits for the tiers' page, and Acknowledged says whether that is accepted.
	OnPage bool `json:"on_page,omitempty"`
	// Its one line, which a list shows where Text is the whole notice.
	summary string
	shown   ComputeDisclosureShown
}

// One selectable model and effort. The SDK id also binds the current principal
// and review. The wire offer remains exactly device/session.
type AttachedModelChoice struct {
	Id         string          `json:"id"`
	Model      string          `json:"model"`
	Name       string          `json:"name"`
	Binary     string          `json:"binary"`
	Harness    string          `json:"harness"`
	Device     string          `json:"device"`
	Session    string          `json:"session"`
	Project    string          `json:"project"`
	Permission string          `json:"permission"`
	Path       string          `json:"path"`
	Effort     string          `json:"effort"`
	WhenBusy   string          `json:"when_busy"`
	Busy       bool            `json:"busy"`
	Closed     bool            `json:"closed"`
	UpdatedMs  int64           `json:"updated_ms"`
	Disclosure *attachedNotice `json:"disclosure,omitempty"`
	DeviceId   string          `json:"device_id"`
	offer      *attachedOffer
	model      *attachedModel
}

// Compute each app choice at the point of use. An unrelated network,
// different agent, new relay or changed notice invalidates the old choice.
func attachedChoices(vault *attachedVault, networkId Id, generation int64, offers []*attachedOffer, notices *ComputeDisclosureList) ([]*AttachedModelChoice, error) {
	return attachedChoicesWithDefault(vault, networkId, generation, offers, notices, HarnessWhenBusyAuto)
}

// The signed sender preference is part of the choice's review digest.
func attachedChoicesWithDefault(vault *attachedVault, networkId Id, generation int64, offers []*attachedOffer, notices *ComputeDisclosureList, busy HarnessWhenBusy) ([]*AttachedModelChoice, error) {
	noticeIds := map[string]*attachedNotice{}
	if notices != nil && notices.Unavailable == "" {
		for _, view := range notices.Disclosures {
			if view == nil || !aclAttachedProvider(view.Id) || view.Label != ComputeLabelNone || !view.Asks && !view.OnPage || view.Version == 0 || view.Summary == "" {
				continue
			}
			noticeIds[view.Id] = &attachedNotice{
				Id: view.Id, Version: view.Version, Locale: view.Locale, Revision: view.Revision, Text: view.TerminalText(), summary: view.Summary,
				Acknowledged: view.Covered && view.Scope == ComputeDisclosureScopePerson, OnPage: view.OnPage,
				shown: ComputeDisclosureShown{Id: view.Id, Locale: view.Locale, Version: view.Version, Revision: view.Revision},
			}
		}
	}
	choices := []*AttachedModelChoice{}
	for _, offer := range offers {
		session := offer.session
		notice := noticeIds["harness:"+session.Harness]
		permission := session.Permissions
		if permission == "" {
			permission = "unknown"
		}
		for _, model := range session.Models {
			for _, effort := range model.Efforts {
				choice := &AttachedModelChoice{
					Model: model.Name, Name: "harness/" + session.Harness + "/" + model.Id, Binary: session.Harness, Harness: attachedDisplayName(session.Harness),
					Device: offer.device, Session: session.Session, Project: session.Label, Permission: permission, Path: session.Path,
					Effort: effort, WhenBusy: string(busy), Busy: !session.Idle || session.Queued > 0, Closed: offer.stale, UpdatedMs: offer.updated.UnixMilli(),
					Disclosure: notice, DeviceId: agentCardIdText(offer.hostId), offer: offer, model: model,
				}
				var shown ComputeDisclosureShown
				if notice != nil {
					shown = notice.shown
				}
				binding, err := json.Marshal([]any{networkId, generation, vault.place.memberId, vault.place.sidecarId, offer.hostId, offer.agentId, session.reviewed(), choice.reviewed(), shown})
				if err != nil {
					return nil, err
				}
				digest := sha256.Sum256(binding)
				choice.Id = hex.EncodeToString(digest[:])
				choices = append(choices, choice)
			}
		}
	}
	return choices, nil
}

// The choice as the person agrees to it, without what its session's turns
// and its device's refreshes change. A closed choice is refused by itself.
func (self *AttachedModelChoice) reviewed() *AttachedModelChoice {
	reviewed := *self
	reviewed.Busy, reviewed.Closed, reviewed.UpdatedMs = false, false, 0
	return &reviewed
}

// No listing is a substitute for reading current policy and the member's
// signed disclosure immediately before a push.
func (self *Sidecar) attachedChoices(ctx context.Context, vault *attachedVault) ([]*AttachedModelChoice, error) {
	identity := self.Identity()
	if identity == nil || identity.SidecarId != vault.place.sidecarId {
		return nil, ErrAgentsUnavailable
	}
	offers, err := vault.offers(ctx)
	if err != nil {
		return nil, err
	}
	if len(offers) == 0 {
		return []*AttachedModelChoice{}, nil
	}
	instructions, err := self.HarnessInstructions(ctx)
	if err != nil {
		return nil, err
	}
	current, ok := any(instructions).(attachedSessionDefaults)
	if !ok || instructions == nil {
		return nil, ErrHarnessConfigUnavailable
	}
	busy, err := current.SessionChoice("")
	if err != nil {
		return nil, err
	}
	notices, err := self.ComputeDisclosures(ctx, "")
	if err != nil && len(offers) > 0 {
		return nil, err
	}
	return attachedChoicesWithDefault(vault, identity.NetworkId, identity.Generation, offers, notices, busy)
}

// Case and punctuation carry no meaning for a spoken model name (§6.4).
func attachedWords(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, text)
}

// A model name, its id or its family and version. Do not use a substring match
// that could turn a request for a different version into a live task.
func (self *AttachedModelChoice) matchesModel(name string) bool {
	word := attachedWords(name)
	if word == "" {
		return false
	}
	return word == attachedWords(self.Model) || HarnessModelNamed(self.Name, name)
}

// What stands before a Claude model's family and version in its id, in
// whichever harness runs it.
const attachedClaudeModelPrefix = "claude-"

// Whether said names the harness model harness/<binary>/<id>: whole, by its
// id, or by its family and version, the id past its binary's own prefix or its
// vendor's (§6.4).
func HarnessModelNamed(model string, said string) bool {
	word := attachedWords(said)
	if word == "" {
		return false
	}
	if model == said {
		return true
	}
	rest, ok := strings.CutPrefix(model, "harness/")
	if !ok {
		return false
	}
	binary, id, ok := strings.Cut(rest, "/")
	if !ok {
		return false
	}
	if word == attachedWords(id) {
		return true
	}
	for _, prefix := range []string{binary + "-", attachedClaudeModelPrefix} {
		if family, prefixed := strings.CutPrefix(id, prefix); prefixed && word == attachedWords(family) {
			return true
		}
	}
	return false
}

// The choices of one harness, or all of them where the caller names none.
func attachedHarnessChoices(choices []*AttachedModelChoice, binary string) []*AttachedModelChoice {
	if binary == "" {
		return choices
	}
	named := []*AttachedModelChoice{}
	for _, choice := range choices {
		if choice.Binary == binary {
			named = append(named, choice)
		}
	}
	return named
}

// One offer is counted once when effort is omitted. Offers list efforts in
// the harness's order, from least to greatest.
func (self *AttachedModelChoice) matchesEffort(effort string) bool {
	efforts := self.model.Efforts
	switch strings.ToLower(effort) {
	case "min":
		return self.Effort == efforts[0]
	case "", "max":
		return self.Effort == efforts[len(efforts)-1]
	default:
		return strings.EqualFold(self.Effort, effort)
	}
}

// The inputs a person, tool or command may supply. No authority, origin,
// permission mode, device identity or taint flag can be supplied in this object.
type attachedStart struct {
	Offer      string            `json:"offer,omitempty"`
	Model      string            `json:"model,omitempty"`
	Task       string            `json:"task"`
	On         string            `json:"on,omitempty"`
	Effort     string            `json:"effort,omitempty"`
	WhenBusy   string            `json:"when_busy,omitempty"`
	Dir        string            `json:"dir,omitempty"`
	ReadOnly   bool              `json:"read_only,omitempty"`
	Disclosure *attachedNoticeId `json:"disclosure,omitempty"`
	// The program whose work a person's run goes on with, from the page they
	// send it from. An agent's run names none: its card says its program.
	Program string `json:"program,omitempty"`
}

// What the app acknowledges for its exact offer.
type attachedNoticeId struct {
	Id      string `json:"id"`
	Version uint32 `json:"version"`
}

// The app uses ids to look up the exact choices it already holds.
type attachedStartResult struct {
	Run     string                 `json:"run,omitempty"`
	Matches []string               `json:"matches,omitempty"`
	Choices []*AttachedModelChoice `json:"choices,omitempty"`
}

var errAttachedStale = errors.New("stale")

// The store did not answer for the session's claim, or the check ended with its
// caller. A task waits for the next pass, and nothing refuses it for that.
var errAttachedUnanswered = fmt.Errorf("%w: the store gave no answer", errAttachedStale)
var errAttachedInput = errors.New("invalid_request")
var errAttachedDisclosure = errors.New("disclosure_required")

// The session takes its next task by another path than when it was listed, as
// once its App's companion waits for one. Nothing else changed, and nothing
// was sent. A choice the person made on the older path reads as any stale one.
var errAttachedMoved = fmt.Errorf("%w", errAttachedStale)

// Another agent sent this task. It reads as any stale one, so the caller
// learns nothing of a task it did not send.
var ErrAttachedTaskOther = fmt.Errorf("%w", errAttachedStale)

// The session takes text only after its turn. The same steer sent as a
// follow_up is accepted.
var ErrAttachedTaskFollowUp = fmt.Errorf("%w", errAttachedInput)

// Every matching session has closed. The names are this release's own
// labels of the harnesses that offered the model, never an offer's text.
type AttachedSessionClosedError struct {
	Harnesses []string
}

// Say which harness to open (Q-HARN-20).
func (self *AttachedSessionClosedError) Error() string {
	return "no open matching session of " + strings.Join(self.Harnesses, ", ")
}

// Narrow the picker without choosing among multiple devices. A stale id is
// never interpreted as a model alias.
func (self *attachedStart) match(choices []*AttachedModelChoice) ([]*AttachedModelChoice, error) {
	matches := []*AttachedModelChoice{}
	previous := []string{}
	if (self.Offer == "") == (self.Model == "") {
		return nil, errAttachedInput
	}
	for _, choice := range choices {
		if self.Offer != "" {
			if choice.Id != self.Offer {
				continue
			}
			if choice.Closed {
				return nil, errAttachedStale
			}
			if self.On != "" || self.Effort != "" {
				return nil, errAttachedInput
			}
			return []*AttachedModelChoice{choice}, nil
		}
		if !choice.matchesModel(self.Model) || !choice.matchesEffort(self.Effort) {
			continue
		}
		if !slices.Contains(previous, choice.Harness) {
			previous = append(previous, choice.Harness)
		}
		if !choice.Closed && (self.On == "" || strings.EqualFold(self.On, choice.Device) || strings.EqualFold(self.On, choice.Project)) {
			matches = append(matches, choice)
		}
	}
	if self.Offer != "" {
		return nil, errAttachedStale
	}
	if len(matches) == 0 {
		if len(previous) > 0 {
			return nil, &AttachedSessionClosedError{Harnesses: previous}
		}
		return nil, errAttachedSession
	}
	return matches, nil
}

// Filter an offer directory by the spoken name and optional selectors.
// A read carries neither the task nor any disclosure acknowledgment.
type attachedSearch struct {
	Model  string `json:"model"`
	Effort string `json:"effort,omitempty"`
	On     string `json:"on,omitempty"`
}

// Shared exact matching for terminal and daemon callers.
func (self *attachedSearch) find(choices []*AttachedModelChoice) ([]*AttachedModelChoice, error) {
	return (&attachedStart{Model: self.Model, Effort: self.Effort, On: self.On}).match(choices)
}

// The sender alone resolves its signed preference. A build without this
// reader cannot silently substitute Auto for an unreadable preference.
type attachedSessionDefaults interface {
	SessionChoice(HarnessWhenBusy) (HarnessWhenBusy, error)
}

// The empty request keeps the review's exact default. In particular,
// explicit Auto overrides a personal Queue preference.
func (self *AttachedModelChoice) busyChoice(explicit string) string {
	if explicit == "" {
		return self.WhenBusy
	}
	return explicit
}
