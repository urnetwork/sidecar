//go:build !ios_extension && !sidecar_http

// The vault's offers/<device>.json (§7.12). Every read checks the path,
// committed signer, current consent, direct provenance and session card.
// A session name only has meaning under that particular device.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A model available to this login, with efforts ordered from low to high.
type attachedModel struct {
	Id      string   `json:"id"`
	Name    string   `json:"name"`
	Efforts []string `json:"efforts"`
	By      string   `json:"by"`
}

// One open session as the device advertises it to the same member.
type attachedSession struct {
	Session     string           `json:"session"`
	Harness     string           `json:"harness"`
	Version     string           `json:"version"`
	Label       string           `json:"label"`
	Agent       AgentName        `json:"agent"`
	Idle        bool             `json:"idle"`
	Queued      int              `json:"queued"`
	Permissions string           `json:"permissions,omitempty"`
	Path        string           `json:"path"`
	Models      []*attachedModel `json:"models"`
}

// The entire versionless file replaced by the device at each refresh.
type attachedOffersFile struct {
	V        int                `json:"v"`
	Device   string             `json:"device"`
	Updated  string             `json:"updated"`
	Sessions []*attachedSession `json:"sessions"`
}

// A session verified against its current agent card and device admission.
type attachedOffer struct {
	hostId  Id
	agentId Id
	device  string
	updated time.Time
	stale   bool
	session *attachedSession
}

// The session selector carried by a run request.
func (self *attachedOffer) name() string {
	return agentCardIdText(self.hostId) + "/" + self.session.Session
}

// The session as the person agrees to it. A device rewrites its offers at
// each turn's start and end (D-HARN-21), and a task to a session that became
// busy waits or goes by its when_busy (D-HARN-24), so a turn changes nothing
// that was agreed to.
func (self *attachedSession) reviewed() *attachedSession {
	reviewed := *self
	reviewed.Idle, reviewed.Queued = false, 0
	return &reviewed
}

// Check the complete session shape before publishing or using a model.
func (self *attachedSession) valid(settings *SkillSettings) bool {
	word := func(text string) bool {
		return strings.TrimSpace(text) != "" && len(text) <= settings.CardFieldMaxByteCount && checkAgentMessageSubject(text, settings.CardFieldMaxByteCount) == nil
	}
	if self == nil || !word(self.Session) || strings.Contains(self.Session, "/") || attachedDisplayName(self.Harness) == "" ||
		!word(self.Version) || !word(self.Label) || !word(self.Path) || self.Queued < 0 || self.Queued > settings.Attached.QueueMaxCount ||
		self.Permissions != "" && !word(self.Permissions) || len(self.Models) == 0 {
		return false
	}
	if _, err := ParseAgentName(string(self.Agent), settings); err != nil {
		return false
	}
	seenModelIds := map[string]bool{}
	for _, model := range self.Models {
		if model == nil || !word(model.Id) || strings.Contains(model.Id, "/") || seenModelIds[model.Id] || !word(model.Name) ||
			!slices.Contains([]string{"turn", "subagent", "hook", "current"}, model.By) || len(model.Efforts) == 0 {
			return false
		}
		seenModelIds[model.Id] = true
		seenEfforts := map[string]bool{}
		for _, effort := range model.Efforts {
			if !word(effort) || seenEfforts[effort] {
				return false
			}
			seenEfforts[effort] = true
		}
	}
	return true
}

// One verified network and its standing member vault, obtained anew before use.
type attachedVault struct {
	vaultId Id
	place   *agentsPlace
	agents  *AgentsClient
	repo    AgentsRepoAccess
	paths   *attachedPathManifest
	// a harness's words with each value the person hides from their history as its marker, read whole before they are cut
	// (DESIGN-COMPUTE §37.8's cut row); nil hides none
	redact func(text string) string
	// what the device's own file is dated by and the files read are judged by, the sequencer's time as every device of the
	// person reads it (statementClock); nil is the client's clock
	fileClock Clock
	// where the member's me reads answers, once person found it
	personName   AgentName
	personRepoId Id
}

// The name and repo at which the member's me reads answers, none where its card names no repo. Finding them reads
// every card the member has, and a list of runs asks for each run, so a vault finds them once.
func (self *attachedVault) person(ctx context.Context) (AgentName, Id) {
	if self.personRepoId == (Id{}) {
		self.personName, self.personRepoId = self.agents.personRepo(ctx, self.place, self.agents.cardReader(ctx, self.place))
	}
	return self.personName, self.personRepoId
}

// Only a person's untagged consented devices and their agents' enclave ask
// for a run (§7.12). Say so before any question of vaults or models: a tagged
// runner has no member of its own, whatever its network allows.
func (self *AgentsClient) attachedOwner() error {
	sidecarId, err := self.args.Self()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrAgentsUnavailable, err)
	}
	authority, err := self.args.Authority()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrAgentsUnavailable, err)
	}
	memberId, _ := authority.MemberOf(sidecarId)
	if place := (&agentsPlace{sidecarId: sidecarId, authority: authority, memberId: memberId}); !place.attachedWriter(sidecarId, true) {
		return errAttachedOwner
	}
	return nil
}

// Open the vault belonging to the live member, or to an admitted agents’ enclave’s sponsor.
func (self *Sidecar) attachedVault() (*attachedVault, error) {
	agents, err := self.AgentsClient()
	if err != nil {
		return nil, err
	}
	if err := agents.attachedOwner(); err != nil {
		return nil, err
	}
	place, err := agents.placeWithRepo()
	if err != nil {
		return nil, err
	}
	authority, ok := place.authority.(*agentsStateAuthority)
	if !ok || !place.attachedWriter(place.sidecarId, true) {
		return nil, ErrAgentsUnavailable
	}
	id, ok := NewRecordAuthView(authority.state).Vault(place.memberId)
	if !ok {
		return nil, ErrHarnessConfigNoVault
	}
	repo := agents.args.Repo(id)
	if repo == nil {
		return nil, ErrAgentsUnavailable
	}
	paths, err := parseAttachedPaths(attachedRelease)
	if err != nil {
		return nil, err
	}
	return &attachedVault{vaultId: id, place: place, agents: agents, repo: repo, paths: paths, redact: self.attachedRedact, fileClock: self.offerFileClock()}, nil
}

// The sequencer's time, which every device of the person reads alike (statementClock), or the agents' own clock where a
// test gave them one (SkillSettings.SetClockForTest): the time that passes there passes for the files too.
func (self *Sidecar) offerFileClock() Clock {
	if self.settings != nil && self.settings.Skill != nil && self.settings.Skill.clock != nil {
		return self.settings.Skill.clock
	}
	return self.statementClock()
}

// The time the offer files go by (fileClock).
func (self *attachedVault) fileTime() time.Time {
	if self.fileClock == nil {
		return self.agents.clock.Now()
	}
	return self.fileClock.Now()
}

// attachedVault.redact on this Sidecar. Where the check cannot be made nothing of text is left but the marker that says so,
// since no words at all would read as a run that said nothing.
func (self *Sidecar) attachedRedact(text string) string {
	unavailable, _ := scrubUnavailable([]byte(text))
	list, err := self.appliedRedactions()
	if err != nil {
		return string(unavailable)
	}
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, rand.Reader)
	if err != nil {
		return string(unavailable)
	}
	return check.RedactText(text, nil, nil, nil)
}

// The one vault path this daemon may replace.
func attachedFilePath(hostId Id) string {
	return "offers/" + agentCardIdText(hostId) + ".json"
}

// Refuse a format downgrade before the write. Empty sessions replace the
// device's file when its last relay closes.
func (self *attachedVault) publish(ctx context.Context, device string, sessions []*attachedSession) error {
	settings := self.agents.settings
	if !self.place.attachedWriter(self.place.sidecarId, false) || device == "" ||
		checkAgentMessageSubject(device, settings.SubjectCharCount) != nil {
		return errAttachedSession
	}
	if repo, ok := self.repo.(*EvsRepo); ok && !repo.client.Format2Admitted() {
		return ErrEvsFormatUnsupported
	}
	seenSessions := map[string]bool{}
	for _, session := range sessions {
		if !session.valid(settings) || seenSessions[session.Session] || self.paths == nil || !self.paths.enabled(session.Harness, session.Version, session.Path) {
			return errAttachedSession
		}
		seenSessions[session.Session] = true
		card, err := self.agents.readCard(ctx, self.place, session.Agent)
		if err != nil || card == nil || card.Card == nil || card.Card.IsRetired() || card.Card.SidecarId != self.place.sidecarId {
			return errAttachedSession
		}
	}
	if sessions == nil {
		sessions = []*attachedSession{}
	}
	data, err := json.Marshal(&attachedOffersFile{V: 1, Device: device, Updated: agentCardTimeText(self.fileTime()), Sessions: sessions})
	if err != nil || len(data) > settings.Attached.OfferMaxByteCount {
		return errAttachedSession
	}
	_, err = self.repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{{
		Path: attachedFilePath(self.place.sidecarId), Content: bytes.NewReader(data),
		Options: &EvsWriteOptions{Versioning: EvsVersioningOff},
	}}, insists: true})
	return err
}

// Read the standing files of admitted devices, omitting malformed or expired offers.
func (self *attachedVault) offers(ctx context.Context) ([]*attachedOffer, error) {
	repo := evsLooked(ctx, self.repo)
	listing, err := repo.List(ctx, &EvsReadArgs{Path: "offers", NoWait: true})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	offers := []*attachedOffer{}
	for i, entry := range listing.Entries {
		if i >= self.agents.settings.CardListMaxCount {
			return nil, errAttachedSession
		}
		if entry == nil {
			continue
		}
		text, ok := strings.CutSuffix(string(entry.Name), ".json")
		if !ok {
			continue
		}
		hostId, err := parseAgentCardId(text, "device", false)
		if err != nil || !self.place.attachedWriter(hostId, false) {
			continue
		}
		buffer := &harnessConfigBuffer{maxByteCount: self.agents.settings.Attached.OfferMaxByteCount}
		info, err := repo.ReadHead(ctx, &EvsReadArgs{Path: attachedFilePath(hostId), Provenance: true, NoWait: true,
			MaxByteCount: int64(self.agents.settings.Attached.OfferMaxByteCount)}, buffer)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		offers = append(offers, self.readOffers(ctx, hostId, info, buffer.data)...)
	}
	return offers, nil
}

// Tie the signed push to its filename and validate the sessions independently of display text.
func (self *attachedVault) readOffers(ctx context.Context, hostId Id, info *EvsFileInfo, data []byte) []*attachedOffer {
	if info == nil || info.SignerSidecarId != hostId || info.Path != attachedFilePath(hostId) ||
		info.Versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) || info.Provenance == nil ||
		info.Provenance.State != EvsProvenanceUnattributed || info.Provenance.AgentId != nil || info.Provenance.Tainted ||
		info.Provenance.Imported || info.Provenance.LimitedUse || info.Provenance.Refused || !self.place.attachedWriter(hostId, false) {
		return nil
	}
	settings := self.agents.settings
	file := &attachedOffersFile{}
	if len(data) > settings.Attached.OfferMaxByteCount || jsonv2.Unmarshal(data, file, jsonv2.RejectUnknownMembers(true)) != nil ||
		file.V != 1 || strings.TrimSpace(file.Device) == "" || checkAgentMessageSubject(file.Device, settings.SubjectCharCount) != nil {
		return nil
	}
	updated, err := parseAgentCardTime(file.Updated, "updated", false)
	// The writer's clock is not this device's where neither has read the sequencer's yet or an older build wrote the file,
	// and one a little ahead had every session of its device gone after each write. A file from ahead is as old as it is
	// far from now, so one a clock dates wrongly still greys and goes.
	age := self.fileTime().Sub(updated).Abs()
	if err != nil || age >= settings.Attached.OfferExpiry {
		return nil
	}
	offers := []*attachedOffer{}
	seenSessions := map[string]bool{}
	for _, session := range file.Sessions {
		if !session.valid(settings) || seenSessions[session.Session] {
			return nil
		}
		seenSessions[session.Session] = true
		if self.paths == nil || !self.paths.enabled(session.Harness, session.Version, session.Path) {
			continue
		}
		read, err := self.agents.readCard(ctx, self.place, session.Agent)
		if err != nil || read == nil || read.Card == nil || read.Card.IsRetired() || read.Card.SidecarId != hostId || read.Card.Person() {
			continue
		}
		offers = append(offers, &attachedOffer{hostId: hostId, agentId: read.Card.AgentId, device: file.Device, updated: updated,
			stale: age >= settings.Attached.OfferStale, session: session})
	}
	return offers
}
