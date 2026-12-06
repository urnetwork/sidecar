//go:build !ios_extension && !sidecar_http

// The bot's active-agent count (Q-UI-12, AN-14) from verified member cards and status pushes.

package sidecar

import (
	"context"
	"errors"
	"time"
)

// The bot's versioned count across the member's harnesses.
type AgentsState struct {
	Version     int   `json:"v"`
	ActiveCount int64 `json:"active_count"`
}

// The source may have left out some of the member's agents.
var errAgentsStateIncomplete = errors.New("agents: the agent listing may be incomplete")

// Counts recent status pushes by their card's verified writer, at one reading time.
func (self *AgentsClient) State(ctx context.Context) (*AgentsState, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	names, err := self.cardNames(ctx, place)
	if err != nil {
		return nil, err
	}
	// The name scan stops at its limit before filtering any cards.
	if max(self.settings.CardListMaxCount, 1) <= len(names) {
		return nil, errAgentsStateIncomplete
	}
	now := self.clock.Now()
	// Q-UI-12 uses the fixed 15-minute rule across readers. A host can tune its offline display separately.
	maxStatusAge := DefaultSkillSettings().OfflineAfter
	state := &AgentsState{Version: 1}
	alarm := func(version *EvsHistoryVersion) { self.alarm(place.agentsRepoId, version) }
	for _, name := range names {
		card, err := self.readCard(ctx, place, name)
		if errors.Is(err, ErrAgentCardWithheld) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if card.Card == nil || card.Card.Person() || card.Card.IsRetired() {
			continue
		}
		status, err := agentsReadStatus(ctx, place.agentsRepo, place.authority, place.memberId, card.Card, self.settings, now, alarm)
		if err != nil {
			return nil, err
		}
		if status.Status != nil && status.Age < maxStatusAge {
			state.ActiveCount += 1
		}
	}
	return state, nil
}

// Projects the count from a person's authenticated agents.list reply. Verified ages round down to whole seconds,
// which preserves the strict 15-minute boundary. A capped name scan can look shorter if the reader passed over cards.
func (self *AgentList) State() (*AgentsState, error) {
	defaults := DefaultSkillSettings()
	if self == nil || self.Agents == nil || self.More != 0 || self.Cursor != "" || self.UntrustedWithheld != 0 ||
		defaults.CardListMaxCount <= len(self.Agents) {
		return nil, errAgentsStateIncomplete
	}
	maxStatusAgeSeconds := int64(defaults.OfflineAfter / time.Second)
	state := &AgentsState{Version: 1}
	for _, agent := range self.Agents {
		if agent == nil || agent.Stub != nil {
			return nil, errAgentsStateIncomplete
		}
		if agent.Person || agent.Retired != "" || agent.Updated == "" {
			continue
		}
		if agent.StatusAge < 0 {
			return nil, errAgentsStateIncomplete
		}
		if agent.StatusAge < maxStatusAgeSeconds {
			state.ActiveCount += 1
		}
	}
	return state, nil
}
