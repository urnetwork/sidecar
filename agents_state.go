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

// The count and its first possible change due to age alone.
type agentsStateObservation struct {
	state     AgentsState
	expiresAt time.Time
}

// The source could not verify an exact count of the member's active agents.
var errAgentsStateIncomplete = errors.New("agents: the active count could not be verified")

// Counts recent status pushes by their card's verified writer, at one reading time.
func (self *AgentsClient) State(ctx context.Context) (*AgentsState, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	observation, err := self.observeState(ctx, place, time.Time{})
	if err != nil {
		return nil, err
	}
	return &observation.state, nil
}

// Reads the verified count and nearest expiry at now. A zero time samples the clock after listing the names.
func (self *AgentsClient) observeState(ctx context.Context, place *agentsPlace, now time.Time) (*agentsStateObservation, error) {
	names, err := self.cardNames(ctx, place)
	if err != nil {
		return nil, err
	}
	// The name scan stops at its limit before filtering any cards.
	if max(self.settings.CardListMaxCount, 1) <= len(names) {
		return nil, errAgentsStateIncomplete
	}
	if now.IsZero() {
		now = self.clock.Now()
	}
	// Q-UI-12 uses the fixed 15-minute rule across readers. A host can tune its offline display separately.
	maxStatusAge := DefaultSkillSettings().OfflineAfter
	observation := &agentsStateObservation{state: AgentsState{Version: 1}}
	alarm := func(version *EvsHistoryVersion) { self.alarm(place.agentsRepoId, version) }
	for _, name := range names {
		card, err := self.readCard(ctx, place, name)
		if errors.Is(err, ErrAgentCardWithheld) {
			return nil, errAgentsStateIncomplete
		}
		if err != nil {
			return nil, err
		}
		if card.Card == nil || card.Card.Person() || card.Card.IsRetired() {
			continue
		}
		source := &agentsStateStatusRepo{AgentsRepoAccess: place.agentsRepo}
		status, err := agentsReadStatus(ctx, source, place.authority, place.memberId, card.Card, self.settings, now, alarm)
		if err != nil {
			return nil, err
		}
		if !source.resolved(status) {
			return nil, errAgentsStateIncomplete
		}
		if status.Status != nil && status.Age < maxStatusAge {
			observation.state.ActiveCount += 1
			expiresAt := status.Time.Add(maxStatusAge)
			if observation.expiresAt.IsZero() || expiresAt.Before(observation.expiresAt) {
				observation.expiresAt = expiresAt
			}
		}
	}
	return observation, nil
}

// Captures the history used by one status read for the count's completeness check.
type agentsStateStatusRepo struct {
	AgentsRepoAccess
	history *EvsHistory
	absent  bool
}

// Records the verified path history, including a path that EVS found absent.
func (self *agentsStateStatusRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	history, err := self.AgentsRepoAccess.History(ctx, args)
	if history == nil && err == nil {
		return nil, errAgentsStateIncomplete
	}
	self.history, self.absent = history, errors.Is(err, ErrEvsPathAbsent)
	return history, err
}

// An absent status requires every version to have been judged. A selected status only needs the verified history
// through that version, which can precede an older gap or limit.
func (self *agentsStateStatusRepo) resolved(status *AgentStatusRead) bool {
	if self.absent {
		return true
	}
	versions := self.history.Versions
	if status.Status == nil {
		// A scan limit or unavailable content can stop the status reader before it passes over every version.
		return self.history.Whole && len(status.PassedOver) == len(versions)
	}
	if self.history.Whole {
		return true
	}
	selectedIndex := len(status.PassedOver)
	if len(versions) <= selectedIndex {
		return false
	}
	// Partial history omits the creation's signed base. Require adjacent versions through the selected status.
	for i, passedVersion := range status.PassedOver {
		newer, older := versions[i], versions[i+1]
		// A creation steps back to the previous life's removal. A replacement or removal steps back to a file.
		if newer.Version != passedVersion || newer.Version == 0 || older.Version != newer.Version-1 ||
			newer.Created != older.Removed {
			return false
		}
	}
	return versions[selectedIndex].Version == status.Version
}
