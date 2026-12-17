//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
)

// Registers the local agent cards as a source of compute labels.
func init() {
	registerComputeLabelSources(agentsComponentName, func(sidecar *Sidecar, sources *ComputeLabelSources) error {
		sources.Agents = func(ctx context.Context) (map[Id]*ComputeAgentCard, error) {
			client, err := sidecar.AgentsClient()
			if err != nil {
				return nil, err
			}
			return client.computeAgentCards(ctx)
		}
		return nil
	})
}

// The signed agent cards this member can read, including retired agents
// that still appear on past charges. Trust comes from the card's own version.
func (self *AgentsClient) computeAgentCards(ctx context.Context) (map[Id]*ComputeAgentCard, error) {
	place, err := self.placeWithRepo()
	if errors.Is(err, ErrAgentsRepoAbsent) || errors.Is(err, ErrAgentReposOff) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cards, err := self.cardsAt(ctx, place, true)
	if err != nil {
		return nil, err
	}
	agentIdCards := map[Id]*ComputeAgentCard{}
	ambiguousIds := map[Id]bool{}
	for _, view := range cards {
		card := view.Card
		if card == nil || card.Person() || card.AgentId == (Id{}) || ambiguousIds[card.AgentId] {
			continue
		}
		if _, found := agentIdCards[card.AgentId]; found {
			delete(agentIdCards, card.AgentId)
			ambiguousIds[card.AgentId] = true
			continue
		}
		memberId := place.memberId
		trusted := agentsTextTrusted(place.authority, memberId, view.WriterSidecarId, view.Provenance)
		label := &ComputeAgentCard{Name: string(card.Name), MemberId: &memberId, Trusted: trusted}
		if !trusted {
			label.Writer = self.writerLabel(view.WriterSidecarId)
		}
		agentIdCards[card.AgentId] = label
	}
	return agentIdCards, nil
}
