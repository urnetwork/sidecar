//go:build !ios_extension && !sidecar_http

// The events a whole session proposed (calendar_offer.go), read from its record.

package sidecar

import (
	"context"
	"encoding/json"
)

// One proposed event of a session, with what the person answered.
type CalendarRunOffer struct {
	*CalendarOffer
	RunId      Id
	ToolCallId string
	// a CalendarOffer* answer, "" for none
	State string
}

// The events that the session's agent proposed, in the order it did. The session is text of the run: the caller asks
// first whether whoever is behind the call may read it.
func (self *Sidecar) CalendarRunOffers(ctx context.Context, runId Id) ([]*CalendarRunOffer, error) {
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	reader := record.SessionReader()
	vaultId, err := reader.VaultId()
	if err != nil {
		return nil, err
	}
	view, err := reader.Open(ctx, vaultId, runId)
	if err != nil {
		return nil, err
	}
	uidAnswers, err := self.CalendarOfferAnswers().All(ctx)
	if err != nil {
		return nil, err
	}
	return calendarOffersOfView(view, uidAnswers), nil
}

// The events that one session proposed, each once, read from its valid record items with the person's answers beside them.
func calendarOffersOfView(view *SessionRunView, uidAnswers map[string]*CalendarOfferAnswer) []*CalendarRunOffer {
	offers, seen := []*CalendarRunOffer{}, map[string]bool{}
	for _, node := range view.Nodes {
		itemNode, ok := view.itemOf(node)
		if !ok || node.Invalid != nil || itemNode.Invalid != nil {
			continue
		}
		item, err := sessionItemRestore(itemNode.Body.GetItem(), itemNode.Body.GetParts(), itemNode.PartBytes, sessionPartRestoreDisplay)
		if err != nil {
			continue
		}
		entry := struct {
			Message struct {
				Role       HarnessPiRole   `json:"role"`
				ToolCallId string          `json:"toolCallId"`
				ToolName   string          `json:"toolName"`
				Details    json.RawMessage `json:"details"`
			} `json:"message"`
		}{}
		result := &CalendarWriteResult{}
		if json.Unmarshal(item, &entry) != nil || entry.Message.Role != HarnessPiRoleToolResult || entry.Message.ToolName != CalendarToolAdd ||
			json.Unmarshal(entry.Message.Details, result) != nil {
			continue
		}
		for _, offer := range CalendarOffersOf(view.RunId, entry.Message.ToolCallId, result) {
			// a session whose context was written again holds a call twice
			if seen[offer.Uid] {
				continue
			}
			seen[offer.Uid] = true
			state := ""
			if answer := uidAnswers[offer.Uid]; answer != nil {
				state = answer.State
			}
			offers = append(offers, &CalendarRunOffer{CalendarOffer: offer, RunId: view.RunId, ToolCallId: entry.Message.ToolCallId, State: state})
		}
	}
	return offers
}
