//go:build js && wasm && sidecar_page && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
)

// The enrolled page has no file-name authority. Even a held link in a
// matching turn cannot contribute a name to a query or its answer.
func (self *Sidecar) sessionMemberFileSearch() func(*Id) sessionSearchFileMatcher {
	return nil
}

// QD-2118. The key origin searches held text only for the current member and
// returns just the run headers T9 renders. Keep partial histories, vault and
// writer ids, body text and trees on this side of the signed delivery check.
func encodeMemberSessionSearch(result *SessionSearchResult) ([]byte, error) {
	if result == nil {
		return nil, errSessionSearchSnapshot
	}
	type entry struct {
		Run   Id     `json:"run"`
		Label string `json:"agent_label,omitempty"`
		Model string `json:"model,omitempty"`
		Last  int64  `json:"last_millis"`
		Open  bool   `json:"open,omitempty"`
	}
	entries := make([]entry, 0, len(result.Runs))
	for _, row := range result.Runs {
		if row == nil || row.RunId == (Id{}) {
			return nil, errSessionSearchSnapshot
		}
		entries = append(entries, entry{Run: row.RunId, Label: row.AgentLabel, Model: row.Model, Last: row.LastMillis, Open: row.Open})
	}
	return json.Marshal(struct {
		Runs       []entry `json:"runs"`
		Incomplete bool    `json:"incomplete"`
	}{Runs: entries, Incomplete: result.Incomplete != nil})
}

// Searches held text alone (QD-2118): the page reads the text of a session only when the person opens it.
func (self *SessionStorage) searchForPerson(ctx context.Context, filter *SessionSearchFilter, scope *sessionSearchScope) (*SessionSearchResult, sessionSearchWitness, error) {
	return self.search(ctx, filter, scope)
}
