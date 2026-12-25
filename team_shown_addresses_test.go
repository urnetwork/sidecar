package sidecar

import (
	"encoding/json"
	"maps"
	"testing"
)

// The addresses that a page showed reach the daemon and are read there as they were sent; a name that is no id is refused.
func TestTeamShownAddressesCrossJson(t *testing.T) {
	type call struct {
		Addresses TeamShownAddresses `json:"addresses,omitempty"`
	}
	for _, sent := range []call{{}, {Addresses: TeamShownAddresses{NewId(): "ada@team.example", NewId(): ""}}} {
		sentJson, err := json.Marshal(&sent)
		if err != nil {
			t.Fatal(err)
		}
		read := call{}
		if err := json.Unmarshal(sentJson, &read); err != nil || !maps.Equal(read.Addresses, sent.Addresses) {
			t.Errorf("%s: read %v, %v", sentJson, read.Addresses, err)
		}
	}
	if err := json.Unmarshal([]byte(`{"addresses":{"ada":"ada@team.example"}}`), &call{}); err == nil {
		t.Error("a person without an id")
	}
}
