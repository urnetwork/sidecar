//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

package sidecar

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"
)

// The addresses of a change reach the daemon by their people's ids, and what names no id is refused.
func TestDaemonTeamAddressesCrossByTheirIds(t *testing.T) {
	// with letters in it, so that it has two spellings
	first, second := testConfigId("a person"), NewId()
	for _, addresses := range []DaemonTeamAddresses{nil, {first: "priya@team.example", second: ""}} {
		sent, err := json.Marshal(&DaemonTeamRightsParams{Rights: []string{}, Addresses: addresses})
		if err != nil {
			t.Fatal(err)
		}
		read := &DaemonTeamRightsParams{}
		if err := json.Unmarshal(sent, read); err != nil || !maps.Equal(read.Addresses, addresses) || (read.Addresses == nil) != (addresses == nil) {
			t.Errorf("%s reads %v, %v", sent, read.Addresses, err)
		}
	}
	if err := json.Unmarshal([]byte(`{"addresses":{"priya":"priya@team.example"}}`), &DaemonTeamChangeSignParams{}); err == nil {
		t.Error("a name that is no id was taken")
	}
	twice := `{"addresses":{"` + first.String() + `":"priya@team.example","` + strings.ToUpper(first.String()) + `":"sam@team.example"}}`
	if err := json.Unmarshal([]byte(twice), &DaemonTeamRightsParams{}); err == nil {
		t.Error("one person with two addresses was taken")
	}
}
