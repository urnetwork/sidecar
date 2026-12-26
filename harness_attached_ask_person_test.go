//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// A person's models as they stand before anything is set.
type testAttachedPersonsModels struct {
	HarnessContainer
}

func (self testAttachedPersonsModels) sponsorConfig(context.Context) (*MemberHarnessConfigRead, error) {
	return &MemberHarnessConfigRead{}, nil
}

// A person who asks for a model that no open session offers hears which harness ran it before, while their agents' cards
// still say so, and a model nobody ever offered names none.
func TestAttachedPersonHearsWhichHarnessClosed(t *testing.T) {
	core := newTestConnectionServiceWorld(t).core
	settings := *DefaultHarnessSettings()
	settings.container = testAttachedPersonsModels{}
	core.settings.Harness = &settings
	device := core.Identity().SidecarId
	cards := newTestAgentCardsWorld(t)
	cards.members[device], cards.consented[device] = cards.member, true
	client := cards.client(device)
	if _, err := client.Register(t.Context(), &AgentRegisterArgs{Name: "fix", Harness: "claude", Model: "claude-opus-5-5"}); err != nil {
		t.Fatal(err)
	}
	vault := testAttachedVault(t, client)
	_, err := core.startAttachedPerson(t.Context(), vault, &attachedStart{Model: "Opus 5.5", Task: "Fix it"})
	var closed *AttachedSessionClosedError
	if !errors.As(err, &closed) || !slices.Equal(closed.Harnesses, []string{"Claude Code"}) {
		t.Fatalf("the refusal of a model whose sessions closed is %v", err)
	}
	if _, err := core.startAttachedPerson(t.Context(), vault, &attachedStart{Model: "Opus 4", Task: "Fix it"}); !errors.Is(err, errAttachedSession) {
		t.Fatalf("the refusal of a model nobody offered is %v", err)
	}
}
