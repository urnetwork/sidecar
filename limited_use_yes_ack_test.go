//go:build !ios_extension && !sidecar_http && !js

// Who gives a yes for one session (limited_use_yes.go), on the test vault of disclosure_ack_test.go, which no js build has.

package sidecar

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// The yes is the person's own confirmed act on an approval-capable device: never an agent's, MCP's, an automatic
// approval's or a read-only device's, and never for the company's text, which names no session. A new one drops those of
// sessions long over and keeps every other acknowledgment.
func TestLimitedUseYesOnlyByPerson(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	session := NewId()
	id := limitedUseYesId(ProviderKeyAnthropic, session)
	for name, args := range map[string]*ComputeDisclosureAckArgs{
		"MCP":                {Id: id, Version: 1, Origin: SidecarActMcp},
		"a hook":             {Id: id, Version: 1, Origin: SidecarActHook},
		"an unconfirmed act": {Id: id, Version: 1, Origin: SidecarActUnconfirmed},
		"an agent's shell":   {Id: id, Version: 1, Origin: SidecarActConfirmed, HarnessAncestor: true},
	} {
		if err := world.acks.Ack(t.Context(), args); !errors.Is(err, ErrDisclosureAckRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	readOnly := world.acksOf(t, world.config.storeOf(t, world.config.readOnly))
	if err := readOnly.Ack(t.Context(), testDisclosureConfirmed(id, 1)); !errors.Is(err, ErrDisclosureAckRefused) {
		t.Errorf("a read-only device: %v", err)
	}
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed("limited:anthropic", 1)); !errors.Is(err, ErrComputeDisclosureNotCarried) {
		t.Errorf("a yes for no session: %v", err)
	}
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed(id, 2)); !errors.Is(err, ErrDisclosureChanged) {
		t.Errorf("another version: %v", err)
	}
	if world.config.vault.writeCount != 0 {
		t.Fatalf("a refused act wrote %d times", world.config.vault.writeCount)
	}
	if computeNetworkDisclosureCovers(ComputeDisclosureId{Family: ComputeDisclosureFamilyLimitedUse, Slug: strings.TrimPrefix(id, limitedUseYesPrefix)}) || !computeDisclosurePersonal(id) {
		t.Error("a network's acknowledgment stands for a person's yes")
	}

	old, recent := session, session
	copy(old[:6], testLimitedUseMillisBytes(limitedUseYesSessionMillis(session)-(limitedUseYesKeep+time.Hour).Milliseconds()))
	copy(recent[:6], testLimitedUseMillisBytes(limitedUseYesSessionMillis(session)-(limitedUseYesKeep-time.Hour).Milliseconds()))
	oldId, recentId := limitedUseYesId(ProviderKeyOpenAi, old), limitedUseYesId(ProviderKeyAnthropic, recent)
	for _, heldId := range []string{"inference:engy", oldId, recentId, id} {
		if err := world.acks.Ack(t.Context(), testDisclosureConfirmed(heldId, 1)); err != nil {
			t.Fatalf("%s: %v", heldId, err)
		}
	}
	read, err := world.acks.Read(t.Context())
	if err != nil || len(read.Versions) != 3 || read.Versions[oldId] != 0 || read.Versions[recentId] != 1 || read.Versions[id] != 1 || read.Versions["inference:engy"] != 1 {
		t.Errorf("held %v, %v", read, err)
	}
}

// millis as an id's first six bytes.
func testLimitedUseMillisBytes(millis int64) []byte {
	return []byte{byte(millis >> 40), byte(millis >> 32), byte(millis >> 24), byte(millis >> 16), byte(millis >> 8), byte(millis)}
}
