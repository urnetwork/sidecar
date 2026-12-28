//go:build !ios_extension && !sidecar_http && !js

// What becomes of a long text that is journaled before this device knows its store, and of one that the record doesn't
// hold as its run is reopened (session_cap.go, harness_record.go).

package sidecar

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A new network's first run begins before the store in use is known. Its bodies wait here, and none of its parts is left
// out: a run whose system message lacks a section can't go on after the app's next start.
func TestSessionPartsAreKeptWhileTheStoreIsUnknown(t *testing.T) {
	known := false
	caps := &SessionCaps{sources: &SessionCapSources{storeSelection: func() (StorageMode, uint64) {
		if known {
			return StorageModeIsland, 1
		}
		return "", 0
	}}}
	if !caps.holds(Id{}) || !caps.Capped() || caps.partCapped(1<<20) {
		t.Errorf("unknown: holds %t, capped %t, a part capped %t", caps.holds(Id{}), caps.Capped(), caps.partCapped(1<<20))
	}
	known = true
	caps.state = &SessionCapState{StoreSize: SessionStoreSizeCap, AtNetworkCap: true, selection: 1}
	caps.capped = true
	if !caps.holds(Id{}) || !caps.partCapped(1) {
		t.Errorf("at the cap: holds %t, a part capped %t", caps.holds(Id{}), caps.partCapped(1))
	}
}

func TestHarnessReopensAnEntryWithoutAPartsText(t *testing.T) {
	kept, lost := strings.Repeat("kept ", 100), strings.Repeat("lost ", 100)
	partOf := func(pointer string, text string) *protocol.SessionPart {
		digest := sha256.Sum256([]byte(text))
		return &protocol.SessionPart{Pointer: pointer, Sha256: digest[:], Size: uint64(len(text))}
	}
	parts := []*protocol.SessionPart{partOf("/message/sections/base", kept), partOf("/message/sections/skill", lost)}
	parts[1].Omitted = true
	item, err := CanonicalJson([]byte(`{"id":"00000001","message":{"role":"system","sections":{"base":"","skill":"","style":"short"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	value, err := sessionItemDecode(item)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range parts {
		if err := SessionPointerSet(value, part.Pointer, SessionPartRefOf(part)); err != nil {
			t.Fatal(err)
		}
	}
	if item, err = json.Marshal(value); err != nil {
		t.Fatal(err)
	}
	held := &SessionReadNode{Body: &protocol.SessionEntryBody{Item: item, Parts: parts}, PartBytes: map[string][]byte{parts[0].Pointer: []byte(kept)}}
	restored, err := SessionItemRestore(item, parts, held.PartBytes)
	if err != nil {
		t.Fatal(err)
	}
	marked, err := harnessTextPartsMarked(restored, held)
	if err != nil {
		t.Fatal(err)
	}
	entry := &struct {
		Message struct {
			Sections map[string]string `json:"sections"`
		} `json:"message"`
	}{}
	if err := json.Unmarshal(marked, entry); err != nil {
		t.Fatalf("a section is no text: %v in %s", err, marked)
	}
	if sections := entry.Message.Sections; sections["base"] != kept || sections["style"] != "short" || sections["skill"] != SessionPartMarker(parts[1]) {
		t.Errorf("the sections read %v", sections)
	}
}
