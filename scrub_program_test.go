//go:build !ios_extension && !sidecar_http

// A synthetic editor has no model, router, archive publication or network.
package sidecar

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

// Current history, a denied stale enrollment, and a new personal list.
func TestScrubProgramHistory(t *testing.T) {
	owner, instance, _ := newIdentityTestSidecar(t)
	owner.instance = instance
	network := owner.Identity().NetworkId
	owner.networkId = &network
	owner.records.networkId = &network
	list := newTestRedactionList(t, nil, 111)
	owner.records.redactions = list
	if _, err := list.Redact([]byte("orchard")); err != nil {
		t.Fatal(err)
	}
	item := []byte(`{"role":"user","content":"orch\u0061rd","encrypted_reasoning":"opaque"}`)
	clean, n, err := owner.programHistoryText(item)
	if err != nil || n != 2 || !bytes.Contains(clean, []byte("[REDACTED:")) || bytes.Contains(clean, []byte("opaque")) || bytes.Contains(clean, []byte("orchard")) {
		t.Fatal("editor saw an unprojected node")
	}
	if text, _, err := owner.programHistoryText([]byte(`{"role":1,"role":2}`)); err == nil || text != nil {
		t.Fatal("accepted an ambiguous node")
	}
	args := &HarnessArgs{}
	if !owner.programEditorRedactions(args) || args.Redactions == nil {
		t.Fatal("no live projection")
	}
	check, err := NewScrubLiveCheck(args.Redactions, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if text := check.RedactText("orchard", nil, nil, nil); !bytes.Contains([]byte(text), []byte("[REDACTED:")) {
		t.Fatal("missing editor mask")
	}
	owner.records.redactions = newTestRedactionList(t, nil, 112)
	if text := check.RedactText("orchard", nil, nil, nil); text != "[REDACTED:list-unavailable]" {
		t.Fatal("editor followed a different enrollment")
	}
	owner.records.redactions = newTestRedactionList(t, &testRedactionListStore{fail: ErrSidecarStoreLocked}, 113)
	if owner.programEditorRedactions(&HarnessArgs{}) {
		t.Fatal("accepted a locked editor")
	}
	if text, _, err := owner.programHistoryText(item); err == nil || text != nil {
		t.Fatal("showed history while locked")
	}
}

// Normalization belongs to the public exporter. A per-owner marker hidden
// in an encoded word or an incomplete seal must never survive that pass.
func TestScrubProgramHistoryMarker(t *testing.T) {
	owner, instance, _ := newIdentityTestSidecar(t)
	owner.instance = instance
	network := owner.Identity().NetworkId
	owner.networkId = &network
	owner.records.networkId = &network
	list := newTestRedactionList(t, nil, 114)
	owner.records.redactions = list
	plain := []byte("keep [removed] here")
	if owner.programHistoryUnsafeMarker(plain) {
		t.Fatal("refused a normalized archive")
	}
	for _, spelling := range []string{
		"[REDACTED]", "[REDACTED", "[REDACTED:token]", "[REDACTED:token:1234abcd]",
		"%5BREDACTED%3Akey%5D", "\u005bREDACTED:token:1234abcd\u005d",
		base64.StdEncoding.EncodeToString([]byte("%5BREDACTED%3Akey%5D")),
	} {
		if !owner.programHistoryUnsafeMarker([]byte(spelling)) {
			t.Fatal("accepted a private archive marker")
		}
	}
	view, err := list.List()
	if err != nil || len(view.Asks) != 0 || len(view.Entries) != 0 {
		t.Fatal("archive inspection changed the list")
	}
	owner.records.redactions = newTestRedactionList(t, &testRedactionListStore{fail: ErrSidecarStoreLocked}, 115)
	if !owner.programHistoryUnsafeMarker(plain) || !(*Sidecar)(nil).programHistoryUnsafeMarker(plain) {
		t.Fatal("accepted a marker check without an authenticated readable list")
	}
}
