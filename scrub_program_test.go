//go:build !ios_extension && !sidecar_http

// A synthetic editor has no model, router, archive publication or network.
package sidecar

import (
	"bytes"
	"crypto/rand"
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
