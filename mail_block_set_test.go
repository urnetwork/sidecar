//go:build !ios_extension

// Check what the receiver learns from the block set and how it handles rotation and capacity.
package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Keep raw sender information private when the blocking key changes.
func TestMailBlockSetPrivacyAndRotation(t *testing.T) {
	mailbox := NewId()
	senders := []mailBlockSender{{Kind: "list", Value: "list.example"}, {Kind: "address", Value: "member+list@example.org"}, {Kind: "domain", Value: "spam.example"}}
	key := bytes.Repeat([]byte{0x35}, mailBlockKeySize)
	set, err := newMailBlockSet(DefaultMailBlockSettings(), mailbox, key, 1, senders)
	if err != nil || !set.valid() || !set.Active || len(set.Tags) != 64*16 {
		t.Fatalf("initial set %v", err)
	}
	encoded, err := json.Marshal(set)
	if err != nil || bytes.Contains(encoded, []byte("example")) {
		t.Fatal("plaintext sender in receiver data")
	}
	if !set.blocksAddress("MEMBER+LIST@EXAMPLE.ORG") || set.blocksAddress("member@example.org") || !set.blocksAddress("hello@deep.sub.spam.example") || set.blocksAddress("hello@notspam.example") {
		t.Fatal("normalization or domain boundary")
	}
	if !set.blocksHeader(strings.NewReader("List-Id: Other <LIST.example>\r\n\r\n"), 4096) || set.blocksHeader(strings.NewReader("From: list.example <a@b.example>\r\n\r\nList-Id: <list.example>"), 4096) {
		t.Fatal("list header match")
	}
	cache := mailBlockCache{}
	if err := cache.install(set); err != nil {
		t.Fatal(err)
	}
	rotated, err := newMailBlockSet(DefaultMailBlockSettings(), mailbox, bytes.Repeat([]byte{0x52}, mailBlockKeySize), 2, senders)
	if err != nil || cache.install(rotated) != nil || cache.install(set) != nil || cache.active(mailbox).Version != 2 || cache.active(NewId()) != nil {
		t.Fatal("stale or cross-mailbox set")
	}
	oldTag := senders[0].tag(set.Key)
	if bytes.Contains(rotated.Tags, oldTag[:]) {
		t.Fatal("old tag survived removal")
	}
	clear(rotated.Tags)
	if cache.install(rotated) == nil || !cache.active(mailbox).contains("list", "list.example") {
		t.Fatal("caller mutated cached data")
	}
	empty, err := newMailBlockSet(DefaultMailBlockSettings(), mailbox, key, 3, nil)
	if err != nil || cache.install(empty) != nil || cache.active(mailbox) != nil {
		t.Fatal("unblock did not clear")
	}
}

// Exercise the boundary on the number of entries the receiver accepts.
func TestMailBlockSetCapacity(t *testing.T) {
	senders := make([]mailBlockSender, DefaultMailBlockSettings().SenderMaxCount+1)
	for i := range senders {
		senders[i] = mailBlockSender{Kind: "address", Value: fmt.Sprintf("sender%d@example.org", i)}
	}
	key := bytes.Repeat([]byte{0x17}, mailBlockKeySize)
	set, err := newMailBlockSet(DefaultMailBlockSettings(), NewId(), key, 1, senders[:DefaultMailBlockSettings().SenderMaxCount])
	if err != nil || len(set.Tags) != 128*1024 || !set.valid() {
		t.Fatalf("capacity %v", err)
	}
	if _, err := newMailBlockSet(DefaultMailBlockSettings(), NewId(), key, 1, senders); !errors.Is(err, ErrMailBlockFull) {
		t.Fatalf("overflow %v", err)
	}
}
