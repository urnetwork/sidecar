//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// The paired device's half of remote mail (STORAGE-814.md T60) over mail_remote_test.go's pair: while R is away E reads
// what its sealed cache holds, its place offline since the first failure, and every uncached read and every act
// answers EVS_HOLDER_OFFLINE naming R, no use of E's gate reserved and nothing queued; R back, E reads afresh and is
// online again. The poll drops the cache's views of the mailbox at a change; the cache keeps to its cap least recently
// used first; and a reply past its bounds is refused, never cut.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// R away: E's cached page and message answer, offline; an uncached read and each act answer EVS_HOLDER_OFFLINE naming
// R, reserving nothing; R back, E reads afresh and its place is online again, nothing queued meanwhile reaching R.
func TestMailRemoteOfflineServesTheCacheAndRefusesActs(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	device := pair.paired.client
	clock := newTestConfigClock()
	device.clock = clock
	if _, err := device.List(ctx, &MailListArgs{}); err != nil {
		t.Fatal(err)
	}
	if _, err := device.Read(ctx, pair.message); err != nil {
		t.Fatal(err)
	}

	pair.link.set(false, true)
	away := clock.Now()
	page, err := device.List(ctx, &MailListArgs{})
	if err != nil || len(page.Entries) != 1 || page.Entries[0].Entry.GetSubject() != "Welcome" {
		t.Fatalf("E's cached page %+v: %v", page, err)
	}
	place, err := device.Place(ctx)
	if err != nil || place.Kind != MailPlaceRemote || place.Online || !place.OfflineSince.Equal(away) {
		t.Fatalf("E's place while R is away %+v: %v", place, err)
	}
	read, err := device.Read(ctx, pair.message)
	if err != nil || !strings.Contains(read.Text, "482913") {
		t.Fatalf("E's cached read %+v: %v", read, err)
	}
	clock.Advance(time.Minute)
	offline := func(name string, err error) {
		t.Helper()
		held, ok := EvsHolderOfflineOf(err)
		if !ok || held.HolderId != pair.receiver.device || !held.Since.Equal(away) {
			t.Fatalf("%s while R is away: %v", name, err)
		}
	}
	_, err = device.Read(ctx, &MailReadArgs{Month: pair.message.Month, Id: NewId()})
	offline("an uncached read", err)
	_, err = device.Unread(ctx)
	offline("an uncached unread", err)
	calls := len(pair.link.calls)
	_, err = device.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "dee"})
	offline("alias_create", err)
	offline("alias_delete", device.DeleteAlias(ctx, "bo", MailConfigActionArgs{}))
	seen := true
	_, err = device.SetMessageFlags(ctx, []MailMessageRef{{Month: pair.message.Month, Id: pair.message.Id}}, &MailInboxFlags{Seen: &seen})
	offline("flags", err)
	_, err = device.Send(ctx, &MailSendArgs{From: testMailIngestRecipient, To: []string{testMailIngestRecipient}, Subject: "hi", Text: "hello"})
	offline("send", err)
	if len(pair.link.calls) != calls || len(pair.paired.gate.actions) != 0 {
		t.Fatalf("an act while R is away asked %d calls, reserved %d uses", len(pair.link.calls)-calls, len(pair.paired.gate.actions))
	}

	pair.link.set(true, true)
	if _, err := device.List(ctx, &MailListArgs{}); err != nil {
		t.Fatal(err)
	}
	place, err = device.Place(ctx)
	if err != nil || !place.Online || !place.OfflineSince.IsZero() {
		t.Fatalf("E's place once R is back %+v: %v", place, err)
	}
	if !slices.Equal(pair.receiverAliases(), []string{"bo"}) {
		t.Fatalf("an act from while R was away reached it: %v", pair.receiverAliases())
	}
	atReceiver, err := pair.receiver.client.Read(ctx, pair.message)
	if err != nil || (atReceiver.Flags != nil && atReceiver.Flags.Seen) {
		t.Fatalf("a flag from while R was away reached it: %+v, %v", atReceiver.Flags, err)
	}
}

// A poll whose revision moved drops the cache's views of the mailbox, keeping messages' reads; one that did not keeps
// them. A local place polls nothing.
func TestMailRemotePollDropsViewsAtAChange(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	device := pair.paired.client
	if _, err := device.List(ctx, &MailListArgs{}); err != nil {
		t.Fatal(err)
	}
	if _, err := device.Read(ctx, pair.message); err != nil {
		t.Fatal(err)
	}
	cache := device.remoteCache()
	if _, ok := device.pollRemoteChanges(ctx); !ok {
		t.Fatal("the first poll answered nothing")
	}
	if count, _ := cache.Usage(); count != 2 {
		t.Fatalf("an unmoved poll dropped entries: %d left", count)
	}
	pair.receiver.client.noteRemoteServed()
	if _, ok := device.pollRemoteChanges(ctx); !ok {
		t.Fatal("the second poll answered nothing")
	}
	if count, _ := cache.Usage(); count != 1 {
		t.Fatalf("a moved poll left %d entries, want the message's read alone", count)
	}
	if _, ok := pair.receiver.client.pollRemoteChanges(ctx); ok {
		t.Fatal("the receiver, whose mail is local, polled")
	}
}

// One reply of byteCount body bytes.
func testMailRemoteReply(json string, byteCount int) *MailRemoteReply {
	return &MailRemoteReply{Json: []byte(json), Body: io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("x"), byteCount)))}
}

// The cache keeps within its cap, the least recently used out first, a read moving an entry's turn; a reply past the
// cap alone is kept by none; and Purge takes every file.
func TestMailRemoteCacheEvictsLeastRecentlyUsedWithinItsCap(t *testing.T) {
	store := newTestMemoryStore()
	clock := newTestConfigClock()
	settings := DefaultMailRemoteSettings()
	settings.CacheByteCount = 1000
	cache, err := NewMailRemoteCache(&MailRemoteCacheArgs{Store: store, Settings: settings, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string) {
		t.Helper()
		clock.Advance(time.Second)
		kept, err := cache.Put("list", []byte(name), mailRemoteKept{}, testMailRemoteReply(`{}`, 300))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(kept.Body)
		kept.Close()
		if err != nil || len(body) != 300 {
			t.Fatalf("%s read back %d bytes: %v", name, len(body), err)
		}
	}
	put("a")
	put("b")
	put("c")
	clock.Advance(time.Second)
	if reply, found := cache.Get("list", []byte("a")); !found {
		t.Fatal("a is gone")
	} else {
		reply.Close()
	}
	put("d")
	for name, want := range map[string]bool{"a": true, "b": false, "c": true, "d": true} {
		reply, found := cache.Get("list", []byte(name))
		if found != want {
			t.Fatalf("%s kept %v, want %v", name, found, want)
		}
		if found {
			reply.Close()
		}
	}
	if count, byteCount := cache.Usage(); count != 3 || settings.CacheByteCount < byteCount {
		t.Fatalf("the cache holds %d entries, %d bytes", count, byteCount)
	}
	if _, err := cache.Put("read", []byte("big"), mailRemoteKept{message: "202611/x"}, testMailRemoteReply(`{}`, 2000)); err == nil {
		t.Fatal("a reply past the cap was kept")
	}
	if _, found := cache.Get("read", []byte("big")); found {
		t.Fatal("a reply past the cap is found")
	}
	if err := cache.Purge(); err != nil {
		t.Fatal(err)
	}
	if files, _ := store.List(""); len(files) != 0 {
		t.Fatalf("files past a purge: %v", files)
	}
	if count, _ := cache.Usage(); count != 0 {
		t.Fatalf("entries past a purge: %d", count)
	}
}

// A reply whose JSON passes its bound, or whose body runs past its bound, is refused rather than cut; one cut short of
// its JSON is refused too.
func TestMailRemoteFrameRefusesAReplyPastItsBound(t *testing.T) {
	frame := func(json string, body string) io.Reader {
		data := binary.BigEndian.AppendUint32(nil, uint32(len(json)))
		data = append(data, json...)
		return bytes.NewReader(append(data, body...))
	}
	payload, body, err := readMailRemoteFrame(frame(`{"a":1}`, "text"), 64, 4)
	if err != nil || string(payload) != `{"a":1}` {
		t.Fatalf("a frame within its bounds %q: %v", payload, err)
	}
	if read, err := io.ReadAll(body); err != nil || string(read) != "text" {
		t.Fatalf("its body %q: %v", read, err)
	}
	if _, _, err := readMailRemoteFrame(frame(strings.Repeat("x", 65), ""), 64, 4); !errors.Is(err, ErrMailRemoteRefused) {
		t.Fatalf("a JSON past its bound: %v", err)
	}
	_, body, err = readMailRemoteFrame(frame(`{}`, "texts"), 64, 4)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(body); !errors.Is(err, ErrMailRemoteRefused) {
		t.Fatalf("a body past its bound: %v", err)
	}
	cut := binary.BigEndian.AppendUint32(nil, 10)
	if _, _, err := readMailRemoteFrame(bytes.NewReader(append(cut, "{}"...)), 64, 4); !errors.Is(err, ErrMailRemoteRefused) {
		t.Fatalf("a cut JSON: %v", err)
	}
}
