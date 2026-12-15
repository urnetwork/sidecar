//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"testing"
)

func TestSupportPagePaginatesSnapshot(t *testing.T) {
	settings := DefaultSupportSettings()
	count := settings.ConversationMaxItemCount
	state := &supportState{Items: make([]*supportItem, count)}
	entries := make([]string, count)
	for i := range count {
		entries[i] = fmt.Sprintf("%d", 100001+i)
		state.Items[count-1-i] = &supportItem{
			Entry:         entries[i],
			UpdatedMillis: int64((count - 1 - i) / 5),
		}
	}
	storedOrder := slices.Clone(state.Items)

	const limit = 37
	var after *supportPagePosition
	for start := 0; start < count; start += limit {
		page, next, err := supportPageOf(state, after, limit, "", settings)
		if err != nil {
			t.Fatalf("page at %d: %v", start, err)
		}
		end := min(start+limit, count)
		if len(page) != end-start {
			t.Fatalf("page at %d has %d items, want %d", start, len(page), end-start)
		}
		for i, item := range page {
			if want := entries[start+i]; item.Stub.Entry != want {
				t.Fatalf("entry at %d is %s, want %s", start+i, item.Stub.Entry, want)
			}
		}
		if (next != nil) != (end < count) {
			t.Fatalf("page ending at %d has continuation %v", end, next)
		}
		after = next
	}
	if !slices.Equal(state.Items, storedOrder) {
		t.Fatal("paging changed the snapshot order")
	}
}

func TestSupportPageUnreadReplies(t *testing.T) {
	item := &supportItem{
		Entry:       "100000",
		Status:      "fixed",
		FixedIn:     "v1",
		Final:       true,
		ReadThrough: map[string]uint32{"": 2, "agent": 5},
		Messages: []*supportItemMessage{
			{Seq: 1, Tier: SupportTierHuman, Text: "question", Millis: 1, ClientRef: "0101"},
			{Seq: 2, Reply: true, Text: "read reply", Millis: 2},
			{Seq: 3, Agent: "agent", Tier: SupportTierReleased, Text: "follow-up", Millis: 3},
			{Seq: 4, Reply: true, Millis: 4},
			{Seq: 5, Reply: true, Text: "unread reply", Millis: 5},
		},
	}
	state := &supportState{Items: []*supportItem{item}}
	settings := DefaultSupportSettings()
	wantMessages := supportReadResultOf(item, 0).Messages
	for range 2 {
		page, next, err := supportPageOf(state, nil, 1, "", settings)
		if err != nil || len(page) != 1 || next != nil {
			t.Fatalf("single item page has %d items, continuation %v, error %v", len(page), next, err)
		}
		projected := page[0]
		if stub := projected.Stub; stub.Status != item.Status || stub.FixedIn != item.FixedIn || !stub.Final ||
			stub.Messages != 2 || stub.Replies != 2 || stub.UnreadReplies != 1 || !slices.Equal(stub.Senders, []string{"you", "agent"}) {
			t.Fatalf("unexpected stub: %+v", stub)
		}
		if len(projected.Messages) != len(wantMessages) {
			t.Fatalf("projected %d messages, want %d", len(projected.Messages), len(wantMessages))
		}
		for i, message := range projected.Messages {
			wantClientRef := map[uint32]string{1: "0101"}[message.Seq]
			if *message.SupportReadMessage != *wantMessages[i] || message.Unread != (message.Seq == 5) || message.ClientRef != wantClientRef {
				t.Fatalf("unexpected message %+v, unread %v, client_ref %q", message.SupportReadMessage, message.Unread, message.ClientRef)
			}
		}
		projected.Messages[0].Text = "edited page"
		projected.Stub.Senders[0] = "edited sender"
	}
	if item.ReadThrough[""] != 2 || item.ReadThrough["agent"] != 5 || len(item.ReadThrough) != 2 {
		t.Fatalf("paging changed read markers: %v", item.ReadThrough)
	}
}

func TestSupportPageBoundsAndEnd(t *testing.T) {
	settings := DefaultSupportSettings()
	settings.ConversationMaxItemCount = 2
	state := &supportState{Items: []*supportItem{
		{Entry: "100000", UpdatedMillis: 7},
		{Entry: "200000", UpdatedMillis: 6},
		{Entry: "300000", UpdatedMillis: 6},
		{Entry: "400000", UpdatedMillis: 5},
	}}

	for _, limit := range []int{math.MinInt, 0} {
		if page, next, err := supportPageOf(state, nil, limit, "", settings); err != nil || len(page) != 0 || next != nil {
			t.Fatalf("limit %d yielded %d items, continuation %v, error %v", limit, len(page), next, err)
		}
	}
	page, next, err := supportPageOf(state, nil, math.MaxInt, "", settings)
	if err != nil || len(page) != 2 || page[0].Stub.Entry != "100000" || page[1].Stub.Entry != "200000" || next == nil {
		t.Fatalf("oversized limit yielded %+v, continuation %v, error %v", page, next, err)
	}

	// Between reads, a newer item arrived and the item at the page boundary disappeared.
	state.Items = []*supportItem{{Entry: "500000", UpdatedMillis: 8}, state.Items[2], state.Items[3]}
	page, next, err = supportPageOf(state, next, math.MaxInt, "", settings)
	if err != nil || len(page) != 2 || page[0].Stub.Entry != "300000" || page[1].Stub.Entry != "400000" || next != nil {
		t.Fatalf("continuation yielded %+v, continuation %v, error %v", page, next, err)
	}
	for _, after := range []*supportPagePosition{{updatedMillis: 5, entry: "400000"}, {updatedMillis: 4}} {
		if page, next, err := supportPageOf(state, after, 1, "", settings); err != nil || len(page) != 0 || next != nil {
			t.Fatalf("position %+v yielded %d items, continuation %v, error %v", after, len(page), next, err)
		}
	}
	if page, next, err := supportPageOf(&supportState{}, nil, 1, "", settings); err != nil || len(page) != 0 || next != nil {
		t.Fatalf("empty snapshot yielded %d items, continuation %v, error %v", len(page), next, err)
	}
}

// A status keeps its own items, in order, and its continuation skips the others.
func TestSupportPageKeepsTheAskedStatus(t *testing.T) {
	settings := DefaultSupportSettings()
	state := &supportState{Items: []*supportItem{
		{Entry: "100000", UpdatedMillis: 9, Status: "open"},
		{Entry: "200000", UpdatedMillis: 8, Status: "fixed"},
		{Entry: "300000", UpdatedMillis: 7, Status: "open"},
		{Entry: "400000", UpdatedMillis: 6, Status: "fixed"},
		{Entry: "500000", UpdatedMillis: 5, Status: "open"},
	}}
	var entries []string
	var after *supportPagePosition
	for range 3 {
		page, next, err := supportPageOf(state, after, 1, "open", settings)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range page {
			entries = append(entries, item.Stub.Entry)
		}
		if after = next; after == nil {
			break
		}
	}
	if !slices.Equal(entries, []string{"100000", "300000", "500000"}) || after != nil {
		t.Fatalf("open items paged as %v, continuation %v", entries, after)
	}
	if page, next, err := supportPageOf(state, nil, 10, "answered", settings); err != nil || len(page) != 0 || next != nil {
		t.Fatalf("a status no item has yielded %d items, continuation %v, error %v", len(page), next, err)
	}
}

func TestSupportPageRejectsMalformedSnapshot(t *testing.T) {
	settings := DefaultSupportSettings()
	for _, test := range []struct {
		name string
		item string
	}{
		{name: "null item", item: `null`},
		{name: "invalid entry", item: `{"entry":"","updated_ms":6,"messages":[]}`},
		{name: "null message", item: `{"entry":"100002","updated_ms":6,"messages":[{"seq":1},null]}`},
	} {
		var state supportState
		data := `{"items":[{"entry":"100001","updated_ms":7,"messages":[{"seq":1}]},` +
			test.item + `,{"entry":"100003","updated_ms":5,"messages":[]}]}`
		if err := json.Unmarshal([]byte(data), &state); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		page, next, err := supportPageOf(&state, nil, 2, "", settings)
		if !errors.Is(err, errSupportPageInvalidSnapshot) || page != nil || next != nil {
			t.Fatalf("%s: malformed snapshot yielded %+v, continuation %v, error %v", test.name, page, next, err)
		}
	}
}

// A cursor opens to its position under its own binding alone: another reader's, another enrollment's, a malformed one
// and one naming no entry are refused cursor_refused, and none is the first page.
func TestSupportPageCursorBindsReaderAndEnrollment(t *testing.T) {
	identity := &SidecarIdentity{NetworkId: Id{0x42}, SidecarId: Id{0x43}, ClientId: Id{0x44}, Generation: 1}
	binding := supportPageBindingOf(identity, "")
	position := supportPagePosition{updatedMillis: 1_700_000_000_123, entry: "100171"}
	cursor := supportPageCursorOf(position, binding)
	opened, err := supportPageCursorOpen(cursor, binding)
	if err != nil || opened == nil || *opened != position {
		t.Fatalf("own cursor opened to %+v, %v", opened, err)
	}
	if opened, err := supportPageCursorOpen("", binding); err != nil || opened != nil {
		t.Fatalf("no cursor opened to %+v, %v", opened, err)
	}

	another := func(change func(identity *SidecarIdentity)) []byte {
		copied := *identity
		change(&copied)
		return supportPageBindingOf(&copied, "")
	}
	malformed := func(change func(data []byte) []byte) string {
		data, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(change(data))
	}
	for _, test := range []struct {
		name    string
		cursor  string
		binding []byte
	}{
		{name: "another reader", cursor: cursor, binding: supportPageBindingOf(identity, "agent")},
		{name: "another network", cursor: cursor, binding: another(func(identity *SidecarIdentity) { identity.NetworkId = Id{0x52} })},
		{name: "another sidecar", cursor: cursor, binding: another(func(identity *SidecarIdentity) { identity.SidecarId = Id{0x53} })},
		{name: "another client", cursor: cursor, binding: another(func(identity *SidecarIdentity) { identity.ClientId = Id{0x54} })},
		{name: "another generation", cursor: cursor, binding: another(func(identity *SidecarIdentity) { identity.Generation = 2 })},
		{name: "not base64url", cursor: cursor + "!", binding: binding},
		{name: "short", cursor: malformed(func(data []byte) []byte { return data[:1+supportPageBindingByteCount+7] }), binding: binding},
		{name: "another version", cursor: malformed(func(data []byte) []byte { data[0] = 2; return data }), binding: binding},
		{name: "no entry", cursor: malformed(func(data []byte) []byte { return data[:1+supportPageBindingByteCount+8] }), binding: binding},
		{name: "not an entry", cursor: malformed(func(data []byte) []byte { return append(data, '/') }), binding: binding},
	} {
		opened, err := supportPageCursorOpen(test.cursor, test.binding)
		if SupportRefusalOf(err) != SupportRefusalCursorRefused || opened != nil {
			t.Fatalf("%s: opened to %+v, %v", test.name, opened, err)
		}
	}
}
