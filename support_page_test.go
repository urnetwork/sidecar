//go:build !ios_extension && !sidecar_http

package sidecar

import (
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
		page, next, err := supportPageOf(state, after, limit, settings)
		if err != nil {
			t.Fatalf("page at %d: %v", start, err)
		}
		end := min(start+limit, count)
		if len(page) != end-start {
			t.Fatalf("page at %d has %d items, want %d", start, len(page), end-start)
		}
		for i, item := range page {
			if want := entries[start+i]; item.stub.Entry != want {
				t.Fatalf("entry at %d is %s, want %s", start+i, item.stub.Entry, want)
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
			{Seq: 1, Tier: SupportTierHuman, Text: "question", Millis: 1},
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
		page, next, err := supportPageOf(state, nil, 1, settings)
		if err != nil || len(page) != 1 || next != nil {
			t.Fatalf("single item page has %d items, continuation %v, error %v", len(page), next, err)
		}
		projected := page[0]
		if stub := projected.stub; stub.Status != item.Status || stub.FixedIn != item.FixedIn || !stub.Final ||
			stub.Messages != 2 || stub.Replies != 2 || stub.UnreadReplies != 1 || !slices.Equal(stub.Senders, []string{"you", "agent"}) {
			t.Fatalf("unexpected stub: %+v", stub)
		}
		if len(projected.messages) != len(wantMessages) {
			t.Fatalf("projected %d messages, want %d", len(projected.messages), len(wantMessages))
		}
		for i, message := range projected.messages {
			if *message.SupportReadMessage != *wantMessages[i] || message.unread != (message.Seq == 5) {
				t.Fatalf("unexpected message %+v, unread %v", message.SupportReadMessage, message.unread)
			}
		}
		projected.messages[0].Text = "edited page"
		projected.stub.Senders[0] = "edited sender"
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
		if page, next, err := supportPageOf(state, nil, limit, settings); err != nil || len(page) != 0 || next != nil {
			t.Fatalf("limit %d yielded %d items, continuation %v, error %v", limit, len(page), next, err)
		}
	}
	page, next, err := supportPageOf(state, nil, math.MaxInt, settings)
	if err != nil || len(page) != 2 || page[0].stub.Entry != "100000" || page[1].stub.Entry != "200000" || next == nil {
		t.Fatalf("oversized limit yielded %+v, continuation %v, error %v", page, next, err)
	}

	// Between reads, a newer item arrived and the item at the page boundary disappeared.
	state.Items = []*supportItem{{Entry: "500000", UpdatedMillis: 8}, state.Items[2], state.Items[3]}
	page, next, err = supportPageOf(state, next, math.MaxInt, settings)
	if err != nil || len(page) != 2 || page[0].stub.Entry != "300000" || page[1].stub.Entry != "400000" || next != nil {
		t.Fatalf("continuation yielded %+v, continuation %v, error %v", page, next, err)
	}
	for _, after := range []*supportPagePosition{{updatedMillis: 5, entry: "400000"}, {updatedMillis: 4}} {
		if page, next, err := supportPageOf(state, after, 1, settings); err != nil || len(page) != 0 || next != nil {
			t.Fatalf("position %+v yielded %d items, continuation %v, error %v", after, len(page), next, err)
		}
	}
	if page, next, err := supportPageOf(&supportState{}, nil, 1, settings); err != nil || len(page) != 0 || next != nil {
		t.Fatalf("empty snapshot yielded %d items, continuation %v, error %v", len(page), next, err)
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
		t.Run(test.name, func(t *testing.T) {
			var state supportState
			data := `{"items":[{"entry":"100001","updated_ms":7,"messages":[{"seq":1}]},` +
				test.item + `,{"entry":"100003","updated_ms":5,"messages":[]}]}`
			if err := json.Unmarshal([]byte(data), &state); err != nil {
				t.Fatal(err)
			}
			page, next, err := supportPageOf(&state, nil, 2, settings)
			if !errors.Is(err, errSupportPageInvalidSnapshot) || page != nil || next != nil {
				t.Fatalf("malformed snapshot yielded %+v, continuation %v, error %v", page, next, err)
			}
		})
	}
}
