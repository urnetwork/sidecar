//go:build !ios_extension && !sidecar_http && !js

// What a screen is shown of a run's record once its person redacted a value (session_page_shown.go).

package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func newTestShownList(t *testing.T) *RedactionList {
	t.Helper()
	list, err := NewRedactionList(nil)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestSessionPageMasksWhatItsPersonRedacted(t *testing.T) {
	const value = "velvet otter lamp"
	list := newTestShownList(t)
	page := func() *SessionPage {
		return &SessionPage{Nodes: []*SessionPageNode{{Item: json.RawMessage(`{"message":{"role":"user","content":"It opens to ` + value + `"}}`)}, {}}}
	}
	for _, list := range []*RedactionList{nil, list} {
		shown := page()
		shown.mask(list)
		if !strings.Contains(string(shown.Nodes[0].Item), value) {
			t.Fatalf("with nothing redacted: %s", shown.Nodes[0].Item)
		}
	}
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	shown := page()
	shown.mask(list)
	if item := string(shown.Nodes[0].Item); strings.Contains(item, "otter") || !strings.Contains(item, "It opens to ") || !json.Valid(shown.Nodes[0].Item) {
		t.Fatalf("once it is redacted: %s", item)
	}
}

// A reader goes on by the bytes it got, so a range keeps its length, and a value is found that lies across its ends.
func TestSessionPartHidesWhatItsPersonRedacted(t *testing.T) {
	const value = "velvet otter lamp"
	text := strings.Repeat("a line of the output\n", 1000) + value + strings.Repeat("\nmore of the output", 1000)
	at := strings.Index(text, value)
	read := func(_ context.Context, args *SessionPartArgs) (*SessionPartRange, error) {
		count := min(args.Count, 1000)
		offset := args.Offset
		if args.FromEnd {
			offset = int64(len(text) - count)
		}
		end := min(len(text), int(offset)+count)
		return &SessionPartRange{Offset: offset, Data: []byte(text[offset:end]), Size: int64(len(text))}, nil
	}
	list := newTestShownList(t)
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(text, value, strings.Repeat("*", len(value)), 1)
	for _, args := range []*SessionPartArgs{
		{Count: 100}, {Offset: int64(at) - 50, Count: 200}, {Offset: int64(at) + 4, Count: 6}, {Offset: int64(at) - 10, Count: 14},
		{Offset: int64(at) + 10, Count: 100}, {Count: 500, FromEnd: true},
	} {
		part, err := sessionPartShown(t.Context(), list, args, read)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(part.Data); got != want[part.Offset:int(part.Offset)+args.Count] || part.Size != int64(len(text)) {
			t.Errorf("%+v reads %q at %d", args, got, part.Offset)
		}
	}
}
