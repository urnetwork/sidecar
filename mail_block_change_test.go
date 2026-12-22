//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"testing"
)

// Dana unblocks a sender, and then changes her mind about another card, just as one of her devices writes the same
// record for its own work: her change is made on what that write left. A card of an open batch, which no device writes
// by itself, keeps the choice that was first.
func TestMailBlockChangeOutlivesADevicesOwnWrite(t *testing.T) {
	world, _, _ := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	ctx, client := t.Context(), world.client
	batch, err := client.GetBlockBatch(ctx)
	if err != nil || len(batch.Cards) != 1 {
		t.Fatalf("batch %+v, %v", batch, err)
	}
	key := batch.Cards[0].Key
	// change, with another device's write of the record between its read and its own write
	meet := func(change func(book *mailBlockBook) error) error {
		met := false
		_, err := client.changeBlock(ctx, key, func(book *mailBlockBook) error {
			if !met {
				met = true
				other, err := client.blockBook(ctx)
				if err != nil {
					t.Fatal(err)
				}
				written := *other.decisions[key]
				written.Trained = true
				if err := other.save(ctx, []*mailBlockDecision{&written}, true); err != nil {
					t.Fatal(err)
				}
			}
			return change(book)
		})
		return err
	}
	if err := meet(func(book *mailBlockBook) error { return book.decide(ctx, key, "keep") }); !errors.Is(err, ErrMailStoreConflict) {
		t.Fatalf("a card of an open batch took the later of two choices: %v", err)
	}
	if err := client.DecideBlock(ctx, key, "block"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.FinishBlockBatch(ctx); err != nil {
		t.Fatal(err)
	}
	if err := meet(func(book *mailBlockBook) error { return book.decide(ctx, key, "keep") }); err != nil {
		t.Fatalf("change the block to Keep: %v", err)
	}
	if _, err := client.FinishBlockBatch(ctx); err != nil {
		t.Fatal(err)
	}
	if err := meet(func(book *mailBlockBook) error { return book.decide(ctx, key, "block") }); err != nil {
		t.Fatalf("change the Keep to a block: %v", err)
	}
	if _, err := client.FinishBlockBatch(ctx); err != nil {
		t.Fatal(err)
	}
	if err := meet(func(book *mailBlockBook) error { return book.unblock(ctx, key) }); err != nil {
		t.Fatalf("unblock: %v", err)
	}
	history, err := client.GetBlockHistory(ctx)
	if err != nil || len(history.Entries) != 1 || history.Entries[0].State != "unblocked" || history.Count != 0 {
		t.Fatalf("the history is %+v: %v", history, err)
	}
}
