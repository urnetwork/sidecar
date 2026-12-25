//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Which of a mailbox's devices trains its filter on a decision.

import (
	"errors"
	"testing"
	"time"
)

// A decision made on one device wakes every device of the mailbox, and each finds it untrained. One of them trains it:
// the others leave it alone while that one's claim stands, a read from before the claim among them, and one takes it
// over once the claim has run out. So each message counts once.
func TestMailBlockTrainsOnOneDevice(t *testing.T) {
	world, _, _ := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	ctx, client := t.Context(), world.client
	mailbox, err := client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	_, parts, err := client.bound()
	if err != nil {
		t.Fatal(err)
	}
	taught := func() uint32 {
		model, _, err := NewMailSpamScorer(parts.store(mailbox), DefaultMailSpamSettings()).read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, ham := model.MessageCounts()
		return ham
	}
	batch, err := client.GetBlockBatch(ctx)
	if err != nil || len(batch.Cards) != 1 {
		t.Fatalf("batch %+v, %v", batch, err)
	}
	key := batch.Cards[0].Key
	if err := client.DecideBlock(ctx, key, "keep"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.FinishBlockBatch(ctx); err != nil {
		t.Fatal(err)
	}
	book, err := client.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// another of the devices, which read the decision before anybody claimed it
	behind, err := client.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := client.clock.Now()
	claimed := *book.decisions[key]
	claimed.Claim, claimed.ClaimUntil = NewId(), now.Add(time.Minute).UnixMilli()
	if err := book.save(ctx, []*mailBlockDecision{&claimed}, true); err != nil {
		t.Fatal(err)
	}
	if err := client.trainBlock(ctx, book, book.decisions[key], now); err != nil || taught() != 0 {
		t.Fatalf("trained %d messages under another device's claim: %v", taught(), err)
	}
	if err := client.trainBlock(ctx, behind, behind.decisions[key], now); !errors.Is(err, ErrMailStoreConflict) || taught() != 0 {
		t.Fatalf("trained %d messages from a read before the claim: %v", taught(), err)
	}
	want := uint32(len(claimed.Refs))
	for range 2 {
		if err := client.trainBlock(ctx, book, book.decisions[key], now.Add(time.Minute)); err != nil || want == 0 || taught() != want {
			t.Fatalf("trained %d of %d messages once the claim ran out: %v", taught(), want, err)
		}
	}
	if record := book.decisions[key]; !record.Trained || record.Claim != (Id{}) || record.ClaimUntil != 0 {
		t.Fatalf("the trained decision keeps its claim: %+v", record)
	}
}
