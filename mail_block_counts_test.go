//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What the wrong-block count takes from a change (mail_block_counts.go).

import "testing"

// Turning a block into a Keep undoes it as Unblock does, so it counts as one wrong block (D-BW-11): at Done, once, and
// not again when the person turns the Keep back into a block.
func TestMailBlockChangeToKeepCountsOneWrongBlock(t *testing.T) {
	world, _, _ := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	ctx, client := t.Context(), world.client
	mailbox, err := client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	batch, err := client.GetBlockBatch(ctx)
	if err != nil || len(batch.Cards) != 1 {
		t.Fatalf("batch %+v, %v", batch, err)
	}
	key := batch.Cards[0].Key
	for _, step := range []struct {
		choice string
		// the wrong blocks counted once the choice is made, and once Done takes it
		before int
		after  int
	}{
		{choice: "block"},
		{choice: "keep", after: 1},
		{choice: "block", before: 1, after: 1},
	} {
		if err := client.DecideBlock(ctx, key, step.choice); err != nil {
			t.Fatal(err)
		}
		if counts := client.blockCounts(mailbox, client.clock.Now(), 0, 0); counts != (mailBlockCounts{Wrong: step.before}) {
			t.Fatalf("before Done on %s the counts are %+v", step.choice, counts)
		}
		if _, err := client.FinishBlockBatch(ctx); err != nil {
			t.Fatal(err)
		}
		if counts := client.blockCounts(mailbox, client.clock.Now(), 0, 0); counts != (mailBlockCounts{Wrong: step.after}) {
			t.Fatalf("after Done on %s the counts are %+v", step.choice, counts)
		}
	}
}
