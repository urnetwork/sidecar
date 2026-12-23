//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// A mailbox full of finished blocks for a test outside this package (INTEGRATION.md's BW-2 and BW-5): five thousand
// senders take months of cleanups, a card at a time. Only the sidecar_testhooks build has it, which no release leg is
// (§22.4).

package sidecar

import (
	"context"
	"fmt"
	"slices"
)

// Has the mail component look at everything now, as a change it hears of does, and not only after its CheckInterval.
func (self *MailClient) LookForTest() {
	self.changedMailBlocks()
}

// Files a finished block for each address of the owner's choosing, as a cleanup's Done would have, and publishes the
// block set once with all of them. A push takes as many of the files as pushMaxCounts allows beyond the usual few, which
// suits a mailbox no other device reads meanwhile.
func (self *MailClient) AddAddressBlocksForTest(ctx context.Context, addresses []string, pushMaxCounts ...int) error {
	book, err := self.blockBook(ctx)
	if err != nil {
		return err
	}
	// more than a Done's few, whose push would name its files: a device that looks meanwhile reads the whole folder after
	// each. Nearer to them than a push's bound all the same, since who reads one is served its push's whole statement.
	const saveMaxCount = 50
	now := self.clock.Now().UnixMilli()
	batch := NewId()
	records := []*mailBlockDecision{}
	for index, address := range addresses {
		value, _ := mailBlockAddress(address)
		if value == "" {
			return fmt.Errorf("%w: address %d", errMailBlockInvalid, index)
		}
		sender := mailBlockSender{Kind: "address", Value: value}
		if book.decisions[sender.key()] != nil {
			return fmt.Errorf("%w: address %d has a decision already", errMailBlockInvalid, index)
		}
		records = append(records, &mailBlockDecision{
			Card:   MailBlockCard{Key: sender.key(), Name: value, Kind: "other", Messages: 1, Unsubscribe: "none", Decision: "block"},
			Sender: sender, Batch: batch, Position: index, Device: self.sidecarId, Created: now, Finished: now, State: "blocked",
		})
	}
	if limit := self.settings.Vault.blockSettings().SenderMaxCount; limit < len(book.blocks())+len(records) {
		return ErrMailBlockFull
	}
	for 0 < len(records) {
		count := min(slices.Max(append(pushMaxCounts, saveMaxCount)), len(records))
		if err := book.save(ctx, records[:count], false); err != nil {
			return err
		}
		records = records[count:]
	}
	if err := self.publishMailChoice(ctx, book); err != nil {
		return err
	}
	self.changedMailBlocks()
	return nil
}
