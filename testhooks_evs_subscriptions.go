//go:build sidecar_testhooks

package sidecar

import (
	"fmt"
	"strings"
)

// Where the client's subscriptions stand, for a test to print where a hint brought no read: whether the rounds run and
// how many ran, each lease, each repo's push sequence, and the reads that are due. It names repos and refs alone.
func (self *EvsClient) SubscriptionsForTest() string {
	subscriber := self.subscriber
	rounds := subscriber.roundCount.Value()
	subscriber.stateLock.Lock()
	defer subscriber.stateLock.Unlock()
	now := self.clock.Now()
	lines := []string{fmt.Sprintf("%p: loaded %t, running %t, closed %t, %d rounds", subscriber, subscriber.loaded, subscriber.runCancel != nil, subscriber.closed, rounds)}
	for id, state := range subscriber.subscriptions {
		ref := "every ref"
		if state.refId != nil {
			ref = state.refId.String()
		}
		lines = append(lines, fmt.Sprintf("subscription %s: repo %s, %s, %d paths, leased %s ago, called back %t", id, state.repoId, ref, len(state.paths),
			now.Sub(state.leasedAt), state.callback != nil))
	}
	for repoId, sequence := range subscriber.repoSequences {
		lines = append(lines, fmt.Sprintf("repo %s at sequence %d", repoId, sequence))
	}
	for repoId, request := range subscriber.syncs {
		lines = append(lines, fmt.Sprintf("a read of repo %s due in %s, every ref %t, %d refs", repoId, request.dueAt.Sub(now), request.all, len(request.refIds)))
	}
	for key := range subscriber.pinHolds {
		lines = append(lines, fmt.Sprintf("ref %s of repo %s waits for its pin", key.refId, key.repoId))
	}
	return strings.Join(lines, "\n")
}
