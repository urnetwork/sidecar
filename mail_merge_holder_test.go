//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What a merge's deposit does while the store's holder is away: the write queue's tests give it the holder.

package sidecar

import (
	"errors"
	"testing"
	"time"
)

// The merge's own deposit is refused while the store's holder is away: kept in the write queue it would count as carried,
// and the source, which is freed next, may be the only other copy.
func TestMailMergeDepositIsCommittedOrRefused(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	repoId := writer.world.repoId
	key, err := evsTestRepoKey(repoId, 1).DropKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	writer.test.client.args.Gkm = &mailSendCheckpointGkm{GkmClient: writer.gkm, drop: &GkmDropKey{
		RepoId: repoId, GroupId: evsTestId("queue deposit group"), Generation: 1,
		Commitment: evsTestBytes("queue deposit commitment", 32), PublicKey: key.PublicKey().Bytes(),
		NotAfter: writer.test.clock.Now().Add(time.Hour),
	}}
	writer.holder.goAway()
	destination := &mailMergeEvsDestination{repo: writer.repo}
	if err := destination.Deposit(t.Context(), (&mailStoreWrite{Content: []byte("a carried message")}).content()); !errors.Is(err, ErrEvsHolderOffline) {
		t.Fatalf("a deposit with the holder away: %v", err)
	}
	if count := writer.test.client.QueueCount(); count != 0 {
		t.Fatalf("%d deposits wait in the queue", count)
	}
}
