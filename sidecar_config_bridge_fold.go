//go:build !ios_extension

// The bridge ledger's fold of a follower's config writer (DESIGN-DETAILS 12.2.3): the device's own judge, which checks
// the ledger of every head it follows, folds the statements unfolded at the writer's tip. Before each plan the fold is
// given G, the newest generation the config repo's group formed, for the one thing a fold concludes from it: a body
// sealed above G, whose entry is UnformedVoidWait old in the log's time, waits for a key that no one will ever make.
//
// gkm is read for it only where such a body stands: one whose generation this device does not hold and whose entry is
// that old already. Every other plan asks nothing, and a read that fails, stops short of the listing's end, finds a
// fork or names a generation this device lacks gives no G: the fold then stops below the body, which the next plan
// looks at again. A gkm that does not answer holds a plan for RepoKeyTimeout and no longer.

package sidecar

import (
	"context"
)

// ConfigWriterArgs.BridgeFoldFor for a writer over client, whose own judge folds: nil where that judge checks no fold,
// since a device that would not refuse a wrong ledger writes none.
func (self *SidecarConfigFollower) bridgeFoldFor(client *ConfigClient) func(ctx context.Context, state *ConfigState) ConfigBridgeFold {
	judge := client.logSettings.BridgeBodyJudge
	if judge == nil || judge.ReadHead == nil {
		return nil
	}
	return func(ctx context.Context, state *ConfigState) ConfigBridgeFold {
		planned := *judge
		if judge.FormedThrough == nil && judge.waitsUnformed(state) {
			formedThrough := self.readFormedThrough(ctx, client, judge)
			planned.FormedThrough = func() uint64 { return formedThrough }
		}
		return planned.Fold
	}
}

// G for a plan made now: 0 where this device has no key client that reads gkm to the listing's end, and where the read
// does not count (BridgeFormedThrough).
func (self *SidecarConfigFollower) readFormedThrough(ctx context.Context, client *ConfigClient, judge *BridgeBodyJudge) uint64 {
	reader, ok := self.args.Gkm.(GkmGenerationReader)
	configRepoId, known := client.configRepoId()
	if !ok || !known {
		return 0
	}
	defer pauseRequest(ctx)()
	ctx, cancel := context.WithTimeout(ctx, self.settings.RepoKeyTimeout)
	defer cancel()
	read := reader.ReadGenerations(ctx, configRepoId)
	formedThrough := BridgeFormedThrough(read, judge.RepoKeyAt)
	if formedThrough == 0 {
		self.log.Warningf("[config]%s a bridge body waits for a generation this device does not hold, and gkm's listing does not say it was never formed: whole %t, through %d, forked %t, %v",
			client.NetworkId(), read.Whole, read.Newest, read.Forked, read.Err)
	}
	return formedThrough
}
