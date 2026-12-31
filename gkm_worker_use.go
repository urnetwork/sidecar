//go:build !ios_extension

// When a member's browsers last ran, from what gkm holds anyway (§7.10's stale row; owner decisions 1593 and 1598): a
// device's newest ReaderKey, which the device signs itself, at least once in 7 days while it runs, and which gkm keeps
// past its not_after for this (gkm's ReaderKeyRetention). A closed browser signs none, so its key's age is how long it
// has been closed, give or take those 7 days.
//
//	last use   the key's not_after less its 7 days, or when the log let the browser in where that is later
//	stale      stale_leaf_days (90 unless the network set another number, and never under 14, since a browser that runs
//	           may be 7 days from its next key) past that, for a browser that stands and that nothing holds back: a
//	           parked one can't sign a key
//	unknown    a browser that gkm has no key of, or one that doesn't verify under the identity key the log admits: it
//	           has none in the answer, and so is never revoked for it
//
// A gkm that lies can serve an older key of the browser's own, so it can make one that runs look closed: its member then
// lets it in again. It can serve nothing that opens a key or lets a device in, and nothing that makes a closed one look
// newer than the last key it signed.

package sidecar

import (
	"context"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var _ SidecarWorkerUseView = (*GkmGroupClient)(nil)

// The fewest days after which a browser counts as closed, whatever the network set: twice what a key that runs lasts.
const gkmWorkerStaleDaysMin = 14

// When each of workerIds last ran. See the file header.
func (self *GkmGroupClient) WorkerUses(ctx context.Context, workerIds []Id) ([]*SidecarWorkerUse, error) {
	state, err := self.currentState()
	if err != nil {
		return nil, err
	}
	staleDays := uint32(0)
	if settings, ok := state.(interface{ StaleLeafDays() (uint32, bool) }); ok {
		if days, known := settings.StaleLeafDays(); known && days != 0 {
			staleDays = max(days, gkmWorkerStaleDaysMin)
		}
	}
	now := self.clock.Now()
	uses := []*SidecarWorkerUse{}
	for batch := range slices.Chunk(workerIds, max(1, self.settings.ReaderKeysBatchCount)) {
		readerKeys, err := self.args.Api.ReaderKeys(ctx, batch)
		if err != nil {
			return nil, err
		}
		for index, workerId := range batch {
			if len(readerKeys) <= index {
				break
			}
			lastChange, ok := gkmReaderKeyMadeAt(state, readerKeys[index], workerId)
			if !ok {
				continue
			}
			row := state.SidecarRow(workerId)
			if admittedTimeMs := row.GetAdmittedTimeMs(); lastChange.UnixMilli() < admittedTimeMs {
				lastChange = time.UnixMilli(admittedTimeMs)
			}
			uses = append(uses, &SidecarWorkerUse{
				WorkerId:   workerId,
				LastChange: lastChange,
				StaleDays:  int64(staleDays),
				Stale: staleDays != 0 && gkmRowStanding(row) &&
					!now.Before(lastChange.Add(time.Duration(staleDays)*24*time.Hour)),
			})
		}
	}
	return uses, nil
}

// When a ReaderKey of sidecarId was made, by its own not_after, whether or not it has lapsed: false for none, and for one
// that does not verify under the identity key state admits for the sidecar.
func gkmReaderKeyMadeAt(state GkmAuthView, signed *bridge.Signed, sidecarId Id) (time.Time, bool) {
	body := &protocol.ReaderKey{}
	if len(signed.GetBody()) == 0 || proto.Unmarshal(signed.GetBody(), body) != nil || body.GetNotAfter() <= GkmReaderKeyLifetime.Milliseconds() {
		return time.Time{}, false
	}
	// judged at its last valid instant, which every key has
	if _, err := GkmAdmittedReaderKey(state, signed, sidecarId, body.GetNotAfter()-1); err != nil {
		return time.Time{}, false
	}
	return time.UnixMilli(body.GetNotAfter()).Add(-GkmReaderKeyLifetime), true
}
