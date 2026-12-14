//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// FI-32, away from the holder (§22.8; §11.11's queue, settle and cache rows; D-EVS-76, D-SDK-37; owner decision 816;
// EVS1-M5-01), on the evs world (evs_world.go): every push a device queues while its store's holder is unreachable is
// delivered once the holder is back, committing once or ending as the same push sent online would, and is never lost
// across kills, sent as a second statement or evicted; a cache evicts only clean content no pin keeps.
//
// The oracle reads what a schedule witnessed (fi32Witness, a Net process a schedule registers, as FS-130's world does in
// fs130.go): the devices whose store another device holds, each a Net process of its name whose client a Kill drops and
// a Restart builds again from its store alone, and each change the schedule queued on one with the end the same push
// sent online reaches. It reads main's history itself, as the world's outcome check does (EvsWorld.Outcomes). After
// every step, for each device whose client stands:
//
//   - never lost: each witnessed change is kept by the device's queue, waiting or ended, across every kill;
//   - committing once and as online: a change the queue says committed names a push main's history holds at the
//     version the change names, and a change that ended ended as the witness says the same push online would end,
//     committed, or in a conflict or refused with that code;
//   - never sent as a second statement: every push the device posted that main's history holds is named by one of its
//     committed changes or one of the world's ledger writes, or is one of no more pushes than its writes still in
//     flight, an attempt whose outcome its queue has yet to resolve among them;
//   - never evicted: each waiting change's content reads back whole from the cache (EvsClient.QueueWaiting);
//   - delivered once the holder is back: at the end, a device whose holder is back has nothing waiting;
//   - the cache: past its cap it holds nothing a pin does not keep, a queued write's content among what pins keep.
//
// A schedule that names FI(32) and registers no witness fails: the check reads nothing it could pass on. Readings and
// gaps: a change's end is judged as the witness states it, the schedule's own reading of what the push online gets; that
// a cache evicts least recently used first and serves no version below its reader's pin is not read here, since a read
// served from the cache reaches no store this oracle reads: evs_mirror_cache_test.go and FS-130's cache cases
// (fs130_cache_test.go) hold those clauses, and this oracle the cap.

package fault

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The Net process a schedule registers its witness as.
const fi32WitnessName = "away-from-the-holder"

var _ = RegisterInvariant(32, func(ctx context.Context, oracle *Oracle) error {
	witness, ok := oracle.Net.Process(fi32WitnessName).(*fi32Witness)
	if !ok {
		return errors.New("no device away from its store's holder is witnessed: the schedule registers no FI-32 witness")
	}
	// main's history as of this step, read as the world's outcome check reads it, so the check judges alone as beside
	// EvsWorld.Checks
	if err := witness.world.Outcomes().Check(ctx, oracle); err != nil {
		return fmt.Errorf("main's history: %w", err)
	}
	return witness.check(oracle)
})

// What FI-32 reads: see the file header.
type fi32Witness struct {
	world *EvsWorld

	stateLock sync.Mutex
	devices   []string
	changes   []*fi32Change
	// the devices whose holder answers again
	back map[string]bool
}

// One change a schedule queued.
type fi32Change struct {
	device  string
	queueId sidecar.Id
	// the end the same push sent online reaches: committed, or a conflict or refused with code
	want sidecar.EvsQueueState
	code string
}

func newFi32Witness(world *EvsWorld, devices []string) *fi32Witness {
	back := map[string]bool{}
	for _, device := range devices {
		back[device] = true
	}
	return &fi32Witness{world: world, devices: slices.Clone(devices), back: back}
}

// A change device queued, which must end as want with code.
func (self *fi32Witness) track(device string, queueId sidecar.Id, want sidecar.EvsQueueState, code string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.changes = append(self.changes, &fi32Change{device: device, queueId: queueId, want: want, code: code})
}

// Whether device's holder answers.
func (self *fi32Witness) setBack(device string, back bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.back[device] = back
}

func (self *fi32Witness) check(oracle *Oracle) error {
	self.stateLock.Lock()
	devices := slices.Clone(self.devices)
	changes := slices.Clone(self.changes)
	back := maps.Clone(self.back)
	self.stateLock.Unlock()
	for _, device := range devices {
		client, ok := oracle.Net.Process(device).(*sidecar.EvsClient)
		if !ok {
			// killed and not yet built again: its store is read once it is
			continue
		}
		if err := self.checkDevice(device, client, changes, oracle.Final && back[device]); err != nil {
			return fmt.Errorf("%s: %w", device, err)
		}
	}
	return nil
}

func (self *fi32Witness) checkDevice(device string, client *sidecar.EvsClient, changes []*fi32Change, deliveredAll bool) error {
	waiting := 0
	named := map[sidecar.Id]bool{}
	for _, change := range changes {
		if change.device != device {
			continue
		}
		entry, ok, err := client.QueueEntry(change.queueId)
		if err != nil {
			return fmt.Errorf("queued change %s: %w", change.queueId, err)
		}
		if !ok {
			return fmt.Errorf("queued change %s is lost", change.queueId)
		}
		switch entry.State {
		case sidecar.EvsQueueWaiting:
			waiting += 1
			continue
		case sidecar.EvsQueueCommitted:
			if entry.PushId == nil {
				return fmt.Errorf("change %s committed with no push", change.queueId)
			}
			version, ok := self.world.committedVersionOf(*entry.PushId)
			if !ok || version != entry.CommitVersion {
				return fmt.Errorf("change %s says push %s committed at %d, and main's history holds it at %d (%t)", change.queueId, *entry.PushId, entry.CommitVersion, version, ok)
			}
			named[*entry.PushId] = true
		}
		if entry.State != change.want || entry.Code != change.code {
			return fmt.Errorf("change %s ended %s %q, where the same push sent online ends %s %q", change.queueId, entry.State, entry.Code, change.want, change.code)
		}
	}
	if deliveredAll && 0 < waiting {
		return fmt.Errorf("%d queued changes wait at the end with the holder back", waiting)
	}
	if _, err := client.QueueWaiting(true); err != nil {
		return fmt.Errorf("a waiting change's content: %w", err)
	}
	if err := self.checkStatements(device, named); err != nil {
		return err
	}
	usage, err := client.CacheUsage()
	if err != nil {
		return fmt.Errorf("the cache's usage: %w", err)
	}
	if 0 < usage.CapByteCount && usage.CapByteCount < usage.ByteCount && usage.PinnedByteCount != usage.ByteCount {
		return fmt.Errorf("the cache holds %d bytes past its cap of %d, %d of them pinned", usage.ByteCount, usage.CapByteCount, usage.PinnedByteCount)
	}
	return nil
}

// Every push device posted that main's history holds is named by a committed change of its queue or a committed write
// of the world's ledger, or is one of no more pushes than the device's ledger writes still in flight, each of which
// may yet name one.
func (self *fi32Witness) checkStatements(device string, named map[sidecar.Id]bool) error {
	inFlight := 0
	func() {
		self.world.stateLock.Lock()
		defer self.world.stateLock.Unlock()
		for _, writes := range self.world.pathWrites {
			for _, write := range writes {
				if write.device != device {
					continue
				}
				switch write.state {
				case evsWorldWriteCommitted:
					named[write.pushId] = true
				case evsWorldWritePending, evsWorldWriteUnknown:
					inFlight += 1
				}
			}
		}
	}()
	unnamed := []string{}
	for _, push := range self.world.DevicePushes(device) {
		if _, committed := self.world.committedVersionOf(push.PushId); committed && !named[push.PushId] {
			unnamed = append(unnamed, push.PushId.String())
		}
	}
	if inFlight < len(unnamed) {
		return fmt.Errorf("pushes %v committed and no write or queued change names them, with %d writes in flight: a change sent as a second statement", unnamed, inFlight)
	}
	return nil
}
