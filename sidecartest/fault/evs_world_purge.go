// The evs world's steps for the versionless purge (§11.13; EvsWorldSettings.Purge), which each instance runs beside its
// answers on a goroutine of its own: waiting until it has taken what fell due, waiting until a request it issued killed
// its instance, reading a path while it is replaced, and what the segment cluster still holds of each version.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// How far AwaitPurge moves the clock at a time while a purge waits out its pace between two DELETEs, and how far in all:
// the default pace is 5 ms, so a purge that needs more waits for something else, as an allowance the schedule never let
// pass.
const (
	evsWorldPurgePaceStep  = 5 * time.Millisecond
	evsWorldPurgePaceBound = 2 * time.Second
)

// The purge of a running instance, T2's or a tier's.
func (self *EvsWorld) purgerOf(instance string) (*evsservice.Purger, error) {
	host := self.instanceHost(instance)
	if host == nil {
		return nil, fmt.Errorf("evs instance %s is not running", instance)
	}
	if purging, ok := host.(interface{ Purger() *evsservice.Purger }); ok {
		if purger := purging.Purger(); purger != nil {
			return purger, nil
		}
	}
	return nil, fmt.Errorf("evs instance %s runs no purge (EvsWorldSettings.Purge)", instance)
}

// A step action: each instance's purge has taken everything it queued, deleted or left to the sweep, so a check after it
// meets a store at rest. The schedule moves the clock past the readers' allowance first. Real time bounds the wait only to
// fail it.
func (self *EvsWorld) AwaitPurge(instances ...string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		for _, instance := range instances {
			purger, err := self.purgerOf(instance)
			if err != nil {
				return err
			}
			guard := time.After(self.settings.StepEightTimeout)
			moved := time.Duration(0)
			for idle := 0; 0 < purger.QueuedIdCount(); idle += 1 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-guard:
					return fmt.Errorf("%s's purge still holds %d ids: %+v", instance, purger.QueuedIdCount(), purger.Stats())
				case <-time.After(time.Millisecond):
				}
				// its next DELETE waits for its pace on the clock, which stands still within a step
				if idle%20 == 19 && moved < evsWorldPurgePaceBound {
					net.Clock().Advance(evsWorldPurgePaceStep)
					moved += evsWorldPurgePaceStep
				}
			}
		}
		return nil
	}
}

// A step action: a crash point the schedule armed on a request of the instance's has killed it. A Kill step after it drops
// what the dead process left registered.
func (self *EvsWorld) AwaitCrashed(instance string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		guard := time.After(self.settings.StepEightTimeout)
		for idle := 0; ; idle += 1 {
			if actor := net.Actors().Lookup(instance); actor != nil && actor.Killed() {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-guard:
				return fmt.Errorf("%s was never killed", instance)
			case <-time.After(time.Millisecond):
			}
			if idle%20 == 19 && idle < 20*int(evsWorldPurgePaceBound/evsWorldPurgePaceStep) {
				net.Clock().Advance(evsWorldPurgePaceStep)
			}
		}
	}
}

// A step action: device reads path from the cluster's head while other writers replace it: the content must be one the
// ledger allowed when the read began or allows when it ends. Verify is the read nothing races.
func (self *EvsWorld) VerifyAcross(deviceName string, path string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		contents, absentOk := self.acceptable(path)
		out := &bytes.Buffer{}
		_, err := self.Device(deviceName).Repo.ReadHead(ctx, &sidecar.EvsReadArgs{Path: path, Fresh: true}, out)
		after, absentAfterOk := self.acceptable(path)
		contents = append(contents, after...)
		switch {
		case errors.Is(err, sidecar.ErrEvsPathAbsent):
			if !absentOk && !absentAfterOk {
				return fmt.Errorf("%s read %q as absent, which the ledger never allowed", deviceName, path)
			}
			return nil
		case err != nil:
			return fmt.Errorf("%s's read of %q while it was replaced: %w", deviceName, path, err)
		case !slices.ContainsFunc(contents, func(content []byte) bool { return bytes.Equal(content, out.Bytes()) }):
			return fmt.Errorf("%s read %q as %d bytes no write wrote", deviceName, path, out.Len())
		}
		return nil
	}
}

// A ReadVersionEnds check: the version reads as collected, nothing of it shown.
func EvsWorldReadsCollected() func(read []byte, err error) error {
	return func(read []byte, err error) error {
		if !errors.Is(err, sidecar.ErrEvsCollected) {
			return errors.New("not collected")
		}
		if len(read) != 0 {
			return fmt.Errorf("%d bytes of a collected version shown", len(read))
		}
		return nil
	}
}

// A step action: since mark, instance issued no DELETE of a segment, whoever else did.
func (self *EvsWorld) NoSegmentDeletesBySince(mark *EvsWorldStoreMark, instance string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		mark.stateLock.Lock()
		index, set := mark.index, mark.set
		mark.stateLock.Unlock()
		if !set {
			return errors.New("no store mark was set")
		}
		history := net.BlobHistory()
		for _, entry := range history[min(index, len(history)):] {
			if entry.Op == sidecartest.BlobHistoryDelete && entry.Actor == instance && strings.HasPrefix(entry.Key, "seg/") {
				return fmt.Errorf("%s deleted %s on %s", entry.Actor, entry.Key, entry.ClusterId)
			}
		}
		return nil
	}
}
