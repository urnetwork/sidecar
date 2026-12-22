//go:build !ios_extension && !sidecar_http && !js

// A read the cache can't answer continues in a job only in a job-capable Harness, as a K-28 wait of cause store that
// holds its call alone. The existing standalone tool contract still answers offline immediately.

package sidecar

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

// A store that can't be reached for its first reads, then answers, or a read stopped while it is away.
type testHarnessJobStore struct {
	harnessEvsRepo
	away     error
	awayFor  int
	cancel   context.CancelFunc
	waiting  chan struct{}
	attempts int
}

// The failed cache lookup must never prefix a later successful read.
func (self *testHarnessJobStore) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	self.attempts += 1
	if args.NoWait || self.attempts <= self.awayFor {
		_, _ = io.WriteString(out, "partial")
		if !args.NoWait {
			select {
			case self.waiting <- struct{}{}:
			default:
			}
		}
		return nil, self.away
	}
	if self.cancel != nil {
		self.cancel()
		return nil, ctx.Err()
	}
	_, _ = io.WriteString(out, "verified")
	return &EvsFileInfo{Version: 8}, nil
}

// Every shape of an unreachable store waits as K-28 and then reads the named version once, and a stop answers the first
// error, the holder's name in it, with no partial bytes. A refusal of the store's own is no wait.
func TestHarnessJobStoreMiss(t *testing.T) {
	holder := &EvsHolderOfflineError{HolderId: NewId(), Holder: "Home NAS"}
	refused := &EvsError{Status: http.StatusNotFound}
	unplugged := storeTransportFailure{error: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}
	for _, trial := range []struct {
		name    string
		away    error
		awayFor int
		stop    bool
		want    string
		waits   bool
	}{
		{name: "holder back", away: holder, want: "verified", waits: true},
		{name: "holder away until the stop", away: holder, stop: true, waits: true},
		{name: "hosted store unplugged for two reads", away: unplugged, awayFor: 2, want: "verified", waits: true},
		{name: "hosted store behind an empty front", away: &EvsError{Status: http.StatusBadGateway}, want: "verified", waits: true},
		{name: "hosted store unplugged until the stop", away: unplugged, stop: true, waits: true},
		{name: "the store's own refusal", away: refused},
	} {
		world := newHarnessTestWorld(t, nil, nil, nil)
		agent := world.agent(t, nil).(*harnessAgent)
		log := harnessCollect(t, agent)
		ctx, cancel := context.WithCancel(t.Context())
		repo := &testHarnessJobStore{away: trial.away, awayFor: trial.awayFor, waiting: make(chan struct{}, 1)}
		if trial.stop {
			repo.cancel = cancel
		}
		timerCount := world.clock.TimerCount()
		returned := make(chan struct{})
		go func() {
			defer close(returned)
			for {
				select {
				case <-repo.waiting:
					// the store is asked again one retry interval on
					if err := world.clock.AwaitTimers(ctx, timerCount+1); err != nil {
						return
					}
					world.clock.Advance(world.harness.settings.StoreRetryInterval)
				case <-ctx.Done():
					return
				}
			}
		}()
		args := &EvsReadArgs{NoWait: true, Path: "notes", Version: 8}
		content := &harnessLimitedBuffer{limit: 64}
		job := &harnessJob{agent: agent, call: &HarnessPiToolCall{Id: "read-notes", Name: HarnessToolEvsRead}}
		info, err := harnessReadForJob(ctx, job, repo, args, content)
		if !args.NoWait {
			t.Fatalf("%s: the read changed its caller's arguments", trial.name)
		}
		switch {
		case trial.want != "":
			if err != nil || info.Version != 8 || content.buffer.String() != trial.want {
				t.Fatalf("%s: stale bytes reached the agent: %q, %v", trial.name, content.buffer.String(), err)
			}
		case trial.stop:
			var named *EvsHolderOfflineError
			if !errors.Is(err, trial.away) && !errors.As(err, &named) || content.buffer.Len() != 0 {
				t.Fatalf("%s: stopped with %v and %q", trial.name, err, content.buffer.String())
			}
			if trial.away == error(holder) && !strings.Contains(err.Error(), "Home NAS") {
				t.Fatalf("%s: the stop does not name the holder: %v", trial.name, err)
			}
		default:
			if !errors.Is(err, refused) || repo.attempts != 1 {
				t.Fatalf("%s: asked %d times, %v", trial.name, repo.attempts, err)
			}
		}
		cancel()
		<-returned
		if !trial.waits {
			continue
		}
		for _, phase := range []string{HarnessWaitPhaseStart, HarnessWaitPhaseEnd} {
			events := log.until(t, HarnessEventWait)
			record := events[len(events)-1].Wait()
			if record == nil || record.Phase != phase || record.Row != "K-28" || record.Cause != HarnessWaitStore ||
				record.Holds != HarnessWaitHoldsCall || record.CallId != "read-notes" || !record.Deadline.IsZero() {
				t.Fatalf("%s: the %s of the store's wait reads %+v", trial.name, phase, record)
			}
			// a stop and the read it stops end together, either one first
			if phase == HarnessWaitPhaseEnd && !trial.stop && record.Ended != HarnessWaitDone {
				t.Fatalf("%s: the wait ended %s", trial.name, record.Ended)
			}
		}
	}
	// without a job the call answers at once and nothing waits
	repo := &testHarnessJobStore{away: holder}
	if _, err := harnessReadForJob(t.Context(), nil, repo, &EvsReadArgs{NoWait: true}, &harnessLimitedBuffer{limit: 64}); !errors.Is(err, ErrEvsHolderOffline) || repo.attempts != 1 {
		t.Fatalf("a call that is no job asked %d times: %v", repo.attempts, err)
	}
}
