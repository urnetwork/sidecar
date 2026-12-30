package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A state of a log that names one repo.
type comingRepoTestView struct {
	GkmAuthView
	repoId Id
	log    [sha256.Size]byte
}

func (self *comingRepoTestView) Repo(repoId Id) *protocol.AclRepo {
	if repoId != self.repoId {
		return nil
	}
	return &protocol.AclRepo{RepoId: repoId.Bytes()}
}

func (self *comingRepoTestView) GenesisSha256() []byte {
	return self.log[:]
}

// A gkm that has no group of any repo yet, with a word before each answer.
type comingRepoTestApi struct {
	GkmGroupApi
	beforeAnswer func()
}

func (self *comingRepoTestApi) LatestGroupForm(ctx context.Context, repoId Id) (*bridge.Signed, error) {
	self.beforeAnswer()
	return nil, nil
}

// The wait for a coming repo's keys goes by the device's own clock: an answer of api's that sets the clock of its
// statements back or ahead, at once or between two refusals or over a restart, neither ends the wait nor makes it longer.
func TestAnAnswerOfApisMovesNoWaitForAComingRepo(t *testing.T) {
	for _, moved := range []time.Duration{-time.Second, -time.Hour, time.Hour} {
		device, _, _ := newActTestSidecar(t)
		networkId := device.currentIdentity().NetworkId
		device.networkId = &networkId
		device.instance, _ = newIdentityTestSecrets(t, networkId)
		clock := device.clock.(*identityTestClock)
		advance := func(passed time.Duration) {
			clock.stateLock.Lock()
			defer clock.stateLock.Unlock()
			clock.current = clock.current.Add(passed)
		}
		answer := func(ahead time.Duration) {
			now := clock.Now()
			response := &http.Response{Header: http.Header{"Date": {now.Add(ahead).UTC().Format(http.TimeFormat)}}}
			device.sidecarApi.keepApiClock(response, now, now)
		}
		state := &comingRepoTestView{repoId: NewId(), log: sha256.Sum256([]byte("the log a merge brings the repo to"))}
		newest := &gkmHeldGeneration{generation: &GkmGeneration{Rotate: &protocol.GenRotate{GroupId: NewId().Bytes(), Generation: 1}}}
		alarmCount := 0
		start := func() *gkmGroupManager {
			args, err := device.GkmGroupClientArgs(&comingRepoTestApi{beforeAnswer: func() { answer(moved) }})
			if err != nil {
				t.Fatal(err)
			}
			args.Alarm = func(alarm *GkmAlarm) { alarmCount += 1 }
			client, err := NewGkmGroupClient(args)
			if err != nil {
				t.Fatal(err)
			}
			return client.manager(state.repoId)
		}
		refuse := func(manager *gkmGroupManager, when string, want int) {
			if err := manager.refuseOtherLog(t.Context(), state, newest); !errors.Is(err, errGkmOtherLog) {
				t.Errorf("api's time moved by %s, %s: %v", moved, when, err)
			}
			if alarmCount != want {
				t.Errorf("api's time moved by %s, %s: %d alarms, not %d", moved, when, alarmCount, want)
			}
		}

		wait := DefaultGkmSettings().OtherLogWait
		manager := start()
		answer(0)
		refuse(manager, "at the first refusal", 0)
		answer(0)
		advance(wait / 2)
		refuse(manager, "half way", 0)
		advance(wait/2 - time.Second)
		answer(0)
		manager = start()
		refuse(manager, "a second before the end, after a restart", 0)
		advance(time.Second)
		refuse(manager, "at the end", 1)
	}
}
