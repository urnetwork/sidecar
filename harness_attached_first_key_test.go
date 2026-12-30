//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// A person's task to an agent whose own repo this device has no key of yet.

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// An agent's repo as a device reads it that waits for the repo's first key: a write fails as the product's does until the
// key is there, and the wait is the product's own over the keys of an evs client.
type attachedTestKeylessRepo struct {
	AgentsRepoAccess
	keys *EvsRepo
	gkm  *evsTestFirstKeyGkm
}

// The product's wait.
func (self *attachedTestKeylessRepo) awaitRepoKey(ctx context.Context) (bool, error) {
	return self.keys.awaitRepoKey(ctx)
}

// Seals nothing without the key.
func (self *attachedTestKeylessRepo) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	if held, _ := self.gkm.RepoKeyHeld(self.keys.repoId); !held {
		return nil, fmt.Errorf("%w: no generation of the repo is held: %w", ErrGkmUnavailable, ErrGkmKeyMissing)
	}
	return self.AgentsRepoAccess.WritePaths(ctx, args)
}

// A person sends a task from the app to a session on another device whose agent was made a moment ago, by a device that
// found no reader key of this one to seal to: the app lists the session, and this device's key of the agent's repo is
// still on its way (FL-3). The task waits for the key and is judged once it came. Past the bound the person is told
// what is waited for, and the device keeps no task to send later.
func TestAttachedPersonsTaskWaitsForTheAgentsKey(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	config := publisher.writer.world.config
	type world struct {
		*testAgentThreadEnv
		client *EvsClient
		gkm    *evsTestFirstKeyGkm
	}
	keyless := func(name string) *world {
		func() {
			config.stateLock.Lock()
			defer config.stateLock.Unlock()
			config.readers = append(config.readers, evsTestId(name))
		}()
		device := newEvsTestDevice(t, publisher, name)
		env := &world{testAgentThreadEnv: newTestAgentThreadEnv(t), client: device.test.client, gkm: newEvsTestFirstKeyGkm()}
		env.client.args.Gkm = env.gkm
		env.client.clock = evsTestStillClock{}
		env.client.settings = DefaultEvsSettings()
		repos := env.phone.args.Repo
		env.phone.args.Repo = func(repoId Id) AgentsRepoAccess {
			repo := repos(repoId)
			if repoId != env.fix.InboxRepoId {
				return repo
			}
			return &attachedTestKeylessRepo{AgentsRepoAccess: repo, keys: env.client.Repo(device.engine.mount.RepoId), gkm: env.gkm}
		}
		return env
	}
	type landed struct {
		sent *AgentSendResult
		err  error
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	send := func(env *world, check func(*AgentMessage) error) <-chan landed {
		vault := testAttachedVault(t, env.phone)
		ended := make(chan landed, 1)
		go func() {
			sent, err := vault.landPerson(ctx, "fix", nil, &AgentAttachedRun{Op: "request", Offer: agentCardIdText(env.world.laptop) + "/session",
				Model: "harness/claude/claude-opus-5-5", Effort: "max", Task: "read"}, check)
			ended <- landed{sent: sent, err: err}
		}()
		return ended
	}
	awaitWait := func(env *world, ended <-chan landed) {
		t.Helper()
		// the first ask, then the wait's own
		for range 2 {
			select {
			case <-env.gkm.asked:
			case end := <-ended:
				t.Fatalf("the task ended before the key came: %v", end.err)
			}
		}
	}

	env := keyless("a phone")
	checks, checkedKeyless := 0, false
	ended := send(env, func(*AgentMessage) error {
		held, _ := env.gkm.RepoKeyHeld(Id{})
		checks, checkedKeyless = checks+1, checkedKeyless || !held
		return nil
	})
	awaitWait(env, ended)
	env.gkm.take()
	end := <-ended
	if end.err != nil || end.sent.RepoId != env.fix.InboxRepoId || env.fileCount(env.fix.InboxRepoId, end.sent.Message.Thread) != 1 {
		t.Fatalf("the task once the key came: %+v, %v", end.sent, end.err)
	}
	if checks != 1 || checkedKeyless {
		t.Errorf("the task was judged %d times, before its key came: %t", checks, checkedKeyless)
	}

	// the agent ended while the task waited: the task goes nowhere
	env = keyless("a phone whose agent ends")
	ended = send(env, nil)
	awaitWait(env, ended)
	if _, err := env.laptop.Retire(ctx, "fix"); err != nil {
		t.Fatal(err)
	}
	env.gkm.take()
	if end := <-ended; !errors.Is(end.err, ErrAgentCardAbsent) {
		t.Errorf("a task to an agent that ended meanwhile: %+v, %v", end.sent, end.err)
	}

	env = keyless("a slow phone")
	env.client.clock = clockOrReal(nil)
	env.client.settings.FirstKeyTimeout = time.Millisecond
	if end := <-send(env, nil); !errors.Is(end.err, ErrEvsFirstKeyWaits) || !errors.Is(end.err, ErrGkmUnavailable) {
		t.Errorf("a task with no key past the bound: %+v, %v", end.sent, end.err)
	}
	if waiting, err := env.phone.outboxList(); err != nil || len(waiting) != 0 {
		t.Errorf("the phone keeps %d tasks that the person was told are not sent, %v", len(waiting), err)
	}
}
