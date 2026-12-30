//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// A person's task to an agent whose own repo this device has no key of yet, and their lists beside it.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

// An agent's repo as a device reads it that waits for the repo's first key: a write and a list fail as the product's do
// until the key is there, and what is said of the key is the product's own over the keys of an evs client.
type attachedTestKeylessRepo struct {
	AgentsRepoAccess
	keys *EvsRepo
	gkm  *evsTestFirstKeyGkm
	// what a list fails with instead, whether the key is there or not
	listErr error
}

// The product's wait.
func (self *attachedTestKeylessRepo) awaitRepoKey(ctx context.Context) (bool, error) {
	return self.keys.awaitRepoKey(ctx)
}

// The product's word for whether the key is there.
func (self *attachedTestKeylessRepo) lacksRepoKey() bool {
	return self.keys.lacksRepoKey()
}

// What the product answers without the key, nil with it.
func (self *attachedTestKeylessRepo) keyErr() error {
	if held, _ := self.gkm.RepoKeyHeld(self.keys.repoId); held {
		return nil
	}
	return fmt.Errorf("%w: no generation of the repo is held: %w: no delivery of generation 1 reached this device yet", ErrGkmUnavailable, ErrGkmKeyMissing)
}

// Seals nothing without the key.
func (self *attachedTestKeylessRepo) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	if err := self.keyErr(); err != nil {
		return nil, err
	}
	return self.AgentsRepoAccess.WritePaths(ctx, args)
}

// Opens no directory without the key.
func (self *attachedTestKeylessRepo) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if err := cmp.Or(self.listErr, self.keyErr()); err != nil {
		return nil, err
	}
	return self.AgentsRepoAccess.List(ctx, args)
}

// The agents of newTestAgentThreadEnv, whose phone waits for its first key of the repo of the laptop's agent fix.
type attachedTestKeylessEnv struct {
	*testAgentThreadEnv
	client *EvsClient
	gkm    *evsTestFirstKeyGkm
	fixes  *attachedTestKeylessRepo
}

// name is the phone's among publisher's readers.
func newAttachedTestKeylessEnv(t *testing.T, publisher *evsTestPublisher, name string) *attachedTestKeylessEnv {
	t.Helper()
	config := publisher.writer.world.config
	func() {
		config.stateLock.Lock()
		defer config.stateLock.Unlock()
		config.readers = append(config.readers, evsTestId(name))
	}()
	device := newEvsTestDevice(t, publisher, name)
	env := &attachedTestKeylessEnv{testAgentThreadEnv: newTestAgentThreadEnv(t), client: device.test.client, gkm: newEvsTestFirstKeyGkm()}
	env.client.args.Gkm = env.gkm
	env.client.clock = evsTestStillClock{}
	env.client.settings = DefaultEvsSettings()
	repos := env.phone.args.Repo
	env.fixes = &attachedTestKeylessRepo{AgentsRepoAccess: repos(env.fix.InboxRepoId), keys: env.client.Repo(device.engine.mount.RepoId), gkm: env.gkm}
	env.phone.args.Repo = func(repoId Id) AgentsRepoAccess {
		if repoId == env.fix.InboxRepoId {
			return env.fixes
		}
		return repos(repoId)
	}
	return env
}

// A task of the person's, on one of client's devices, to the laptop's agent to.
func (self *attachedTestKeylessEnv) task(ctx context.Context, vault *attachedVault, to AgentName, check func(*AgentMessage) error) (*AgentSendResult, error) {
	return vault.landPerson(ctx, to, nil, &AgentAttachedRun{Op: "request", Offer: agentCardIdText(self.world.laptop) + "/session",
		Model: "harness/claude/claude-opus-5-5", Effort: "max", Task: "read"}, check)
}

// A person sends a task from the app to a session on another device whose agent was made a moment ago, by a device that
// found no reader key of this one to seal to: the app lists the session, and this device's key of the agent's repo is
// still on its way (FL-3). The task waits for the key and is judged once it came. Past the bound the person is told
// what is waited for, and the device keeps no task to send later.
func TestAttachedPersonsTaskWaitsForTheAgentsKey(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	type landed struct {
		sent *AgentSendResult
		err  error
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	send := func(env *attachedTestKeylessEnv, check func(*AgentMessage) error) <-chan landed {
		vault := testAttachedVault(t, env.phone)
		ended := make(chan landed, 1)
		go func() {
			sent, err := env.task(ctx, vault, "fix", check)
			ended <- landed{sent: sent, err: err}
		}()
		return ended
	}
	awaitWait := func(env *attachedTestKeylessEnv, ended <-chan landed) {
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

	env := newAttachedTestKeylessEnv(t, publisher, "a phone")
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
	env = newAttachedTestKeylessEnv(t, publisher, "a phone whose agent ends")
	ended = send(env, nil)
	awaitWait(env, ended)
	if _, err := env.laptop.Retire(ctx, "fix"); err != nil {
		t.Fatal(err)
	}
	env.gkm.take()
	if end := <-ended; !errors.Is(end.err, ErrAgentCardAbsent) {
		t.Errorf("a task to an agent that ended meanwhile: %+v, %v", end.sent, end.err)
	}

	env = newAttachedTestKeylessEnv(t, publisher, "a slow phone")
	env.client.clock = clockOrReal(nil)
	env.client.settings.FirstKeyTimeout = time.Millisecond
	if end := <-send(env, nil); !errors.Is(end.err, ErrEvsFirstKeyWaits) || !errors.Is(end.err, ErrGkmUnavailable) {
		t.Errorf("a task with no key past the bound: %+v, %v", end.sent, end.err)
	}
	if waiting, err := env.phone.outboxList(); err != nil || len(waiting) != 0 {
		t.Errorf("the phone keeps %d tasks that the person was told are not sent, %v", len(waiting), err)
	}
}

// A session that the laptop opened a moment ago, whose repo's first key this phone still waits for, hides nothing of the
// others (FL-9): the person's runs, threads and agents list without it at once, a run in another session is found past it,
// and its own come once the key does. A run that nobody else holds is said to wait for the key, never to be absent. What
// is no missing first key still fails the list, so that nothing is left out unsaid.
func TestAttachedPersonsListsGoOnBesideASessionWithNoKeyYet(t *testing.T) {
	env := newAttachedTestKeylessEnv(t, newEvsTestPublisher(t), "a listing phone")
	ctx := env.world.ctx
	vault := testAttachedVault(t, env.phone)
	other, err := env.task(ctx, vault, "orchestrator", nil)
	if err != nil {
		t.Fatal(err)
	}
	// the person at the laptop asks the new session itself
	fresh, err := env.task(ctx, testAttachedVault(t, env.laptop), "fix", nil)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.RepoId != env.fix.InboxRepoId || other.RepoId != env.boss.InboxRepoId {
		t.Fatalf("the runs stand in %s and %s", fresh.RepoId, other.RepoId)
	}
	freshId, otherId := fresh.Message.Thread.String(), other.Message.Thread.String()
	lists := map[string]func() ([]string, error){
		"runs": func() ([]string, error) {
			cards, err := vault.cards(ctx, nil)
			ids := []string{}
			for _, card := range cards {
				ids = append(ids, card.Id)
			}
			return ids, err
		},
		"threads": func() ([]string, error) {
			inbox, err := env.phone.PersonInbox(ctx, nil)
			if err != nil {
				return nil, err
			}
			ids := []string{}
			for _, thread := range inbox.Threads {
				ids = append(ids, thread.Thread)
			}
			return ids, nil
		},
		"agents": func() ([]string, error) {
			graph, err := env.phone.Graph(ctx, &AgentsGraphArgs{Agent: "me"})
			if err != nil {
				return nil, err
			}
			ids := []string{}
			for _, thread := range graph.Agent.Threads {
				ids = append(ids, thread.Thread)
			}
			return ids, nil
		},
	}
	listed := func(when string, want ...string) {
		t.Helper()
		slices.Sort(want)
		for name, list := range lists {
			ids, err := list()
			if slices.Sort(ids); err != nil || !slices.Equal(ids, want) {
				t.Errorf("the %s %s: %v, %v, want %v", name, when, ids, err, want)
			}
		}
	}

	listed("before the key came", otherId)
	if card, err := vault.current(ctx, otherId); err != nil || card.Id != otherId {
		t.Errorf("the run in the other session: %+v, %v", card, err)
	}
	if card, err := vault.task(ctx, freshId); !EvsKeyWaits(err) || errors.Is(err, ErrAgentThreadAbsent) {
		t.Errorf("the run in the new session: %+v, %v", card, err)
	}
	offline := &EvsHolderOfflineError{Holder: "nas", Err: ErrGkmUnavailable}
	env.fixes.listErr = offline
	for name, list := range lists {
		if ids, err := list(); !errors.Is(err, offline) {
			t.Errorf("the %s with the store away: %v, %v", name, ids, err)
		}
	}
	env.fixes.listErr = nil

	env.gkm.take()
	listed("once the key came", freshId, otherId)
	if card, err := vault.task(ctx, freshId); err != nil || card.Id != freshId {
		t.Errorf("the run in the new session once the key came: %+v, %v", card, err)
	}
	// a device that held a key and lacks a newer one knows of threads there
	env.fixes.listErr = fmt.Errorf("%w: generation 2", ErrGkmKeyMissing)
	for name, list := range lists {
		if ids, err := list(); !errors.Is(err, ErrGkmKeyMissing) {
			t.Errorf("the %s with a newer key missing: %v, %v", name, ids, err)
		}
	}
}
