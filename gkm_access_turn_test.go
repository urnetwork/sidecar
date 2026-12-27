//go:build !sidecar_http

// Several writers of one repo on one device at once (KEYS-M2-22): EnsureWritable's shared turn, as many agents at work in
// one repo meet it. The first writer's flow is held at gkm, on synctest's clock, so what the others do while they wait
// is known and not timed. The world is made outside the bubble and the client that writes inside it, since its locks
// are the bubble's.

package sidecar_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// gkm as the writing device's client calls it: the first ask for the group's generations waits, once gkm has answered
// it, until the test lets it go.
type gkmTurnApi struct {
	*gkmFakeApi
	resume chan struct{}
	asks   atomic.Int64
	// what stands in the place of one ask's answer, by the ask's number from 1
	refusals map[int64]error
}

// Answers as gkm does, but for a refusal the test set and the first ask's wait.
func (self *gkmTurnApi) Generations(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	ask := self.asks.Add(1)
	reply, err := self.gkmFakeApi.Generations(ctx, repoId, groupId, since)
	if ask == 1 {
		<-self.resume
	}
	if refusal := self.refusals[ask]; refusal != nil {
		return nil, refusal
	}
	return reply, err
}

// The writers of one device in a bubble.
type gkmTurnWriters struct {
	device *gkmFlowDevice
	api    *gkmTurnApi
	// lets the first ask go; a second call does nothing
	release func()
}

// What one writer was answered.
type gkmTurnAnswer struct {
	key *sidecar.EvsRepoKey
	err error
}

// Device a of the world with a new client on the same keychain. Called inside the bubble.
func newGkmTurnWriters(world *gkmFlowWorld) *gkmTurnWriters {
	device := world.flows[world.a]
	api := &gkmTurnApi{gkmFakeApi: device.api, resume: make(chan struct{}), refusals: map[int64]error{}}
	device.groupApi = api
	device.restart()
	return &gkmTurnWriters{device: device, api: api, release: sync.OnceFunc(func() { close(api.resume) })}
}

// Starts one writer and returns once it can go no further by itself.
func (self *gkmTurnWriters) write(ctx context.Context) <-chan gkmTurnAnswer {
	answered := make(chan gkmTurnAnswer, 1)
	go func() {
		key, err := self.device.client.EnsureWritable(ctx, self.device.world.repoId)
		answered <- gkmTurnAnswer{key: key, err: err}
	}()
	synctest.Wait()
	return answered
}

// Fails unless the writer was answered generation.
func (self gkmTurnAnswer) expectGeneration(t *testing.T, writer string, generation uint64) {
	t.Helper()
	if self.err != nil || self.key == nil {
		t.Errorf("%s: %v", writer, self.err)
	} else if self.key.Generation() != generation {
		t.Errorf("%s was answered generation %d, not %d", writer, self.key.Generation(), generation)
	}
}

// Nine agents write one repo at once. The first asks gkm, and the eight that wait for it are answered by one flow more:
// each flow is a round trip to gkm, so with one for each writer the last of many waits as long as all of them take.
func TestWritersThatWaitTogetherAskGkmOnce(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	synctest.Test(t, func(t *testing.T) {
		writers := newGkmTurnWriters(world)
		defer writers.release()
		answers := []<-chan gkmTurnAnswer{}
		for range 9 {
			answers = append(answers, writers.write(t.Context()))
		}
		if asks := writers.api.asks.Load(); asks != 1 {
			t.Errorf("gkm was asked %d times while the first writer's flow held the group", asks)
		}
		writers.release()
		for _, answer := range answers {
			(<-answer).expectGeneration(t, "a writer among nine", 1)
		}
		if asks := writers.api.asks.Load(); asks != 2 {
			t.Errorf("gkm was asked %d times for nine writers at once, not 2", asks)
		}
	})
}

// A writer is never answered by a flow that asked gkm before it: another device rotates once gkm has answered the first
// writer, and the one that asks after the rotation seals to the new generation.
func TestAWriterIsAnsweredOnlyByAFlowThatBeganAfterItAsked(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.advance(time.Minute)
	synctest.Test(t, func(t *testing.T) {
		writers := newGkmTurnWriters(world)
		defer writers.release()
		before := writers.write(t.Context())
		if _, err := world.flows[world.b].client.RotateRepo(t.Context(), world.repoId); err != nil {
			t.Fatal(err)
		}
		after := writers.write(t.Context())
		writers.release()
		(<-before).expectGeneration(t, "the writer that asked before the rotation", 1)
		(<-after).expectGeneration(t, "the writer that asked after it", 2)
	})
}

// A flow that fails answers its own writer alone. Those that waited for it ask again and write.
func TestAFailedFlowIsNoAnswerToTheWritersThatWaitedForIt(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	synctest.Test(t, func(t *testing.T) {
		writers := newGkmTurnWriters(world)
		defer writers.release()
		writers.api.refusals[2] = &sidecar.GkmError{Status: http.StatusBadRequest}
		first := writers.write(t.Context())
		refused := writers.write(t.Context())
		waited := []<-chan gkmTurnAnswer{writers.write(t.Context()), writers.write(t.Context())}
		writers.release()
		(<-first).expectGeneration(t, "the first writer", 1)
		if answer := <-refused; !sidecar.IsGkmStatus(answer.err, http.StatusBadRequest) {
			t.Errorf("the writer whose flow gkm refused: %v", answer.err)
		}
		for _, answer := range waited {
			(<-answer).expectGeneration(t, "a writer that waited for the refused flow", 1)
		}
	})
}

// A writer that gives up ends at once, also the one that was to run the next flow, and takes no other writer with it.
func TestAWriterThatGivesUpLeavesTheOthersWaiting(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	synctest.Test(t, func(t *testing.T) {
		writers := newGkmTurnWriters(world)
		defer writers.release()
		first := writers.write(t.Context())
		nextCtx, nextGivesUp := context.WithCancel(t.Context())
		defer nextGivesUp()
		next := writers.write(nextCtx)
		waitingCtx, waitingGivesUp := context.WithCancel(t.Context())
		defer waitingGivesUp()
		waiting := writers.write(waitingCtx)
		last := writers.write(t.Context())

		waitingGivesUp()
		nextGivesUp()
		synctest.Wait()
		for _, writer := range []struct {
			name   string
			answer <-chan gkmTurnAnswer
		}{{name: "the writer that was to run the next flow", answer: next}, {name: "one that waited for it", answer: waiting}} {
			select {
			case answer := <-writer.answer:
				if !errors.Is(answer.err, context.Canceled) {
					t.Errorf("%s gave up and was answered %v", writer.name, answer.err)
				}
			default:
				t.Errorf("%s gave up and still waits", writer.name)
			}
		}

		writers.release()
		(<-first).expectGeneration(t, "the first writer", 1)
		(<-last).expectGeneration(t, "the writer that went on waiting", 1)
		if asks := writers.api.asks.Load(); asks != 2 {
			t.Errorf("gkm was asked %d times, not once for each of the two writers left", asks)
		}
	})
}
