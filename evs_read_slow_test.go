//go:build !ios_extension

// Reads shared where evs is slow (evs_read_shared.go's slow row): how many requests many readers of one file make and how
// long the last of them waits, in a synctest bubble's time, and whose an older request's answer is.

package sidecar

import (
	"bytes"
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// evs as slow as a test makes it: each request's answer, made as the request came, waits for delay, for ever where it is
// negative, or until the request ends.
type evsTestSlowEvs struct {
	requestCount  atomic.Int64
	inFlightCount atomic.Int64
	endedCount    atomic.Int64

	stateLock sync.Mutex
	delay     func(kind evsTestReadKind, request int64) time.Duration
}

// A shared world, in a synctest bubble, whose reader waits by the bubble's time and reads from a slow evs.
func newEvsTestSlowWorld(t *testing.T, content []byte, delay func(kind evsTestReadKind, request int64) time.Duration) (*evsTestWorld, *evsTestClient, *evsTestReadCounts, *evsTestSlowEvs) {
	t.Helper()
	world, reader, counts := newEvsTestSharedWorld(t, content)
	clock := newEvsTestBubbleClock()
	reader.client.clock, reader.client.http.clock = clock, clock
	// what the world's own read kept has its instance watched, which nobody would end once the sharing is another
	reader.client.sharing.close()
	reader.client.sharing = newEvsReadShares(reader.client)
	slow := &evsTestSlowEvs{delay: delay}
	counts.hold(func(kind evsTestReadKind, request *http.Request) {
		timeout := slow.delay(kind, slow.requestCount.Add(1))
		slow.inFlightCount.Add(1)
		defer slow.inFlightCount.Add(-1)
		var waited <-chan time.Time
		if 0 <= timeout {
			waited = time.After(timeout)
		}
		select {
		case <-waited:
		case <-request.Context().Done():
			slow.endedCount.Add(1)
		}
	})
	return world, reader, counts, slow
}

// What callerCount reads of one file at once end with, each as long after they began as read says.
type evsTestTimedRead struct {
	*evsTestReadAnswer
	after time.Duration
}

func evsTestReadAtOnce(t *testing.T, repo *EvsRepo, callerCount int) []*evsTestTimedRead {
	reads := make([]*evsTestTimedRead, callerCount)
	startTime := time.Now()
	var group sync.WaitGroup
	for index := range reads {
		group.Go(func() {
			answer := <-evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"})
			reads[index] = &evsTestTimedRead{evsTestReadAnswer: answer, after: time.Since(startTime)}
		})
	}
	group.Wait()
	return reads
}

// Two hundred reads of one file at once, of an evs that takes 1 to 10 s to begin each answer: one request for the head and
// one for the content, and one more of each for every ReadJoinTimeout that evs is silent, where each caller asked for
// itself once it had waited that long. Nobody waits longer than with a request of its own. After 2, 4 and 10 s the answer
// comes at the very moment that callers leave a request, and none of them asks again for having missed it.
func TestEvsReadsOfASlowEvsStayShared(t *testing.T) {
	const callerCount = 200
	content := evsTestContent("slow evs", 100*1024)
	for _, delay := range []time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second, 5 * time.Second, 10 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			world, reader, counts, slow := newEvsTestSlowWorld(t, content, func(kind evsTestReadKind, request int64) time.Duration { return delay })
			longest := time.Duration(0)
			for _, read := range evsTestReadAtOnce(t, reader.client.Repo(world.repoId), callerCount) {
				if read.err != nil || !bytes.Equal(read.content, content) {
					t.Fatalf("%d bytes, %v", len(read.content), read.err)
				}
				longest = max(longest, read.after)
			}
			took := counts.take()
			t.Logf("first byte after %s: %d requests (%d for the head, %d for the content), longest wait %s",
				delay, slow.requestCount.Load(), took[evsTestReadsPath], took[evsTestReadsContent], longest)
			most := 1 + int(delay/reader.client.settings.ReadJoinTimeout)
			for _, kind := range []evsTestReadKind{evsTestReadsPath, evsTestReadsContent} {
				if took[kind] < 1 || most < took[kind] {
					t.Errorf("first byte after %s: %d requests of kind %v, at most %d wanted", delay, took[kind], kind, most)
				}
			}
			if longest != 2*delay {
				t.Errorf("first byte after %s: a caller waited %s", delay, longest)
			}
			synctest.Wait()
			if count := slow.inFlightCount.Load(); count != 0 {
				t.Errorf("first byte after %s: %d requests go on after the last answer", delay, count)
			}
		})
	}
}

// An evs that never answers: a caller waits for others' requests for RequestTimeout in all, then asks for itself, which
// takes as long again before it fails. The callers that asked for themselves sooner end sooner. Once the last caller has
// gone, no request goes on, the one it asked for itself no more than those it had joined.
func TestEvsReadsWithNoAnswerEnd(t *testing.T) {
	const callerCount = 200
	synctest.Test(t, func(t *testing.T) {
		world, reader, _, slow := newEvsTestSlowWorld(t, evsTestContent("no evs", 100*1024), func(kind evsTestReadKind, request int64) time.Duration { return -1 })
		timeout := reader.client.settings.RequestTimeout
		longest := time.Duration(0)
		for _, read := range evsTestReadAtOnce(t, reader.client.Repo(world.repoId), callerCount) {
			if read.err == nil {
				t.Fatalf("a read with no answer: %d bytes", len(read.content))
			}
			longest = max(longest, read.after)
		}
		t.Logf("no answer: %d requests, longest wait %s", slow.requestCount.Load(), longest)
		if longest != 2*timeout {
			t.Errorf("a caller waited %s, where a request ends after %s", longest, timeout)
		}
		synctest.Wait()
		if requests, ended := slow.requestCount.Load(), slow.endedCount.Load(); requests != ended || slow.inFlightCount.Load() != 0 || callerCount < requests {
			t.Errorf("%d of %d requests ended", ended, requests)
		}

		// the callers give up while the chain goes on
		requests := slow.requestCount.Load()
		ctx, giveUp := context.WithCancel(t.Context())
		answers := []chan *evsTestReadAnswer{}
		for range callerCount {
			answers = append(answers, evsTestBeginRead(ctx, reader.client.Repo(world.repoId), &EvsReadArgs{Path: "docs/plan.md"}))
		}
		time.Sleep(3 * reader.client.settings.ReadJoinTimeout)
		synctest.Wait()
		if begun, inFlight := slow.requestCount.Load()-requests, slow.inFlightCount.Load(); begun != 4 || inFlight != 4 {
			t.Errorf("%d requests began in three timeouts, %d in flight", begun, inFlight)
		}
		giveUp()
		for _, answer := range answers {
			<-answer
		}
		synctest.Wait()
		if inFlight := slow.inFlightCount.Load(); inFlight != 0 {
			t.Errorf("%d requests go on with nobody waiting", inFlight)
		}
	})
}

// evs answers a slow request with the head from before this device learned of a newer one. The caller that left that
// request for a newer one takes no answer below what the device knows by then, and raises no alarm for it: it waits for
// its newer request, whose head is the new one. One that asked fresh takes nothing of the older request either.
func TestEvsAnOlderAnswerBelowThePinIsNoAnswer(t *testing.T) {
	first, second := evsTestContent("the head before", 100*1024), evsTestContent("the head since", 100*1024)
	const delay = 3 * time.Second
	for _, fresh := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			slowPlan := atomic.Bool{}
			world, reader, _, slow := newEvsTestSlowWorld(t, first, func(kind evsTestReadKind, request int64) time.Duration {
				if slowPlan.Load() && kind == evsTestReadsPath {
					return delay
				}
				return 0
			})
			repo, startTime := reader.client.Repo(world.repoId), time.Now()
			slowPlan.Store(true)
			starter := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"})
			synctest.Wait()
			time.Sleep(time.Second)
			world.push(&evsTestChange{path: "docs/plan.md", content: second, segment: true})
			if fresh {
				time.Sleep(time.Second)
			}
			left := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md", Fresh: fresh})
			synctest.Wait()
			time.Sleep(startTime.Add(2500 * time.Millisecond).Sub(time.Now()))
			synctest.Wait()
			if count := slow.inFlightCount.Load(); count != 2 {
				t.Fatalf("fresh %t: %d requests in flight", fresh, count)
			}
			// another read has the device learn of the new head
			slowPlan.Store(false)
			if _, _, err := evsTestSharedRead(t.Context(), repo, &EvsReadArgs{Path: "docs/first.md"}); err != nil {
				t.Fatal(err)
			}
			read := <-left
			if after := time.Since(startTime); read.err != nil || !bytes.Equal(read.content, second) || after != 5*time.Second {
				t.Errorf("fresh %t: the caller that left has the new content %t after %s, %v", fresh, bytes.Equal(read.content, second), after, read.err)
			}
			if read := <-starter; read.err != nil {
				t.Errorf("fresh %t: the caller that stayed: %v", fresh, read.err)
			}
			if alarms := reader.alarms(); len(alarms) != 0 {
				t.Errorf("fresh %t: alarms %v", fresh, alarms)
			}
		})
	}
}

// Whether an older request's head is still a caller's that has left it: not below this device's own pushes or the pin by
// now, and not where a reseed lowered the ref meanwhile.
func TestEvsReplyStands(t *testing.T) {
	world, reader, _ := newEvsTestSharedWorld(t, evsTestContent("stands", 100*1024))
	client := reader.client
	version, _ := world.head()
	known := func() evsReadKnown {
		ask, err := client.pins.ask(world.repoId, world.refId)
		if err != nil {
			t.Fatal(err)
		}
		return client.readKnown(world.repoId, world.refId, ask)
	}
	asked := known()
	if asked.pinVersion != version {
		t.Fatalf("the pin stands at %d, the head at %d", asked.pinVersion, version)
	}
	stands := func(version uint64, asked evsReadKnown) bool {
		reply := &evsReadReply{head: &protocol.EvsHeadSummary{Version: version}}
		return client.replyStands(asked, &evsSharedReply{repoId: world.repoId, refId: world.refId, reply: reply})
	}
	reseeded := asked
	reseeded.reseeds += 1
	noticed := asked
	noticed.noticeCount += 1
	if !stands(version, asked) || !stands(version+1, asked) || !stands(version, noticed) || stands(version-1, asked) || stands(version, reseeded) {
		t.Error("the pin decides otherwise")
	}
	client.epochs.noteCommitted(world.repoId, world.refId, version+1)
	if stands(version, asked) || !stands(version+1, asked) {
		t.Error("this device's own push decides otherwise")
	}
}
