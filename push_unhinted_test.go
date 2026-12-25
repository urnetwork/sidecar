//go:build !sidecar_http && !ios_extension && !js

// The versions pages that stand in for hints while a person waits at a client no push reaches (push_state.go).

package sidecar

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/protocol"
)

// The bubble's clock on a computer that may sleep: the time of day goes on through a sleep, and no timer does.
type sleepingTestClock struct {
	RealClock
	slept atomic.Int64
}

func (self *sleepingTestClock) Now() time.Time {
	return self.RealClock.Now().Add(time.Duration(self.slept.Load()))
}

// A feed in a synctest bubble, whose versions route answers what the test sets and notes when it was asked.
type unhintedTestWorld struct {
	feed    *pushFeed
	clock   *sleepingTestClock
	started time.Time
	// the route's next page, nil while the service gives no answer
	versions map[string]uint64
	// how long each answer takes
	hold  time.Duration
	epoch uint64
	// how long after the start each request came, since the last take
	asked []time.Duration
	// an answer as the route read it, on its way until this closes, nil for one that comes at once
	late chan struct{}
}

// Inside the bubble, whose synctest.Wait orders the test's reads and writes with the feed's loop.
func newUnhintedTestWorld(t *testing.T, interval time.Duration, versions map[string]uint64) *unhintedTestWorld {
	t.Helper()
	world := &unhintedTestWorld{clock: &sleepingTestClock{}, started: time.Now(), versions: versions}
	settings := DefaultPushClientSettings()
	settings.UnhintedRefetchInterval = interval
	feed, err := newPushFeed(t.Context(), settings, newTestPushStore(), world.clock, NewNoopLogger(), nil, world.answer)
	if err != nil {
		t.Fatal(err)
	}
	world.feed = feed
	synctest.Wait()
	return world
}

// Notes the ask, and answers the versions set or nothing.
func (self *unhintedTestWorld) answer(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
	self.asked = append(self.asked, time.Since(self.started))
	if 0 < self.hold {
		<-RealClock{}.After(self.hold)
	}
	if self.versions == nil {
		return nil, errors.New("no answer")
	}
	self.epoch += 1
	part := &protocol.PushReset{Epoch: self.epoch, Complete: true}
	for topic, version := range self.versions {
		part.Versions = append(part.Versions, &protocol.TopicVersion{Topic: topic, Version: version})
	}
	if late := self.late; late != nil {
		<-late
	}
	return &protocol.PollResponse{Reset_: part}, nil
}

// Lets the bubble's time pass, and answers when the route was asked meanwhile, up to and at its end.
func (self *unhintedTestWorld) pass(by time.Duration) []time.Duration {
	<-RealClock{}.After(by)
	synctest.Wait()
	return self.take()
}

// The times asked since the last take.
func (self *unhintedTestWorld) take() []time.Duration {
	asked := self.asked
	self.asked = nil
	return asked
}

// The computer sleeps for so long, with nothing run meanwhile.
func (self *unhintedTestWorld) sleep(by time.Duration) {
	self.clock.slept.Add(int64(by))
}

// Turns the slower asks on or off, and answers what was asked by then.
func (self *unhintedTestWorld) setUnhinted(unhinted bool) []time.Duration {
	self.feed.setUnhinted(unhinted)
	synctest.Wait()
	return self.take()
}

// Requires the asks to have come at want.
func requireUnhintedAsks(t *testing.T, what string, asked []time.Duration, want ...time.Duration) {
	t.Helper()
	if !slices.Equal(asked, want) {
		t.Fatalf("%s: asked at %v, want %v", what, asked, want)
	}
}

// While a person waits at a client no push reaches, one request every 15 s tells it of each topic that moved. None is
// made while they look away or the push reaches it, the hourly one apart, and the next comes at once where the last
// answer is that old, and never sooner, however often they turn.
func TestPushFeedAsksForVersionsWhereNoHintComes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		repo := PushTopicEvs(NewId())
		world := newUnhintedTestWorld(t, 15*time.Second, map[string]uint64{PushTopicCore: 1, PushTopicTeam: 3, repo: 7})
		defer world.feed.close()
		requireUnhintedAsks(t, "at start", world.take(), 0)
		notices := []PushNotice{}
		for _, topic := range []string{PushTopicTeam, PushTopicEvsPrefix} {
			remove, err := world.feed.subscribe(topic, func(notice PushNotice) { notices = append(notices, notice) })
			if err != nil {
				t.Fatal(err)
			}
			defer remove()
		}
		requireUnhintedAsks(t, "nobody waits", world.pass(5*time.Second))

		requireUnhintedAsks(t, "a person looks", world.setUnhinted(true))
		world.versions = map[string]uint64{PushTopicCore: 2, PushTopicTeam: 3, repo: 8}
		requireUnhintedAsks(t, "while they look", world.pass(40*time.Second), 15*time.Second, 30*time.Second, 45*time.Second)
		if len(notices) != 1 || notices[0].Topic != repo || notices[0].Version != 8 || !notices[0].Resync {
			t.Fatalf("notices %+v", notices)
		}

		requireUnhintedAsks(t, "they look away", world.setUnhinted(false))
		requireUnhintedAsks(t, "away", world.pass(10*time.Minute))
		requireUnhintedAsks(t, "they turn back", world.setUnhinted(true), 645*time.Second)
		for range 5 {
			requireUnhintedAsks(t, "to", world.setUnhinted(false))
			requireUnhintedAsks(t, "fro", world.setUnhinted(true))
		}
		requireUnhintedAsks(t, "looking on", world.pass(15*time.Second), 660*time.Second)
		world.setUnhinted(false)
		requireUnhintedAsks(t, "the hourly one", world.pass(time.Hour), 660*time.Second+time.Hour)
	})
}

// A client whose settings name no such interval, a native one, asks hourly alone, whoever waits at it.
func TestPushFeedOfANativeClientAsksHourlyAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newUnhintedTestWorld(t, 0, map[string]uint64{PushTopicCore: 1})
		defer world.feed.close()
		world.setUnhinted(true)
		requireUnhintedAsks(t, "two hours", world.pass(2*time.Hour+time.Minute), time.Hour, 2*time.Hour)
	})
}

// A service that answers nothing is asked ever less, up to five minutes apart, though a person waits: 9 times in the
// first 9 minutes and 12 times an hour from there. One who turns to the page again asks once more, and turning to and
// fro asks no more often than the interval. The first answer ends the backoff.
func TestPushFeedAsksASilentServiceEverLess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newUnhintedTestWorld(t, 15*time.Second, nil)
		defer world.feed.close()
		world.setUnhinted(true)
		at := func(seconds ...int) []time.Duration {
			times := []time.Duration{}
			for _, second := range seconds {
				times = append(times, time.Duration(second)*time.Second)
			}
			return times
		}
		// asked at 0, where newUnhintedTestWorld left it, then after 1, 2, 4 .. 256 s and every 300 s
		requireUnhintedAsks(t, "a silent service", world.pass(1200*time.Second), at(1, 3, 7, 15, 31, 63, 127, 255, 511, 811, 1111)...)

		requireUnhintedAsks(t, "away", world.setUnhinted(false))
		requireUnhintedAsks(t, "they turn back", world.setUnhinted(true), at(1200)...)
		for range 5 {
			requireUnhintedAsks(t, "to", world.setUnhinted(false))
			requireUnhintedAsks(t, "fro", world.setUnhinted(true))
		}
		requireUnhintedAsks(t, "looking on", world.pass(20*time.Second), at(1215)...)
		world.versions = map[string]uint64{PushTopicCore: 1}
		requireUnhintedAsks(t, "answered again", world.pass(330*time.Second), at(1515, 1530, 1545)...)
	})
}

// A person who turns to the page soon after a request failed, or while one fails, is asked for when the interval since that
// request is over, not at the end of a backoff that grew to minutes before they came. One who looked away again is not.
func TestPushFeedAsksForAPersonWhoTurnedSoonAfterAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newUnhintedTestWorld(t, 15*time.Second, nil)
		defer world.feed.close()
		// asked last at 511 s, and next at 811 s
		world.pass(516 * time.Second)
		requireUnhintedAsks(t, "they turn to the page", world.setUnhinted(true))
		requireUnhintedAsks(t, "soon after a failure", world.pass(10*time.Second), 526*time.Second)

		for _, unhinted := range []bool{false, true, false} {
			requireUnhintedAsks(t, "to and fro", world.setUnhinted(unhinted))
		}
		requireUnhintedAsks(t, "they look away", world.pass(20*time.Second))
		requireUnhintedAsks(t, "they turn back", world.setUnhinted(true), 546*time.Second)

		world.hold = 5 * time.Second
		requireUnhintedAsks(t, "a request under way", world.pass(302*time.Second), 846*time.Second)
		requireUnhintedAsks(t, "away", world.setUnhinted(false))
		requireUnhintedAsks(t, "they turn back while it runs", world.setUnhinted(true))
		requireUnhintedAsks(t, "it fails", world.pass(18*time.Second), 861*time.Second)
	})
}

// A person who turns to the page while a request hangs is asked for as soon as it fails, not after its backoff.
func TestPushFeedAsksForAPersonWhoTurnedWhileARequestHung(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newUnhintedTestWorld(t, 15*time.Second, nil)
		defer world.feed.close()
		requireUnhintedAsks(t, "at start", world.take(), 0)
		world.hold = 40 * time.Second
		requireUnhintedAsks(t, "a request that hangs", world.pass(time.Second), time.Second)
		requireUnhintedAsks(t, "they turn to the page", world.setUnhinted(true))
		world.pass(5 * time.Second)
		world.hold = 0
		requireUnhintedAsks(t, "it fails", world.pass(35*time.Second), 41*time.Second)
	})
}

// api keeps what a client was hinted for an hour from its making, so a hint of its last seconds shows in no page. The
// page that omits a topic the one before it showed tells the subscribers of all it omits to look, once. Pages an hour
// apart, beside a resident's hints, tell no one.
func TestPushFeedLooksAgainWhereApiForgotItsHints(t *testing.T) {
	for _, unhinted := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			first, second := PushTopicEvs(NewId()), PushTopicEvs(NewId())
			world := newUnhintedTestWorld(t, 15*time.Second, map[string]uint64{PushTopicCore: 1, first: 7, second: 9})
			defer world.feed.close()
			notices := map[string]int{}
			remove, err := world.feed.subscribe(PushTopicEvsPrefix, func(notice PushNotice) {
				if !notice.Resync {
					t.Errorf("notice %+v", notice)
				}
				notices[notice.Topic] += 1
			})
			if err != nil {
				t.Fatal(err)
			}
			defer remove()
			world.setUnhinted(unhinted)
			world.pass(20 * time.Second)
			world.versions = map[string]uint64{PushTopicCore: 2, second: 9}
			world.pass(2*time.Hour + time.Minute)
			world.setUnhinted(false)
			// the omitted repo's subscribers, and those of every repo for one never held
			if unhinted && !maps.Equal(notices, map[string]int{first: 1, PushTopicEvsPrefix: 1}) || !unhinted && len(notices) != 0 {
				t.Errorf("unhinted %t: notices %v", unhinted, notices)
			}
			if world.feed.version(first) != 7 {
				t.Errorf("unhinted %t: an omitted topic fell to %d", unhinted, world.feed.version(first))
			}
		})
	}
}

// A tab turned away for hours, a computer asleep and a push that fell away while nobody looked all leave a time whose
// hints api may have forgotten before a page could show them. The next page someone looks at, or the first once the push
// is back, tells the subscribers of all it omits to look, once, those of a topic never held before among them. What the
// push told itself is not told again, nor what a fall of a few seconds cannot have lost.
func TestPushFeedLooksAgainAfterATimeWithoutHints(t *testing.T) {
	repo := PushTopicEvs(NewId())
	full, forgotten := map[string]uint64{PushTopicCore: 1, repo: 7}, map[string]uint64{PushTopicCore: 2}
	for _, c := range []struct {
		name string
		// what passes after the first page, which shows full, and before the look
		away func(world *unhintedTestWorld)
		look func(world *unhintedTestWorld)
		want map[string]int
	}{
		{
			name: "a tab turned away over an hourly page",
			away: func(world *unhintedTestWorld) {
				world.setUnhinted(true)
				world.pass(20 * time.Second)
				world.setUnhinted(false)
				world.versions = forgotten
				world.pass(90 * time.Minute)
			},
			look: func(world *unhintedTestWorld) { world.setUnhinted(true) },
			want: map[string]int{repo: 1, PushTopicCompute: 1, PushTopicEvsPrefix: 1},
		},
		{
			name: "a tab turned away for less than an hour, all it had seen hinted again",
			away: func(world *unhintedTestWorld) {
				world.setUnhinted(true)
				world.pass(20 * time.Second)
				world.setUnhinted(false)
				world.versions = map[string]uint64{PushTopicCore: 2, repo: 8}
				world.pass(40 * time.Minute)
			},
			look: func(world *unhintedTestWorld) { world.setUnhinted(true) },
			want: map[string]int{repo: 1, PushTopicCompute: 1, PushTopicEvsPrefix: 1},
		},
		{
			name: "a tab turned away for less than an hour, a hint it had seen still there",
			away: func(world *unhintedTestWorld) {
				world.setUnhinted(true)
				world.pass(20 * time.Second)
				world.setUnhinted(false)
				world.versions = map[string]uint64{PushTopicCore: 2, repo: 7}
				world.pass(40 * time.Minute)
			},
			look: func(world *unhintedTestWorld) { world.setUnhinted(true) },
			want: map[string]int{},
		},
		{
			name: "a page's own time in which all it had seen was hinted again",
			away: func(world *unhintedTestWorld) {},
			look: func(world *unhintedTestWorld) {
				world.setUnhinted(true)
				world.pass(20 * time.Second)
				world.versions = map[string]uint64{PushTopicCore: 2, repo: 8}
			},
			want: map[string]int{repo: 1},
		},
		{
			name: "no answer for longer than api keeps a hint, and the same topics after it",
			away: func(world *unhintedTestWorld) {
				world.setUnhinted(true)
				world.pass(20 * time.Second)
				world.versions = nil
				world.pass(2 * time.Hour)
				world.versions = full
			},
			look: func(world *unhintedTestWorld) { world.pass(5 * time.Minute) },
			want: map[string]int{PushTopicCompute: 1, PushTopicEvsPrefix: 1},
		},
		{
			name: "a push that fell away behind a tab nobody looked at",
			away: func(world *unhintedTestWorld) {
				world.feed.setReached(true)
				world.pass(3 * time.Hour)
				world.versions = forgotten
				world.feed.setReached(false)
				world.pass(10 * time.Minute)
			},
			look: func(world *unhintedTestWorld) { world.setUnhinted(true) },
			want: map[string]int{repo: 1, PushTopicCompute: 1, PushTopicEvsPrefix: 1},
		},
		{
			name: "a push that is back after ten minutes",
			away: func(world *unhintedTestWorld) {
				world.feed.setReached(true)
				world.pass(3 * time.Hour)
				world.versions = forgotten
				world.feed.setReached(false)
				world.pass(10 * time.Minute)
			},
			look: func(world *unhintedTestWorld) {
				world.feed.setReached(true)
				world.feed.reconnect()
				world.pass(time.Second)
			},
			want: map[string]int{repo: 1, PushTopicCompute: 1, PushTopicEvsPrefix: 1},
		},
		{
			name: "a push that was back for a moment after ten minutes, before any page",
			away: func(world *unhintedTestWorld) {
				world.feed.setReached(true)
				world.pass(3 * time.Hour)
				world.versions = forgotten
				world.feed.setReached(false)
				world.pass(10 * time.Minute)
				world.feed.setReached(true)
				world.feed.setReached(false)
				world.pass(5 * time.Second)
			},
			look: func(world *unhintedTestWorld) { world.setUnhinted(true) },
			want: map[string]int{repo: 1, PushTopicCompute: 1, PushTopicEvsPrefix: 1},
		},
		{
			name: "a page asked for before the push was back, and the one after it",
			away: func(world *unhintedTestWorld) {
				world.feed.setReached(true)
				world.pass(3 * time.Hour)
				world.feed.setReached(false)
				world.pass(10 * time.Minute)
			},
			look: func(world *unhintedTestWorld) {
				late := make(chan struct{})
				world.late = late
				world.feed.resync()
				synctest.Wait()
				world.versions, world.late = forgotten, nil
				world.feed.setReached(true)
				close(late)
				world.pass(time.Second)
			},
			want: map[string]int{repo: 1, PushTopicCompute: 1, PushTopicEvsPrefix: 1},
		},
		{
			name: "a computer that slept with its socket standing, which falls and stands again as it wakes",
			away: func(world *unhintedTestWorld) {
				world.feed.setReached(true)
				world.pass(3 * time.Hour)
				world.versions = forgotten
				world.sleep(2 * time.Hour)
			},
			look: func(world *unhintedTestWorld) {
				world.feed.setReached(false)
				world.feed.setReached(true)
				world.feed.reconnect()
				world.pass(time.Second)
			},
			want: map[string]int{repo: 1, PushTopicCompute: 1, PushTopicEvsPrefix: 1},
		},
		{
			name: "a computer that slept, whose socket goes on as if it stood",
			away: func(world *unhintedTestWorld) {
				world.feed.setReached(true)
				world.pass(3 * time.Hour)
				world.versions = forgotten
				world.sleep(2 * time.Hour)
			},
			look: func(world *unhintedTestWorld) {},
			want: map[string]int{repo: 1, PushTopicCompute: 1, PushTopicEvsPrefix: 1},
		},
		{
			name: "a page its browser held back for half a minute",
			away: func(world *unhintedTestWorld) {
				world.feed.setReached(true)
				world.pass(3 * time.Hour)
				world.versions = forgotten
				world.sleep(30 * time.Second)
			},
			look: func(world *unhintedTestWorld) {},
			want: map[string]int{},
		},
		{
			name: "a push that is back at once",
			away: func(world *unhintedTestWorld) {
				world.feed.setReached(true)
				world.pass(3 * time.Hour)
				world.versions = forgotten
				world.feed.setReached(false)
				world.pass(5 * time.Second)
			},
			look: func(world *unhintedTestWorld) {
				world.feed.setReached(true)
				world.feed.reconnect()
				world.pass(time.Second)
			},
			want: map[string]int{},
		},
		{
			name: "a push that falls away before a person who looks",
			away: func(world *unhintedTestWorld) {
				world.feed.setReached(true)
				world.pass(150 * time.Minute)
				world.versions = forgotten
				world.feed.setReached(false)
			},
			look: func(world *unhintedTestWorld) { world.setUnhinted(true) },
			want: map[string]int{},
		},
	} {
		synctest.Test(t, func(t *testing.T) {
			world := newUnhintedTestWorld(t, 15*time.Second, full)
			defer world.feed.close()
			told := map[string]int{}
			for _, topic := range []string{PushTopicCompute, PushTopicEvsPrefix} {
				remove, err := world.feed.subscribe(topic, func(notice PushNotice) {
					if !notice.Resync {
						t.Errorf("%s: notice %+v", c.name, notice)
					}
					told[notice.Topic] += 1
				})
				if err != nil {
					t.Fatal(err)
				}
				defer remove()
			}
			c.away(world)
			if len(told) != 0 {
				t.Errorf("%s: told of %v before anyone looked", c.name, told)
			}
			c.look(world)
			world.pass(time.Minute)
			if !maps.Equal(told, c.want) {
				t.Errorf("%s: told of %v, want %v", c.name, told, c.want)
			}
		})
	}
}

// The topics a hint alone tells of are all those of a fixed name but core, which every resync tells of.
func TestPushFixedTopicsAreTheRegistrysButCore(t *testing.T) {
	for _, topic := range pushFixedTopics {
		if topic == PushTopicCore || PushTopicClassOf(topic) == PushTopicUnknown {
			t.Errorf("%s is no topic a hint alone tells of", topic)
		}
	}
	for _, topic := range []string{
		PushTopicTeam, PushTopicSock, PushTopicMail, PushTopicTls, PushTopicDns, PushTopicGkm, PushTopicCompute, PushTopicSupport,
	} {
		if !slices.Contains(pushFixedTopics, topic) {
			t.Errorf("%s is left out", topic)
		}
	}
}

// Every page that stands in for hints shows a core version, api's clock where no hint set one. Its subscribers hear of
// the first, then of a hint's alone, which two pages in a row show alike, once, and again where ver expired: a page
// looked at for an hour fetches core for its changes, not 240 times. An hourly page tells of core whatever it shows.
func TestPushFeedTellsOfCoreWhereAHintMovedIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := uint64(1000)
		repo := PushTopicEvs(NewId())
		world := newUnhintedTestWorld(t, 15*time.Second, map[string]uint64{PushTopicCore: clock, repo: 7})
		defer world.feed.close()
		told := []uint64{}
		remove, err := world.feed.subscribe(PushTopicCore, func(notice PushNotice) { told = append(told, notice.Version) })
		if err != nil {
			t.Fatal(err)
		}
		defer remove()
		page := func(versions map[string]uint64) []uint64 {
			told = nil
			world.versions = versions
			requireUnhintedAsks(t, "a page", world.pass(15*time.Second), time.Since(world.started))
			return told
		}
		tick := func() map[string]uint64 {
			clock += 15
			return map[string]uint64{PushTopicCore: clock, repo: 7}
		}
		world.setUnhinted(true)
		if got := page(tick()); !slices.Equal(got, []uint64{clock}) {
			t.Fatalf("the first page told of %v", got)
		}
		for range 3 {
			if got := page(tick()); len(got) != 0 {
				t.Fatalf("api's clock told of core %v", got)
			}
		}
		hinted := map[string]uint64{PushTopicCore: clock + 5, repo: 7}
		if got := page(hinted); len(got) != 0 {
			t.Fatalf("one page told of %v", got)
		}
		if got := page(hinted); !slices.Equal(got, []uint64{clock + 5}) {
			t.Fatalf("a hint's core told of %v", got)
		}
		if got := page(hinted); len(got) != 0 {
			t.Fatalf("a hint's core told again of %v", got)
		}
		clock += 60
		if got := page(map[string]uint64{PushTopicCore: clock}); !slices.Equal(got, []uint64{clock}) {
			t.Fatalf("an expired ver told of core %v", got)
		}

		world.setUnhinted(false)
		told = nil
		clock += 3600
		world.versions = map[string]uint64{PushTopicCore: clock}
		world.pass(time.Hour)
		if !slices.Equal(told, []uint64{clock}) {
			t.Fatalf("the hourly page told of %v", told)
		}
	})
}

// api's clock raises core at every page where api holds no core version, which writes nothing to the store: a start
// fetches core whatever it holds.
func TestPushPageOfCoresClockKeepsNothing(t *testing.T) {
	machine := testPushMachine()
	action := machine.reset(map[string]uint64{PushTopicCore: 100}, machine.inputCount)
	if action.changed || !slices.Equal(testNoticeTopics(action), []string{PushTopicCore}) {
		t.Errorf("core's clock alone: %+v", action)
	}
	action = machine.reset(map[string]uint64{PushTopicCore: 200, PushTopicTeam: 4}, machine.inputCount)
	if !action.changed {
		t.Error("a team version is not kept")
	}
}

// A page whose socket is refused learns at a versions page that its account was closed or its session ended: the 401 asks
// for a refresh, and the refresh's refusal ends the generation, so the page says that it is signed out and asks no more. A
// native client hears it from the platform (TestUnavailableCloseDuringTheStartAsksForNothing holds it to that).
func TestAPageWithoutASocketEndsWithItsAccount(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestRefusingSidecarPlatform(connect.AuthorizationCloseUnavailable)
	settings := testSidecarSettings(platform)
	settings.ProtocolSettings.UnhintedRefetchInterval = 15 * time.Second
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	atRefusal := atStatus(SidecarStateUnenrolled, 1)
	status := awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return atRefusal(status) && status.Reason != "" })
	if status.Reason != SidecarReasonRefused {
		t.Errorf("reason %q", status.Reason)
	}
}

// A generation tells its push client that a person waits with no push to reach them: while its client is not connected
// and the app is in front, as a page's frame reports its tabs, and at no other time.
func TestAGenerationSaysWhenNoPushReachesItsPerson(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestSidecarPlatform()
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(platform))
	awaitSidecarStatus(t, sidecar, atStatus(SidecarStateOffline, 1))
	// the status names a generation before its leg has started, and it is published only then
	awaitTestRunningGeneration(sidecar, 1)
	feed := sidecar.runningGeneration().leg.(*sidecarConnectGeneration).pushClient.feed
	reached := func() bool {
		feed.stateLock.Lock()
		defer feed.stateLock.Unlock()
		return feed.machine.reached
	}
	await := func(want bool, what string) {
		t.Helper()
		bound := time.After(testScaled(30 * time.Second))
		for {
			unhinted, changed := feed.unhinted.Get()
			if unhinted == want {
				return
			}
			select {
			case <-changed:
			case <-bound:
				t.Fatalf("%s: unhinted stays %t", what, unhinted)
			}
		}
	}
	await(false, "nobody has looked")
	for range 2 {
		sidecar.SetSearchForeground(true)
		await(true, "a person looks")
		platform.connected.Set(true)
		await(false, "the client is connected")
		if !reached() {
			t.Fatal("the push reaches a connected client, and its push client was not told")
		}
		platform.connected.Set(false)
		await(true, "the connection falls")
		if reached() {
			t.Fatal("the push client was not told that the connection fell")
		}
		sidecar.SetSearchForeground(false)
		await(false, "they look away")
	}
}

// What moved while the device was away is in the page the feed asks for as it starts, which may be applied, and kept as
// applied, before a component of the generation subscribes. One that subscribes late is told of each of its topics that
// page moved, once and at the version held now, and of none that stands where it was; a later page tells it of what that
// page moves alone.
func TestPushFeedTellsALateComponentWhatMovedBeforeIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		moved, still, first := PushTopicEvs(NewId()), PushTopicEvs(NewId()), PushTopicEvs(NewId())
		store := newTestPushStore()
		if err := storePushVersions(store, map[string]uint64{moved: 5, still: 4, PushTopicCompute: 9}); err != nil {
			t.Fatal(err)
		}
		world := &unhintedTestWorld{started: time.Now(), versions: map[string]uint64{moved: 7, still: 4, first: 1, PushTopicCompute: 9, PushTopicSupport: 3}}
		feed, err := newPushFeed(t.Context(), DefaultPushClientSettings(), store, nil, NewNoopLogger(), nil, world.answer)
		if err != nil {
			t.Fatal(err)
		}
		defer feed.close()
		synctest.Wait()
		if kept, err := loadPushVersions(store); err != nil || kept[moved] != 7 {
			t.Fatalf("the page's versions were not applied before anyone subscribed: %v, %v", kept, err)
		}
		notices := []PushNotice{}
		for _, topic := range []string{PushTopicEvsPrefix, PushTopicCompute, PushTopicSupport} {
			remove, err := feed.subscribeCaughtUp(topic, func(notice PushNotice) { notices = append(notices, notice) })
			if err != nil {
				t.Fatal(err)
			}
			defer remove()
		}
		told := func() map[string]uint64 {
			versions := map[string]uint64{}
			for _, notice := range notices {
				if _, twice := versions[notice.Topic]; twice || !notice.Resync {
					t.Errorf("notice %+v", notice)
				}
				versions[notice.Topic] = notice.Version
			}
			notices = nil
			return versions
		}
		if got, want := told(), map[string]uint64{moved: 7, first: 1, PushTopicSupport: 3}; !maps.Equal(got, want) {
			t.Errorf("told %v of the page before it, want %v", got, want)
		}
		world.versions[still], world.versions[PushTopicCompute] = 6, 10
		feed.resync()
		synctest.Wait()
		if got, want := told(), map[string]uint64{still: 6, PushTopicCompute: 10}; !maps.Equal(got, want) {
			t.Errorf("told %v of the next page, want %v", got, want)
		}
		if _, err := feed.subscribeCaughtUp("evs:not-an-id", func(notice PushNotice) {}); !errors.Is(err, ErrSidecarPushTopic) {
			t.Errorf("a topic no registry names: %v", err)
		}
	})
}
