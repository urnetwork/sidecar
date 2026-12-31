// A merged ref walked before its head was read. A phone moved its storage into the store that a NAS holds and was started
// again: its pin of the ref was raised on its own island, and the ref's EvsMoved, kept in memory alone, is gone. When the
// two meet, HeadCheck names the NAS's head and the phone reads the log up to it, with no read of the head before. The
// phone's own statements, pinned in the island's log, were then refused as tampering and the person was told that her own
// phone had tampered with her files (TestE2eUserHome4, 2026-12-31).

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The store the ref was moved into, which counts the reads of a head and gives none an answer where the test says so.
type evsMovedCatchUpSite struct {
	*evsMovedTestServing

	stateLock sync.Mutex
	silent    bool
	readCount int
}

func (self *evsMovedCatchUpSite) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/read") {
		self.stateLock.Lock()
		self.readCount += 1
		silent := self.silent
		self.stateLock.Unlock()
		if silent {
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	}
	self.evsMovedTestServing.ServeHTTP(writer, request)
}

// Whether the store leaves every read of a head without an answer.
func (self *evsMovedCatchUpSite) setSilent(silent bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.silent = silent
}

// The reads of a head asked so far.
func (self *evsMovedCatchUpSite) reads() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.readCount
}

// A ref with three versions from the island and one of the store it was moved into, all the same phone's, and the phone
// started again with its pin at version 1.
type evsMovedCatchUpWorld struct {
	*evsTestWorld
	site  *evsMovedCatchUpSite
	admin *evsTestSigner
	phone *evsTestClient
}

// The world, islandPin the pin of the island's versions and storePin that of the last. config changes what the phone's log
// answers once the ref has moved.
func newEvsMovedCatchUpWorld(t *testing.T, islandPin uint64, storePin uint64, config func(config *evsTestConfig)) *evsMovedCatchUpWorld {
	t.Helper()
	world := newEvsTestWorld(t)
	self := &evsMovedCatchUpWorld{evsTestWorld: world, admin: evsMovedTestAdmin(world)}
	self.site = &evsMovedCatchUpSite{evsMovedTestServing: &evsMovedTestServing{world: world}}
	world.config.setPin(20)
	world.authVersion = islandPin
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})

	store := newEvsTestStore(t)
	phoneId := evsTestId("the phone")
	before := evsTestReaderThrough(t, world, world, store, world.gkm, phoneId)
	if _, _, err := evsTestRead(t, before, world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	before.client.Close()

	world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
	world.push(&evsTestChange{path: "a.txt", content: []byte("3")})
	world.authVersion = storePin
	world.push(&evsTestChange{path: "a.txt", content: []byte("4")})
	world.config.stateLock.Lock()
	config(world.config)
	world.config.stateLock.Unlock()
	self.phone = evsTestReaderThrough(t, world, self.site, store, world.gkm, phoneId)
	self.requirePin(t, "after the start", 1)
	return self
}

// The store's log is past the island's pins, which lie off its chain.
func evsMovedCatchUpOffChain(config *evsTestConfig) {
	config.offChainFrom = 17
}

// The ref's EvsMoved over its third version, by signer.
func (self *evsMovedCatchUpWorld) moved(t *testing.T, signer *evsTestSigner, chain [sha256.Size]byte, auth *bridge.AuthPin) []byte {
	t.Helper()
	args := evsMovedTestArgs(self.evsTestWorld, 3, chain)
	args.Auth = auth
	signed, err := SignEvsMoved(signer.sign, args)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// HeadCheck's catch-up of the phone to a peer's head at version.
func (self *evsMovedCatchUpWorld) catchUp(t *testing.T, version uint64) (HeadCheckCatchUp, error) {
	t.Helper()
	return self.phone.client.CatchUpRef(t.Context(), &protocol.RefHead{
		RepoId: self.repoId.Bytes(), RefId: self.refId.Bytes(), Version: version, Chain: self.commits[version-1].chain[:],
	})
}

// Requires the phone's pin at version, on the ref's history.
func (self *evsMovedCatchUpWorld) requirePin(t *testing.T, label string, version uint64) {
	t.Helper()
	pin, ok, err := self.phone.client.pins.Pin(self.repoId, self.refId)
	if err != nil || !ok || pin.Version != version || pin.Chain != self.commits[version-1].chain {
		t.Errorf("%s: the pin is %+v %v %v, want version %d", label, pin, ok, err, version)
	}
}

// Requires that the phone caught up to version with no alarm.
func (self *evsMovedCatchUpWorld) requireCaughtUp(t *testing.T, label string, version uint64) {
	t.Helper()
	if result, err := self.catchUp(t, version); result != HeadCheckCaughtUp || err != nil {
		t.Errorf("%s: the catch-up answers %v: %v", label, result, err)
	}
	self.requirePin(t, label, version)
	evsTestRequireNoAlarm(t, label, self.phone)
}

// Requires that the phone refused the history and kept its pin, with one alarm of kind.
func (self *evsMovedCatchUpWorld) requireAlarmed(t *testing.T, label string, version uint64, kind SidecarEvsAlarm) {
	t.Helper()
	if result, err := self.catchUp(t, version); result != HeadCheckCatchUpForked || err == nil {
		t.Errorf("%s: the catch-up answers %v: %v", label, result, err)
	}
	self.requirePin(t, label, 1)
	alarms := self.phone.eventsOf(SidecarEventEvsAlarm)
	if len(alarms) != 1 || alarms[0].EvsAlarm != kind {
		t.Errorf("%s: alarms %v, want one %v", label, alarms, kind)
	}
}

// The three ways a moved statement is told from this log's: its pin off the chain, its signer admitted here only later
// than the pin, and the pins' fall at the first push of this store, the island's having been taken unjudged as from before
// the window.
func evsMovedCatchUpWorlds() map[string]func(t *testing.T) *evsMovedCatchUpWorld {
	return map[string]func(t *testing.T) *evsMovedCatchUpWorld{
		"a pin off the chain": func(t *testing.T) *evsMovedCatchUpWorld {
			return newEvsMovedCatchUpWorld(t, 17, 2, evsMovedCatchUpOffChain)
		},
		"a signer admitted later": func(t *testing.T) *evsMovedCatchUpWorld {
			writerId := evsTestId("sidecar world writer")
			return newEvsMovedCatchUpWorld(t, 9, 14, func(config *evsTestConfig) {
				config.retainedFrom = 10
				config.rows[writerId] = &bridge.SidecarRow{SidecarId: writerId.Bytes(), AdmittedAt: 12}
			})
		},
		"pins that fall": func(t *testing.T) *evsMovedCatchUpWorld {
			return newEvsMovedCatchUpWorld(t, 9, 5, func(config *evsTestConfig) { config.retainedFrom = 10 })
		},
	}
}

// The catch-up asks for the EvsMoved once, takes the moved history by it, and goes on past it by this store's log.
func TestEvsCatchUpOfAMovedRefAsksForItsEvsMoved(t *testing.T) {
	for name, newWorld := range evsMovedCatchUpWorlds() {
		t.Run(name, func(t *testing.T) {
			world := newWorld(t)
			world.site.serve(world.moved(t, world.admin, world.commits[2].chain, nil))
			world.requireCaughtUp(t, "up to the store's head", 4)
			if boundary := world.phone.client.MovedBoundary(world.repoId, world.refId); boundary == nil || boundary.Version != 3 {
				t.Errorf("the boundary kept is %+v", boundary)
			}
			if count := world.site.reads(); count != 1 {
				t.Errorf("the head was read %d times, want once", count)
			}
		})
	}
}

// A peer whose own head lies below the EvsMoved: what is walked is proven on to it, and the walk after asks nothing more.
func TestEvsCatchUpBelowTheEvsMovedIsProvenUpToIt(t *testing.T) {
	world := newEvsMovedCatchUpWorld(t, 17, 2, evsMovedCatchUpOffChain)
	world.site.serve(world.moved(t, world.admin, world.commits[2].chain, nil))
	world.requireCaughtUp(t, "up to version 2", 2)
	world.requireCaughtUp(t, "on to version 4", 4)
	if count := world.site.reads(); count != 1 {
		t.Errorf("the head was read %d times, want once", count)
	}
}

// A statement of another log is refused and alarmed as before where the store serves no EvsMoved, one that no admin signed, or
// one over another history.
func TestEvsCatchUpOfAnotherLogsStatementsStillAlarms(t *testing.T) {
	kinds := map[string]SidecarEvsAlarm{
		"a pin off the chain": SidecarEvsAlarmTamper, "a signer admitted later": SidecarEvsAlarmTamper, "pins that fall": SidecarEvsAlarmVersionRule,
	}
	for name, newWorld := range evsMovedCatchUpWorlds() {
		t.Run(name, func(t *testing.T) {
			world := newWorld(t)
			world.requireAlarmed(t, "none served", 4, kinds[name])

			world = newWorld(t)
			world.site.serve(world.moved(t, newEvsTestSigner("not an admin"), world.commits[2].chain, nil))
			world.requireAlarmed(t, "one that no admin signed", 4, kinds[name])

			world = newWorld(t)
			world.site.serve(world.moved(t, world.admin, sha256.Sum256([]byte("another history")), nil))
			world.requireAlarmed(t, "one over another history", 4, SidecarEvsAlarmTamper)
		})
	}
}

// A store that serves the log and gives the ask no answer, as one that goes away between the two: nothing is taken and
// nobody accused, and the next exchange catches up.
func TestEvsCatchUpWithTheAskUnansweredAccusesNobody(t *testing.T) {
	for name, newWorld := range evsMovedCatchUpWorlds() {
		t.Run(name, func(t *testing.T) {
			world := newWorld(t)
			world.site.serve(world.moved(t, world.admin, world.commits[2].chain, nil))
			world.site.setSilent(true)
			if result, err := world.catchUp(t, 4); result != HeadCheckCatchUpUnserved || err == nil {
				t.Errorf("with no answer: %v: %v", result, err)
			}
			world.requirePin(t, "with no answer", 1)
			evsTestRequireNoAlarm(t, "with no answer", world.phone)
			world.site.setSilent(false)
			world.requireCaughtUp(t, "once it answers", 4)
		})
	}
}

// The phone's view of the store's log, which stands at 20 and reaches the EvsMoved's pin, 21, when it is waited for.
type evsMovedCatchUpLateLog struct {
	*evsTestConfig
	at21 *evsTestConfig

	lateLock sync.Mutex
	arrives  bool
	reached  bool
	waits    []uint64
}

func (self *evsMovedCatchUpLateLog) At(pin *bridge.AuthPin) (GkmAuthView, error) {
	if pin.GetVersion() != 21 {
		return self.evsTestConfig.At(pin)
	}
	self.lateLock.Lock()
	defer self.lateLock.Unlock()
	if !self.reached {
		return nil, ErrConfigPinAhead
	}
	return self.at21, nil
}

// EvsClientArgs.ConfigWait.
func (self *evsMovedCatchUpLateLog) wait(n uint64) error {
	self.lateLock.Lock()
	defer self.lateLock.Unlock()
	self.waits = append(self.waits, n)
	if !self.arrives {
		return errors.New("the log did not come")
	}
	self.reached = true
	return nil
}

// The EvsMoved itself may be pinned above what this device's log has reached: it is judged once the log reaches it, and
// until then nobody is accused.
func TestEvsCatchUpWaitsForTheLogOfTheEvsMoved(t *testing.T) {
	world := newEvsMovedCatchUpWorld(t, 17, 2, evsMovedCatchUpOffChain)
	at21 := &evsTestConfig{pinVersion: 21, repo: world.config.repo, identityKeys: world.config.identityKeys, rows: world.config.rows}
	world.site.serve(world.moved(t, world.admin, world.commits[2].chain, proto.CloneOf(at21.Pin())))
	log := &evsMovedCatchUpLateLog{evsTestConfig: world.config, at21: at21}
	world.phone.client.args.Config = func() GkmAuthView { return log }
	world.phone.client.args.ConfigWait = func(ctx context.Context, n uint64) error { return log.wait(n) }

	if result, err := world.catchUp(t, 4); result == HeadCheckCaughtUp || !errors.Is(err, ErrGkmAuthAhead) {
		t.Errorf("before the log came: %v: %v", result, err)
	}
	world.requirePin(t, "before the log came", 1)
	evsTestRequireNoAlarm(t, "before the log came", world.phone)

	log.lateLock.Lock()
	log.arrives = true
	log.lateLock.Unlock()
	world.requireCaughtUp(t, "once the log came", 4)
	if !slices.Equal(log.waits, []uint64{21, 21}) {
		t.Errorf("the log was waited for at %v, want 21 at each catch-up", log.waits)
	}
}
