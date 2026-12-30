//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// Another device of a store that moved up to the hosted one.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device that still uses the network store another device holds, under a plan that names the hosted store, and what that
// store says of the network.
type storageUpgradeFollowTest struct {
	holder *storageCurrentRemoteTestHolder
	device *Sidecar
	clock  *identityTestClock
	// api's answer to a read of the network's log, and how often it was asked for it
	logStatus int
	log       string
	asked     int
	// what evs says of the log's config repo: unspecified serves it
	config protocol.EvsRefusalCode
}

const (
	// evs serves the config repo
	storageUpgradeFollowTestServed = protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
	// api's answer while a device's store keeps the network's log
	storageUpgradeFollowTestLocal = `{"code":"local_store"}`
)

// Opens the device over a holder whose store has net's log. It has yet to dial that holder, and api says that a device's
// store keeps the log. starting leaves out the evs client that an app has once a store answered it.
func newStorageUpgradeFollowTest(t *testing.T, net *testConfigNet, starting bool) *storageUpgradeFollowTest {
	t.Helper()
	holder := newStorageCurrentRemoteTestHolder(t, http.NotFoundHandler())
	holder.genesis = storageJoinTestGenesis(net)
	clock := newIdentityTestClock()
	device := newStorageCurrentRemoteTestDevice(t, holder, clock)
	if !starting {
		device.leg = &sidecarConnectLeg{sidecar: device, components: []SidecarComponent{
			NewEvsComponent(newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client),
		}}
	}
	follow := &storageUpgradeFollowTest{
		holder: holder, device: device, clock: clock, logStatus: http.StatusConflict, log: storageUpgradeFollowTestLocal,
	}
	api, err := newSidecarApi(device.settings, &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		switch {
		case strings.HasSuffix(request.URL.Path, "/network/config/projection"):
			follow.asked += 1
			return syntheticResponse(request, follow.logStatus, follow.log, nil), nil
		case strings.HasPrefix(request.URL.Path, "/evs/v1/repos/") && follow.config == storageUpgradeFollowTestServed:
			return syntheticResponse(request, http.StatusOK, "", nil), nil
		case strings.HasPrefix(request.URL.Path, "/evs/v1/repos/"):
			refusal, err := proto.Marshal(&protocol.EvsRefusalReply{Code: follow.config})
			return syntheticResponse(request, evsRefusalStatuses[follow.config], string(refusal), nil), err
		}
		return syntheticResponse(request, http.StatusOK, `{"access_token":"synthetic-service-token","expires_in":900}`, nil), nil
	}}, testApiClock)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt(testByJwt)
	installTestDpopSigner(t, api)
	device.sidecarApi = api
	device.applyTransition(sidecarTransition{to: SidecarStateUnenrolled})
	device.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: 1})
	device.authorities.authority = &storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: net.log.State()}
	device.setStorageLimits(&QuotaLimits{Tier: "pro"})
	if handle := device.CurrentStore(); handle.Err() != nil || handle.Ref().Mode != StorageModeNetwork {
		t.Fatalf("before the look the store in use is %+v, %v", handle.Ref(), handle.Err())
	}
	// no read of the holder's status beside the passes: its answer says that the holder answers, at a time of its own
	remote := device.storageRemoteInUse()
	remote.stateLock.Lock()
	defer remote.stateLock.Unlock()
	remote.report.reading = true
	return follow
}

// api's answer with the network's log up to tip.
func storageUpgradeFollowTestLog(t *testing.T, net *testConfigNet, tip *bridge.AuthPin) string {
	t.Helper()
	body, err := json.Marshal(&sidecarConfigProjectionReply{
		Genesis: net.signedGenesis, Tip: &sidecarConfigPinReply{N: tip.GetVersion(), Chain: tip.GetChain()},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// The holder answers the device, which its join hears of.
func (self *storageUpgradeFollowTest) answers(t *testing.T) {
	t.Helper()
	self.device.storageRemoteInUse().noteHeard()
	testSocketAwait(t, self.device.storageJoin().wake, "the look once the holder answers")
}

// The holder goes away, which the join hears of.
func (self *storageUpgradeFollowTest) goesAway(t *testing.T) {
	t.Helper()
	self.holder.goAway()
	self.device.storageRemoteInUse().noteFailed(ErrStorageHolderOffline)
	testSocketAwait(t, self.device.storageJoin().wake, "the look once the holder fell silent")
}

// One pass of the join: the wait before the next, how often it asked api for the log, and whether the device uses the
// hosted store now.
func (self *storageUpgradeFollowTest) pass(t *testing.T) (wait time.Duration, asked int, hosted bool) {
	t.Helper()
	before := self.asked
	wait = self.device.storageJoinPass(t.Context())
	_, inUse := self.device.StorageStoreRefs()
	return wait, self.asked - before, inUse.Mode == StorageModeHosted
}

// A holder that goes off while it moves the storage up falls silent, and a device with the plan asks our servers about the
// move once more: their answer from before, that nobody moves the storage, is no longer kept for its minute.
func TestAHolderThatGoesOffOnItsWayUpHasItsMoveShown(t *testing.T) {
	follow := newStorageUpgradeFollowTest(t, newTestConfigNet(t), false)
	follow.answers(t)
	moves := follow.device.StorageMoves()
	func() {
		moves.stateLock.Lock()
		defer moves.stateLock.Unlock()
		moves.elsewhere, moves.elsewhereAt, moves.elsewhereOld = &StorageServedMoves{}, follow.clock.Now(), false
	}()
	old := func() bool {
		moves.stateLock.Lock()
		defer moves.stateLock.Unlock()
		return moves.elsewhereOld
	}
	if _, remote := follow.device.remoteStoreBeforeUpgrade(); remote == nil || old() {
		t.Fatalf("CONTROL FAILED: a device with a plan at another's store %t, its answer is old %t", remote != nil, old())
	}
	follow.goesAway(t)
	if !old() {
		t.Error("the holder fell silent, and this device goes on for a minute saying that nobody moves the storage")
	}
}

// §11.13.1's switch row for another device of a store that moved up: it takes the hosted store once that has the network's
// log, whether the holder is silent or answers, and for neither a holder's silence alone nor a hosted copy a move down left.
func TestAnotherDeviceFollowsAStoreThatMovedUp(t *testing.T) {
	net := newStorageJoinTestNet(t, "moved up network", "store owner")
	started := net.log.Pin()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(net.owner))
	other := newStorageJoinTestNet(t, "another log", "store owner")
	moved := storageUpgradeFollowTestLog(t, net, net.log.Pin())
	for name, test := range map[string]struct {
		starting  bool
		logStatus int
		log       string
		config    protocol.EvsRefusalCode
		follows   bool
		// the move has just begun, so the next look is soon, also while the holder answers
		soon bool
	}{
		"moved up":                         {logStatus: http.StatusOK, log: moved, follows: true},
		"moved up, no evs client yet":      {starting: true, logStatus: http.StatusOK, log: moved, follows: true},
		"a device's store keeps the log":   {logStatus: http.StatusConflict, log: storageUpgradeFollowTestLocal},
		"another log":                      {logStatus: http.StatusOK, log: storageUpgradeFollowTestLog(t, other, other.log.Pin())},
		"no log":                           {logStatus: http.StatusOK, log: `{"entries":[],"rows":[]}`},
		"renewed, the log's start alone":   {logStatus: http.StatusOK, log: storageUpgradeFollowTestLog(t, net, started)},
		"renewed, nothing new in the log":  {logStatus: http.StatusOK, log: moved, config: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED},
		"its config repo on its way there": {logStatus: http.StatusOK, log: moved, config: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, soon: true},
		"its config repo yet to go there":  {logStatus: http.StatusOK, log: moved, config: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND, soon: true},
	} {
		for _, answers := range []bool{false, true} {
			func() {
				defer nameTestCase(t, name)()
				follow := newStorageUpgradeFollowTest(t, net, test.starting)
				follow.logStatus, follow.log, follow.config = test.logStatus, test.log, test.config
				settings, joinDevice := follow.device.storageJoinSettings()
				want := joinDevice.ListenersListInterval
				if answers {
					follow.answers(t)
					if test.soon {
						want = joinDevice.ListenRetryInterval
					}
				} else if !test.follows {
					want = settings.HolderRetryInterval
				}
				wait, asked, hosted := follow.pass(t)
				if hosted != test.follows || wait != want || asked == 0 {
					t.Fatalf("the holder answers %t: the hosted store is in use %t, the next look in %v, not %v, and api asked %d times", answers, hosted, wait, want, asked)
				}
				if hosted {
					return
				}
				// another wake puts the next look off no further, and asks api again only while the holder is silent
				if again, asked, _ := follow.pass(t); again != want || (asked == 0) != answers {
					t.Fatalf("the holder answers %t: after another wake it looks again in %v, not %v, and asked api %d times", answers, again, want, asked)
				}
			}()
		}
	}
}

// The holder hands the network's log to our servers and brings its config repo right after. What has another device look is
// their answer that the log is there, so its look can fall between the two. It looks again soon, and takes the hosted store
// as the config repo is there, not ten minutes later. Of a move that broke off there it asks ever more seldom.
func TestAnotherDeviceTakesTheHostedStoreAsSoonAsTheLogsRepoFollowed(t *testing.T) {
	net := newStorageJoinTestNet(t, "network just moving up", "store owner")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(net.owner))
	between := func(code protocol.EvsRefusalCode) *storageUpgradeFollowTest {
		follow := newStorageUpgradeFollowTest(t, net, false)
		follow.logStatus, follow.log, follow.config = http.StatusOK, storageUpgradeFollowTestLog(t, net, net.log.Pin()), code
		follow.answers(t)
		return follow
	}
	for _, code := range []protocol.EvsRefusalCode{protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING} {
		follow := between(code)
		wait, asked, hosted := follow.pass(t)
		if hosted || asked == 0 {
			t.Fatalf("%s: before the config repo is there the hosted store is in use %t, and api was asked %d times", code, hosted, asked)
		}
		follow.config = storageUpgradeFollowTestServed
		const soon = 5 * time.Second
		if soon < wait {
			t.Errorf("%s: the config repo comes a moment after this look, and the next is in %v", code, wait)
		}
		follow.clock.advance(min(wait, soon))
		if _, _, hosted := follow.pass(t); !hosted {
			t.Errorf("%s: the hosted store has the log and its config repo, and the device still uses the store at home", code)
		}
	}

	follow := between(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	_, joinDevice := follow.device.storageJoinSettings()
	last, looks := time.Duration(0), 0
	for ; last < joinDevice.ListenersListInterval && looks < 20; looks += 1 {
		wait, asked, hosted := follow.pass(t)
		if hosted || asked != 1 || wait < last || max(2*last, joinDevice.ListenRetryInterval) < wait {
			t.Fatalf("look %d: the hosted store is in use %t, api asked %d times, the next look in %v after a wait of %v", looks, hosted, asked, wait, last)
		}
		last = wait
		follow.clock.advance(wait)
	}
	if last != joinDevice.ListenersListInterval || looks < 2 {
		t.Errorf("after %d looks at a move that broke off the next is in %v, not in %v", looks, last, joinDevice.ListenersListInterval)
	}
}

// A device that was off while the store moved up meets its holder again, back from a copy of the store older than the move:
// it answers as before and names no move. The device looks at api's log all the same, at a start, once an interval, as a
// person opens the app and when the holder is back, so what it writes does not go on into a store nobody else uses.
func TestAnotherDeviceLeavesAHolderBackFromAnOlderCopy(t *testing.T) {
	net := newStorageJoinTestNet(t, "older copy network", "store owner")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(net.owner))
	moved := storageUpgradeFollowTestLog(t, net, net.log.Pin())
	moveUp := func(follow *storageUpgradeFollowTest) {
		follow.logStatus, follow.log = http.StatusOK, moved
	}
	// a device whose holder answers and whose start found no move
	started := func(t *testing.T) (*storageUpgradeFollowTest, *SidecarStorageSettings, time.Duration) {
		t.Helper()
		follow := newStorageUpgradeFollowTest(t, net, false)
		settings, joinDevice := follow.device.storageJoinSettings()
		follow.answers(t)
		if wait, asked, hosted := follow.pass(t); hosted || asked != 1 || wait != joinDevice.ListenersListInterval {
			t.Fatalf("at a start the hosted store is in use %t, api asked %d times, the next look in %v", hosted, asked, wait)
		}
		return follow, settings, joinDevice.ListenersListInterval
	}

	// once an interval, whatever wakes the join in between
	follow, _, interval := started(t)
	moveUp(follow)
	follow.clock.advance(interval - time.Second)
	if wait, asked, hosted := follow.pass(t); hosted || asked != 0 || wait != time.Second {
		t.Fatalf("inside the interval the hosted store is in use %t, api asked %d times, the next look in %v", hosted, asked, wait)
	}
	follow.clock.advance(time.Second)
	if _, asked, hosted := follow.pass(t); !hosted || asked == 0 {
		t.Fatalf("after the interval the hosted store is in use %t, api asked %d times", hosted, asked)
	}

	// a person opens the app
	follow, _, _ = started(t)
	moveUp(follow)
	follow.device.RefreshStoreJoin()
	if _, asked, hosted := follow.pass(t); !hosted || asked == 0 {
		t.Fatalf("as the app opens the hosted store is in use %t, api asked %d times", hosted, asked)
	}

	// the holder was away, with api not to be asked, and is back
	follow, settings, _ := started(t)
	moveUp(follow)
	follow.logStatus = http.StatusBadGateway
	follow.goesAway(t)
	if wait, asked, hosted := follow.pass(t); hosted || asked == 0 || wait != settings.HolderRetryInterval {
		t.Fatalf("with the holder and api away the hosted store is in use %t, api asked %d times, the next look in %v", hosted, asked, wait)
	}
	follow.logStatus = http.StatusOK
	follow.clock.advance(settings.HolderRetryInterval)
	follow.holder.comeBack()
	follow.answers(t)
	if _, asked, hosted := follow.pass(t); !hosted || asked == 0 {
		t.Fatalf("once the holder is back the hosted store is in use %t, api asked %d times", hosted, asked)
	}

	// api cannot be asked while the holder answers: a retry's waits, and not a whole interval
	follow, settings, interval = started(t)
	moveUp(follow)
	follow.logStatus = http.StatusBadGateway
	follow.clock.advance(interval)
	for _, want := range []time.Duration{settings.HolderRetryInterval, 2 * settings.HolderRetryInterval} {
		if wait, asked, hosted := follow.pass(t); hosted || asked == 0 || wait != want {
			t.Fatalf("with api away the hosted store is in use %t, api asked %d times, the next look in %v, not %v", hosted, asked, wait, want)
		}
		follow.clock.advance(want)
	}
	follow.logStatus = http.StatusOK
	if _, asked, hosted := follow.pass(t); !hosted || asked == 0 {
		t.Fatalf("once api answers the hosted store is in use %t, api asked %d times", hosted, asked)
	}
}

// A device that was away saved a file for the store another device holds, and that store moved up meanwhile. Back again it
// looks at a start, and as a person opens the app: the hosted store is taken only once the file went, to where its repo is by
// now, since nothing delivers it from there.
func TestAnotherDeviceSendsWhatWaitsBeforeItTakesTheHostedStore(t *testing.T) {
	net := newStorageJoinTestNet(t, "moved up with a queue", "store owner")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(net.owner))
	follow := newStorageUpgradeFollowTest(t, net, false)
	writer := newEvsTestWriter(t)
	client := writer.test.client
	follow.device.leg = &sidecarConnectLeg{sidecar: follow.device, components: []SidecarComponent{&EvsComponent{client: client}}}
	repos := follow.device.hostedRepos()
	repos.args.View = func() *storageHostedView { return nil }
	repos.args.Evs = func() (StorageEndpoint, error) {
		return StorageEndpoint{
			Url: client.args.EvsUrl, Transport: client.args.Transport,
			Token: client.args.ServiceToken, ForgetToken: client.args.ForgetServiceToken,
		}, nil
	}
	handle := storageCurrentRemoteTestUse(t, writer.test, follow.device)
	follow.holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	if result, err := writer.write(t, "docs/plan.md", []byte("written on the way")); err != nil || result.Queued == nil {
		t.Fatalf("a file saved away from the store: %+v, %v", result, err)
	}

	follow.logStatus, follow.log = http.StatusOK, storageUpgradeFollowTestLog(t, net, net.log.Pin())
	repos.add(writer.world.repoId)
	for _, opened := range []bool{false, true} {
		if opened {
			follow.device.RefreshStoreJoin()
		}
		if _, asked, hosted := follow.pass(t); hosted || asked == 0 {
			t.Fatalf("with %d changes waiting the hosted store is in use %t, and api asked %d times", client.QueueCount(), hosted, asked)
		}
	}
	if err := client.SetStoreEndpoint(follow.device.CurrentStore().Evs()); err != nil {
		t.Fatal(err)
	}
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Errorf("what waited, now that our servers have the storage: %v", err)
	}
	if version, _ := writer.world.head(); version != 1 || client.QueueCount() != 0 {
		t.Errorf("our servers are at version %d, and %d changes wait", version, client.QueueCount())
	}
	if _, asked, hosted := follow.pass(t); !hosted || asked == 0 {
		t.Fatalf("with nothing waiting the hosted store is in use %t, and api asked %d times", hosted, asked)
	}
}
