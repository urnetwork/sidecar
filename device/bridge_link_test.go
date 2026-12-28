// Links (bridge_link.go) on sidecartest's FakeBridgeHost and a fake clock: one build per target under concurrent first
// packets, the target's binding verified against the pin before any build, the sidecar role's sign as each window
// client's, a failed sign or build failing closed, idle close at 600 s, rebuild at 6 days with the old link draining to
// its strict_exp, room made by closing the least recently used idle link and never a busy one, no count cap, links off
// at LinkCountMax 0, and Close joining everything.

package device_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// When the link tests start: a synthetic time, ms since the epoch.
const linkTestTimeMs = 1_900_000_000_000

// This network and this device's sidecar, which links sign as.
var (
	linkTestNetworkId = bytes.Repeat([]byte{0x7E, 0x01}, 8)
	linkTestSidecarId = sidecartest.BridgeFixtureSidecarId(9)
)

// The client key of a target's client, by its seed.
func linkTestClientKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0xC7, seed}, 16))
}

// A target as the rules pin it, by its seed.
func linkTestTarget(seed byte) device.BridgeLinkTarget {
	target := device.BridgeLinkTarget{
		ClientId:  sidecartest.BridgeFixtureClientId(seed),
		SidecarId: connect.Id(sidecartest.BridgeFixtureSidecarId(seed)),
	}
	// the rules pin the identity key by its hash (D-TEAM-44)
	copy(target.IdentityKeySha256[:], sidecartest.SigningKeyHashOf(sidecartest.SigningKeyOf(sidecartest.BridgeFixtureIdentityKey(seed)).PublicKey()))
	return target
}

// The binding in networkId of a target's client, edit applied to its body, signed by identityKey and the client key.
func linkTestSignedBinding(t testing.TB, networkId []byte, seed byte, identityKey ed25519.PrivateKey, edit func(body *bridge.SidecarIdentityBinding)) []byte {
	t.Helper()
	clientKey := linkTestClientKey(seed)
	clientId := sidecartest.BridgeFixtureClientId(seed)
	body := &bridge.SidecarIdentityBinding{
		NetworkId:         networkId,
		SidecarId:         sidecartest.BridgeFixtureSidecarId(seed),
		ClientId:          clientId[:],
		Generation:        1,
		ClientPublicKey:   clientKey.Public().(ed25519.PublicKey),
		IdentityPublicKey: sidecartest.SigningKeyOf(sidecartest.BridgeFixtureIdentityKey(seed)).PublicKey(),
		IssuedAtMs:        linkTestTimeMs,
	}
	if edit != nil {
		edit(body)
	}
	bodyBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	signed := &bridge.SignedSidecarIdentityBinding{
		Body: bodyBytes,
		ClientSignature: ed25519.Sign(clientKey,
			bridge.SignedBytes("binding-client", bridge.SignedType_SIGNED_SIDECAR_BINDING, bodyBytes)),
		IdentitySignature: sidecartest.SigningKeyOf(identityKey).Sign("binding-identity", bridge.SignedType_SIGNED_SIDECAR_BINDING, bodyBytes),
	}
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return signedBytes
}

// A target's binding as its host would fetch it.
func linkTestBinding(t *testing.T, seed byte) []byte {
	t.Helper()
	return linkTestSignedBinding(t, linkTestNetworkId, seed, sidecartest.BridgeFixtureIdentityKey(seed), nil)
}

// A manager on FakeBridgeHost and a fake clock, signing as this device's sidecar, whose fetch answers from bindings.
type linkTest struct {
	t       *testing.T
	clock   *sidecartest.FakeClock
	host    *sidecartest.FakeBridgeHost
	manager *device.BridgeLinkManager
	passes  <-chan struct{}
	downs   chan device.BridgeLinkId
	changes chan struct{}

	stateLock sync.Mutex
	bindings  map[connect.Id][]byte
	signed    []*bridge.WindowDelegation
	signErr   error
	// what each signature's bytes end with, so a test tells a later one from an earlier
	signSuffix []byte
}

// A link test whose settings edit adjusts, its window clients expiring 7 days after the start.
func newLinkTest(t *testing.T, edit func(settings *device.BridgeSettings)) *linkTest {
	t.Helper()
	clock := sidecartest.NewFakeClock(time.UnixMilli(linkTestTimeMs))
	self := &linkTest{
		t:        t,
		clock:    clock,
		host:     sidecartest.NewFakeBridgeHost(clock.Now().Add(7 * 24 * time.Hour)),
		downs:    make(chan device.BridgeLinkId, 256),
		changes:  make(chan struct{}, 1),
		bindings: map[connect.Id][]byte{},
	}
	settings := device.DefaultBridgeSettings()
	settings.Clock = clock
	// the manager's wait uncapped, so its timer stands at the next time a link's state changes; edit may cap it again
	settings.ClockCheckInterval = 0
	settings.LinkSign = self.sign
	settings.LinkTargetKey = self.targetKey
	if edit != nil {
		edit(settings)
	}
	self.manager = device.NewBridgeLinkManager(context.Background(), self.host, settings)
	t.Cleanup(self.manager.Close)
	self.passes = self.manager.WatchForTest()
	self.manager.AddDownCallback(func(link device.BridgeLinkId) {
		self.downs <- link
	})
	self.manager.AddChangeCallback(func() {
		select {
		case self.changes <- struct{}{}:
		default:
		}
	})
	self.manager.SetIdentity(linkTestNetworkId, linkTestSidecarId)
	return self
}

// The sidecar role's sign: a synthetic Signed per window client, or the error set.
func (self *linkTest) sign(ctx context.Context, delegation *bridge.WindowDelegation) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.signErr != nil {
		return nil, self.signErr
	}
	self.signed = append(self.signed, proto.Clone(delegation).(*bridge.WindowDelegation))
	return append(append([]byte("signed delegation of "), delegation.GetWindowClientId()...), self.signSuffix...), nil
}

// The host's fetch: the binding the test gave the client, or an error.
func (self *linkTest) targetKey(ctx context.Context, targetSidecarId connect.Id, targetClientId connect.Id) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	binding := self.bindings[targetClientId]
	if binding == nil {
		return nil, errors.New("no binding")
	}
	return binding, nil
}

// Gives the target its binding, as api would answer it.
func (self *linkTest) setBinding(seed byte, binding []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.bindings[sidecartest.BridgeFixtureClientId(seed)] = binding
}

func (self *linkTest) setSignErr(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.signErr = err
}

// Ends every later signature with suffix.
func (self *linkTest) setSignSuffix(suffix []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.signSuffix = suffix
}

func (self *linkTest) signedDelegations() []*bridge.WindowDelegation {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*bridge.WindowDelegation(nil), self.signed...)
}

// Waits until done says so, checking again after each pass of the manager and each build's end.
func (self *linkTest) await(what string, done func() bool) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), sidecartest.Scaled(time.Minute))
	defer cancel()
	for !done() {
		select {
		case <-self.passes:
		case <-ctx.Done():
			self.t.Fatalf("%s did not happen", what)
		}
	}
}

// A fake clock that holds the manager's run where it arms its timer. run once set the timer as a duration from its own
// read of the clock, so a move between that read and the arm left the timer late by the move, and a wake just before a
// move, a build's end or a link's first packet, sent run there: under load a test moved the clock while run was
// between the two, and the timer it awaited never fired. run now sets the timer for its time itself (AfterFuncAt,
// QD-1425), so a move while it is held at the arm leaves the timer at that time, firing at once when the move reached
// it, as TestBridgeLinkTimerFiresForAMoveBetweenItsReadAndItsArm shows; the other tests still move the clock only while
// run is held at the arm it times the move by, so every wake waits behind the held run.
type linkTestHeldClock struct {
	*sidecartest.FakeClock
	// whether an AfterFunc held at its arm sets its timer by the timeout it was given once released, as a clock another
	// goroutine moved while its caller was between its read and its arm would, rather than for the time it named
	racing bool

	stateLock sync.Mutex
	// the holds no arm has reached yet, in the order set
	holds []*linkTestHold
}

// One clock hold. The call signals held and waits for released. The at field selects a timer arm.
type linkTestHold struct {
	at       time.Time
	held     chan struct{}
	released chan struct{}
	once     sync.Once
}

// The manager's clock in settings, which newLinkTest set to a FakeClock, held from here on.
func newLinkTestHeldClock(settings *device.BridgeSettings) *linkTestHeldClock {
	clock := &linkTestHeldClock{FakeClock: settings.Clock.(*sidecartest.FakeClock)}
	settings.Clock = clock
	return clock
}

// Holds the next arm of a timer for at. A test registers its release as a cleanup, which runs before the manager's
// Close, so a test that fails while run is held lets it on before Close waits for it.
func (self *linkTestHeldClock) holdArmAt(at time.Time) *linkTestHold {
	hold := &linkTestHold{at: at, held: make(chan struct{}), released: make(chan struct{})}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.holds = append(self.holds, hold)
	return hold
}

// Lets the held arm on; it may be called again.
func (self *linkTestHold) release() {
	self.once.Do(func() {
		close(self.released)
	})
}

// The first hold not yet reached that names at, taken out of the holds; nil for none.
func (self *linkTestHeldClock) takeHold(at time.Time) *linkTestHold {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for i, hold := range self.holds {
		if hold.at.Equal(at) {
			self.holds = slices.Delete(self.holds, i, i+1)
			return hold
		}
	}
	return nil
}

// sidecartest.FakeClock's AfterFunc, held where a hold names its time. The time is read as the call enters, before it
// waits, so a move while it is held leaves the timer at that time, unless racing.
func (self *linkTestHeldClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	at := self.FakeClock.Now().Add(timeout)
	hold := self.takeHold(at)
	if hold == nil {
		return self.FakeClock.AfterFunc(timeout, function)
	}
	close(hold.held)
	<-hold.released
	if self.racing {
		return self.FakeClock.AfterFunc(timeout, function)
	}
	return self.FakeClock.AfterFunc(at.Sub(self.FakeClock.Now()), function)
}

// sidecartest.FakeClock's AfterFuncAt, run's arm, held where a hold names its time; the timer is set for that time
// once released, whatever the clock did while it was held.
func (self *linkTestHeldClock) AfterFuncAt(at time.Time, function func()) (stop func() bool) {
	if hold := self.takeHold(at); hold != nil {
		close(hold.held)
		<-hold.released
	}
	return self.FakeClock.AfterFuncAt(at, function)
}

// Waits until run is held at the hold's arm; the context is the guard that fails a test it never reaches.
func (self *linkTest) awaitHeld(hold *linkTestHold) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), sidecartest.Scaled(time.Minute))
	defer cancel()
	select {
	case <-hold.held:
	case <-ctx.Done():
		self.t.Fatalf("run never armed a timer for %v", hold.at)
	}
}

// The link of a target with a binding, as Retain gives it.
func (self *linkTest) link(seed byte) device.BridgeLinkId {
	self.t.Helper()
	self.setBinding(seed, linkTestBinding(self.t, seed))
	return self.retainedLink(seed)
}

// The current link Retain gives the target now, keeping the targets of seeds only.
func (self *linkTest) retainedLink(seed byte, otherSeeds ...byte) device.BridgeLinkId {
	self.t.Helper()
	targets := []device.BridgeLinkTarget{linkTestTarget(seed)}
	for _, other := range otherSeeds {
		targets = append(targets, linkTestTarget(other))
	}
	uses := self.manager.Retain(targets)[linkTestTarget(seed)]
	for _, use := range uses {
		if use.DrainingSince.IsZero() {
			return use.Link
		}
	}
	self.t.Fatalf("target %d has no current link: %v", seed, uses)
	return 0
}

// Routes a packet to link until it has a client and returns it, sealed so no connect timeout marks it down.
func (self *linkTest) open(link device.BridgeLinkId) *sidecartest.FakeBridgeLink {
	self.t.Helper()
	if _, route := self.manager.RouteForTest(link); route == "reject" {
		self.t.Fatalf("link %d rejects", link)
	}
	self.await("the build", func() bool { return self.manager.LinkBuiltForTest(link) })
	self.manager.SealForTest(link)
	client, route := self.manager.RouteForTest(link)
	if route != "client" {
		self.t.Fatalf("link %d routes %s once built", link, route)
	}
	return client.(*sidecartest.FakeBridgeLink)
}

// Takes the next link reported down.
func (self *linkTest) awaitDown() device.BridgeLinkId {
	self.t.Helper()
	select {
	case link := <-self.downs:
		return link
	case <-time.After(sidecartest.Scaled(time.Minute)):
		self.t.Fatal("no link was reported down")
		return 0
	}
}

// Many first packets at once build one link, its client's bypass off, signed for as this device's sidecar.
func TestBridgeLinkBuildsOncePerTargetUnderConcurrentFirstPackets(t *testing.T) {
	test := newLinkTest(t, nil)
	link := test.link(4)
	start := make(chan struct{})
	var waitGroup sync.WaitGroup
	for range 32 {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			<-start
			if _, route := test.manager.RouteForTest(link); route == "reject" {
				t.Error("a first packet was rejected")
			}
		}()
	}
	close(start)
	waitGroup.Wait()
	client := test.open(link)
	for range 8 {
		test.manager.RouteForTest(link)
	}
	target := linkTestTarget(4)
	if count := test.host.BuildCount(target.ClientId); count != 1 {
		t.Fatalf("%d builds, want 1", count)
	}
	if client.LocalSecurityBypass() {
		t.Fatal("the link kept the local security bypass on")
	}
	builds := test.host.Builds()
	if builds[0].Subject != connect.Id(linkTestSidecarId) || builds[0].ShareAliases != nil {
		t.Fatalf("built for subject %v with aliases %v", builds[0].Subject, builds[0].ShareAliases)
	}
	signed := test.signedDelegations()
	if len(signed) != 1 {
		t.Fatalf("%d delegations signed, want 1", len(signed))
	}
	delegation := signed[0]
	if !bytes.Equal(delegation.GetNetworkId(), linkTestNetworkId) || !bytes.Equal(delegation.GetSubjectSidecarId(), linkTestSidecarId) ||
		!bytes.Equal(delegation.GetTargetSidecarId(), target.SidecarId.Bytes()) ||
		!bytes.Equal(delegation.GetWindowClientId(), builds[0].WindowClientId.Bytes()) ||
		len(delegation.GetWindowClientPublicKey()) != ed25519.PublicKeySize ||
		delegation.GetNotAfterMs() != linkTestTimeMs+7*24*3600*1000 || 0 < len(delegation.GetShareId()) {
		t.Fatalf("delegation %v", delegation)
	}
	if !bytes.Equal(builds[0].Delegation, append([]byte("signed delegation of "), delegation.GetWindowClientId()...)) {
		t.Fatal("the window client did not get what the sidecar role signed")
	}
}

// Each fault of a binding alone refuses the build before the host is asked, so no window client exists, and the
// link rejects until LinkDownTimeout has passed; the positive twin builds.
func TestBridgeLinkRefusesATargetWhoseBindingDoesNotVerify(t *testing.T) {
	otherIdentityKey := sidecartest.BridgeFixtureIdentityKey(5)
	faults := []struct {
		name    string
		binding func(t *testing.T) []byte
	}{
		{name: "another network", binding: func(t *testing.T) []byte {
			return linkTestSignedBinding(t, linkTestNetworkId, 4, sidecartest.BridgeFixtureIdentityKey(4), func(body *bridge.SidecarIdentityBinding) {
				body.NetworkId = bytes.Repeat([]byte{0x7E, 0x02}, 8)
			})
		}},
		{name: "another sidecar", binding: func(t *testing.T) []byte {
			return linkTestSignedBinding(t, linkTestNetworkId, 4, sidecartest.BridgeFixtureIdentityKey(4), func(body *bridge.SidecarIdentityBinding) {
				body.SidecarId = sidecartest.BridgeFixtureSidecarId(5)
			})
		}},
		{name: "another client", binding: func(t *testing.T) []byte {
			return linkTestSignedBinding(t, linkTestNetworkId, 4, sidecartest.BridgeFixtureIdentityKey(4), func(body *bridge.SidecarIdentityBinding) {
				clientId := sidecartest.BridgeFixtureClientId(5)
				body.ClientId = clientId[:]
			})
		}},
		{name: "a substituted identity key", binding: func(t *testing.T) []byte {
			return linkTestSignedBinding(t, linkTestNetworkId, 4, otherIdentityKey, func(body *bridge.SidecarIdentityBinding) {
				body.IdentityPublicKey = sidecartest.SigningKeyOf(otherIdentityKey).PublicKey()
			})
		}},
		{name: "an identity signature by another key", binding: func(t *testing.T) []byte {
			return linkTestSignedBinding(t, linkTestNetworkId, 4, otherIdentityKey, nil)
		}},
		{name: "the identity key as client key", binding: func(t *testing.T) []byte {
			return linkTestSignedBinding(t, linkTestNetworkId, 4, sidecartest.BridgeFixtureIdentityKey(4), func(body *bridge.SidecarIdentityBinding) {
				body.ClientPublicKey = body.IdentityPublicKey
			})
		}},
		{name: "a generation of 0", binding: func(t *testing.T) []byte {
			return linkTestSignedBinding(t, linkTestNetworkId, 4, sidecartest.BridgeFixtureIdentityKey(4), func(body *bridge.SidecarIdentityBinding) {
				body.Generation = 0
			})
		}},
		{name: "a client signature that does not verify", binding: func(t *testing.T) []byte {
			signedBytes := linkTestBinding(t, 4)
			signed := &bridge.SignedSidecarIdentityBinding{}
			if err := proto.Unmarshal(signedBytes, signed); err != nil {
				t.Fatal(err)
			}
			signed.ClientSignature[0] ^= 0xFF
			encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
			if err != nil {
				t.Fatal(err)
			}
			return encoded
		}},
		{name: "an unknown field", binding: func(t *testing.T) []byte {
			return append(linkTestBinding(t, 4), 0x78, 0x01)
		}},
		{name: "nothing", binding: func(t *testing.T) []byte {
			return []byte{}
		}},
	}
	for _, fault := range faults {
		test := newLinkTest(t, nil)
		link := test.retainedLink(4)
		test.setBinding(4, fault.binding(t))
		if _, route := test.manager.RouteForTest(link); route != "wait" {
			t.Fatalf("%s: the first packet routes %s", fault.name, route)
		}
		if down := test.awaitDown(); down != link {
			t.Fatalf("%s: link %d down, want %d", fault.name, down, link)
		}
		if builds := test.host.Builds(); len(builds) != 0 {
			t.Fatalf("%s: the host was asked for %d builds", fault.name, len(builds))
		}
		if _, route := test.manager.RouteForTest(link); route != "reject" {
			t.Fatalf("%s: routes %s while the build waits to try again", fault.name, route)
		}
	}
	test := newLinkTest(t, nil)
	test.open(test.link(4))
	if count := test.host.BuildCount(linkTestTarget(4).ClientId); count != 1 {
		t.Fatalf("the positive twin built %d links", count)
	}
}

// A sign the sidecar role refuses leaves the link with no client, so no contract can be made, and it rejects; after
// LinkDownTimeout a packet builds it again.
func TestBridgeLinkSignErrorFailsClosed(t *testing.T) {
	test := newLinkTest(t, nil)
	link := test.link(4)
	test.setSignErr(errors.New("the sidecar role is asleep"))
	test.manager.RouteForTest(link)
	if down := test.awaitDown(); down != link {
		t.Fatalf("link %d down, want %d", down, link)
	}
	builds := test.host.Builds()
	if len(builds) != 1 || builds[0].Link != nil || builds[0].Err == nil || builds[0].Delegation != nil {
		t.Fatalf("builds %+v", builds)
	}
	if _, route := test.manager.RouteForTest(link); route != "reject" {
		t.Fatalf("routes %s after a failed sign", route)
	}
	test.setSignErr(nil)
	test.clock.Advance(30 * time.Second)
	test.open(link)
	if count := test.host.BuildCount(linkTestTarget(4).ClientId); count != 1 {
		t.Fatalf("%d links built once the role signed", count)
	}
}

// A fake clock that can hold its next reading while later reads proceed.
type linkTestReadClock struct {
	*sidecartest.FakeClock
	holds chan *linkTestHold
}

// Waits if the test armed this reading.
func (self *linkTestReadClock) Now() time.Time {
	select {
	case hold := <-self.holds:
		close(hold.held)
		<-hold.released
	default:
	}
	return self.FakeClock.Now()
}

// A packet can queue a second build while the first failure is reading the clock. The queued build waits for the
// failure's full retry interval even when run handles the packet's wake before the deadline is published.
func TestBridgeLinkWaitsForRetryAfterAFailedBuild(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		downTimeout := 45 * time.Second
		clock := &linkTestReadClock{
			FakeClock: sidecartest.NewFakeClock(time.UnixMilli(linkTestTimeMs)),
			holds:     make(chan *linkTestHold, 1),
		}
		signHold := &linkTestHold{held: make(chan struct{}), released: make(chan struct{})}
		retryHold := &linkTestHold{held: make(chan struct{}), released: make(chan struct{})}
		test := newClockSelectLinkTest(t, t.Context(), clock, downTimeout, func() {
			close(signHold.held)
			<-signHold.released
		})
		t.Cleanup(test.manager.Close)
		t.Cleanup(signHold.release)
		t.Cleanup(retryHold.release)

		link := test.link(4)
		test.manager.RouteForTest(link)
		synctest.Wait()
		select {
		case <-signHold.held:
		default:
			t.Fatal("the first build did not reach its signer")
		}

		// The manager is waiting for a wake. The failed build makes the next clock read.
		clock.holds <- retryHold
		signHold.release()
		synctest.Wait()
		select {
		case <-retryHold.held:
		default:
			t.Fatal("the failed build did not read the clock for its retry deadline")
		}

		if _, route := test.manager.RouteForTest(link); route != "wait" {
			t.Fatalf("a packet routes %s while the failed build is setting its deadline", route)
		}
		synctest.Wait()
		if builds := test.host.Builds(); len(builds) != 1 || builds[0].Err == nil {
			t.Fatalf("builds before the retry deadline is published: %+v, want one failed build", builds)
		}

		retryHold.release()
		synctest.Wait()
		clock.Advance(downTimeout - time.Nanosecond)
		synctest.Wait()
		if _, route := test.manager.RouteForTest(link); route != "reject" {
			t.Fatalf("a packet routes %s just before the retry deadline", route)
		}
		if builds := test.host.Builds(); len(builds) != 1 {
			t.Fatalf("%d builds before the retry deadline, want 1", len(builds))
		}

		clock.Advance(time.Nanosecond)
		synctest.Wait()
		if builds := test.host.Builds(); len(builds) != 2 || builds[1].Link == nil {
			t.Fatalf("builds at the retry deadline: %+v, want one failed build and one successful retry", builds)
		}
	})
}

// A link that carried nothing for 600 s closes, one that carried a packet since stays open until 600 s after it, and
// a closed link builds again at its next packet. The clock moves only while run is held at the arm that times the move
// (linkTestHeldClock), and the first packet goes once run is held at the build's arm, so its wake is the last before
// the clock moves.
func TestBridgeLinkIdlesOutAt600Seconds(t *testing.T) {
	var clock *linkTestHeldClock
	test := newLinkTest(t, func(settings *device.BridgeSettings) {
		clock = newLinkTestHeldClock(settings)
	})
	start := test.clock.Now()
	idleAt := start.Add(600 * time.Second)
	// the build's arm and the first packet's, each for 600 s from the start, then the arm at 600 s, which finds the
	// packet at 300 s
	built := clock.holdArmAt(idleAt)
	t.Cleanup(built.release)
	routed := clock.holdArmAt(idleAt)
	t.Cleanup(routed.release)
	kept := clock.holdArmAt(start.Add(900 * time.Second))
	t.Cleanup(kept.release)
	link := test.link(4)
	if _, route := test.manager.RouteForTest(link); route != "wait" {
		t.Fatalf("the first packet routes %s", route)
	}
	test.awaitHeld(built)
	test.manager.SealForTest(link)
	client, route := test.manager.RouteForTest(link)
	if route != "client" {
		t.Fatalf("link %d routes %s once built", link, route)
	}
	first := client.(*sidecartest.FakeBridgeLink)
	built.release()
	test.awaitHeld(routed)
	test.clock.Advance(300 * time.Second)
	test.manager.RouteForTest(link)
	test.clock.AdvanceTo(idleAt)
	routed.release()
	test.awaitHeld(kept)
	if first.Closed() {
		t.Fatal("a link that carried a packet 300 s ago closed")
	}
	test.clock.AdvanceTo(start.Add(900 * time.Second))
	kept.release()
	test.await("the idle close", func() bool { return first.Closed() && !test.manager.LinkBuiltForTest(link) })
	second := test.open(link)
	if second == first || test.host.BuildCount(linkTestTarget(4).ClientId) != 2 {
		t.Fatal("the next packet did not build the link again")
	}
}

// At 6 days a link is replaced: the new one takes new pairs while the old one drains until its window clients'
// strict_exp, then closes and leaves its target. The clock moves only while run is held at the arm that times the move
// (linkTestHeldClock): the first packet's wake and the new link's build end each send run to arm again, and a move
// between its read of the clock and that arm left the drain's timer a day late, at 8 days.
func TestBridgeLinkRebuildsAfterSixDaysAndDrainsUntilStrictExp(t *testing.T) {
	var clock *linkTestHeldClock
	test := newLinkTest(t, func(settings *device.BridgeSettings) {
		settings.LinkIdleTimeout = 8 * 24 * time.Hour
		clock = newLinkTestHeldClock(settings)
	})
	start := test.clock.Now()
	rebuildAt := start.Add(6 * 24 * time.Hour)
	strictExp := start.Add(7 * 24 * time.Hour)
	// the built link's arm, for its rebuild, and the replacement's, for the old link's drain end
	rebuild := clock.holdArmAt(rebuildAt)
	t.Cleanup(rebuild.release)
	drainEnd := clock.holdArmAt(strictExp)
	t.Cleanup(drainEnd.release)
	link := test.link(4)
	old := test.open(link)
	test.awaitHeld(rebuild)
	test.clock.AdvanceTo(rebuildAt)
	rebuild.release()
	test.await("the replacement", func() bool {
		uses := test.manager.Retain([]device.BridgeLinkTarget{linkTestTarget(4)})[linkTestTarget(4)]
		return len(uses) == 2
	})
	uses := test.manager.Retain([]device.BridgeLinkTarget{linkTestTarget(4)})[linkTestTarget(4)]
	if uses[0].Link != link || !uses[0].DrainingSince.Equal(rebuildAt) || !uses[0].DrainUntil.Equal(strictExp) {
		t.Fatalf("the old link's use %+v", uses[0])
	}
	successor := uses[1].Link
	if !uses[1].DrainingSince.IsZero() || successor == link {
		t.Fatalf("the new link's use %+v", uses[1])
	}
	test.await("the new link's build", func() bool { return test.manager.LinkBuiltForTest(successor) })
	if client, route := test.manager.RouteForTest(link); route != "client" || client != old || old.Closed() {
		t.Fatal("the old link stopped serving its pairs while it drains")
	}
	test.awaitHeld(drainEnd)
	test.clock.AdvanceTo(strictExp)
	drainEnd.release()
	test.await("the drain's end", func() bool { return old.Closed() })
	uses = test.manager.Retain([]device.BridgeLinkTarget{linkTestTarget(4)})[linkTestTarget(4)]
	if len(uses) != 1 || uses[0].Link != successor {
		t.Fatalf("uses after the drain %+v", uses)
	}
	if _, route := test.manager.RouteForTest(link); route != "reject" {
		t.Fatalf("the drained link routes %s", route)
	}
}

// Past LinkCountMax, a build closes the least recently used link idle for LinkRoomIdleTimeout, never a busy one.
func TestBridgeLinkRoomClosesTheLeastRecentlyUsedIdleLink(t *testing.T) {
	test := newLinkTest(t, func(settings *device.BridgeSettings) {
		settings.LinkCountMax = 2
	})
	for _, seed := range []byte{4, 5, 6} {
		test.setBinding(seed, linkTestBinding(t, seed))
	}
	idle := test.open(test.retainedLink(4, 5, 6))
	busy := test.open(test.retainedLink(5, 4, 6))
	test.clock.Advance(61 * time.Second)
	test.manager.RouteForTest(test.retainedLink(5, 4, 6))
	third := test.open(test.retainedLink(6, 4, 5))
	if !idle.Closed() || busy.Closed() || third.Closed() {
		t.Fatalf("closed: idle %v, busy %v, new %v", idle.Closed(), busy.Closed(), third.Closed())
	}
	if openCount, _ := test.manager.CountsForTest(); openCount != 2 {
		t.Fatalf("%d links open, want 2", openCount)
	}
}

// LinkCountMax is no cap (R-BRIDGE-11): with every link busy, builds past it go ahead and none closes.
func TestBridgeLinkCountIsNoCap(t *testing.T) {
	test := newLinkTest(t, func(settings *device.BridgeSettings) {
		settings.LinkCountMax = 2
	})
	seeds := []byte{4, 5, 6, 7, 8}
	clients := []*sidecartest.FakeBridgeLink{}
	for i, seed := range seeds {
		test.setBinding(seed, linkTestBinding(t, seed))
		others := append(append([]byte(nil), seeds[:i]...), seeds[i+1:]...)
		clients = append(clients, test.open(test.retainedLink(seed, others...)))
	}
	for i, client := range clients {
		if client.Closed() {
			t.Fatalf("busy link %d closed for room", i)
		}
	}
	if openCount, _ := test.manager.CountsForTest(); openCount != len(seeds) {
		t.Fatalf("%d links open, want %d", openCount, len(seeds))
	}
}

// LinkMemoryMax bounds the links of a process that the system ends past a fixed size, busy ones too: one more is
// refused while all are in use, and then takes the place of the one quiet longest (owner decision 1625).
func TestBridgeLinkMemoryMaxGivesTheQuietestLinksPlaceAndNoBusyOnes(t *testing.T) {
	test := newLinkTest(t, func(settings *device.BridgeSettings) {
		settings.LinkCountMax = 2
		settings.LinkMemoryMax = 3
	})
	seeds := []byte{4, 5, 6, 7}
	links := []device.BridgeLinkId{}
	for i, seed := range seeds {
		test.setBinding(seed, linkTestBinding(t, seed))
		others := append(append([]byte(nil), seeds[:i]...), seeds[i+1:]...)
		links = append(links, test.retainedLink(seed, others...))
	}
	clients := []*sidecartest.FakeBridgeLink{test.open(links[0]), test.open(links[1]), test.open(links[2])}
	refused := func() bool {
		_, route := test.manager.RouteForTest(links[3])
		return route == "reject"
	}
	test.await("the refusal of a fourth link", refused)
	if count := test.host.BuildCount(linkTestTarget(7).ClientId); count != 0 {
		t.Fatalf("%d builds of the refused link", count)
	}
	for i, client := range clients {
		if client.Closed() {
			t.Fatalf("busy link %d closed for the refused one", i)
		}
	}

	// the first is quiet for 8 s, the second for 6 s, and the third is in use
	test.clock.Advance(2 * time.Second)
	test.manager.RouteForTest(links[1])
	test.clock.Advance(6 * time.Second)
	test.manager.RouteForTest(links[2])
	fourth := test.open(links[3])
	if !clients[0].Closed() || clients[1].Closed() || clients[2].Closed() || fourth.Closed() {
		t.Fatalf("closed: quietest %v, quiet %v, busy %v, new %v", clients[0].Closed(), clients[1].Closed(), clients[2].Closed(), fourth.Closed())
	}
	if openCount, _ := test.manager.CountsForTest(); openCount != 3 {
		t.Fatalf("%d links open, want 3", openCount)
	}
}

// LinkCountMax 0, builds no link, and neither does a bridge with no signer or fetch: each
// link rejects, which fails closed.
func TestBridgeLinkBuildsNothingWithoutWhatABuildNeeds(t *testing.T) {
	edits := map[string]func(settings *device.BridgeSettings){
		"links off":  func(settings *device.BridgeSettings) { settings.LinkCountMax = 0 },
		"no signer":  func(settings *device.BridgeSettings) { settings.LinkSign = nil },
		"no fetcher": func(settings *device.BridgeSettings) { settings.LinkTargetKey = nil },
	}
	for name, edit := range edits {
		test := newLinkTest(t, edit)
		link := test.link(4)
		if client, route := test.manager.RouteForTest(link); route != "reject" || client != nil {
			t.Fatalf("%s: routes %s", name, route)
		}
		if builds := test.host.Builds(); len(builds) != 0 {
			t.Fatalf("%s: %d builds", name, len(builds))
		}
	}
	test := newLinkTest(t, nil)
	test.manager.SetIdentity(nil, nil)
	if _, route := test.manager.RouteForTest(test.link(4)); route != "reject" {
		t.Fatalf("with no identity to sign as, routes %s", route)
	}
}

// A target that leaves the rules takes its link with it: its client closes, and its id rejects.
func TestBridgeLinkLeavesWithItsTarget(t *testing.T) {
	test := newLinkTest(t, nil)
	link := test.link(4)
	client := test.open(link)
	test.manager.Retain(nil)
	test.await("the close", func() bool { return client.Closed() })
	if _, route := test.manager.RouteForTest(link); route != "reject" {
		t.Fatalf("a link whose target left routes %s", route)
	}
}

// Close joins run and every build and closes every client; nothing of the manager runs after it.
func TestBridgeLinkCloseJoinsEverything(t *testing.T) {
	test := newLinkTest(t, nil)
	clients := []*sidecartest.FakeBridgeLink{}
	for _, seed := range []byte{4, 5} {
		test.setBinding(seed, linkTestBinding(t, seed))
	}
	clients = append(clients, test.open(test.retainedLink(4, 5)), test.open(test.retainedLink(5, 4)))
	test.manager.Close()
	for i, client := range clients {
		if !client.Closed() {
			t.Fatalf("client %d left open", i)
		}
	}
	var stacks strings.Builder
	if err := pprof.Lookup("goroutine").WriteTo(&stacks, 1); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stacks.String(), "device.(*BridgeLinkManager)") {
		t.Fatalf("a goroutine of the manager outlived Close:\n%s", stacks.String())
	}
}

// The settings both hosts build from: one fixed window client, Required, relayed, ICMP on, the target alone, no parked
// identity; and the guard refuses DefaultMultiClientSettings.
func TestBridgeLinkSettings(t *testing.T) {
	// what a link the rules let nothing go direct on is built with
	settings := device.BridgeLinkBuildSettings(context.Background(), nil)
	multiClientSettings := device.BridgeLinkMultiClientSettings(settings)
	if err := device.CheckBridgeLinkMultiClientSettings(multiClientSettings, false); err != nil {
		t.Fatal(err)
	}
	profile := multiClientSettings.DefaultPerformanceProfile
	if profile.WindowSize.FixedWindowSize != 1 || profile.WindowSize.WindowSizeMax != 1 || !profile.PostQuantumEncryption {
		t.Fatalf("profile %+v", profile)
	}
	if multiClientSettings.OverrideAllowDirect == nil || *multiClientSettings.OverrideAllowDirect || !multiClientSettings.EnableIcmp {
		t.Fatal("direct mode is not overridden off, or ICMP is off")
	}
	if err := device.CheckBridgeLinkMultiClientSettings(connect.DefaultMultiClientSettings(), false); !errors.Is(err, device.ErrBridgeLinkSettingsInvalid) {
		t.Fatalf("the guard took DefaultMultiClientSettings: %v", err)
	}
	direct := device.DefaultBridgeSettings()
	if !direct.LinkAllowDirect || device.AppLinkBridgeSettings().LinkAllowDirect {
		t.Fatal("a host's links may not go direct, or an app's dedicated ones may")
	}
	if err := device.CheckBridgeLinkMultiClientSettings(device.BridgeLinkMultiClientSettings(direct), false); err == nil {
		t.Fatal("the guard took direct mode where the bridge sets it off")
	}
	target := sidecartest.BridgeFixtureClientId(4)
	specs := device.BridgeLinkProviderSpecs(target)
	if len(specs) != 1 || specs[0].ClientId == nil || *specs[0].ClientId != target || specs[0].BestAvailable {
		t.Fatalf("specs %+v", specs)
	}
	base := connect.DefaultApiMultiClientGeneratorSettings()
	generatorSettings := device.BridgeLinkApiMultiClientGeneratorSettings(base)
	if generatorSettings.ReuseFixedDestinationIdentities || !base.ReuseFixedDestinationIdentities {
		t.Fatal("the link's generator parks identities, or the host's settings changed")
	}
}

// An app host's target as the rules pin it: the sidecar's identity key, and the device client and its key that the
// sidecar's live forwarding Delegation names (§17.9's target row; owner decision 197).
func linkTestAppHostTarget(seed byte) device.BridgeLinkTarget {
	target := linkTestTarget(seed)
	copy(target.HostClientPublicKey[:], linkTestClientKey(seed).Public().(ed25519.PublicKey))
	return target
}

// A link to an app host is built on the client key the rules pin, with no binding fetched, and admits a contract only
// to that client under that key: a substituted host key is refused and marks the link down, and so is the key
// GET /sidecar/identity would have named, the sidecar's own client's.
func TestBridgeLinkToAnAppHostHoldsThePinnedClientKey(t *testing.T) {
	fetchCount := 0
	var fetchLock sync.Mutex
	test := newLinkTest(t, func(settings *device.BridgeSettings) {
		settings.LinkTargetKey = func(ctx context.Context, targetSidecarId connect.Id, targetClientId connect.Id) ([]byte, error) {
			fetchLock.Lock()
			defer fetchLock.Unlock()
			fetchCount += 1
			return nil, errors.New("an app host's binding is never fetched")
		}
	})
	target := linkTestAppHostTarget(4)
	uses := test.manager.Retain([]device.BridgeLinkTarget{target})[target]
	if len(uses) != 1 {
		t.Fatalf("the target has %d links", len(uses))
	}
	link := uses[0].Link
	test.open(link)
	func() {
		fetchLock.Lock()
		defer fetchLock.Unlock()
		if fetchCount != 0 {
			t.Fatalf("%d bindings fetched for an app host", fetchCount)
		}
	}()
	pinnedKey := linkTestClientKey(4).Public().(ed25519.PublicKey)
	if allowed, built := test.manager.DestinationAllowedForTest(link, target.ClientId, pinnedKey); !built || !allowed {
		t.Fatalf("the pinned host client: allowed %t, built %t", allowed, built)
	}
	// another client under the pinned key
	if allowed, _ := test.manager.DestinationAllowedForTest(link, sidecartest.BridgeFixtureClientId(5), pinnedKey); allowed {
		t.Fatal("another destination under the pinned key was allowed")
	}
	if down := test.awaitDown(); down != link {
		t.Fatalf("link %d down, want %d", down, link)
	}

	// a substituted host key, as an operator's stored contract would carry
	substituted := newLinkTest(t, nil)
	substitutedUses := substituted.manager.Retain([]device.BridgeLinkTarget{target})[target]
	substitutedLink := substitutedUses[0].Link
	substituted.open(substitutedLink)
	if allowed, _ := substituted.manager.DestinationAllowedForTest(substitutedLink, target.ClientId, linkTestClientKey(5).Public().(ed25519.PublicKey)); allowed {
		t.Fatal("a substituted host key was allowed")
	}
	if down := substituted.awaitDown(); down != substitutedLink {
		t.Fatalf("link %d down, want %d", down, substitutedLink)
	}
	// the identity key's Ed25519 half in the client key's place
	identityKey := sidecartest.SigningKeyOf(sidecartest.BridgeFixtureIdentityKey(4)).PublicKey()
	if allowed, _ := substituted.manager.DestinationAllowedForTest(substitutedLink, target.ClientId, identityKey[:ed25519.PublicKeySize]); allowed {
		t.Fatal("the identity key's Ed25519 half as the host client's was allowed")
	}
}

// A change of the client key the rules pin is another target: the link is built anew, and the old one leaves with its
// target. A target with no pin fetches and verifies its binding as before.
func TestBridgeLinkPinnedClientKeyChangeIsAnotherTarget(t *testing.T) {
	test := newLinkTest(t, nil)
	pinned := linkTestAppHostTarget(4)
	first := test.manager.Retain([]device.BridgeLinkTarget{pinned})[pinned][0].Link
	test.open(first)
	repinned := linkTestTarget(4)
	copy(repinned.HostClientPublicKey[:], linkTestClientKey(6).Public().(ed25519.PublicKey))
	second := test.manager.Retain([]device.BridgeLinkTarget{repinned})[repinned][0].Link
	if second == first {
		t.Fatal("a new pinned key kept the old link")
	}
	test.open(second)
	if allowed, _ := test.manager.DestinationAllowedForTest(second, repinned.ClientId, linkTestClientKey(4).Public().(ed25519.PublicKey)); allowed {
		t.Fatal("the old pinned key was allowed on the new link")
	}
	// the unpinned twin goes by its binding
	twin := newLinkTest(t, nil)
	twinLink := twin.link(4)
	twin.open(twinLink)
	if allowed, built := twin.manager.DestinationAllowedForTest(twinLink, linkTestTarget(4).ClientId, linkTestClientKey(4).Public().(ed25519.PublicKey)); !built || !allowed {
		t.Fatalf("the binding's client key: allowed %t, built %t", allowed, built)
	}
}
