//go:build !ios_extension

// What one side of a pairing records alone, and how it is taken back there (storage_pair_unfiled.go), on the pairing
// tests' islands: a lost answer, a stop, a failed write and an unpairing in between.

package sidecar

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the island's next writes answer.
func (self *islandPairTestIsland) setKeepErr(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.keepErr = err
}

// Whether the island is on the list of online islands.
func (self *islandPairTestIsland) isListed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.listening
}

// Whether the island kept that peer took its word.
func (self *islandPairTestIsland) toldOf(peer *islandPairTestIsland) bool {
	record, err := decodeIslandPairingUnfiled(self.unpairRecord(sidecarPendingUnfiledPrefix, peer))
	return err == nil && record.flags&islandUnfiledTold != 0
}

// The peer recorded its side by this device's word that its person confirmed, and its answer was lost: once the pairing
// ended here, by the window's close or a stop, the peer hears that this island never recorded it. This device's person,
// who read that the pairing did not complete, reads nothing more.
func TestStoragePairTakesBackWhatALostAnswerLeftAtThePeer(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		world := newIslandPairTestWorld(t)
		a, b := world.island("a"), world.island("b")
		ctx := context.Background()
		a.onDeps = func(deps *islandPairingDeps) {
			post := deps.post
			deps.post = func(ctx context.Context, candidate *IslandPairingCandidate, request *IslandPairingRequest) (*islandPairingPosted, error) {
				posted, err := post(ctx, candidate, request)
				if request.Form == IslandPairingFormConfirm {
					return nil, errors.New("the stream ended before its answer")
				}
				return posted, err
			}
		}
		a.start()
		a.open()
		b.open()
		if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		if _, err := b.engine.start(ctx, a.sidecarId, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		if _, err := b.engine.confirm(ctx, a.sidecarId, true, SidecarActConfirmed, nil); err != nil {
			t.Fatal(err)
		}
		if b.unpairRecord(sidecarPendingUnfiledPrefix, a) != nil {
			t.Fatal("a peer that waits for its person was taken for one that may have recorded the pairing")
		}
		if _, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingOffline) {
			t.Fatalf("a confirm whose answer was lost: %v", err)
		}
		if b.pairingOf(a).State != IslandPairingPaired || a.admission(b).standing {
			t.Fatal("the peer alone recorded the pairing")
		}
		if stopped {
			a.start()
			if err := a.engine.syncListen(); err != nil {
				t.Fatal(err)
			}
		} else {
			world.clock.advance(6 * time.Minute)
		}
		b.await("the peer to hear", func() bool { return b.engine.peerRefused(a.sidecarId) })
		if listed := b.pairingOf(a); listed.State != IslandPairingEnded || !listed.NotFiledByPeer {
			t.Fatalf("stopped %t: the peer lists %+v", stopped, listed)
		}
		a.await("the record to go", func() bool { return a.unpairRecord(sidecarPendingUnfiledPrefix, b) == nil && !a.isListed() })
		pairings, err := a.engine.list(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, listed := range pairings.Pairings {
			if listed.State != IslandPairingEnded || listed.NotFiled {
				t.Errorf("stopped %t: this device lists %+v", stopped, listed)
			}
		}
	}
}

// The word of an earlier run is under way as both persons pair again. One that comes to the peer only after they confirmed
// takes nothing back there, and the answer of one the peer took before leaves what is kept for the new run, whose own
// answer is lost: the peer hears that this island never recorded that one either.
func TestStoragePairEndsAnEarlierRunsWordBeforeItConfirms(t *testing.T) {
	for _, taken := range []bool{false, true} {
		world := newIslandPairTestWorld(t)
		a, b := world.island("a"), world.island("b")
		ctx := context.Background()
		held, release, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var words atomic.Int32
		var losesConfirm atomic.Bool
		a.onDeps = func(deps *islandPairingDeps) {
			post := deps.post
			deps.post = func(ctx context.Context, candidate *IslandPairingCandidate, request *IslandPairingRequest) (*islandPairingPosted, error) {
				if request.Form == IslandPairingFormConfirm && losesConfirm.Load() {
					post(ctx, candidate, request)
					return nil, errors.New("the stream ended before its answer")
				}
				if request.Form != IslandPairingFormUnfiled || words.Add(1) != 1 {
					return post(ctx, candidate, request)
				}
				defer close(ended)
				var posted *islandPairingPosted
				var err error
				if taken {
					posted, err = post(ctx, candidate, request)
				}
				close(held)
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-release:
				}
				if !taken {
					posted, err = post(ctx, candidate, request)
				}
				return posted, err
			}
		}
		a.start()
		islandPairTestWaiting(t, a, b)
		islandPairTestDrop(t, a, b)
		<-held
		if b.engine.peerRefused(a.sidecarId) != taken {
			t.Fatalf("taken %t: the peer refuses this device %t", taken, !taken)
		}
		a.stateLock.Lock()
		a.fileErr = nil
		a.stateLock.Unlock()
		losesConfirm.Store(taken)
		if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		paired, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil)
		if taken && !errors.Is(err, ErrIslandPairingOffline) || !taken && (err != nil || paired.State != IslandPairingPaired) {
			t.Fatalf("taken %t: the new run's confirm: %+v %v", taken, paired, err)
		}
		close(release)
		<-ended
		if listed := b.pairingOf(a); listed.State != IslandPairingPaired || b.engine.peerRefused(a.sidecarId) {
			t.Errorf("taken %t: the peer, paired again, lists %+v", taken, listed)
		}
		if !taken {
			continue
		}
		// the worker looks again at each interval, and this device's window closes meanwhile
		awaitTestState(t, "the peer to hear of the new run", func() bool {
			if 0 < world.clock.timersWithin(30*time.Second) {
				world.clock.advance(30 * time.Second)
			}
			return b.engine.peerRefused(a.sidecarId)
		})
		if listed := b.pairingOf(a); listed.State != IslandPairingEnded || !listed.NotFiledByPeer || a.admission(b).standing {
			t.Fatalf("the peer lists %+v", listed)
		}
	}
}

// Where the word of a pairing that a device never recorded stands at the peer as that device's person pairs again.
const (
	// it reaches the peer once that took the new offer
	islandPairTestWordOnItsWay = "on its way"
	// the peer has begun to read it, and goes on once both confirmed anew
	islandPairTestWordRead = "read"
	// the peer writes its record as the new offer comes
	islandPairTestWordWritten = "written"
)

// Has a's word that it never recorded the pairing with b stop at the point named, once: held closes there, release lets
// it go on, and ended closes once the peer is done with it. As on a stream, a post ends for a once a ended it, whatever
// the peer still does.
func islandPairTestHoldWord(a *islandPairTestIsland, b *islandPairTestIsland, at string) (held chan struct{}, release chan struct{}, ended chan struct{}) {
	held, release, ended = make(chan struct{}), make(chan struct{}), make(chan struct{})
	var words, stops atomic.Int32
	stop := func(point string) {
		if point == at && words.Load() == 1 && stops.Add(1) == 1 {
			close(held)
			<-release
		}
	}
	b.onDeps = func(deps *islandPairingDeps) {
		admission, keep := deps.admission, deps.keepUnpair
		deps.admission = func(peerId Id) islandPairingAdmission {
			stop(islandPairTestWordRead)
			return admission(peerId)
		}
		deps.keepUnpair = func(prefix string, peerId Id, record []byte) error {
			if prefix == sidecarPendingUnfiledPrefix {
				stop(islandPairTestWordWritten)
			}
			return keep(prefix, peerId, record)
		}
	}
	a.onDeps = func(deps *islandPairingDeps) {
		post := deps.post
		deps.post = func(ctx context.Context, candidate *IslandPairingCandidate, request *IslandPairingRequest) (*islandPairingPosted, error) {
			if request.Form != IslandPairingFormUnfiled || words.Add(1) != 1 {
				return post(ctx, candidate, request)
			}
			var posted *islandPairingPosted
			var err error
			go func() {
				defer close(ended)
				stop(islandPairTestWordOnItsWay)
				posted, err = post(ctx, candidate, request)
			}()
			select {
			case <-ended:
				return posted, err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	a.start()
	b.start()
	return held, release, ended
}

// A person pairs again while the word that the pairing before was never recorded is under way: it ends nothing of the new
// one, wherever it stands at the peer, and both read paired once this person confirmed.
func TestStoragePairKeepsANewRunFromTheWordOfTheOneBefore(t *testing.T) {
	for _, at := range []string{islandPairTestWordOnItsWay, islandPairTestWordRead, islandPairTestWordWritten} {
		world := newIslandPairTestWorld(t)
		a, b := world.island("a"), world.island("b")
		ctx := context.Background()
		held, release, ended := islandPairTestHoldWord(a, b, at)
		islandPairTestWaiting(t, a, b)
		islandPairTestDrop(t, a, b)
		<-held
		a.stateLock.Lock()
		a.fileErr = nil
		a.stateLock.Unlock()
		if again, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); err != nil || again.State != IslandPairingConfirming || !again.PeerConfirmed {
			t.Fatalf("%s: paired again: %+v %v", at, again, err)
		}
		if at != islandPairTestWordRead {
			close(release)
			<-ended
		}
		if paired, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); err != nil || paired.State != IslandPairingPaired {
			t.Errorf("%s: the new pairing's confirm: %+v %v", at, paired, err)
		}
		if at == islandPairTestWordRead {
			close(release)
			<-ended
		}
		for _, side := range [][2]*islandPairTestIsland{{a, b}, {b, a}} {
			if listed := side[0].pairingOf(side[1]); listed.State != IslandPairingPaired || listed.NotFiled || side[0].engine.peerRefused(side[1].sidecarId) {
				t.Errorf("%s: a device whose persons paired again lists %+v", at, listed)
			}
		}
	}
}

// A new run that comes to nothing leaves the peer to hear of the one before, or of itself: once this person cancelled it,
// once the peer's window closed on a device that stopped meanwhile, and at once where the peer recorded its confirm, whose
// answer was lost.
func TestStoragePairTellsThePeerOnceTheNewRunCameToNothing(t *testing.T) {
	for _, end := range []string{"cancelled", "stopped", "confirmed"} {
		world := newIslandPairTestWorld(t)
		a, b := world.island("a"), world.island("b")
		ctx := context.Background()
		held, release, ended := islandPairTestHoldWord(a, b, islandPairTestWordOnItsWay)
		var losesConfirm atomic.Bool
		holds := a.onDeps
		a.onDeps = func(deps *islandPairingDeps) {
			holds(deps)
			post := deps.post
			deps.post = func(ctx context.Context, candidate *IslandPairingCandidate, request *IslandPairingRequest) (*islandPairingPosted, error) {
				posted, err := post(ctx, candidate, request)
				if request.Form == IslandPairingFormConfirm && losesConfirm.Load() {
					return nil, errors.New("the stream ended before its answer")
				}
				return posted, err
			}
		}
		a.start()
		islandPairTestWaiting(t, a, b)
		islandPairTestDrop(t, a, b)
		<-held
		if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		close(release)
		<-ended
		if b.engine.peerRefused(a.sidecarId) || a.toldOf(b) {
			t.Fatalf("%s: the peer took the word of the run before while the new one went on", end)
		}
		// the retry of that word
		world.clock.awaitTimers(t, 1, 30*time.Second)
		switch end {
		case "cancelled":
			if _, err := a.engine.confirm(ctx, b.sidecarId, false, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingMismatch) {
				t.Fatalf("a cancelled run: %v", err)
			}
			world.clock.advance(30 * time.Second)
		case "stopped":
			a.start()
			if err := a.engine.syncListen(); err != nil {
				t.Fatal(err)
			}
			world.clock.awaitTimers(t, 2, 30*time.Second)
			if b.engine.peerRefused(a.sidecarId) {
				t.Fatal("the peer took the word while the new run may go on")
			}
			world.clock.advance(5 * time.Minute)
			awaitTestState(t, "the peer to hear once its window closed", func() bool {
				if 0 < world.clock.timersWithin(30*time.Second) {
					world.clock.advance(30 * time.Second)
				}
				return b.engine.peerRefused(a.sidecarId)
			})
		case "confirmed":
			losesConfirm.Store(true)
			if _, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingOffline) {
				t.Fatalf("a confirm whose answer was lost: %v", err)
			}
			a.start()
			if err := a.engine.syncListen(); err != nil {
				t.Fatal(err)
			}
		}
		b.await("the peer to hear", func() bool { return b.engine.peerRefused(a.sidecarId) })
		if listed := b.pairingOf(a); listed.State != IslandPairingEnded || !listed.NotFiledByPeer {
			t.Errorf("%s: the peer lists %+v", end, listed)
		}
	}
}

// An admission that could not even be kept to be posted again leaves the peer as alone as one the log refused.
func TestStoragePairTellsThePeerOfAnAdmissionNeverKept(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	a.open()
	b.open()
	a.engine.start(ctx, b.sidecarId, SidecarActConfirmed)
	b.engine.start(ctx, a.sidecarId, SidecarActConfirmed)
	if _, err := b.engine.confirm(ctx, a.sidecarId, true, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	a.stateLock.Lock()
	a.fileErr = errors.New("the pending statement could not be written")
	a.stateLock.Unlock()
	if _, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); err == nil {
		t.Fatal("a pairing this island could not record reads as confirmed")
	}
	b.await("the peer to hear", func() bool { return b.engine.peerRefused(a.sidecarId) })
	a.await("the peer's answer", func() bool { return a.toldOf(b) })
	a.start()
	if listed := a.pairingOf(b); listed.State != IslandPairingEnded || !listed.NotFiled || listed.NotFiledByPeer {
		t.Fatalf("after a restart: %+v", listed)
	}
}

// A record that could not be written is written at the next try, on either side: neither this island's drop of the
// statement nor the peer's answer goes ahead of it, so a restart forgets nothing.
func TestStoragePairWritesAnUnfiledRecordAgain(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	islandPairTestWaiting(t, a, b)
	full := errors.New("the core namespace is full")
	b.setOffline(true)
	a.setKeepErr(full)
	if err := a.engine.admissionDropping(b.sidecarId, bridge.SigningKeyHash(b.key.PublicKey())); !errors.Is(err, full) {
		t.Fatalf("a drop whose record was not written: %v", err)
	}
	a.setKeepErr(nil)
	islandPairTestDrop(t, a, b)
	if record, err := decodeIslandPairingUnfiled(a.unpairRecord(sidecarPendingUnfiledPrefix, b)); err != nil || record.flags != 0 {
		t.Fatalf("the record after the second try: %+v %v", record, err)
	}
	world.clock.awaitTimers(t, 1, 30*time.Second)

	b.setKeepErr(full)
	b.setOffline(false)
	world.clock.advance(30 * time.Second)
	world.clock.awaitTimers(t, 1, 30*time.Second)
	if !b.engine.peerRefused(a.sidecarId) || a.toldOf(b) {
		t.Fatalf("a word that was not written: refused %t, told %t", b.engine.peerRefused(a.sidecarId), a.toldOf(b))
	}
	pairingId := b.pairingOf(a).PairingId
	b.setKeepErr(nil)
	world.clock.advance(30 * time.Second)
	a.await("the peer's answer", func() bool { return a.toldOf(b) })
	if listed := b.pairingOf(a); listed.PairingId != pairingId || !listed.NotFiledByPeer {
		t.Fatalf("the peer heard twice: %+v", listed)
	}
	b.start()
	if !b.engine.peerRefused(a.sidecarId) {
		t.Fatal("the peer, restarted, admits a device that never recorded the pairing")
	}
}

// A peer that unpairs this device before it heard refuses its streams from then on. It finds this island listed all the
// same and hands its unpairing over, which leaves neither side anything to wait for.
func TestStoragePairTakesTheUnpairingOfAPairingItNeverRecorded(t *testing.T) {
	for _, refusal := range []string{islandPairTestDenied, islandPairTestRefused} {
		world := newIslandPairTestWorld(t)
		a, b := world.island("a"), world.island("b")
		ctx := context.Background()
		islandPairTestWaiting(t, a, b)
		b.stateLock.Lock()
		b.storeRefusesRevoked = refusal
		b.stateLock.Unlock()
		a.setOffline(true)
		if err := b.engine.unpair(ctx, a.sidecarId, SidecarActConfirmed, nil); err != nil {
			t.Fatal(err)
		}
		// while this island's own admission may still land, the unpairing waits for it
		unpair := &IslandPairingRequest{Form: IslandPairingFormUnpair, Revoke: b.signUnpaired(a.sidecarId)}
		peer := &islandPairingPeer{sidecarId: b.sidecarId, clientId: b.clientId, identityPublicKey: b.key.PublicKey()}
		if answer := a.engine.serve(ctx, peer, unpair); answer.Refusal != IslandPairingRefusalRefused {
			t.Fatalf("%s: an unpairing of a pairing that waits answered %+v", refusal, answer)
		}
		// nor does the peer take this island's word meanwhile: its own unpairing, on its way here, ends both sides
		unfiled := &IslandPairingRequest{Form: IslandPairingFormUnfiled}
		if answer := b.engine.serve(ctx, &islandPairingPeer{sidecarId: a.sidecarId, clientId: a.clientId, identityPublicKey: a.key.PublicKey()}, unfiled); answer.Refusal != IslandPairingRefusalFailed {
			t.Fatalf("%s: a peer that unpairs this device answered its word %+v", refusal, answer)
		}
		islandPairTestDrop(t, a, b)
		world.clock.awaitTimers(t, 2, 30*time.Second)
		// both windows close
		world.clock.advance(6 * time.Minute)
		world.clock.awaitTimers(t, 2, 30*time.Second)
		if !a.isListed() || a.toldOf(b) {
			t.Fatalf("%s: listed %t, told %t while the peer has yet to hand its unpairing over", refusal, a.isListed(), a.toldOf(b))
		}
		a.setOffline(false)
		world.clock.advance(30 * time.Second)
		b.await("the hand-off", func() bool {
			return b.unpairRecord(sidecarPendingUnpairPrefix, a) == nil && !b.engine.listed(ctx, a.sidecarId).HandOffPending
		})
		if !a.toldOf(b) || a.engine.listenWanted() {
			t.Fatalf("%s: this island goes on: told %t, listed %t", refusal, a.toldOf(b), a.engine.listenWanted())
		}
		if listed := a.pairingOf(b); listed.State != IslandPairingEnded || !listed.NotFiled || listed.UnpairedByPeer {
			t.Fatalf("%s: this device lists %+v", refusal, listed)
		}
		// another device's unpairing of nothing is refused as before
		peer.identityPublicKey = a.key.PublicKey()
		if answer := a.engine.serve(ctx, peer, unpair); answer.Refusal != IslandPairingRefusalRefused {
			t.Fatalf("%s: an unpairing under another key answered %+v", refusal, answer)
		}
	}
}

// Before an island's config is read it names no admission at all, which is no word on the pairing: this island tells
// nothing then, and the peer asks to hear it again.
func TestStoragePairWaitsForItsConfigToTellAndToHear(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	islandPairTestWaiting(t, a, b)
	read := map[Id]*atomic.Bool{a.sidecarId: {}, b.sidecarId: {}}
	for _, island := range []*islandPairTestIsland{a, b} {
		island.onDeps = func(deps *islandPairingDeps) {
			admission, configRead := deps.admission, read[island.sidecarId].Load
			deps.configRead = configRead
			deps.admission = func(peerId Id) islandPairingAdmission {
				if !configRead() {
					return islandPairingAdmission{}
				}
				return admission(peerId)
			}
		}
		island.onDeps(&island.engine.deps)
	}
	peer := &islandPairingPeer{sidecarId: a.sidecarId, clientId: a.clientId, identityPublicKey: a.key.PublicKey()}
	for _, restarted := range []bool{false, true} {
		if restarted {
			// it holds nothing of the pairing then
			b.start()
		}
		if answer := b.engine.serve(context.Background(), peer, &IslandPairingRequest{Form: IslandPairingFormUnfiled}); answer.Refusal != IslandPairingRefusalFailed {
			t.Fatalf("restarted %t: a peer whose config is not read answered %+v", restarted, answer)
		}
	}
	read[b.sidecarId].Store(true)
	islandPairTestDrop(t, a, b)
	unpairing := &islandPairingPeer{sidecarId: b.sidecarId, clientId: b.clientId, identityPublicKey: b.key.PublicKey()}
	if answer := a.engine.serve(context.Background(), unpairing, &IslandPairingRequest{Form: IslandPairingFormUnpair, Revoke: b.signUnpaired(a.sidecarId)}); answer.State == IslandPairingAnswerUnpaired {
		t.Fatalf("a device whose config is not read took an unpairing for that of a pairing it never recorded: %+v", answer)
	}
	world.clock.awaitTimers(t, 1, 30*time.Second)
	if b.engine.peerRefused(a.sidecarId) {
		t.Fatal("a device whose config is not read told the peer that it admits nobody")
	}
	read[a.sidecarId].Store(true)
	world.clock.advance(30 * time.Second)
	b.await("the peer to hear", func() bool { return b.engine.peerRefused(a.sidecarId) })
}

// A word whose sender no longer waits for the answer is not taken: it ended the word for a new pairing, which the word
// would be taken for. The next one that it waits for is.
func TestStoragePairTakesNoWordThatItsSenderEnded(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	islandPairTestWaiting(t, a, b)
	peer := &islandPairingPeer{sidecarId: a.sidecarId, clientId: a.clientId, identityPublicKey: a.key.PublicKey()}
	request := &IslandPairingRequest{Form: IslandPairingFormUnfiled}
	ctx, end := context.WithCancel(context.Background())
	end()
	if answer := b.engine.serve(ctx, peer, request); answer.Refusal != IslandPairingRefusalFailed || b.engine.peerRefused(a.sidecarId) || b.pairingOf(a).State != IslandPairingPaired {
		t.Fatalf("a word its sender ended is answered %+v, and the pairing is %+v", answer, b.pairingOf(a))
	}
	if answer := b.engine.serve(context.Background(), peer, request); answer.State != IslandPairingAnswerUnpaired || !b.engine.peerRefused(a.sidecarId) {
		t.Fatalf("a word its sender waits for is answered %+v", answer)
	}
}

// The notice of a pairing the peer never recorded goes with its reading where this island admits the peer no more, and
// a restart does not bring it back.
func TestStoragePairForgetsThePeersWordOnceRead(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	islandPairTestWaiting(t, a, b)
	islandPairTestDrop(t, a, b)
	b.await("the peer to hear", func() bool { return b.engine.peerRefused(a.sidecarId) })
	b.stateLock.Lock()
	b.admissions[a.sidecarId] = islandPairingAdmission{revoked: true, identityKeySha256: bridge.SigningKeyHash(a.key.PublicKey())}
	b.stateLock.Unlock()
	if err := b.engine.unpair(ctx, a.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	b.start()
	if pairings, err := b.engine.list(ctx); err != nil || len(pairings.Pairings) != 0 {
		t.Fatalf("a notice the person took away: %+v %v", pairings, err)
	}
}
