//go:build !ios_extension

// The order in which a replay sends a repo's git-mode refs (DESIGN §11.13's re-seed row, §11.13.1's order row): a ref's
// first push names the version of another one that it's laid over, and a push may cite entry versions of another ref
// (§11.8's reuse list). evs takes the first only where that version stands and the ref is in the path epoch that the
// push names, and the second only while the ref's index of its current path epoch or its head's window still has the
// entry. No ref tells when its versions were committed beside another's, so the order is made from what they name:
//
//	before    a version waits until each ref that it names holds what it names, whichever ref that takes it to
//	epoch     a ref begins its next path epoch only once every version that names it as it stands has been sent
//	hold      nor does a ref go on past such versions for anything else: a file that is written over is soon found no
//	          more by its old number
//	ring      where refs wait for each other in a ring, a hold in it gives way: one whose ref's next version changes
//	          no path that the versions behind it cite. The order of the commits has such a one in each ring, except
//	          where a push cited a file while another wrote it: then the last hold gives way, and the destination
//	          judges what is sent, as it does in a ring that has no hold
//	round     while the source still takes pushes, a round's list isn't of one moment: what a version names can be
//	          missing in it, and so can a version that names what another ref then went past. So a ref goes no further
//	          than the source had it just before the list, and all that was committed before that is in the list. The
//	          rest waits for the next round, and with it each version that names some of it and each ref that is held
//	          back for a version of one that waits
//
// What a ref's versions name is read once, before the first of them is sent. Held in memory are a few words for each
// version that names another ref and for each git-mode ref, and once a ring was met, the paths that a held ref is held
// back for, up to ReplayOrderMaxPathCount, each until the version that cites it is sent or its ref stops. The entry
// versions that stand at a cited ref's paths are sealed rows in a move, whose rounds go on from them. In a re-seed they
// are numbers in memory, up to ReplayOrderMaxEntryCount, and past that rows of sealed scratch files
// (evs_replay_order_paths.go).
//
// Not safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What the replay whose refs are ordered does itself.
type evsReplayOrderWalk interface {
	// The push at a ref's version, checked. The caller closes its content.
	orderPush(ref *evsReplayOrderRef, version uint64) (*EvsStatement, *evsPushContent, error)
	// Sends the version after those that the ref has sent. One that doesn't go stops the ref, and an error stops the
	// walk.
	orderSend(ctx context.Context, ref *evsReplayOrderRef, version uint64) (isStopped bool, err error)
	// The newest entry version sent at a cited ref's token path, by its SHA-256, 0 for none.
	orderEntryVersion(refId Id, pathSha256 [sha256.Size]byte) (uint64, error)
	// Keeps a newer one.
	keepOrderEntryVersion(refId Id, pathSha256 [sha256.Size]byte, entryVersion uint64) error
}

// What a version names of another ref, or, with that ref none, the path epoch that it begins its ref or an epoch in.
type evsReplayOrderLink struct {
	version uint64
	refId   Id
	// it's laid over the ref
	isBase bool
	// it cites entry versions of the ref
	isReuse bool
	epoch   uint64
}

// One git-mode ref of the walk.
type evsReplayOrderRef struct {
	refId Id
	// as far as the walk goes, and has got
	through uint64
	sent    uint64
	// the versions that begin a path epoch, the first one's among them, with their epochs; those before epochNext are
	// sent
	epochs    []evsReplayOrderEpoch
	epochNext int
	// no version past this one is sent in this round
	sendThrough uint64
	// the entry versions at its paths are kept, since another ref cites some
	isKept bool
	// what waits for an entry version at a path
	watched map[[sha256.Size]byte][]*evsReplayOrderPair
	names   []*evsReplayOrderPair
	namedBy []*evsReplayOrderPair
	// it goes no further, in this round or at all
	isWaiting bool
	isStopped bool
	isAsked   bool
}

// A version that begins a path epoch.
type evsReplayOrderEpoch struct {
	version uint64
	epoch   uint64
}

// The versions of one ref that name another, and what the next of them waits for.
type evsReplayOrderPair struct {
	ref      *evsReplayOrderRef
	named    *evsReplayOrderRef
	versions []uint64
	next     int
	// the named ref holds all that the next version names
	isMet bool
	// it holds not yet this entry version, 0 for none that is known, at a path that is watched
	needEntryVersion uint64
	needPathSha256   [sha256.Size]byte
	// it isn't at this version or in this epoch yet
	needVersion uint64
	needEpoch   uint64
	// nothing here brings what the next version names: the destination judges it
	isGivenUp bool
	// the named ref's version that isn't held back for the next version
	unheldVersion uint64
	// once the pair was in a ring: the last of the versions before aheadNext that cites a path of the named ref, and what
	// each of them from next on cites, in their order
	ahead      map[uint64]int
	aheadCites []evsReplayOrderCite
	aheadNext  int
}

// A path of the named ref that a pair's version cites, the version by its place among the pair's.
type evsReplayOrderCite struct {
	at      int
	pathKey uint64
}

// The refs of one walk. isFinal says that nothing is added to them any more.
type evsReplayOrder struct {
	walk    evsReplayOrderWalk
	isFinal bool
	refs    []*evsReplayOrderRef
	byId    map[Id]*evsReplayOrderRef
	// how many cites all pairs' aheadCites have, and the most of them
	aheadCount    int
	maxAheadCount int
}

// One ref that is asked to go on: to a version, or until pair is met.
type evsReplayOrderAsk struct {
	ref     *evsReplayOrderRef
	version uint64
	pair    *evsReplayOrderPair
	// asked by a ref that is held back for heldFor's next version
	heldFor *evsReplayOrderPair
	isHold  bool
}

// What a checked push names of other refs, and the path epoch that it begins.
func evsReplayOrderLinks(version uint64, statement *EvsStatement, checked *EvsCheckedPayload) ([]evsReplayOrderLink, error) {
	links := []evsReplayOrderLink{}
	push := statement.Push
	refId, err := IdFromBytes(push.GetRefId())
	if err != nil {
		return nil, err
	}
	if version == 1 || push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) != 0 {
		links = append(links, evsReplayOrderLink{version: version, epoch: push.GetPathEpoch()})
	}
	linked := map[Id]int{}
	link := func(namedId Id) *evsReplayOrderLink {
		at, ok := linked[namedId]
		if !ok {
			at = len(links)
			linked[namedId] = at
			links = append(links, evsReplayOrderLink{version: version, refId: namedId})
		}
		return &links[at]
	}
	// a push after a DELETE repeats the base, which its ref's first push was held to
	if version == 1 && checked.Base != nil {
		baseId, err := IdFromBytes(checked.Base.GetRefId())
		if err != nil {
			return nil, err
		}
		if baseId != refId {
			link(baseId).isBase = true
		}
	}
	for _, reuse := range checked.ReuseList {
		if reuse.RefId != refId {
			link(reuse.RefId).isReuse = true
		}
	}
	return links, nil
}

// An order of no ref. maxAheadCount is EvsSettings.ReplayOrderMaxPathCount.
func newEvsReplayOrder(walk evsReplayOrderWalk, isFinal bool, maxAheadCount int) *evsReplayOrder {
	return &evsReplayOrder{walk: walk, isFinal: isFinal, byId: map[Id]*evsReplayOrderRef{}, maxAheadCount: maxAheadCount}
}

// Adds a ref of which sent versions have been sent.
func (self *evsReplayOrder) add(refId Id, through uint64, sent uint64) *evsReplayOrderRef {
	ref := &evsReplayOrderRef{
		refId: refId, through: through, sent: sent, sendThrough: through, watched: map[[sha256.Size]byte][]*evsReplayOrderPair{},
	}
	self.refs = append(self.refs, ref)
	self.byId[refId] = ref
	return ref
}

// Gives a ref what its versions name, in their order, once every ref is added. isLeftOut says of a ref that isn't added
// whether it's one that no version waits for; any other isn't listed yet.
func (self *evsReplayOrder) link(ref *evsReplayOrderRef, links []evsReplayOrderLink, isLeftOut func(refId Id) (bool, error)) error {
	pairs := map[Id]*evsReplayOrderPair{}
	for _, link := range links {
		if link.refId == (Id{}) {
			ref.epochs = append(ref.epochs, evsReplayOrderEpoch{version: link.version, epoch: link.epoch})
			if link.version <= ref.sent {
				ref.epochNext = len(ref.epochs)
			}
			continue
		}
		pair, ok := pairs[link.refId]
		if !ok {
			named := self.byId[link.refId]
			if named == nil {
				leftOut, err := isLeftOut(link.refId)
				if err != nil {
					return err
				}
				if !leftOut {
					named = &evsReplayOrderRef{refId: link.refId, watched: map[[sha256.Size]byte][]*evsReplayOrderPair{}}
					self.byId[link.refId] = named
				}
			}
			if named != nil {
				pair = &evsReplayOrderPair{ref: ref, named: named}
				ref.names, named.namedBy = append(ref.names, pair), append(named.namedBy, pair)
			}
			pairs[link.refId] = pair
		}
		if pair == nil {
			continue
		}
		pair.versions = append(pair.versions, link.version)
		if link.version <= ref.sent {
			pair.next = len(pair.versions)
		}
		if link.isReuse {
			pair.named.isKept = true
		}
	}
	return nil
}

// Sends every ref as far as it goes.
func (self *evsReplayOrder) run(ctx context.Context) error {
	for _, ref := range self.refs {
		if err := self.bring(ctx, ref); err != nil {
			return err
		}
	}
	return nil
}

// Sends one ref as far as it goes, and before each version what must go before that one. The refs that are asked for
// lie on a stack, each once, so it's as deep as there are refs at the most.
func (self *evsReplayOrder) bring(ctx context.Context, ref *evsReplayOrderRef) error {
	asks := []*evsReplayOrderAsk{{ref: ref, version: ref.through}}
	ref.isAsked = true
	// drops the asks from at on
	leave := func(at int) {
		for _, ask := range asks[at:] {
			ask.ref.isAsked = false
		}
		asks = asks[:at]
	}
	defer func() { leave(0) }()
	for 0 < len(asks) {
		if err := ctx.Err(); err != nil {
			return err
		}
		last := asks[len(asks)-1]
		if isDone, err := self.isDone(last); err != nil {
			return err
		} else if isDone {
			leave(len(asks) - 1)
			continue
		}
		ask, err := self.before(last.ref)
		if err != nil {
			return err
		}
		if ask == nil {
			if !last.ref.isWaiting {
				if err := self.send(ctx, last.ref); err != nil {
					return err
				}
			}
			continue
		}
		if !ask.ref.isAsked {
			ask.ref.isAsked = true
			asks = append(asks, ask)
			continue
		}
		// a ring of refs that wait for each other
		start := len(asks) - 1
		for asks[start].ref != ask.ref {
			start -= 1
		}
		hold, err := self.weakestHold(append(slices.Clone(asks[start:]), ask))
		if err != nil {
			return err
		}
		switch {
		case hold != nil:
			hold.heldFor.unheldVersion = hold.heldFor.named.sent + 1
			if at := slices.Index(asks, hold); 0 <= at {
				leave(at)
			}
		case ask.pair != nil:
			ask.pair.isGivenUp = true
		default:
			ask.heldFor.unheldVersion = ask.heldFor.named.sent + 1
		}
	}
	return nil
}

// The hold in a ring that gives way, nil for a ring of none: one that keeps nothing, else the last. The ring's first ref
// wasn't asked for within it.
func (self *evsReplayOrder) weakestHold(ring []*evsReplayOrderAsk) (*evsReplayOrderAsk, error) {
	var weakest *evsReplayOrderAsk
	for _, ask := range ring[1:] {
		if !ask.isHold {
			continue
		}
		weakest = ask
		if isNeeded, err := self.isNeeded(ask.heldFor); err != nil || !isNeeded {
			return weakest, err
		}
	}
	return weakest, nil
}

// Whether the named ref's next version changes a path that the other's versions still cite as it stands. They are read
// as far as the named ref holds what they name: one after that is written on a later state of it. A history whose cited
// paths would take too much memory counts as one that does.
func (self *evsReplayOrder) isNeeded(pair *evsReplayOrderPair) (bool, error) {
	if isRead, err := self.readAhead(pair); err != nil || !isRead {
		return true, err
	}
	_, content, err := self.walk.orderPush(pair.named, pair.named.sent+1)
	if err != nil {
		return false, err
	}
	defer content.Close()
	isNeeded := false
	err = content.EachChange(func(change *EvsCheckedChange) error {
		at, isCited := pair.ahead[evsReplayOrderPathKey(change.TokenPath)]
		isNeeded = isNeeded || isCited && pair.next <= at
		return nil
	})
	return isNeeded, err
}

// The first bytes of a path's digest. Two paths of one key make a hold needed that isn't.
func evsReplayOrderPathKey(path EvsTokenPath) uint64 {
	digest := sha256.Sum256([]byte(path.KeyString()))
	return binary.BigEndian.Uint64(digest[:])
}

// Adds to a pair's ahead what the versions cite that were not read yet. isRead is false where that is too much.
func (self *evsReplayOrder) readAhead(pair *evsReplayOrderPair) (isRead bool, err error) {
	if pair.ahead == nil {
		pair.ahead = map[uint64]int{}
	}
	pair.aheadNext = max(pair.aheadNext, pair.next)
	for pair.aheadNext < len(pair.versions) {
		if self.maxAheadCount <= self.aheadCount {
			return false, nil
		}
		isMet, err := self.readAheadVersion(pair)
		if err != nil || !isMet {
			return true, err
		}
		pair.aheadNext += 1
	}
	return true, nil
}

// Takes what the pair's sent versions cite out of its ahead, and gives back its memory with the last of them, since a map
// keeps the room that it once had.
func (self *evsReplayOrder) forgetSent(pair *evsReplayOrderPair) {
	for 0 < len(pair.aheadCites) && pair.aheadCites[0].at < pair.next {
		cite := pair.aheadCites[0]
		if pair.ahead[cite.pathKey] == cite.at {
			delete(pair.ahead, cite.pathKey)
		}
		pair.aheadCites = pair.aheadCites[1:]
		self.aheadCount -= 1
	}
	if len(pair.aheadCites) == 0 {
		self.forget(pair)
	}
}

// Gives back what a pair's ahead takes.
func (self *evsReplayOrder) forget(pair *evsReplayOrderPair) {
	self.aheadCount -= len(pair.aheadCites)
	pair.ahead, pair.aheadCites = nil, nil
}

// Adds what one more version cites, or says that the named ref doesn't hold it yet.
func (self *evsReplayOrder) readAheadVersion(pair *evsReplayOrderPair) (bool, error) {
	_, content, err := self.walk.orderPush(pair.ref, pair.versions[pair.aheadNext])
	if err != nil {
		return false, err
	}
	defer content.Close()
	cites := []evsReplayOrderCite{}
	for _, reuse := range content.Payload.ReuseList {
		if reuse.RefId != pair.named.refId {
			continue
		}
		entryVersion, err := self.walk.orderEntryVersion(pair.named.refId, sha256.Sum256([]byte(reuse.TokenPath.KeyString())))
		if err != nil || entryVersion < reuse.EntryVersion {
			return false, err
		}
		cites = append(cites, evsReplayOrderCite{at: pair.aheadNext, pathKey: evsReplayOrderPathKey(reuse.TokenPath)})
	}
	for _, cite := range cites {
		pair.ahead[cite.pathKey] = cite.at
	}
	pair.aheadCites = append(pair.aheadCites, cites...)
	self.aheadCount += len(cites)
	return true, nil
}

// Whether a ref has got as far as it was asked to, or goes no further.
func (self *evsReplayOrder) isDone(ask *evsReplayOrderAsk) (bool, error) {
	if ask.ref.isOver() {
		return true, nil
	}
	if ask.pair != nil {
		return self.meets(ask.pair)
	}
	return ask.version <= ask.ref.sent, nil
}

// Whether the ref goes no further in this walk.
func (self *evsReplayOrderRef) isOver() bool {
	return self.isWaiting || self.isStopped || self.through <= self.sent
}

// Whether the ref's next version begins a path epoch.
func (self *evsReplayOrderRef) beginsEpoch() bool {
	return self.epochNext < len(self.epochs) && self.epochs[self.epochNext].version == self.sent+1 && 0 < self.sent
}

// The path epoch that the ref is in, 0 before its first version.
func (self *evsReplayOrderRef) epoch() uint64 {
	if self.epochNext == 0 {
		return 0
	}
	return self.epochs[self.epochNext-1].epoch
}

// The next version that names the other ref, 0 for none.
func (self *evsReplayOrderPair) version() uint64 {
	if len(self.versions) <= self.next {
		return 0
	}
	return self.versions[self.next]
}

// What must go before the ref's next version, nil for nothing. In a round before the last one the ref may have to wait
// for the next round instead, which is noted.
func (self *evsReplayOrder) before(ref *evsReplayOrderRef) (*evsReplayOrderAsk, error) {
	version := ref.sent + 1
	if ref.sendThrough < version {
		ref.isWaiting = true
		return nil, nil
	}
	for _, pair := range ref.names {
		if pair.version() != version || pair.isGivenUp {
			continue
		}
		isMet, err := self.meets(pair)
		if err != nil {
			return nil, err
		}
		switch {
		case isMet:
		case !pair.named.isOver():
			return &evsReplayOrderAsk{ref: pair.named, pair: pair}, nil
		case !self.isFinal:
			ref.isWaiting = true
			return nil, nil
		default:
			pair.isGivenUp = true
		}
	}
	for _, pair := range ref.namedBy {
		namingVersion := pair.version()
		if namingVersion == 0 || pair.unheldVersion == version || pair.ref.isStopped {
			continue
		}
		isMet, err := self.meets(pair)
		if err != nil {
			return nil, err
		}
		if !isMet {
			continue
		}
		if pair.ref.isWaiting {
			ref.isWaiting = true
			return nil, nil
		}
		return &evsReplayOrderAsk{ref: pair.ref, version: namingVersion, heldFor: pair, isHold: !ref.beginsEpoch()}, nil
	}
	return nil, nil
}

// Whether the named ref holds what the pair's next version names.
func (self *evsReplayOrder) meets(pair *evsReplayOrderPair) (bool, error) {
	version, named := pair.version(), pair.named
	if version == 0 || pair.isMet {
		return true, nil
	}
	if pair.needEntryVersion != 0 || named.sent < pair.needVersion || named.epoch() < pair.needEpoch || named.sent == 0 {
		return false, nil
	}
	statement, content, err := self.walk.orderPush(pair.ref, version)
	if err != nil {
		return false, err
	}
	defer content.Close()
	if base := content.Payload.Base; version == 1 && base != nil && Id(base.GetRefId()) == named.refId {
		pair.needVersion, pair.needEpoch = base.GetVersion(), statement.Push.GetPathEpoch()
		if named.sent < pair.needVersion || named.epoch() < pair.needEpoch {
			return false, nil
		}
	}
	for _, reuse := range content.Payload.ReuseList {
		if reuse.RefId != named.refId {
			continue
		}
		pathSha256 := sha256.Sum256([]byte(reuse.TokenPath.KeyString()))
		entryVersion, err := self.walk.orderEntryVersion(named.refId, pathSha256)
		if err != nil {
			return false, err
		}
		if entryVersion < reuse.EntryVersion {
			pair.needEntryVersion, pair.needPathSha256 = reuse.EntryVersion, pathSha256
			named.watched[pathSha256] = append(named.watched[pathSha256], pair)
			return false, nil
		}
	}
	pair.isMet = true
	return true, nil
}

// Whether the ref's next version names another ref.
func (self *evsReplayOrderRef) namesNext() bool {
	return slices.ContainsFunc(self.names, func(pair *evsReplayOrderPair) bool { return pair.version() == self.sent+1 })
}

// Sends the ref's next version.
func (self *evsReplayOrder) send(ctx context.Context, ref *evsReplayOrderRef) error {
	version := ref.sent + 1
	isStopped, err := self.walk.orderSend(ctx, ref, version)
	if err != nil {
		return err
	}
	if isStopped {
		ref.isStopped = true
		for _, pair := range ref.names {
			// its versions hold no ref back any more
			self.forget(pair)
		}
		return nil
	}
	ref.sent = version
	if ref.epochNext < len(ref.epochs) && ref.epochs[ref.epochNext].version == version {
		ref.epochNext += 1
	}
	for _, pair := range ref.names {
		if pair.version() == version {
			if pair.needEntryVersion != 0 {
				pair.named.unwatch(pair.needPathSha256, func(watching *evsReplayOrderPair) bool { return watching == pair })
			}
			pair.next += 1
			self.forgetSent(pair)
			pair.isMet, pair.isGivenUp, pair.needVersion, pair.needEpoch, pair.unheldVersion = false, false, 0, 0, 0
		}
	}
	return nil
}

// Keeps the entry versions that a sent version left at a cited ref's paths, those that a path epoch took to new paths
// among them. store holds the parts of its map.
func (self *evsReplayOrder) note(ref *evsReplayOrderRef, store *EvsMirrorStore, statement *EvsStatement, content *evsPushContent) error {
	if !ref.isKept {
		return nil
	}
	keep := func(path EvsTokenPath, entryVersion uint64) error {
		return self.keep(ref, sha256.Sum256([]byte(path.KeyString())), entryVersion)
	}
	if err := store.eachPathMove(ref.refId, statement, content.Payload, func(from EvsTokenPath, to EvsTokenPath) error {
		entryVersion, err := self.walk.orderEntryVersion(ref.refId, sha256.Sum256([]byte(from.KeyString())))
		if err != nil {
			return err
		}
		return keep(to, entryVersion)
	}); err != nil {
		return err
	}
	return content.EachChange(func(change *EvsCheckedChange) error {
		if !change.WritesEntry() || change.Elided {
			return nil
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return err
		}
		return keep(change.TokenPath, entry.GetVersion())
	})
}

// Keeps the entry version that a sent version left at a path, for what waits for it.
func (self *evsReplayOrder) keep(ref *evsReplayOrderRef, pathSha256 [sha256.Size]byte, entryVersion uint64) error {
	held, err := self.walk.orderEntryVersion(ref.refId, pathSha256)
	if err != nil || entryVersion <= held {
		return err
	}
	if err := self.walk.keepOrderEntryVersion(ref.refId, pathSha256, entryVersion); err != nil {
		return err
	}
	ref.unwatch(pathSha256, func(pair *evsReplayOrderPair) bool { return pair.needEntryVersion <= entryVersion })
	return nil
}

// Has the pairs that isOver names wait for the path no more.
func (self *evsReplayOrderRef) unwatch(pathSha256 [sha256.Size]byte, isOver func(pair *evsReplayOrderPair) bool) {
	left := slices.DeleteFunc(self.watched[pathSha256], func(pair *evsReplayOrderPair) bool {
		if !isOver(pair) {
			return false
		}
		pair.needEntryVersion = 0
		return true
	})
	if self.watched[pathSha256] = left; len(left) == 0 {
		delete(self.watched, pathSha256)
	}
}

// Keeps what a version that evs took left at its ref's paths, where another ref cites that one.
func (self *evsReseedRun) noteOrder(refId Id, statement *EvsStatement, content *evsPushContent) error {
	if self.order == nil || self.order.byId[refId] == nil {
		return nil
	}
	return self.order.note(self.order.byId[refId], self.store, statement, content)
}
