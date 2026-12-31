//go:build !ios_extension

// The versions of a path whose keys an erasure destroys (§11.12's push, closure and reconcile rows; I-EVS-1, D-EVS-26).
// Whoever may write a path gives it as many versions as they like, so no number of them ends an erasure or refuses one.
//
//	walk      from the path's newest version down to its first, a page a read, no version kept. One that can't reach the
//	          first version is no walk, and nothing is claimed of it (ErrEvsSlotKeysIncomplete)
//	portion   an ERASE names at most EvsSettings.ErasePortionKeyCount keys, since evs rewrites each slot it names before
//	          it answers. Each portion goes as soon as it is full, so what the walk came to is destroyed whatever follows
//	older     before a CLOSURE or a removal, the keys only versions below the standing one name go first. The CLOSURE, and
//	          the ERASE after it, then name the standing version's and at most one portion of the older ones'
//	stretch   a portion that ends inside a path's walk says in its note from which version down to which every key is gone.
//	          After a restart the walk reads down to the first of them and goes on below the last
//	open      only the last portion says complete, so the erasure reads rewriting until every version's key is gone
//	end       a walk takes the versions that stood when it began and none written later, so a writer who never stops
//	          doesn't keep it going. Where the act after it meets a newer version (a 409), the same call walks again, for
//	          at most a portion of what was written since it began (evsEraseEnd). The next call takes the rest
//	name      what a person confirmed is bound to its path by the path's name. A login's and a message's ends in an id
//	          drawn for it alone, and an erased one takes no new entry (mail_vault.go's erased row, FS-13), so what stands
//	          there after a restart is a late version of the same one and has to go. An i/ segment, an index file and a
//	          card, whose names are used again, are taken by what they hold when judged, at the version judged
//	short     a history that ends above the first version leaves a part no erasure can name. Once an erasure has begun,
//	          every key the walk came to goes all the same, nothing says complete, and its state gives the time of the
//	          try (SidecarErasure.Unreached)
//	trust     a stretch counts for the erasure whose ERASE says it, as its complete does, and for every erasure of the
//	          device that signed it; none of an ERASE that nobody here can vouch for does (evs_erase_judged.go). It names
//	          each end by version and push, and one the history doesn't show is walked as if it weren't there
//
// On desktop and mobile legs. Not safe for concurrent use: a walk and its portions are one eraser's.

package sidecar

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// Others wrote a path faster than its erasure took what they wrote.
var ErrEvsEraseOutrun = errors.New("evs: written on while it was erased: what stood when the erasure began is gone, the next try takes the rest")

// Where one call's erasure of paths ends, kept over the call's walks: see the file header's end row. Not safe for
// concurrent use.
type evsEraseEnd struct {
	// Each path's newest version as its first walk found it.
	newestVersions map[string]uint64
	// The keys taken of versions written since.
	sinceKeyCount int
}

// Notes path's newest version, where no walk of the call did yet.
func (self *evsEraseEnd) note(path string, newest uint64) {
	if self == nil {
		return
	}
	if _, ok := self.newestVersions[path]; !ok {
		if self.newestVersions == nil {
			self.newestVersions = map[string]uint64{}
		}
		self.newestVersions[path] = newest
	}
}

// Counts keyCount keys of path's version, ErrEvsEraseOutrun where those written since come to more than most.
func (self *evsEraseEnd) take(path string, version uint64, keyCount int, most int) error {
	if self == nil || version <= self.newestVersions[path] {
		return nil
	}
	if most < self.sinceKeyCount+keyCount {
		return ErrEvsEraseOutrun
	}
	self.sinceKeyCount += keyCount
	return nil
}

// Versions of one path, one below the other, whose every key ERASEs destroyed.
type evsErasedStretch struct {
	refId Id
	// The path's name, or a deposit's token.
	path          string
	newestVersion uint64
	newestPushId  Id
	oldestVersion uint64
	oldestPushId  Id
}

// A stretch in an ERASE's note: ref id 16 B | newest version u64be | its push id 16 B | oldest version u64be | its push id
// 16 B | path length u16be | path.
const evsErasedStretchHeaderByteCount = 16 + 2*(8+16) + 2

// The stretch's bytes, none for a path too long to name, whose walk a restart then begins again.
func (self *evsErasedStretch) bytes() []byte {
	if self == nil || 0xffff < len(self.path) {
		return nil
	}
	encoded := make([]byte, 0, evsErasedStretchHeaderByteCount+len(self.path))
	encoded = append(encoded, self.refId.Bytes()...)
	encoded = binary.BigEndian.AppendUint64(encoded, self.newestVersion)
	encoded = append(encoded, self.newestPushId.Bytes()...)
	encoded = binary.BigEndian.AppendUint64(encoded, self.oldestVersion)
	encoded = append(encoded, self.oldestPushId.Bytes()...)
	encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(self.path)))
	return append(encoded, self.path...)
}

// The stretch note begins with, and what follows it. ErrEvsEntryRefused for bytes that are none.
func parseEvsErasedStretch(note []byte) (*evsErasedStretch, []byte, error) {
	if len(note) < evsErasedStretchHeaderByteCount {
		return nil, nil, fmt.Errorf("%w: an erased stretch of %d bytes", ErrEvsEntryRefused, len(note))
	}
	stretch := &evsErasedStretch{
		refId:         Id(note[0:16]),
		newestVersion: binary.BigEndian.Uint64(note[16:24]),
		newestPushId:  Id(note[24:40]),
		oldestVersion: binary.BigEndian.Uint64(note[40:48]),
		oldestPushId:  Id(note[48:64]),
	}
	rest := note[evsErasedStretchHeaderByteCount:]
	pathByteCount := int(binary.BigEndian.Uint16(note[64:66]))
	if len(rest) < pathByteCount || stretch.oldestVersion == 0 || stretch.newestVersion < stretch.oldestVersion {
		return nil, nil, fmt.Errorf("%w: an erased stretch out of shape", ErrEvsEntryRefused)
	}
	stretch.path = string(rest[:pathByteCount])
	return stretch, rest[pathByteCount:], nil
}

// The stretches among erasures that count for erasureId on the device sidecarId (the file header's trust row).
func evsErasedStretchesOf(erasures []*EvsErasure, erasureId Id, sidecarId Id) []*evsErasedStretch {
	stretches := []*evsErasedStretch{}
	for _, erasure := range erasures {
		if erasure.stretch != nil && !erasure.Completion && !erasure.Unchecked && (erasure.ErasureId == erasureId || erasure.EraserSidecarId == sidecarId) {
			stretches = append(stretches, erasure.stretch)
		}
	}
	return stretches
}

// evsErasedStretchesOf over the ERASEs read gives, read at the first ask and kept: only a path of more versions than
// one page asks.
func newEvsErasedStretches(erasureId Id, sidecarId Id, read func(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error)) func(ctx context.Context) ([]*evsErasedStretch, error) {
	var stretches []*evsErasedStretch
	return func(ctx context.Context) ([]*evsErasedStretch, error) {
		if stretches != nil {
			return stretches, nil
		}
		erasures, err := read(ctx, 0)
		if err != nil {
			return nil, err
		}
		stretches = evsErasedStretchesOf(erasures, erasureId, sidecarId)
		return stretches, nil
	}
}

// The ref versions at which signed pushes wrote one path, newest first, beside a walk of its versions: a version evs
// leaves out shows at the next one it gives.
type evsEraseWrites struct {
	commitVersions []uint64
	// a version the pushes don't account for, or a write the walk went past without its version
	mismatched bool
}

// The writes among commitVersions a walk that begins at the ref version newest has to meet.
func newEvsEraseWrites(commitVersions map[uint64]bool, newest uint64) *evsEraseWrites {
	writes := &evsEraseWrites{commitVersions: slices.SortedFunc(maps.Keys(commitVersions), func(a uint64, b uint64) int { return cmp.Compare(b, a) })}
	writes.commitVersions = slices.DeleteFunc(writes.commitVersions, func(commitVersion uint64) bool { return newest < commitVersion })
	return writes
}

// The walk gave version.
func (self *evsEraseWrites) meet(version *EvsHistoryVersion) {
	if version.Removed {
		return
	}
	if len(self.commitVersions) == 0 || self.commitVersions[0] != version.CommitVersion {
		self.mismatched = true
		return
	}
	self.commitVersions = self.commitVersions[1:]
}

// The walk passed a stretch down to oldest, whose own walk met each write in it.
func (self *evsEraseWrites) pass(oldest *EvsHistoryVersion) {
	for 0 < len(self.commitVersions) && oldest.CommitVersion <= self.commitVersions[0] {
		self.commitVersions = self.commitVersions[1:]
	}
}

// Whether the versions met are every write down to the path's first.
func (self *evsEraseWrites) whole() bool {
	return !self.mismatched && len(self.commitVersions) == 0
}

// One path's versions, newest first, for an eraser: see the file header's walk and stretch rows.
type evsEraseWalk struct {
	// The path's name, or a deposit's token, as its stretches name it.
	path string
	// One page as History answers it: from the newest version, from args.Version, or below args.After.
	read func(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error)
	// The most versions a page lists.
	pageVersionCount int
	// What ERASEs destroyed of paths already, asked once the path goes on past a first page. Nil passes over nothing.
	stretches func(ctx context.Context) ([]*evsErasedStretch, error)
	// The writes the versions are held to, nil for none: asked, with the first page, once the path goes on past it.
	writes func(ctx context.Context, first *EvsHistory) (*evsEraseWrites, error)
	// Refuses a version whose keys no ERASE of slot keys destroys. Nil refuses none.
	check func(version *EvsHistoryVersion) error
	// Where the call's erasure ends, nil for a call of one walk.
	end *evsEraseEnd

	page  *EvsHistory
	index int
	// the ref's head at the first page
	headVersion uint64
	// the path's newest version, and the number of its newest that isn't a removal, 0 until one was read
	newest          *EvsHistoryVersion
	standingVersion uint64
	// the version given last, or the last of the stretch passed since, and the one right above the version given last
	last  *EvsHistoryVersion
	above *EvsHistoryVersion
	// the path goes on past the first page
	isLong    bool
	known     []*evsErasedStretch
	accounted *evsEraseWrites
	// how many stretches it passed over
	passedCount int
	// the versions from the first covered down whose keys the walk's portions take, and whether one was sent inside it
	covered      *evsErasedStretch
	isCoverEnded bool
}

// The version below the last one given, nil once the path's first was.
func (self *evsEraseWalk) next(ctx context.Context) (*EvsHistoryVersion, error) {
	for {
		if self.page == nil {
			if err := self.begin(ctx); err != nil {
				return nil, err
			}
		}
		if self.index < len(self.page.Versions) {
			version := self.page.Versions[self.index]
			passed, err := self.pass(ctx, version)
			if err != nil {
				return nil, err
			}
			if passed {
				continue
			}
			self.index += 1
			self.above, self.last = self.last, version
			if self.accounted != nil {
				self.accounted.meet(version)
			}
			if self.check != nil && !version.Removed {
				if err := self.check(version); err != nil {
					return nil, err
				}
			}
			return version, nil
		}
		if !self.page.More() {
			if !self.page.Whole || self.page.BelowUnknown || self.last == nil || self.last.Removed || self.last.Version != 1 && !self.last.Created {
				return nil, fmt.Errorf("%w: a walk that ended above it", ErrEvsSlotKeysIncomplete)
			}
			return nil, nil
		}
		page, err := self.read(ctx, &EvsReadArgs{After: self.page, VersionCount: self.pageVersionCount})
		if err != nil {
			return nil, err
		}
		self.page, self.index = page, 0
		self.noteStanding()
	}
}

// Notes the path's newest version that isn't a removal, where the page read last is the first to hold one.
func (self *evsEraseWalk) noteStanding() {
	for _, version := range self.page.Versions {
		if self.standingVersion == 0 && !version.Removed {
			self.standingVersion = version.Version
		}
	}
}

// Reads the first page, and for a path that goes on past it what the walk goes by.
func (self *evsEraseWalk) begin(ctx context.Context) error {
	page, err := self.read(ctx, &EvsReadArgs{Fresh: true, VersionCount: self.pageVersionCount})
	if err != nil {
		return err
	}
	self.page, self.headVersion, self.isLong = page, page.HeadVersion, page.More()
	if 0 < len(page.Versions) {
		self.newest = page.Versions[0]
		self.end.note(self.path, self.newest.Version)
	}
	self.noteStanding()
	if !self.isLong {
		return nil
	}
	if self.stretches != nil {
		if self.known, err = self.stretches(ctx); err != nil {
			return err
		}
	}
	if self.writes != nil && self.accounted == nil {
		self.accounted, err = self.writes(ctx, page)
	}
	return err
}

// Passes over the longest known stretch that starts at version, true where it did.
func (self *evsEraseWalk) pass(ctx context.Context, version *EvsHistoryVersion) (bool, error) {
	at := -1
	for index, stretch := range self.known {
		if stretch.refId == self.page.RefId && stretch.path == self.path && stretch.newestVersion == version.Version &&
			stretch.newestPushId == version.PushId && (at < 0 || stretch.oldestVersion < self.known[at].oldestVersion) {
			at = index
		}
	}
	if at < 0 {
		return false, nil
	}
	stretch := self.known[at]
	// not asked again, whatever the read below gives
	self.known = slices.Concat(self.known[:at], self.known[at+1:])
	page, err := self.read(ctx, &EvsReadArgs{Version: stretch.oldestVersion, VersionCount: self.pageVersionCount})
	if errors.Is(err, ErrEvsPathAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if len(page.Versions) == 0 || page.Versions[0].Version != stretch.oldestVersion || page.Versions[0].PushId != stretch.oldestPushId {
		return false, nil
	}
	self.page, self.index, self.last = page, 1, page.Versions[0]
	self.passedCount += 1
	if self.accounted != nil {
		self.accounted.pass(self.last)
	}
	self.cover(version, self.last)
	return true, nil
}

// Notes that the versions from newest down to oldest, right below those covered so far, leave no key behind once the
// portions gathered now are sent.
func (self *evsEraseWalk) cover(newest *EvsHistoryVersion, oldest *EvsHistoryVersion) {
	switch {
	case self.isCoverEnded:
	case self.covered == nil:
		self.covered = &evsErasedStretch{
			refId: self.page.RefId, path: self.path, newestVersion: newest.Version, newestPushId: newest.PushId,
			oldestVersion: oldest.Version, oldestPushId: oldest.PushId,
		}
	default:
		self.covered.oldestVersion, self.covered.oldestPushId = oldest.Version, oldest.PushId
	}
}

// The stretch a portion sent now says, nil for none: a path of one page is walked whole again as cheaply.
func (self *evsEraseWalk) stretch() *evsErasedStretch {
	if self.covered == nil || !self.isLong {
		return nil
	}
	stretch := *self.covered
	return &stretch
}

// Whether the walk's versions are the writes it is held to, so far, or down to the path's first where ended says so.
func (self *evsEraseWalk) accounts(ended bool) error {
	if self.accounted == nil || !self.accounted.mismatched && (!ended || self.accounted.whole()) {
		return nil
	}
	return fmt.Errorf("%w: versions that aren't the ones its pushes wrote", ErrEvsSlotKeysIncomplete)
}

// The keys of walks' versions, gathered to at most keyCount an ERASE: see the file header's portion row.
type evsErasePortions struct {
	// Non-positive takes one key an ERASE.
	keyCount int
	// The most versions between two ERASEs while a key waits, so a path whose versions share keys says its stretch too.
	versionCount int
	// Keys ERASEs destroyed already, which no portion names again. Nil for none known.
	erased map[EvsErasedKey]bool
	// Sends one ERASE that doesn't say complete.
	send func(keys []*EvsErasedKey, stretch *evsErasedStretch) error

	keys []*EvsErasedKey
	// the keys that wait, and the ones of the version added last, which the next may share
	named       map[EvsErasedKey]bool
	lastSlotIds []Id
	walkedCount int
	// the standing versions' keys, which the caller destroys
	kept map[EvsErasedKey]bool
	// what the portions sent named
	sentKeyCount int
	// a walk ended above its path's first version, and older goes on with what it came to
	isPartial   bool
	isUnreached bool
}

// Adds the keys of version, which walk gave last, and says whether it had any that aren't gone or gathered yet. A full
// portion is sent before it.
func (self *evsErasePortions) add(walk *evsEraseWalk, version *EvsHistoryVersion) (bool, error) {
	if err := walk.accounts(false); err != nil {
		return false, err
	}
	keys := []*EvsErasedKey{}
	isKept := false
	for _, slotId := range version.SlotIds {
		key := EvsErasedKey{SlotId: slotId, KeyIndex: evsChainSlotKeyIndex}
		isKept = isKept || self.kept[key]
		if !self.kept[key] && !self.erased[key] && !self.named[key] && !slices.ContainsFunc(keys, func(added *EvsErasedKey) bool { return *added == key }) {
			keys = append(keys, &key)
		}
	}
	if err := walk.end.take(walk.path, version.Version, len(keys), max(self.keyCount, 1)); err != nil {
		return false, err
	}
	// only for a version that brings a key, so the last portion always has one to say complete with
	if 0 < len(self.keys) && 0 < len(keys) && (self.keyCount < len(self.keys)+len(keys) || max(self.versionCount, 1) <= self.walkedCount) {
		if err := self.flush(walk); err != nil {
			return false, err
		}
	}
	if self.named == nil {
		self.named = map[EvsErasedKey]bool{}
	}
	for _, key := range keys {
		self.keys = append(self.keys, key)
		self.named[*key] = true
	}
	self.lastSlotIds = version.SlotIds
	self.walkedCount += 1
	if isKept {
		// its key stays until the caller destroys it, so no stretch reaches it or goes on below it
		walk.isCoverEnded = walk.isCoverEnded || walk.covered != nil
	} else {
		walk.cover(version, version)
	}
	return 0 < len(keys), nil
}

// Sends what is gathered, walk's versions down to the last one added gone with it.
func (self *evsErasePortions) flush(walk *evsEraseWalk) error {
	if err := self.send(self.keys, walk.stretch()); err != nil {
		return err
	}
	self.sentKeyCount += len(self.keys)
	self.named = map[EvsErasedKey]bool{}
	for _, slotId := range self.lastSlotIds {
		self.named[EvsErasedKey{SlotId: slotId, KeyIndex: evsChainSlotKeyIndex}] = true
	}
	self.keys, self.walkedCount = nil, 0
	return nil
}

// Destroys the keys only versions below the standing one of each walk's path name, all but the last portion's, and
// answers those that are left: the standing versions' first, then at most a portion of older ones (the file header's
// older row). A walk that ends short fails it once what it came to is destroyed, or, where isPartial, ends that path's
// part and sets isUnreached.
func (self *evsErasePortions) older(ctx context.Context, walks []*evsEraseWalk) ([]*EvsErasedKey, error) {
	left := []*EvsErasedKey{}
	self.kept = map[EvsErasedKey]bool{}
	for _, walk := range walks {
		err := self.olderOf(ctx, walk, &left)
		switch {
		case err == nil:
		case !errors.Is(err, ErrEvsSlotKeysIncomplete):
			return nil, err
		case self.isPartial:
			self.isUnreached = true
		default:
			if 0 < len(self.keys) {
				if flushErr := self.flush(walk); flushErr != nil {
					return nil, flushErr
				}
			}
			return nil, err
		}
	}
	return append(left, self.keys...), nil
}

// older's walk of one path, the standing version's keys added to left.
func (self *evsErasePortions) olderOf(ctx context.Context, walk *evsEraseWalk, left *[]*EvsErasedKey) error {
	for {
		version, err := walk.next(ctx)
		if err != nil {
			return err
		}
		if version == nil {
			return walk.accounts(true)
		}
		if walk.above == nil && !version.Removed {
			for _, slotId := range version.SlotIds {
				key := EvsErasedKey{SlotId: slotId, KeyIndex: evsChainSlotKeyIndex}
				if !self.kept[key] {
					self.kept[key] = true
					*left = append(*left, &key)
				}
			}
			continue
		}
		if _, err := self.add(walk, version); err != nil {
			return err
		}
	}
}

// What EraseOlderVersions erases.
type EvsEraseOlderArgs struct {
	// The erasure and the caller's note its ERASEs carry.
	ErasureId Id
	Note      []byte
	// The ref's name bytes: nil for main.
	RefName []byte
	Paths   []string

	// the ref's own writes of a path, which a long walk of it is held to, nil for none (evs_index_retained.go)
	writes func(ctx context.Context, path string, first *EvsHistory) (*evsEraseWrites, error)
	// where the caller's erasure ends, nil for a call of its own
	end *evsEraseEnd
	// go on where a path's oldest versions can't be read, which the caller judges again before anything says complete
	isPartial bool
}

// What is left after EraseOlderVersions.
type EvsEraseOlderResult struct {
	// The key of every slot a version of the paths names that isn't destroyed yet, the standing versions' first: what a
	// CLOSURE of the paths lists, and the ERASE after it, or after the paths' removal, names. Each slot is a file chain's,
	// holding its one key at index 0. A general repo's versions name none.
	Keys []*EvsErasedKey
	// How many keys the ERASEs it sent named, 0 where no path had more than one portion of older ones.
	ErasedKeyCount int

	// a path's oldest versions couldn't be read, so Keys lacks theirs
	isUnreached bool
}

// Destroys what an erasure names of paths' older versions before it rewrites or removes the paths: see the file header's
// older row. It fails where a path's versions can't be read down to its first (ErrEvsSlotKeysIncomplete), and what it
// destroyed by then stays destroyed. Called again it goes on below that.
func (self *EvsRepo) EraseOlderVersions(ctx context.Context, args *EvsEraseOlderArgs) (*EvsEraseOlderResult, error) {
	if args == nil || args.ErasureId == (Id{}) {
		return nil, fmt.Errorf("%w: older versions of no erasure", ErrEvsWriteInvalid)
	}
	settings := self.client.settings
	sidecarId, err := self.client.ownSidecarId()
	if err != nil {
		return nil, err
	}
	stretches := newEvsErasedStretches(args.ErasureId, sidecarId, self.ReadErasures)
	walks := []*evsEraseWalk{}
	for _, path := range args.Paths {
		walk := self.eraseWalk(args.RefName, path, stretches)
		walk.end = args.end
		if args.writes != nil {
			walk.writes = func(ctx context.Context, first *EvsHistory) (*evsEraseWrites, error) {
				return args.writes(ctx, path, first)
			}
		}
		walks = append(walks, walk)
	}
	portions := &evsErasePortions{
		keyCount: settings.ErasePortionKeyCount, versionCount: settings.HistoryVersionCount, isPartial: args.isPartial,
		send: func(keys []*EvsErasedKey, stretch *evsErasedStretch) error {
			testHookBarrier("evs.erase.portion.before", evsUrlId(self.repoId))
			_, err := self.Erase(ctx, &EvsEraseArgs{ErasureId: args.ErasureId, Keys: keys, Note: args.Note, stretch: stretch})
			testHookBarrier("evs.erase.portion.after", evsUrlId(self.repoId))
			return err
		},
	}
	keys, err := portions.older(ctx, walks)
	if err != nil {
		return nil, err
	}
	return &EvsEraseOlderResult{Keys: keys, ErasedKeyCount: portions.sentKeyCount, isUnreached: portions.isUnreached}, nil
}

// A walk of path's versions on refName, passing over what stretches gives, nil for nothing.
func (self *EvsRepo) eraseWalk(refName []byte, path string, stretches func(ctx context.Context) ([]*evsErasedStretch, error)) *evsEraseWalk {
	return &evsEraseWalk{
		path: path, pageVersionCount: max(self.client.settings.ErasePortionKeyCount, 1), stretches: stretches,
		read: func(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
			args.RefName, args.Path = refName, path
			return self.History(ctx, args)
		},
	}
}
