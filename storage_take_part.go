//go:build !sidecar_http && !ios_extension

// A device's part once a full copy took the lost holder's place (storage_take_over.go): it goes over to the storage there, and
// brings what it holds past the copy.
//
//	over     a device that finds its store's holder silent looks at what the network's devices list. Where one serves the same log
//	         and that log names it, holds everything this device read, and admits this device, this device goes over to it as at a
//	         join. The one whose person said yes goes over whether or not the lost one came back. One that read more of the log
//	         than that device has stays where it is, since it would have to forget what it knows to be so, and its page of the
//	         storage says that and how to go over (StorageApartFurther)
//	groups   a repo whose keys changed after the copy was taken has its group formed again from a device that holds them all
//	bring    each repo this device administers is sent as its mirror holds it, the config repo first: the store takes what it
//	         lacks, and answers what it has. What a person erased goes ahead of all else, so nothing erased comes back. A repo
//	         where the store deleted old versions for good that this device hasn't heard of waits for its mirror's sync
//	         (evs_reseed_dropped.go)
//	left     what a try couldn't bring is kept by repo and told by name (StorageApartSomeLeft). It is tried again, ever more
//	         seldom, for as long as the store takes it. Until then this device hasn't brought its part, and the new holder hears
//	         of which repos it holds more, so that nobody signs their shorter history as all there is (signStorageLoss). What no
//	         try of this device can bring, since its own copy lacks it or the store went on with other changes in its place, is
//	         told too, and holds nothing up. An entry goes once the store has what it names, whoever brought it
//	merges   a storage that this device was still bringing into the lost holder's goes on into the new one's, from its start
//	told     the new holder hears that this device brought its part, and which repos end there before what this device read

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What this device still does after another device's copy, or its own, took the holder's place.
type storageTakePart struct {
	GenesisSha256 []byte `json:"genesis_sha256"`
	HolderId      Id     `json:"holder_id"`
	AtMs          int64  `json:"at_ms"`
	// the repos that are done
	DoneRepoIds []Id `json:"done_repo_ids,omitempty"`
	// what the last try couldn't bring, how many there were, and when the next one is due
	Left     []*storagePartLeft `json:"left,omitempty"`
	TryCount int                `json:"try_count,omitempty"`
	NextMs   int64              `json:"next_ms,omitempty"`
	// no try follows, since the store takes nothing more, or this device has nothing more that a try could bring: what is left
	// is only looked for there
	Over bool `json:"over,omitempty"`
}

// What this device holds of one repo and couldn't bring.
type storagePartLeft struct {
	RepoId Id `json:"repo_id"`
	// a StorageLeftOut* value: StorageLeftOutHistory for versions, StorageLeftOutKeys for slots, StorageLeftOutRepo for a repo of
	// which nothing went
	Kind  string `json:"kind"`
	Count int64  `json:"count"`
	// no try of this device's brings it, and, in Forked, since the store went on with other changes in its place
	Ended  bool `json:"ended,omitempty"`
	Forked bool `json:"forked,omitempty"`
}

// Whether a saved part names the log and the new holder.
func (self *storageTakePart) valid() bool {
	return len(self.GenesisSha256) == sha256.Size && self.HolderId != (Id{})
}

// A copy that shares nothing that can change with the original.
func (self *storageTakePart) clone() *storageTakePart {
	if self == nil {
		return nil
	}
	copied := *self
	copied.DoneRepoIds = slices.Clone(self.DoneRepoIds)
	// one is never changed once kept
	copied.Left = slices.Clone(self.Left)
	return &copied
}

// The repos of which something is left, each once.
func (self *storageTakePart) leftRepoIds() []Id {
	repoIds := []Id{}
	for _, left := range self.Left {
		if !slices.Contains(repoIds, left.RepoId) {
			repoIds = append(repoIds, left.RepoId)
		}
	}
	return repoIds
}

// The names of repoIds, sorted, those without one last, as "".
func (self *Sidecar) storageRepoNames(repoIds []Id) []string {
	known, _ := self.RepoNames()
	names := []string{}
	for _, repoId := range repoIds {
		names = append(names, known[repoId])
	}
	slices.SortFunc(names, func(left string, right string) int {
		if (left == "") != (right == "") {
			return -strings.Compare(left, right)
		}
		return strings.Compare(left, right)
	})
	return names
}

// Goes over to the device whose copy took the holder's place, this one's own among them, where there is one. Whether it began.
// The join pass's, with nothing else under way.
func (self *Sidecar) followStoreTakenOver(ctx context.Context, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) bool {
	identity, networkId := self.currentIdentity(), self.enrolledNetworkId()
	inUse, network := self.storageCopiesOf()
	record, err := self.storageCopiesRecord()
	follower := self.ConfigFollower()
	if err != nil || identity == nil || networkId == nil || follower == nil || !network || *inUse.HolderId == identity.SidecarId {
		return false
	}
	candidate := &StorageJoinCandidate{
		GenesisSha256: bytes.Clone(inUse.GenesisSha256), Confirmed: true, ConfirmedBy: StorageJoinConfirmedOwn, takesOver: true,
	}
	if take := record.Take; take != nil && take.Stage == storageTakeSwitch && take.Placed && bytes.Equal(take.Ask.GenesisSha256, inUse.GenesisSha256) {
		candidate.HolderId, candidate.head, candidate.networkId = identity.SidecarId, take.Head.pin(), *networkId
		candidate.Verified, candidate.Admitted = true, true
		candidate.joiningSidecarId, candidate.joiningKeySha256 = identity.SidecarId, sha256.Sum256(identity.IdentityPublicKey)
		return self.startStorageJoinTransition(ctx, candidate, follower, nil)
	}
	asked := (*Id)(nil)
	if record.Drive != nil && record.Drive.Stage == storageDriveAsked && bytes.Equal(record.Drive.Ask.GenesisSha256, inUse.GenesisSha256) {
		asked = &record.Drive.CopyId
	}
	if _, silentFor := self.silentNetworkStore(); silentFor == nil && asked == nil {
		return false
	}
	own, err := self.verifiedConfigState()
	if err != nil || !storageJoinStateOf(own, inUse) {
		return false
	}
	began, looked, further := false, false, false
	self.visitStoresTakenOver(ctx, *networkId, identity.SidecarId, inUse, settings, device, func(holderId Id, verified *storageJoinVerified) bool {
		looked = true
		if !verified.holds(own.Pin()) {
			self.log.Warningf("[storage]the network's storage goes on at another device, whose log ends before what this device read: this device stays where it is")
			further = true
			return true
		}
		candidate.HolderId = holderId
		if !self.storageJoinJudge(candidate, verified, identity, *networkId, self.clock.Now()) || !candidate.Admitted {
			return true
		}
		if err := self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
			record.Part = &storageTakePart{GenesisSha256: bytes.Clone(inUse.GenesisSha256), HolderId: holderId, AtMs: self.clock.Now().UnixMilli()}
			return nil
		}); err != nil {
			self.log.Warningf("[storage]going over to the network's storage at another device was not recorded: %s", err)
			return false
		}
		self.log.Infof("[storage]the network's storage goes on at another device, which has this device's log")
		self.storageCopies().signal()
		began = self.startStorageJoinTransition(ctx, candidate, follower, nil)
		return false
	})
	if looked {
		copies := self.storageCopies()
		copies.stateLock.Lock()
		copies.further = further && !began
		copies.stateLock.Unlock()
		self.tellStorageApart()
	}
	return began
}

// The holder that the store in use goes over to while its switch completes, nil for none.
func (self *storageJoin) completingTakeOver() *Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.completing == nil || !self.completing.takesOver {
		return nil
	}
	holderId := self.completing.HolderId
	return &holderId
}

// After the store in use became the one a copy took over: the copy opens at once on its own device, since what that device's
// clients read next is that store.
func (self *Sidecar) storageTakenOverSelected(candidate *StorageJoinCandidate) {
	identity, component := self.currentIdentity(), self.storageComponent()
	if candidate.takesOver && identity != nil && candidate.HolderId == identity.SidecarId && component != nil {
		component.reconcile()
	}
}

// The next step of this device's part.
func (self *Sidecar) stepStoragePart(ctx context.Context, part *storageTakePart) (time.Duration, error) {
	settings := self.storageCopies().settings
	inUse, network := self.storageCopiesOf()
	state, err := self.verifiedConfigState()
	evs := self.EvsClient()
	now := self.clock.Now()
	if !network || err != nil || evs == nil || !storageJoinStateOf(state, inUse) || self.StorageJoinRebinding() {
		if part.TryCount != 0 {
			return settings.LookInterval, nil
		}
		return settings.TakeInterval, nil
	}
	switch over := settings.BringTime <= now.Sub(time.UnixMilli(part.AtMs)); {
	case !bytes.Equal(inUse.GenesisSha256, part.GenesisSha256) || *inUse.HolderId != part.HolderId && over && part.TryCount == 0:
		// the network's storage is another one by now
		return 0, self.endStoragePart(part)
	case *inUse.HolderId != part.HolderId && part.TryCount != 0:
		// it was over there, and the storage went on from there since
		return 0, self.changeStoragePart(part, func(part *storageTakePart) { part.HolderId, part.Over, part.NextMs = *inUse.HolderId, true, 0 })
	case *inUse.HolderId != part.HolderId:
		// not over there yet
		return settings.TakeInterval, nil
	case now.UnixMilli() < part.NextMs:
		return min(settings.LookInterval, time.UnixMilli(part.NextMs).Sub(now)), nil
	case part.Over:
		return 0, self.lookStoragePart(ctx, part, state, evs)
	}
	if engine := self.StorageMigrations(); engine != nil {
		if err := engine.carryMerges(part.GenesisSha256, inUse); err != nil {
			return 0, err
		}
	}
	answer, err := self.askStorageCopy(ctx, part.HolderId, &storageCopyAsk{Ask: storageCopyAskPart})
	switch {
	case err != nil:
		return 0, err
	case answer.TakeOverId == nil:
		// every other device brought its part long ago, and the store takes nothing more
		return 0, self.changeStoragePart(part, func(part *storageTakePart) { part.Over = true })
	case !answer.TakeOverOpen:
		return settings.TakeInterval, nil
	}
	return 0, self.bringStoragePart(ctx, part, state, evs, *answer.TakeOverId)
}

// Removes this device's part from the record, if it is still the same one.
func (self *Sidecar) endStoragePart(part *storageTakePart) error {
	return self.changeStoragePart(part, func(part *storageTakePart) { part.Over, part.Left = true, nil })
}

// Changes this device's part in the record, if it is still the same one. One that is over with nothing left goes.
func (self *Sidecar) changeStoragePart(part *storageTakePart, change func(part *storageTakePart)) error {
	return self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		if record.Part == nil || record.Part.HolderId != part.HolderId || record.Part.AtMs != part.AtMs {
			return nil
		}
		if change(record.Part); record.Part.Over && len(record.Part.Left) == 0 {
			record.Part = nil
		}
		return nil
	})
}

// One try: sends what this device holds past the copy, and says how far that went. See the file header's left row.
func (self *Sidecar) bringStoragePart(ctx context.Context, part *storageTakePart, state *ConfigState, evs *EvsClient, takeOverId Id) error {
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	repoIds, err := reseedNetworkRepos(state, identity.SidecarId, evs, self.clock)
	if err != nil {
		return err
	}
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return err
	}
	held, failed, err := self.bringStorageRepos(ctx, part, evs, NewStorageRecoverDeviceRepos(evs, nil), storageRecoverRepoOrder(repoIds, &configRepoId), takeOverId)
	if err != nil {
		return err
	}
	lower, err := storageLowerRepos(ctx, evs, state)
	if err == nil {
		_, err = self.askStorageCopy(ctx, part.HolderId, &storageCopyAsk{
			Ask: storageCopyAskBrought, TakeOverId: &takeOverId, LowerRepoIds: lower, HeldRepoIds: held,
		})
	}
	if err == nil && len(held) == 0 {
		// its part is brought
		err = self.changeStoragePart(part, func(part *storageTakePart) { part.Over = true })
	}
	return errors.Join(failed, err)
}

// Sends those of repoIds that aren't done, and keeps what is left. Answers the repos, 16 bytes each, of which a later try may
// bring more, and why repos were left.
func (self *Sidecar) bringStorageRepos(ctx context.Context, part *storageTakePart, evs *EvsClient, repos StorageRecoverDeviceRepos, repoIds []Id, takeOverId Id) (held []byte, failed error, err error) {
	left := []*storagePartLeft{}
	for _, repoId := range repoIds {
		if slices.Contains(part.DoneRepoIds, repoId) {
			continue
		}
		repoLeft, err := self.bringStorageRepo(ctx, evs, repos, repoId, takeOverId)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		failed = errors.Join(failed, err)
		if len(repoLeft) != 0 {
			left = append(left, repoLeft...)
			continue
		}
		if err := self.changeStoragePart(part, func(part *storageTakePart) { part.DoneRepoIds = append(part.DoneRepoIds, repoId) }); err != nil {
			return nil, nil, err
		}
	}
	for _, each := range left {
		if !each.Ended && !storageRepoIdsHold(held, each.RepoId) && len(held) < storageCopyNamedRepoMaxCount*len(Id{}) {
			held = append(held, each.RepoId[:]...)
		}
	}
	settings := self.storageCopies().settings
	return held, failed, self.changeStoragePart(part, func(part *storageTakePart) {
		// kept before anything else is asked: the person is to hear of it wherever this ends
		part.Left, part.TryCount = left, part.TryCount+1
		wait := settings.PassIntervalMax
		if shift := part.TryCount - 1; shift < 16 {
			wait = min(wait, settings.RetryInterval<<shift)
		}
		part.NextMs = self.clock.Now().Add(wait).UnixMilli()
	})
}

// Sends one repo as this device's mirror holds it. Answers what of it the store lacks still, nothing for a repo that needs no
// further try, and why.
func (self *Sidecar) bringStorageRepo(ctx context.Context, evs *EvsClient, repos StorageRecoverDeviceRepos, repoId Id, takeOverId Id) ([]*storagePartLeft, error) {
	whole := func(err error) ([]*storagePartLeft, error) {
		return []*storagePartLeft{{RepoId: repoId, Kind: StorageLeftOutRepo, Count: 1}}, err
	}
	_, err := repos.Place(ctx, repoId)
	if errors.Is(err, ErrEvsReseedNotRestorable) || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING) {
		// it was deleted for good
		return nil, nil
	}
	if err == nil {
		err = storageFormGroupAgain(ctx, evs, repoId)
	}
	if err != nil {
		return whole(err)
	}
	copies := self.storageCopies()
	copies.stateLock.Lock()
	if copies.sentFor != takeOverId {
		copies.sentFor, copies.sent = takeOverId, map[Id]map[Id]uint64{}
	}
	sent := copies.sent[repoId]
	copies.stateLock.Unlock()
	result, err := repos.Reseed(ctx, repoId, &EvsReseedArgs{IncidentId: takeOverId.Bytes(), Sent: sent})
	if err != nil {
		return whole(err)
	}
	left, went, failed := []*storagePartLeft{}, map[Id]uint64{}, error(nil)
	for _, ref := range result.Refs {
		went[ref.RefId] = ref.Version
		if ref.Stopped == nil {
			continue
		}
		failed = errors.Join(failed, ref.Stopped)
		ended := ref.Ended()
		left = append(left, &storagePartLeft{
			RepoId: repoId, Kind: StorageLeftOutHistory, Count: max(1, int64(ref.MirrorVersion)-int64(ref.Version)), Ended: ended,
			Forked: ended && !errors.Is(ref.Stopped, ErrEvsReseedMirrorPartial) && !errors.Is(ref.Stopped, ErrEvsMirrorRecordInvalid),
		})
	}
	for _, slot := range result.Slots {
		// one of no version that went is told with its ref, one that the store has otherwise is there, and one that it
		// deleted for good stays so
		if slot.Refused == nil || slices.ContainsFunc([]protocol.EvsRefusalCode{
			protocol.EvsRefusalCode_EVS_REFUSAL_SLOT_STALE, protocol.EvsRefusalCode_EVS_REFUSAL_SLOT_UNKNOWN, protocol.EvsRefusalCode_EVS_REFUSAL_DROPPED,
		}, func(code protocol.EvsRefusalCode) bool { return IsEvsRefusal(slot.Refused, code) }) {
			continue
		}
		failed = errors.Join(failed, slot.Refused)
		left = append(left, &storagePartLeft{RepoId: repoId, Kind: StorageLeftOutKeys, Count: 1})
	}
	copies.stateLock.Lock()
	if copies.sentFor == takeOverId {
		copies.sent[repoId] = went
	}
	copies.stateLock.Unlock()
	return storagePartsLeft(left), failed
}

// left with what is of one repo, kind and end in one entry.
func storagePartsLeft(left []*storagePartLeft) []*storagePartLeft {
	joined := []*storagePartLeft{}
	for _, each := range left {
		at := slices.IndexFunc(joined, func(other *storagePartLeft) bool {
			return other.RepoId == each.RepoId && other.Kind == each.Kind && other.Ended == each.Ended && other.Forked == each.Forked
		})
		if at < 0 {
			joined = append(joined, each)
			continue
		}
		joined[at].Count += each.Count
	}
	return joined
}

// Whether the store in use has by now what this device couldn't bring: an entry of which it does goes.
func (self *Sidecar) lookStoragePart(ctx context.Context, part *storageTakePart, state *ConfigState, evs *EvsClient) error {
	standing := map[Id]bool{}
	for _, repo := range evsMirrorProjectedRepos(state) {
		if repoId, err := IdFromBytes(repo.GetRepoId()); err == nil && aclRepoRowStands(repo) {
			standing[repoId] = true
		}
	}
	left := []*storagePartLeft{}
	for _, each := range part.Left {
		if !standing[each.RepoId] {
			continue
		}
		count, err := storagePartBehind(ctx, evs, each)
		if err != nil {
			return err
		}
		if count != 0 {
			kept := *each
			kept.Count = count
			left = append(left, &kept)
		}
	}
	return self.changeStoragePart(part, func(part *storageTakePart) {
		part.Left, part.NextMs = left, self.clock.Now().Add(self.storageCopies().settings.PassInterval).UnixMilli()
	})
}

// How much of left the store lacks still, by how far it and this device's mirror have each ref of the repo.
func storagePartBehind(ctx context.Context, evs *EvsClient, left *storagePartLeft) (int64, error) {
	if left.Kind == StorageLeftOutKeys {
		// which slots the store has isn't listed
		return left.Count, nil
	}
	stored, answered, err := storageStoredRefs(ctx, evs, left.RepoId)
	if err != nil {
		if answered {
			// this device may no longer read it
			return 0, nil
		}
		return 0, err
	}
	mirror, err := evs.Mirror(left.RepoId)
	if err != nil {
		return 0, err
	}
	refs, err := mirror.Refs()
	if err != nil {
		return 0, err
	}
	count := int64(0)
	for _, ref := range refs {
		head := stored[ref.RefId]
		switch {
		case head == nil:
			count += int64(ref.Version)
		case head.Version < ref.Version:
			count += int64(ref.Version - head.Version)
		case head.Version == ref.Version && head.Chain != ref.Chain, left.Forked && ref.Version < head.Version:
			// this device's changes in the place of others, until it takes those
			count += 1
		}
	}
	if left.Kind == StorageLeftOutRepo {
		count = min(count, left.Count)
	}
	return count, nil
}

// What a key client does for a repo whose group the store has as it was before the copy.
type storageGroupFormer interface {
	StoreBehind(ctx context.Context, repoId Id) (bool, error)
	ReformGroup(ctx context.Context, args *GkmReformArgs) (Id, error)
}

// Forms repoId's group again where the store's ends before the one this device is in. One that this device may not form, or whose
// keys it doesn't hold whole, is another device's to form.
func storageFormGroupAgain(ctx context.Context, evs *EvsClient, repoId Id) error {
	former, ok := evs.args.Gkm.(storageGroupFormer)
	if !ok {
		return nil
	}
	behind, err := former.StoreBehind(ctx, repoId)
	if err != nil || !behind {
		return err
	}
	_, err = former.ReformGroup(ctx, &GkmReformArgs{RepoId: repoId})
	if errors.Is(err, ErrGkmNotWriter) || errors.Is(err, ErrGkmKeyMissing) || errors.Is(err, ErrGkmWait) {
		return nil
	}
	return err
}

// Whether gkm's newest generation of the group this device is in is older than the one this device read there: gkm's store is
// one from before. False for a repo this device is in no group of, and for a group that gkm no longer names, which a sync
// follows.
func (self *GkmGroupClient) StoreBehind(ctx context.Context, repoId Id) (bool, error) {
	pins, err := self.repoPins(repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if 0 < pins.generation {
		reply, err := self.args.Api.Generations(ctx, repoId, pins.groupId, pins.generation-1)
		if err != nil {
			return false, err
		}
		if len(reply.GetGenerations()) == 0 {
			return true, nil
		}
	}
	return false, nil
}

// The repos, 16 bytes each, whose history in the store ends before what this device read of it, or goes another way from there.
func storageLowerRepos(ctx context.Context, evs *EvsClient, state *ConfigState) ([]byte, error) {
	lower := []byte{}
	for _, repo := range evsMirrorProjectedRepos(state) {
		repoId, err := IdFromBytes(repo.GetRepoId())
		if err != nil {
			return nil, err
		}
		if !aclRepoRowStands(repo) || storageCopyNamedRepoMaxCount*len(Id{}) <= len(lower) {
			continue
		}
		read := map[Id]*EvsPin{}
		pins, err := evs.Pins().Pins(&repoId)
		if err != nil {
			return nil, err
		}
		for _, pin := range pins {
			read[pin.RefId] = pin
		}
		if len(read) == 0 {
			continue
		}
		listing, err := evs.Repo(repoId).ListRefs(ctx, nil)
		if err != nil {
			if _, answered := EvsErrorOf(err); ctx.Err() != nil || !answered {
				return nil, err
			}
			// a repo this device may no longer read, or that is gone there: it reads nothing of it
			continue
		}
		for _, head := range listing.Refs {
			refId, err := IdFromBytes(head.GetRefId())
			if err != nil {
				return nil, err
			}
			pin := read[refId]
			if pin == nil {
				continue
			}
			chain, err := EvsChainFromBytes(head.GetChain())
			if err != nil {
				return nil, err
			}
			if head.GetVersion() < pin.Version || head.GetVersion() == pin.Version && chain != pin.Chain {
				lower = append(lower, repoId[:]...)
				break
			}
		}
	}
	return lower, nil
}
