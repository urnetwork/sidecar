//go:build !sidecar_http && !sidecar_page && !ios_extension

// FS-134 (§10.5's handoff and merge rows, §11.13.1's keys and readmit rows, D-KEYS-29; owner decision 816;
// STORAGE-814 T20) on T2: keys and admissions across a merge, through sidecar.StorageMigrateKeys over a fake gkm of
// two islands, each with its own group and generation keys:
//
//   - the repo keeps its id and key: the destination's group is formed naming the source's, and RK_g, the source
//     island's own generation key of that repo, is what each destination holder takes; no key of the destination's
//     own repos is touched, and no other repo's key leaves the source;
//   - each delivery is judged at its own state: a destination sidecar revoked between the move and its delivery gets
//     none, and a source holder the destination does not admit gets none, its wrap left behind, so the first write's
//     rotation is REMOVE;
//   - each reading member's current binding takes a RecoveryWrap;
//   - the source's agent and its tagged server are listed for re-admission, the paired member device never;
//   - a kill between the repo's free and its deliveries, and one after the first delivery: the restart delivers each
//     once.
//
// The twin, Fs134NoneLeftBehind: every source holder is a destination holder and none is revoked, so every holder is
// delivered and the rotation is REQUEST.
//
// Readings and gaps: the gkm here is a fake behind sidecar.StorageMigrateKeysApi, since the two-store world lives in
// sidecartest's own tests, where this package cannot reach it; the real adapter over GkmGroupClient
// (sidecar.NewStorageMigrateGkmKeys) runs gkm's deliver row with no jitter (GkmGroupClient.DeliverMigration), which
// storage_migrate_keys_gkm_test.go runs over the fake gkm, a revoked sidecar's among them, and writes a RecoveryWrap
// for its own member's binding alone, another member's waiting for the first write's rotation
// (GkmGroupClient.RecoveryWrapMigration). FI-28's oracle is not bound for islands, so the schedule checks
// the row's own invariant, one delivery per recipient and key, after every step. The engine calls no Deliver after its
// free (storage_migrate.go is the engine's), so the schedule drives it as the engine's next step would, and a
// restart's StorageMigrateKeys.Resume after it.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs134 = Register("FS-134", "", []Tier{TierT2}, Twin(Fs134MergeLeavesBehind, Fs134NoneLeftBehind))

// One island's gkm: its groups' generation keys by repo, and its holders.
type fs134Island struct {
	keys    map[sidecar.Id][]byte
	holders map[sidecar.Id]sidecar.GkmHolders
	revoked map[string]bool
}

// The fake gkm of a merge from source to destination.
type fs134Gkm struct {
	source      *fs134Island
	destination *fs134Island
	// what each recipient took, by repo: the key bytes sealed to it, once each
	delivered map[string][][]byte
	recovered map[string]int
	formed    map[sidecar.Id]int
	marked    map[sidecar.Id]sidecar.GkmCause
}

func fs134Name(repoId sidecar.Id, holder sidecar.GkmHolder) string {
	return repoId.String() + "/" + fmt.Sprintf("%x", holder.Identity())
}

func (self *fs134Gkm) SourceHolders(ctx context.Context, repoId sidecar.Id) (sidecar.GkmHolders, error) {
	return self.source.holders[repoId], nil
}

func (self *fs134Gkm) DestinationHolders(ctx context.Context, repoId sidecar.Id) (sidecar.GkmHolders, error) {
	holders := sidecar.GkmHolders{}
	for _, holder := range self.destination.holders[repoId] {
		if !self.destination.revoked[fmt.Sprintf("%x", holder.Identity())] {
			holders = append(holders, holder)
		}
	}
	return holders, nil
}

func (self *fs134Gkm) Form(ctx context.Context, repoId sidecar.Id) error {
	self.formed[repoId] += 1
	return nil
}

func (self *fs134Gkm) Deliver(ctx context.Context, repoId sidecar.Id, holder sidecar.GkmHolder) error {
	// gkm judges at its own state, as the deliver row does
	if self.destination.revoked[fmt.Sprintf("%x", holder.Identity())] {
		return sidecar.ErrStorageMigrateKeysRefused
	}
	key, ok := self.source.keys[repoId]
	if !ok {
		return errors.New("no key of the moved repo in its source")
	}
	name := fs134Name(repoId, holder)
	self.delivered[name] = append(self.delivered[name], key)
	return nil
}

func (self *fs134Gkm) RecoveryWrap(ctx context.Context, repoId sidecar.Id, memberId []byte) error {
	self.recovered[repoId.String()+"/"+fmt.Sprintf("%x", memberId)] += 1
	return nil
}

func (self *fs134Gkm) MarkRotation(ctx context.Context, repoId sidecar.Id, cause sidecar.GkmCause) error {
	self.marked[repoId] = cause
	return nil
}

// The rows a readmit reads.
type fs134Rows struct {
	rows map[sidecar.Id]*bridge.SidecarRow
}

func (self *fs134Rows) SidecarIds() []sidecar.Id {
	ids := []sidecar.Id{}
	for id := range self.rows {
		ids = append(ids, id)
	}
	return ids
}

func (self *fs134Rows) SidecarRow(sidecarId sidecar.Id) *bridge.SidecarRow {
	return self.rows[sidecarId]
}

func (self *fs134Rows) Member(memberId sidecar.Id) *bridge.MemberRow {
	return nil
}

type fs134World struct {
	gkm      *fs134Gkm
	store    sidecar.SidecarStore
	keys     *sidecar.StorageMigrateKeys
	kill     sidecar.StorageMigrateBarrier
	killSkip int

	migrationId sidecar.Id
	repoId      sidecar.Id
	otherRepoId sidecar.Id
	ownRepoId   sidecar.Id

	leafA, leafB, agent, revoked, sourceOnly, recovery sidecar.GkmHolder
	agentId, taggedId, pairedId, memberDeviceId        sidecar.Id
	result                                             *sidecar.StorageMigrateKeysResult
}

func fs134Sidecar() sidecar.GkmHolder {
	return sidecar.GkmHolder{Kind: sidecar.GkmHolderLeaf, Id: sidecar.NewId().Bytes()}
}

func newFs134World(leaveBehind bool) *fs134World {
	world := &fs134World{
		migrationId: sidecar.NewId(), repoId: sidecar.NewId(), otherRepoId: sidecar.NewId(), ownRepoId: sidecar.NewId(),
		leafA: fs134Sidecar(), leafB: fs134Sidecar(), sourceOnly: fs134Sidecar(),
		// an agent sorting last, so the kill after the first delivery leaves its delivery to be judged after its revocation
		revoked:  sidecar.GkmHolder{Kind: sidecar.GkmHolderAgent, Id: bytes.Repeat([]byte{0xff}, 16)},
		agent:    sidecar.GkmHolder{Kind: sidecar.GkmHolderAgent, Id: sidecar.NewId().Bytes()},
		recovery: sidecar.GkmHolder{Kind: sidecar.GkmHolderRecovery, Id: sidecar.NewId().Bytes()},
		agentId:  sidecar.NewId(), taggedId: sidecar.NewId(), pairedId: sidecar.NewId(), memberDeviceId: sidecar.NewId(),
	}
	source := &fs134Island{
		keys:    map[sidecar.Id][]byte{world.repoId: []byte("RK_g of the moved repo, the source island's"), world.otherRepoId: []byte("another repo's key")},
		holders: map[sidecar.Id]sidecar.GkmHolders{world.repoId: {world.leafA, world.leafB}},
	}
	destination := &fs134Island{
		keys:    map[sidecar.Id][]byte{world.ownRepoId: []byte("the destination island's own key")},
		holders: map[sidecar.Id]sidecar.GkmHolders{world.repoId: {world.leafA, world.leafB, world.agent, world.recovery}},
		revoked: map[string]bool{},
	}
	if leaveBehind {
		source.holders[world.repoId] = append(source.holders[world.repoId], world.sourceOnly, world.revoked)
		destination.holders[world.repoId] = append(destination.holders[world.repoId], world.revoked)
	}
	world.gkm = &fs134Gkm{
		source: source, destination: destination,
		delivered: map[string][][]byte{}, recovered: map[string]int{}, formed: map[sidecar.Id]int{}, marked: map[sidecar.Id]sidecar.GkmCause{},
	}
	world.store = sidecartest.NewFakeStore().Root()
	return world
}

var errFs134Killed = errors.New("killed at a barrier")

// A carry from the store alone, as a restart builds it.
func (self *fs134World) restart() error {
	keys, err := sidecar.NewStorageMigrateKeys(self.store, self.gkm, func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
		if barrier != self.kill {
			return nil
		}
		if 0 < self.killSkip {
			self.killSkip -= 1
			return nil
		}
		self.kill = ""
		return errFs134Killed
	})
	self.keys = keys
	return err
}

func (self *fs134World) form(ctx context.Context, net *Net) error {
	if err := self.restart(); err != nil {
		return err
	}
	// the engine's Groups hook, before the repo's other objects, run twice as a rerun would
	groups := self.keys.Groups()
	for range 2 {
		if err := groups(ctx, self.migrationId, sidecar.StorageStoreRef{}, sidecar.StorageStoreRef{}, self.repoId); err != nil {
			return err
		}
	}
	if self.gkm.formed[self.repoId] != 1 {
		return fmt.Errorf("the group was formed %d times", self.gkm.formed[self.repoId])
	}
	return nil
}

// A kill between the free and the deliveries: Deliver stops at its barrier, as a kill there leaves it.
func (self *fs134World) deliverKilledAt(barrier sidecar.StorageMigrateBarrier, skip int) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		self.kill, self.killSkip = barrier, skip
		if _, err := self.keys.Deliver(ctx, self.migrationId, self.repoId); !errors.Is(err, errFs134Killed) {
			return fmt.Errorf("the kill at %s did not stop the carry: %v", barrier, err)
		}
		return self.restart()
	}
}

func (self *fs134World) revokeBeforeDelivery(ctx context.Context, net *Net) error {
	self.gkm.destination.revoked[fmt.Sprintf("%x", self.revoked.Identity())] = true
	return nil
}

func (self *fs134World) deliver(ctx context.Context, net *Net) error {
	result, err := self.keys.Deliver(ctx, self.migrationId, self.repoId)
	if err != nil {
		return err
	}
	self.result = result
	// a second run makes nothing again
	again, err := self.keys.Deliver(ctx, self.migrationId, self.repoId)
	if err != nil {
		return err
	}
	if *again != *result {
		return fmt.Errorf("a rerun changed the carry: %+v then %+v", result, again)
	}
	// a restarted driver finds the repo's carry by its record (Resume) and makes nothing again
	if err := self.restart(); err != nil {
		return err
	}
	resumed, err := self.keys.Resume(ctx, self.migrationId)
	if err != nil {
		return err
	}
	if len(resumed) != 1 || *resumed[0] != *result {
		return fmt.Errorf("a restart's resume changed the carry: %d carries, %+v", len(resumed), result)
	}
	return nil
}

// FI-28's clause the row needs: one delivery per recipient, each the moved repo's own key, none to another island's.
func (self *fs134World) oncePerRecipient() Invariant {
	return NewInvariant("FS-134 one delivery per recipient", func(ctx context.Context, oracle *Oracle) error {
		moved := self.gkm.source.keys[self.repoId]
		for name, keys := range self.gkm.delivered {
			if 1 < len(keys) {
				return fmt.Errorf("%s took %d deliveries", name, len(keys))
			}
			if !bytes.Equal(keys[0], moved) {
				return fmt.Errorf("%s took a key that is not the moved repo's", name)
			}
		}
		for name, count := range self.gkm.recovered {
			if 1 < count {
				return fmt.Errorf("%s took %d recovery wraps", name, count)
			}
		}
		return nil
	})
}

func (self *fs134World) expectDelivered(leftBehind bool) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		took := func(holder sidecar.GkmHolder) bool {
			return len(self.gkm.delivered[fs134Name(self.repoId, holder)]) == 1
		}
		for _, holder := range []sidecar.GkmHolder{self.leafA, self.leafB, self.agent} {
			if !took(holder) {
				return fmt.Errorf("destination holder %x took no delivery", holder.Identity())
			}
		}
		if self.gkm.recovered[self.repoId.String()+"/"+fmt.Sprintf("%x", self.recovery.Id)] != 1 {
			return errors.New("the reading member's binding took no RecoveryWrap")
		}
		if took(self.recovery) {
			return errors.New("a recovery holder took a sidecar's delivery")
		}
		want := sidecar.GkmCauseRequest
		if leftBehind {
			want = sidecar.GkmCauseRemove
			if took(self.revoked) {
				return errors.New("a sidecar revoked before its delivery took one")
			}
			if took(self.sourceOnly) {
				return errors.New("a source holder the destination does not admit took a delivery")
			}
			if self.result.Refused != 1 || self.result.Behind != 1 {
				return fmt.Errorf("refused %d, behind %d", self.result.Refused, self.result.Behind)
			}
		} else if self.result.Refused != 0 || self.result.Behind != 0 {
			return fmt.Errorf("refused %d, behind %d with none left behind", self.result.Refused, self.result.Behind)
		}
		if self.gkm.marked[self.repoId] != want || self.result.Cause != want {
			return fmt.Errorf("the first write's rotation is %d, want %d", self.gkm.marked[self.repoId], want)
		}
		// islands' groups their own: nothing of the destination's own repos or the source's others moved
		for name := range self.gkm.delivered {
			if !bytes.HasPrefix([]byte(name), []byte(self.repoId.String()+"/")) {
				return fmt.Errorf("a delivery of another repo: %s", name)
			}
		}
		return nil
	}
}

func (self *fs134World) expectReadmit(ctx context.Context, net *Net) error {
	sponsor := sidecar.NewId()
	source := &fs134Rows{rows: map[sidecar.Id]*bridge.SidecarRow{
		self.agentId:        {SidecarId: self.agentId.Bytes(), DelegationId: bytes.Repeat([]byte{7}, 32)},
		self.taggedId:       {SidecarId: self.taggedId.Bytes(), TagIds: [][]byte{sidecar.NewId().Bytes()}, Sponsor: sponsor.Bytes()},
		self.pairedId:       {SidecarId: self.pairedId.Bytes(), MemberId: sidecar.NewId().Bytes(), Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)},
		self.memberDeviceId: {SidecarId: self.memberDeviceId.Bytes(), MemberId: sidecar.NewId().Bytes()},
	}}
	destination := &fs134Rows{rows: map[sidecar.Id]*bridge.SidecarRow{}}
	readmit := sidecar.StorageMigrateReadmitList(source, destination)
	listed := map[sidecar.Id]sidecar.StorageMigrateReadmitKind{}
	for _, entry := range readmit {
		listed[entry.SidecarId] = entry.Kind
	}
	if len(listed) != 2 || listed[self.agentId] != sidecar.StorageMigrateReadmitAgent || listed[self.taggedId] != sidecar.StorageMigrateReadmitTagged {
		return fmt.Errorf("readmit lists %v", listed)
	}
	// once a device re-admits the agent under the destination's config, it is no longer listed
	destination.rows[self.agentId] = &bridge.SidecarRow{SidecarId: self.agentId.Bytes()}
	if again := sidecar.StorageMigrateReadmitList(source, destination); len(again) != 1 || again[0].SidecarId != self.taggedId {
		return fmt.Errorf("readmit after a re-admission lists %d", len(again))
	}
	return nil
}

// See the file header.
func Fs134MergeLeavesBehind(net *Net) *Schedule {
	world := newFs134World(true)
	steps := []*Step{
		{Actor: "driver", Action: world.form},
		{Actor: "driver", Action: world.deliverKilledAt(sidecar.StorageMigrateBarrierKeysDeliver, 0)},
		{Actor: "config", Action: world.revokeBeforeDelivery},
		{Actor: "driver", Action: world.deliverKilledAt(sidecar.StorageMigrateBarrierKeysRecovery, 0)},
		{Actor: "driver", Action: world.deliver},
		{Actor: "check", Action: world.expectDelivered(true)},
		{Actor: "check", Action: world.expectReadmit},
	}
	return &Schedule{
		Id: "FS-134", Steps: steps, Check: []Invariant{world.oncePerRecipient()}, Tiers: []Tier{TierT2},
		Refuses: "a delivery to a sidecar revoked before it and to a source holder the destination does not admit",
	}
}

// See the file header.
func Fs134NoneLeftBehind(net *Net) *Schedule {
	world := newFs134World(false)
	steps := []*Step{
		{Actor: "driver", Action: world.form},
		{Actor: "driver", Action: world.deliverKilledAt(sidecar.StorageMigrateBarrierKeysDeliver, 1)},
		{Actor: "driver", Action: world.deliver},
		{Actor: "check", Action: world.expectDelivered(false)},
	}
	return &Schedule{Id: "FS-134", Steps: steps, Check: []Invariant{world.oncePerRecipient()}, Tiers: []Tier{TierT2}}
}
