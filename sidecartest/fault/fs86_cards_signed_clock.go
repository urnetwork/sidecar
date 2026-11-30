//go:build sidecar_testhooks

package fault

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
)

const (
	fs86ClockWriter        = "writer"
	fs86ClockReader        = "reader"
	fs86ClockWriteSpacing  = time.Minute
	fs86ClockAfterLastSync = 10 * time.Minute
)

// Fs86CardSlot identifies the slot of the current signed card for a T3 store-clock check.
type Fs86CardSlot struct {
	ClusterId string
	Key       string
	WrittenAt time.Time
}

type fs86CardRevision struct {
	card         *sidecar.DirectoryCardWritten
	announcement *protocol.Announcement
	writtenAt    time.Time
}

type fs86SignedCardsClock struct {
	world      *DirEvsWorld
	run        *DirEvsRun
	revisions  []*fs86CardRevision
	read       *fs86CardRevision
	readHead   uint64
	readCommit uint64
	slot       *Fs86CardSlot
	slotCommit uint64
	slotEtag   string
}

// Fs86CardsSignedStoreClock follows signed format-2 revisions and ages their current slot.
// It runs independently of the directory cost and load gates.
func Fs86CardsSignedStoreClock(net *Net) (*Schedule, *Fs86CardSlot) {
	world := NewDirEvsWorld(net, &DirEvsWorldSettings{Devices: []*DirEvsDeviceSettings{
		{Name: fs86ClockWriter, Admin: true},
		{Name: fs86ClockReader},
	}})
	state := &fs86SignedCardsClock{
		world: world,
		run:   NewDirEvsRun("builder", "update the directory example"),
		slot:  &Fs86CardSlot{},
	}
	return &Schedule{
		Id:    "FS-86 signed card store clock",
		Tiers: []Tier{TierT2, TierT3},
		Steps: []*Step{
			{Actor: fs86ClockWriter, Action: world.Setup},
			{Actor: fs86ClockWriter, Action: world.InstallIndexWriters(fs86ClockWriter)},
			{Actor: fs86ClockWriter, Action: state.write(1, "draft")},
			{Actor: fs86ClockReader, Action: state.sync},
			{Actor: fs86ClockReader, Action: state.selectSlot},
			{Advance: fs86ClockWriteSpacing},
			{Actor: fs86ClockWriter, Action: state.write(2, "review")},
			{Advance: fs86ClockWriteSpacing},
			{Actor: fs86ClockWriter, Action: state.write(3, "ready")},
			{Actor: fs86ClockReader, Action: state.sync},
			{Actor: fs86ClockReader, Action: state.selectSlot},
			{Advance: fs86ClockAfterLastSync},
		},
		Check: []Invariant{
			NewInvariant("signed card copy", state.checkCopy),
			NewInvariant("current card slot clock", state.checkSlot),
		},
	}, state.slot
}

func (self *fs86SignedCardsClock) write(version uint64, branch string) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		announcement := self.world.RunItem(net, fs86ClockWriter, self.run, version, &DirEvsWhere{
			Project: "example.org/team/directory", Branch: branch,
		})
		if len(self.revisions) != 0 {
			announcement.StartedMillis = self.revisions[0].announcement.StartedMillis
		}
		writtenAt := net.Clock().Now()
		written, err := self.world.WriteCard(ctx, fs86ClockWriter, announcement)
		if err != nil {
			return err
		}
		writerId := self.world.Device(fs86ClockWriter).SidecarId
		if written.Path != sidecar.DirectoryCardPath(writerId) || written.Seq != version || written.PathVersion == 0 {
			return fmt.Errorf("card revision %d returned path %q at version %d with sequence %d",
				version, written.Path, written.PathVersion, written.Seq)
		}
		if len(self.revisions) != 0 && written.PathVersion <= self.revisions[len(self.revisions)-1].card.PathVersion {
			return fmt.Errorf("the committed path version did not advance at card revision %d", version)
		}
		self.revisions = append(self.revisions, &fs86CardRevision{
			card: written, announcement: announcement, writtenAt: writtenAt,
		})
		return nil
	}
}

func (self *fs86SignedCardsClock) sync(ctx context.Context, _ *Net) error {
	reader := self.world.Device(fs86ClockReader)
	if err := reader.Client.Sync(ctx); err != nil {
		return err
	}
	latest := self.revisions[len(self.revisions)-1]
	head, err := self.world.CardsHead(ctx, fs86ClockReader)
	if err != nil {
		return err
	}
	file := self.world.CopyFile(fs86ClockReader, latest.card.Path)
	if file == nil || head <= self.readHead || file.PushVersion <= self.readCommit || head < file.PushVersion {
		return fmt.Errorf("the follower did not adopt the next signed card at cards head %d (previous %d)", head, self.readHead)
	}
	self.read, self.readHead, self.readCommit = latest, head, file.PushVersion
	return nil
}

func (self *fs86SignedCardsClock) checkCopy(_ context.Context, oracle *Oracle) error {
	expected := self.read
	if oracle.Final && (expected == nil || expected.announcement.GetVersion() != 3) {
		return errors.New("the follower never adopted revision three")
	}
	if expected == nil {
		return nil
	}
	reader := self.world.Device(fs86ClockReader)
	writerId := self.world.Device(fs86ClockWriter).SidecarId
	file := self.world.CopyFile(fs86ClockReader, expected.card.Path)
	// The first commit raises the repo format. The follower learns that
	// format from its post-commit listing.
	if !reader.Client.Format2() || file == nil || file.Removed || len(file.Content) == 0 ||
		file.SignerSidecarId != writerId || file.Version != expected.card.PathVersion || file.PushVersion != self.readCommit {
		return fmt.Errorf("the follower lacks the signed file for revision %d", expected.announcement.GetVersion())
	}
	item, err := reader.Client.Get(self.run.AnnouncementId, &writerId)
	if err != nil {
		return err
	}
	if item.SignerSidecarId != writerId || item.Display != sidecar.DirectoryItemActive ||
		!proto.Equal(item.Announcement, expected.announcement) {
		return fmt.Errorf("the follower's active run differs at card revision %d", expected.announcement.GetVersion())
	}
	if alarms := reader.Alarms(); len(alarms) != 0 {
		return fmt.Errorf("the follower raised directory alarms: %v", alarms)
	}
	if alarms := self.world.EvsAlarms(fs86ClockReader); len(alarms) != 0 {
		return fmt.Errorf("the follower raised EVS alarms: %v", alarms)
	}
	return nil
}

func (self *fs86SignedCardsClock) selectSlot(ctx context.Context, net *Net) error {
	reader := self.world.Device(fs86ClockReader)
	writerId := self.world.Device(fs86ClockWriter).SidecarId
	history, err := reader.device.Repo.History(ctx, &sidecar.EvsReadArgs{
		RefName: sidecar.DirectoryCardsRefName(), Path: self.read.card.Path, Fresh: true,
	})
	if err != nil {
		return err
	}
	if !history.Whole || len(history.Versions) != len(self.revisions) {
		return fmt.Errorf("the signed card history has %d versions, wanted %d", len(history.Versions), len(self.revisions))
	}
	for index, version := range history.Versions {
		expected := self.revisions[len(self.revisions)-1-index]
		if version.Version != expected.card.PathVersion || version.SignerSidecarId != writerId ||
			version.Removed || version.Ignored || version.Versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
			return fmt.Errorf("the verified history differs at card revision %d", expected.announcement.GetVersion())
		}
	}
	current := history.Versions[0]
	if current.CommitVersion != self.readCommit || current.State != "kept" || len(current.SlotIds) != 1 {
		return errors.New("the adopted card does not name a committed current slot")
	}
	cluster, err := net.Host().Blobs.FirstCluster()
	if err != nil {
		return err
	}
	// Normal versionless updates reuse the chain key established by the
	// first write. The slot's write time comes from that first revision.
	slot := Fs86CardSlot{
		ClusterId: cluster.ClusterId(),
		Key:       evsservice.SlotKey(self.world.DirectoryId, current.SlotIds[0]),
		WrittenAt: self.revisions[0].writtenAt,
	}
	if self.slot.Key != "" && (slot.Key != self.slot.Key || slot.ClusterId != self.slot.ClusterId) {
		return errors.New("the latest card does not name its original chain slot")
	}
	*self.slot = slot
	self.slotCommit = current.CommitVersion
	return nil
}

func (self *fs86SignedCardsClock) checkSlot(ctx context.Context, oracle *Oracle) error {
	if self.slot.Key == "" {
		if oracle.Final {
			return errors.New("no current signed slot was selected")
		}
		return nil
	}
	cluster, err := oracle.Net.Host().Blobs.Cluster(self.slot.ClusterId)
	if err != nil {
		return err
	}
	info, err := cluster.Head(ctx, self.slot.Key)
	if err != nil {
		return err
	}
	now := oracle.Net.Clock().Now()
	if info.Key != self.slot.Key || info.Etag == "" || info.ByteCount == 0 ||
		!info.LastModified.Equal(self.slot.WrittenAt) {
		return fmt.Errorf("the card slot's LastModified is %s, expected scheduled write time %s", info.LastModified, self.slot.WrittenAt)
	}
	age := now.Sub(info.LastModified)
	if self.slotEtag == "" {
		if age != 0 {
			return fmt.Errorf("the first read of the card slot was already %s old", age)
		}
		self.slotEtag = info.Etag
	}
	if info.Etag != self.slotEtag {
		return errors.New("the current card slot changed during the clock advance")
	}
	if oracle.Final {
		if self.slotCommit != self.readCommit {
			return errors.New("the follower's newest card was not matched to the slot")
		}
		expectedAge := 2*fs86ClockWriteSpacing + fs86ClockAfterLastSync
		if age != expectedAge {
			return fmt.Errorf("after the clock advances the same card slot is %s old, expected %s", age, expectedAge)
		}
	}
	return nil
}
