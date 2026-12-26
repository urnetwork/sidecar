//go:build !sidecar_http

// record_reader_loss.go, directory_loss.go and the verifiable log's lost row (RECORD.md sections 5.5 and 10.2), over
// sidecartest's streams: a store that comes back shorter under a signed statement is read on from without an alarm, by a
// device that had read past the cut and by one that had not, and one that says nothing alarms as ever. External, as
// record_reader_test.go.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// evs's view of one writer's stream after its store came back shorter: the versions past cut up to lost are gone, and
// what was pushed since stands at the versions after cut. All stand while lost is 0.
type testRecordLostStreams struct {
	sidecar.RecordStreams
	writerId sidecar.Id
	cut      uint64
	lost     uint64
	// what this device's own evs pins took, and what evs's statements say when asked
	taken []*sidecar.RecordStreamLoss
	kept  []*sidecar.RecordStreamLoss
	// how often the statements were asked for
	askedCount int
}

// Where a version of the stream stands now, false for a lost one.
func (self *testRecordLostStreams) at(version uint64) (uint64, bool) {
	switch {
	case self.lost == 0 || version <= self.cut:
		return version, true
	case version <= self.lost:
		return 0, false
	default:
		return version - (self.lost - self.cut), true
	}
}

func (self *testRecordLostStreams) Streams(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	heads, err := self.RecordStreams.Streams(ctx, repoId)
	for _, head := range heads {
		if head.SidecarId != self.writerId {
			continue
		}
		if version, ok := self.at(head.Version); ok {
			head.Version = version
		} else {
			head.Version = self.cut
		}
	}
	return heads, err
}

func (self *testRecordLostStreams) ReadStream(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	if writerSidecarId != self.writerId {
		return self.RecordStreams.ReadStream(ctx, repoId, writerSidecarId, afterVersion)
	}
	versions, err := self.RecordStreams.ReadStream(ctx, repoId, writerSidecarId, 0)
	if err != nil {
		return nil, err
	}
	left := []*sidecar.RecordStreamVersion{}
	for _, version := range versions {
		if at, ok := self.at(version.Version); ok && afterVersion < at {
			one := *version
			one.Version = at
			left = append(left, &one)
		}
	}
	return left, nil
}

func (self *testRecordLostStreams) StreamLosses(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamLoss, error) {
	return self.taken, nil
}

func (self *testRecordLostStreams) StreamRefId(ctx context.Context, repoId sidecar.Id, streamId sidecar.Id) (sidecar.Id, bool, error) {
	return sidecartest.FakeRecordStreamRefId(repoId, streamId), true, nil
}

func (self *testRecordLostStreams) StreamCuts(ctx context.Context, repoId sidecar.Id, refIds []sidecar.Id) ([]*sidecar.RecordStreamLoss, error) {
	self.askedCount += 1
	return self.kept, nil
}

// A stream that lost its second push and goes on: the device whose evs pins took the loss, and one enrolled since that
// asks evs for the statement once, read the log without an alarm, over a restart too. A stream that comes back shorter
// with nothing said was wound back, and a gap that no statement of this history explains is a gap.
func TestRecordReaderGoesOnFromASignedLoss(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	note := func(text string) {
		t.Helper()
		testRecordAppend(t, record, testRecordNote(nil, text))
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	note("one")
	note("two")
	versions, err := world.streams.For(world.readerId).ReadStream(t.Context(), world.vaultId, device.sidecarId, 0)
	if err != nil || len(versions) != 2 {
		t.Fatalf("%d pushes, %v", len(versions), err)
	}
	loss := &sidecar.RecordStreamLoss{
		RefId: sidecartest.FakeRecordStreamRefId(world.vaultId, device.sidecarId), IncidentId: []byte("synthetic incident"),
		Version: versions[0].Version, Chain: versions[0].Chain,
	}
	streamsOf := func() *testRecordLostStreams {
		return &testRecordLostStreams{RecordStreams: world.streams.For(world.readerId), writerId: device.sidecarId}
	}
	streams, unsaid := streamsOf(), streamsOf()
	reader, untold := world.newReader(nil, streams), world.newReader(nil, unsaid)
	for _, one := range []*testRecordReader{reader, untold} {
		if entries := one.sync(t, world); len(entries) != 2 {
			t.Fatalf("%d entries before the loss", len(entries))
		}
	}

	// the store comes back without the second push
	streams.cut, streams.lost, streams.taken = versions[0].Version, versions[1].Version, []*sidecar.RecordStreamLoss{loss}
	unsaid.cut, unsaid.lost = streams.cut, streams.lost
	if entries := reader.sync(t, world); len(entries) != 1 {
		t.Errorf("%d entries after the loss", len(entries))
	}
	untold.sync(t, world)
	if reasons := untold.reasons(); !slices.Contains(reasons, sidecar.SidecarRecordAlarmChainFork) {
		t.Errorf("a stream that came back shorter with nothing said raised %v", reasons)
	}

	// the writer goes on at its next seq, so its chain has a gap for good
	note("three")
	for range 2 {
		if entries := reader.sync(t, world); len(entries) != 2 {
			t.Errorf("%d entries once the writer went on", len(entries))
		}
	}
	restarted := world.newReader(reader.store, streams)
	if entries := restarted.sync(t, world); len(entries) != 2 {
		t.Errorf("%d entries after a restart", len(entries))
	}
	if reasons := slices.Concat(reader.reasons(), restarted.reasons()); len(reasons) != 0 || streams.askedCount != 0 {
		t.Errorf("a loss this device took raised %v, and evs was asked %d times", reasons, streams.askedCount)
	}

	enrolled := streamsOf()
	enrolled.cut, enrolled.lost, enrolled.kept = streams.cut, streams.lost, []*sidecar.RecordStreamLoss{loss}
	later := world.newReader(nil, enrolled)
	for range 2 {
		if entries := later.sync(t, world); len(entries) != 2 {
			t.Errorf("%d entries on a device enrolled since", len(entries))
		}
	}
	if reasons := later.reasons(); len(reasons) != 0 || enrolled.askedCount != 1 {
		t.Errorf("a loss evs keeps the statement of raised %v, and evs was asked %d times", reasons, enrolled.askedCount)
	}

	other := *loss
	other.Chain = bytes.Repeat([]byte{7}, len(loss.Chain))
	for name, kept := range map[string][]*sidecar.RecordStreamLoss{"no statement": nil, "a statement of another history": {&other}} {
		one := streamsOf()
		one.cut, one.lost, one.kept = streams.cut, streams.lost, kept
		gapped := world.newReader(nil, one)
		gapped.sync(t, world)
		if reasons := gapped.reasons(); !slices.Contains(reasons, sidecar.SidecarRecordAlarmChainGap) {
			t.Errorf("%s: a gap raised %v", name, reasons)
		}
	}
}

// Section 10.2's lost row: a log that lost its second batch under a signed statement stands at its first with no finding,
// at the checkpointer and at an auditor that had verified both. The old log key signs no other tree at a size it signed:
// a checkpoint says that the log is to be turned on again, and from there the second batch is the new key's.
func TestRecordLogGoesOnPastASignedLoss(t *testing.T) {
	world := newTestLogWorld(t)
	admin := world.admin()
	auditor := world.reader()
	streams := []*testRecordLostStreams{}
	open := func(device *testRecordDevice) *sidecar.SidecarRecord {
		one := &testRecordLostStreams{RecordStreams: device.tap, writerId: admin.sidecarId}
		streams = append(streams, one)
		return device.openOver(one, testLogNoWitness{t: t})
	}
	record, other := open(admin), open(auditor)
	newest := func() *sidecar.RecordStreamVersion {
		t.Helper()
		versions, err := admin.tap.ReadStream(t.Context(), world.teamRecordId, admin.sidecarId, 0)
		if err != nil || len(versions) == 0 {
			t.Fatalf("%d pushes, %v", len(versions), err)
		}
		return versions[len(versions)-1]
	}
	testLogOn(t, world, record)
	testLogEntry(t, record)
	first := testLogCheckpoint(t, world, record)
	kept := newest()
	testLogEntry(t, record)
	testLogCheckpoint(t, world, record)
	if status := testLogStatus(t, world, other); status.Batch != 2 {
		t.Fatalf("the auditor verified batch %d", status.Batch)
	}
	oldKey := testLogKey(t, world, admin)

	for _, one := range streams {
		one.cut, one.lost = kept.Version, newest().Version
		one.taken = []*sidecar.RecordStreamLoss{{
			RefId: sidecartest.FakeRecordStreamRefId(world.teamRecordId, admin.sidecarId), IncidentId: []byte("synthetic incident"),
			Version: kept.Version, Chain: kept.Chain,
		}}
	}
	for name, one := range map[string]*sidecar.SidecarRecord{"the checkpointer": record, "the auditor": other} {
		if status := testLogStatus(t, world, one); status.Batch != 1 || status.Size != first.Size || len(status.Findings) != 0 {
			t.Errorf("%s stands at batch %d size %d with findings %v", name, status.Batch, status.Size, status.Findings)
		}
	}
	if _, err := record.Log().Checkpoint(t.Context(), world.teamRecordId, true); !errors.Is(err, sidecar.ErrRecordLogLost) {
		t.Fatalf("a checkpoint at a size the log key signed: %v", err)
	}

	testLogOn(t, world, record)
	if bytes.Equal(testLogKey(t, world, admin).Ed25519PublicKey(), oldKey.Ed25519PublicKey()) {
		t.Error("the log goes on under the key that signed what was lost")
	}
	testLogEntry(t, record)
	second := testLogCheckpoint(t, world, record)
	status := testLogStatus(t, world, other)
	if second.Batch != 2 || status.Batch != 2 || status.Size != second.Size || len(status.Findings) != 0 {
		t.Errorf("batch %d size %d filed, the auditor at batch %d size %d with findings %v", second.Batch, second.Size, status.Batch, status.Size, status.Findings)
	}
	if reasons := slices.Concat(admin.alarmReasons(), auditor.alarmReasons()); len(reasons) != 0 {
		t.Errorf("the loss raised %v", reasons)
	}
}

// A log whose batches this device filed, and does not read after a restart since another writer's stream came back shorter
// with nothing said, has lost none of them: a checkpoint waits, and turning the log on draws no other key. Once the stream
// is served whole again both batches stand with no finding, and the next is the same key's.
func TestRecordLogOfAStreamWoundBackKeepsItsKey(t *testing.T) {
	world := newTestLogWorld(t)
	admin, beside := world.admin(), world.admin()
	record, other := admin.openWith(testLogNoWitness{t: t}), beside.openWith(testLogNoWitness{t: t})
	newest := func() uint64 {
		t.Helper()
		versions, err := beside.tap.ReadStream(t.Context(), world.teamRecordId, beside.sidecarId, 0)
		if err != nil || len(versions) == 0 {
			t.Fatalf("%d pushes, %v", len(versions), err)
		}
		return versions[len(versions)-1].Version
	}
	testLogOn(t, world, record)
	testLogEntry(t, other)
	kept := newest()
	testLogCheckpoint(t, world, record)
	testLogEntry(t, other)
	testLogCheckpoint(t, world, record)
	key := testLogKey(t, world, admin)

	streams := &testRecordLostStreams{RecordStreams: admin.tap, writerId: beside.sidecarId, cut: kept, lost: newest()}
	restarted := admin.openOver(streams, testLogNoWitness{t: t})
	if status := testLogStatus(t, world, restarted); 2 <= status.Batch {
		t.Fatalf("the log stands at batch %d with a stream wound back, so this test shows nothing", status.Batch)
	}
	if _, err := restarted.Log().Checkpoint(t.Context(), world.teamRecordId, true); !errors.Is(err, sidecar.ErrRecordLogBehind) {
		t.Errorf("a checkpoint while a stream is wound back: %v", err)
	}
	if err := restarted.Log().On(t.Context(), &sidecar.RecordLogOnArgs{LogId: world.teamRecordId, Confirmed: true}); !errors.Is(err, sidecar.ErrRecordLogBehind) {
		t.Errorf("the log turned on while a stream is wound back: %v", err)
	}
	if now := testLogKey(t, world, admin); !bytes.Equal(now.Ed25519PublicKey(), key.Ed25519PublicKey()) {
		t.Error("the log goes on under another key than the one its batches are signed with")
	}

	streams.lost = 0
	if status := testLogStatus(t, world, restarted); status.Batch != 2 || len(status.Findings) != 0 {
		t.Fatalf("the log served whole again stands at batch %d with findings %v", status.Batch, status.Findings)
	}
	testLogEntry(t, other)
	if third := testLogCheckpoint(t, world, restarted); third.Batch != 3 {
		t.Errorf("batch %d after the stream was served whole again", third.Batch)
	}
}

// The directory's evs once a stream of it lost its pushes past cut: evs's pins take the loss at the look at that stream's
// head.
type testDirectoryLossCards struct {
	sidecar.DirectoryCards
	writerId sidecar.Id
	cut      uint64
	loss     *sidecar.RecordStreamLoss

	taken       []*sidecar.RecordStreamLoss
	lookedCount int
	// what evs's statements say when asked, and how often they were asked for
	kept       []*sidecar.RecordStreamLoss
	askedCount int
	// what each look answers instead, while it is set
	lookErr error
}

func (self *testDirectoryLossCards) ReadStreams(ctx context.Context, repoId sidecar.Id, reads []*sidecar.DirectoryStreamRead) ([]*sidecar.DirectoryStreamVersions, error) {
	streams, err := self.DirectoryCards.ReadStreams(ctx, repoId, reads)
	for _, stream := range streams {
		if 0 < self.cut && stream.WriterSidecarId == self.writerId {
			stream.HeadVersion = self.cut
			stream.Versions = slices.DeleteFunc(stream.Versions, func(version *sidecar.DirectoryStreamVersion) bool { return self.cut < version.Version.Version })
		}
	}
	return streams, err
}

func (self *testDirectoryLossCards) StreamLosses(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamLoss, error) {
	return self.taken, nil
}

func (self *testDirectoryLossCards) StreamRefId(ctx context.Context, repoId sidecar.Id, streamId sidecar.Id) (sidecar.Id, bool, error) {
	return self.loss.RefId, streamId == self.writerId, nil
}

func (self *testDirectoryLossCards) StreamCuts(ctx context.Context, repoId sidecar.Id, refIds []sidecar.Id) ([]*sidecar.RecordStreamLoss, error) {
	self.askedCount += 1
	return self.kept, nil
}

func (self *testDirectoryLossCards) LookStreams(ctx context.Context, repoId sidecar.Id, writerSidecarIds []sidecar.Id) error {
	self.lookedCount += 1
	if self.lookErr != nil {
		return self.lookErr
	}
	if slices.Contains(writerSidecarIds, self.writerId) {
		self.taken = []*sidecar.RecordStreamLoss{self.loss}
	}
	return nil
}

// A directory whose stream came back shorter under a signed statement is read again from its start, once and with no
// alarm: what was lost shows no more.
func TestDirectorySyncReadsAgainPastASignedLoss(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	writer := world.writer()
	world.publish()
	writer.push(3)
	reader := world.reader(nil)
	cards := &testDirectoryLossCards{DirectoryCards: world.cardsFor(world.readerId), writerId: writer.sidecarId, loss: &sidecar.RecordStreamLoss{
		RefId: sidecartest.FakeRecordStreamRefId(world.directoryId, writer.sidecarId), IncidentId: []byte("synthetic incident"), Version: 1,
	}}
	reader.client.Bind(cards, nil)
	reader.mustSync(t)
	if entries := reader.client.Entries(); len(entries) != 3 || cards.lookedCount != 0 {
		t.Fatalf("%d entries before the loss, after %d looks", len(entries), cards.lookedCount)
	}
	cards.cut = 1
	world.windBack(writer.sidecarId, 1)
	for range 2 {
		reader.mustSync(t)
		if entries := reader.client.Entries(); len(entries) != 1 {
			t.Errorf("%d entries after the loss", len(entries))
		}
	}
	if alarms := reader.alarmReasons(); len(alarms) != 0 || cards.lookedCount != 1 {
		t.Errorf("the loss raised %v, after %d looks", alarms, cards.lookedCount)
	}
}

// A phone's view reads the directory from its start, so a writer's chain has the gap that a loss left each time one opens:
// the view asks evs for the statement by the phone's own binding, once while it is open, and raises nothing. A gap that no
// statement explains alarms there as on any device.
func TestDirectoryViewGoesOnPastASignedLoss(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	writer := world.writer()
	world.publish()
	writer.push(1)
	// the push that the store lost, after which the writer went on at its next seq
	writer.sealPush()
	writer.counter -= 1
	writer.push(1)
	loss := &sidecar.RecordStreamLoss{
		RefId: sidecartest.FakeRecordStreamRefId(world.directoryId, writer.sidecarId), IncidentId: []byte("synthetic incident"), Version: 1,
	}
	for _, c := range []struct {
		kept   []*sidecar.RecordStreamLoss
		alarms []sidecar.SidecarRecordAlarm
	}{
		{kept: []*sidecar.RecordStreamLoss{loss}, alarms: []sidecar.SidecarRecordAlarm{}},
		{alarms: []sidecar.SidecarRecordAlarm{sidecar.SidecarRecordAlarmChainGap}},
	} {
		phone := world.reader(nil)
		cards := &testDirectoryLossCards{DirectoryCards: world.cardsFor(world.readerId), writerId: writer.sidecarId, loss: loss, kept: c.kept}
		phone.client.Bind(cards, nil)
		view, err := phone.client.View(&sidecar.DirectoryViewArgs{})
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := view.Fetch(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if coverage := view.Coverage(); !coverage.Complete {
			t.Errorf("a view that read every stream: %+v", coverage)
		}
		if alarms := phone.alarmReasons(); !slices.Equal(alarms, c.alarms) || cards.askedCount != 1 {
			t.Errorf("%d statements kept: alarms %v, and evs was asked %d times", len(c.kept), alarms, cards.askedCount)
		}
		view.Close()
	}
}

// A view left open while its directory comes back shorter reads it again from its start under a signed statement, whether
// the view's own listing meets the loss or evs's pins had taken it before: what was lost shows no more, and nothing alarms.
// Where evs will not show the stream's head, the stream was wound back: each listing alarms, and the view keeps what it
// verified, as a sync does.
func TestOpenDirectoryViewTakesASignedLoss(t *testing.T) {
	for _, c := range []struct {
		name    string
		taken   bool
		lookErr error
		items   int
		looks   int
		alarms  int
	}{
		{name: "met by the listing", items: 1, looks: 1},
		{name: "taken before", taken: true, items: 1},
		{name: "not shown", lookErr: &sidecar.RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}, items: 3, looks: 2, alarms: 2},
	} {
		world := newTestDirectoryWorld(t, nil)
		memberId := sidecar.NewId()
		writer := world.memberWriter(memberId)
		world.publish()
		for range 3 {
			writer.announce(testRunItem(writer.sidecarId, &memberId, sidecar.NewId(), 1, world.clock.Now().UnixMilli()))
		}
		phone := world.reader(nil)
		cards := &testDirectoryLossCards{DirectoryCards: world.cardsFor(world.readerId), writerId: writer.sidecarId, loss: &sidecar.RecordStreamLoss{
			RefId: sidecartest.FakeRecordStreamRefId(world.directoryId, writer.sidecarId), IncidentId: []byte("synthetic incident"), Version: 1,
		}}
		phone.client.Bind(cards, nil)
		view, err := phone.client.View(&sidecar.DirectoryViewArgs{})
		if err != nil {
			t.Fatal(err)
		}
		if err := view.Fetch(t.Context()); err != nil {
			t.Fatal(err)
		}
		if page := view.List(nil); len(page.Items) != 3 || !page.Coverage.Complete || cards.lookedCount != 0 {
			t.Fatalf("%s: %d items before the loss, %+v, after %d looks", c.name, len(page.Items), page.Coverage, cards.lookedCount)
		}

		cards.lookErr = c.lookErr
		if c.lookErr == nil {
			cards.cut = 1
		}
		if c.taken {
			cards.taken = []*sidecar.RecordStreamLoss{cards.loss}
		}
		world.windBack(writer.sidecarId, 1)
		for range 2 {
			if err := view.Fetch(t.Context()); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if page := view.List(nil); len(page.Items) != c.items || !page.Coverage.Complete {
				t.Errorf("%s: %d items, %+v", c.name, len(page.Items), page.Coverage)
			}
		}
		alarms := phone.alarmReasons()
		if len(alarms) != c.alarms || phone.alarmsNaming(sidecar.SidecarRecordAlarmChainFork, writer.sidecarId) != c.alarms || cards.lookedCount != c.looks {
			t.Errorf("%s: alarms %v after %d looks", c.name, alarms, cards.lookedCount)
		}
		view.Close()
	}
}

// A stream listed shorter whose head evs then will not show is one wound back, as with no loss at all: it alarms
// chain_fork, the copy keeps what it verified, though the refusal is one that ends the read of a whole directory, and the
// other streams are read on. A look that evs could not answer for now fails the first sync alone, with no alarm. Each
// later sync looks again, whatever moved meanwhile, and takes the loss once evs shows it.
func TestDirectorySyncAlarmsAStreamWhoseLookFails(t *testing.T) {
	for _, c := range []struct {
		lookErr error
		waits   bool
	}{
		{lookErr: &sidecar.RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}},
		{lookErr: &sidecar.RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}},
		{lookErr: &sidecar.RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}, waits: true},
		{lookErr: errors.New("evs is away"), waits: true},
	} {
		world := newTestDirectoryWorld(t, nil)
		writer, other := world.writer(), world.writer()
		world.publish()
		writer.push(3)
		other.push(1)
		reader := world.reader(nil)
		cards := &testDirectoryLossCards{DirectoryCards: world.cardsFor(world.readerId), writerId: writer.sidecarId, loss: &sidecar.RecordStreamLoss{
			RefId: sidecartest.FakeRecordStreamRefId(world.directoryId, writer.sidecarId), IncidentId: []byte("synthetic incident"), Version: 1,
		}}
		reader.client.Bind(cards, nil)
		reader.mustSync(t)

		cards.lookErr = c.lookErr
		world.windBack(writer.sidecarId, 1)
		other.push(1)
		if c.waits {
			if err := reader.client.Sync(t.Context()); !errors.Is(err, c.lookErr) {
				t.Errorf("%v: the first sync answered %v", c.lookErr, err)
			}
			if alarms, entries := reader.alarmReasons(), reader.client.Entries(); len(alarms) != 0 || len(entries) != 4 {
				t.Errorf("%v: the first sync raised %v and left %d entries", c.lookErr, alarms, len(entries))
			}
		}
		for count := range 2 {
			if err := reader.client.Sync(t.Context()); err != nil {
				t.Fatalf("%v: a sync past the look that failed: %v", c.lookErr, err)
			}
			alarms := reader.alarmReasons()
			if len(alarms) != count+1 || slices.ContainsFunc(alarms, func(reason sidecar.SidecarRecordAlarm) bool {
				return reason != sidecar.SidecarRecordAlarmChainFork
			}) || reader.alarmsNaming(sidecar.SidecarRecordAlarmChainFork, writer.sidecarId) != count+1 {
				t.Errorf("%v: alarms %v after %d syncs", c.lookErr, alarms, count+1)
			}
			if entries := reader.client.Entries(); len(entries) != 5 {
				t.Errorf("%v: %d entries, not the three of the stream wound back and the other's two", c.lookErr, len(entries))
			}
		}

		cards.lookErr, cards.cut = nil, 1
		reader.mustSync(t)
		if alarms, entries := reader.alarmReasons(), reader.client.Entries(); len(alarms) != 2 || len(entries) != 3 {
			t.Errorf("%v: once evs shows the loss, alarms %v and %d entries", c.lookErr, alarms, len(entries))
		}
	}
}
