//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What a device can't bring to the copy that took the lost holder's place (storage_take_part.go's left row).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A device's repos on a store that says what the test says of each.
type storageTakeTestRepos struct {
	reseed func(repoId Id, args *EvsReseedArgs) (*EvsReseedResult, error)
}

func (self *storageTakeTestRepos) Place(ctx context.Context, repoId Id) (*EvsReseedPlaced, error) {
	return &EvsReseedPlaced{}, nil
}

func (self *storageTakeTestRepos) Reseed(ctx context.Context, repoId Id, args *EvsReseedArgs) (*EvsReseedResult, error) {
	return self.reseed(repoId, args)
}

// Four repos of which the store takes one whole, one until its connection breaks, one not at all, and one whose history went on
// there in another way. What stays behind is kept, by repo, and only what a later try may bring is held up for; the next
// try goes on with those repos alone and doesn't send again what went, and then nothing is kept but what never goes.
func TestWhatADeviceCouldntBringIsKeptAndTriedAgain(t *testing.T) {
	take := newStorageTakeTestPerson(t)
	sidecar := take.device.sidecar
	inUse, _ := sidecar.storageCopiesOf()
	if err := sidecar.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		record.Part = &storageTakePart{GenesisSha256: bytes.Clone(inUse.GenesisSha256), HolderId: *inUse.HolderId, AtMs: sidecar.clock.Now().UnixMilli()}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wholeId, cutId, silentId, forkedId, refId, takeOverId := NewId(), NewId(), NewId(), NewId(), NewId(), NewId()
	broken, passed := errors.New("the connection broke"), false
	asked := []Id{}
	repos := &storageTakeTestRepos{reseed: func(repoId Id, args *EvsReseedArgs) (*EvsReseedResult, error) {
		asked = append(asked, repoId)
		if args.SignReseed || !bytes.Equal(args.IncidentId, takeOverId.Bytes()) {
			t.Errorf("a repo is brought with %+v", args)
		}
		ref := &EvsReseedRef{RefId: refId, MirrorVersion: 5, Version: 5}
		switch {
		case repoId == forkedId:
			ref.Version, ref.Stopped = 4, ErrEvsReseedForked
		case repoId == cutId && !passed:
			ref.Version, ref.Stopped = 2, broken
		case repoId == cutId && args.Sent[refId] != 2:
			t.Errorf("what went is sent again: %v", args.Sent)
		case repoId == silentId && !passed:
			return nil, broken
		}
		return &EvsReseedResult{Refs: []*EvsReseedRef{ref}}, nil
	}}
	evs, repoIds := &EvsClient{args: &EvsClientArgs{}}, []Id{wholeId, cutId, silentId, forkedId}
	kept := func() map[Id]storagePartLeft {
		t.Helper()
		left := map[Id]storagePartLeft{}
		for _, each := range take.record().Part.Left {
			if _, twice := left[each.RepoId]; twice {
				t.Errorf("a repo is kept twice: %+v", each)
			}
			left[each.RepoId] = *each
		}
		if len(left) != len(take.record().Part.leftRepoIds()) {
			t.Errorf("the repos of what is kept: %v", take.record().Part.leftRepoIds())
		}
		return left
	}
	bring := func() ([]byte, error) {
		t.Helper()
		asked = nil
		held, failed, err := sidecar.bringStorageRepos(t.Context(), take.record().Part, evs, repos, repoIds, takeOverId)
		if err != nil {
			t.Fatal(err)
		}
		return held, failed
	}
	if left := kept(); len(left) != 0 {
		t.Fatalf("kept before any try: %v", left)
	}

	held, failed := bring()
	if !errors.Is(failed, broken) || !errors.Is(failed, ErrEvsReseedForked) || !slices.Equal(asked, repoIds) {
		t.Fatalf("the first try: %v, asked %v", failed, asked)
	}
	if len(held) != 2*len(Id{}) || !storageRepoIdsHold(held, cutId) || !storageRepoIdsHold(held, silentId) {
		t.Fatalf("held up for: %x", held)
	}
	want := map[Id]storagePartLeft{
		cutId:    {RepoId: cutId, Kind: StorageLeftOutHistory, Count: 3},
		silentId: {RepoId: silentId, Kind: StorageLeftOutRepo, Count: 1},
		forkedId: {RepoId: forkedId, Kind: StorageLeftOutHistory, Count: 1, Ended: true, Forked: true},
	}
	if left := kept(); !maps.Equal(left, want) {
		t.Fatalf("kept after the first try: %+v", left)
	}
	status := &SidecarStorageState{}
	sidecar.fillStorageCopiesStatus(status)
	if status.Apart != StorageApartSomeLeft || status.ApartRepos != "\n\n" || status.ApartMoreCount != 0 {
		t.Fatalf("told after the first try: %+v", status)
	}
	part := take.record().Part
	if part.TryCount != 1 || !slices.Equal(part.DoneRepoIds, []Id{wholeId}) || part.NextMs <= sidecar.clock.Now().UnixMilli() {
		t.Fatalf("kept after the first try: %+v", part)
	}

	passed = true
	held, failed = bring()
	if errors.Is(failed, broken) || len(held) != 0 || slices.Contains(asked, wholeId) {
		t.Fatalf("the second try: %v, held %x, asked %v", failed, held, asked)
	}
	if left := kept(); len(left) != 1 || left[forkedId] != want[forkedId] {
		t.Fatalf("kept after the second try: %+v", left)
	}
	if err := sidecar.endStoragePart(part); err != nil || take.record().Part != nil {
		t.Fatalf("the part that ended: %+v, %v", take.record().Part, err)
	}
	status = &SidecarStorageState{}
	if sidecar.fillStorageCopiesStatus(status); status.Apart != "" {
		t.Fatalf("told after the end: %+v", status)
	}
}

// Refs that no later try takes further, by why they stopped.
func TestWhichRefsNoLaterTryBrings(t *testing.T) {
	for _, one := range []struct {
		stopped error
		ended   bool
	}{
		{stopped: nil},
		{stopped: errors.New("the connection broke")},
		{stopped: context.DeadlineExceeded},
		{stopped: &EvsError{Status: 409, Code: protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_STALE}},
		{stopped: ErrEvsReseedMirrorPartial, ended: true},
		{stopped: ErrEvsReseedForked, ended: true},
		{stopped: ErrEvsReseedVersion, ended: true},
		{stopped: &EvsError{Status: 409, Code: protocol.EvsRefusalCode_EVS_REFUSAL_NON_FAST_FORWARD}, ended: true},
	} {
		if ended := (&EvsReseedRef{Stopped: one.stopped}).Ended(); ended != one.ended {
			t.Errorf("a ref that stopped by %v: ended %t", one.stopped, ended)
		}
	}
}

// What came short is signed for the repos that no device holds more of, and the copy's device hears which: its store takes no
// signature once it has nothing left to wait for. One that a device couldn't bring yet, or whose signature failed, stays, for as
// long as it does.
func TestNoHistoryIsSignedThatADeviceHoldsMoreOf(t *testing.T) {
	take := newStorageTakeTestPerson(t)
	sidecar := take.device.sidecar
	shortId, heldId, othersId, refId := NewId(), NewId(), NewId(), NewId()
	failing := false
	walked := []Id{}
	repos := &storageTakeTestRepos{reseed: func(repoId Id, args *EvsReseedArgs) (*EvsReseedResult, error) {
		walked = append(walked, repoId)
		if !args.SignReseed {
			t.Errorf("a repo is walked and not signed: %+v", args)
		}
		ref := &EvsReseedRef{RefId: refId, MirrorVersion: 5, Version: 5, Filed: !failing}
		if failing {
			ref.Version, ref.Stopped, ref.FileError = 3, errors.New("the connection broke"), ErrEvsReseedShorter
		}
		return &EvsReseedResult{Refs: []*EvsReseedRef{ref}}, nil
	}}
	drive := &storageTakeDrive{CopyId: take.keeper.sidecarId, Ask: take.askOver(nil), Stage: storageDriveSign, AtMs: sidecar.clock.Now().UnixMilli()}
	if err := sidecar.updateStorageCopiesRecord(func(record *storageCopiesRecord) error { record.Drive = drive; return nil }); err != nil {
		t.Fatal(err)
	}
	said := []byte(nil)
	sidecar.storageCopies().ask = func(ctx context.Context, sidecarId Id, ask *storageCopyAsk) (*storageCopyAnswer, error) {
		if sidecarId != take.keeper.sidecarId || ask.Ask != storageCopyAskSigned || *ask.TakeOverId != drive.Ask.TakeOverId {
			t.Errorf("%s was asked %+v", sidecarId, ask)
		}
		said = ask.LowerRepoIds
		return &storageCopyAnswer{}, nil
	}
	sign := func(answer *storageCopyAnswer) error {
		walked, said = nil, nil
		return sidecar.signStorageRepos(t.Context(), drive, answer, repos, []Id{shortId, heldId})
	}
	lower := joinRepoIds(slices.Concat(shortId[:], heldId[:]), othersId[:])

	if err := sign(&storageCopyAnswer{LowerRepoIds: lower, HeldRepoIds: heldId.Bytes()}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(walked, []Id{shortId}) || !bytes.Equal(said, joinRepoIds(shortId[:], othersId[:])) || take.record().Drive.Stage != storageDriveSign {
		t.Fatalf("while a device holds more: walked %v, said %x, %+v", walked, said, take.record().Drive)
	}
	failing = true
	if err := sign(&storageCopyAnswer{LowerRepoIds: heldId.Bytes(), AllBrought: true}); !errors.Is(err, ErrEvsReseedShorter) {
		t.Fatalf("a signature that failed: %v", err)
	}
	if said != nil || take.record().Drive.Stage != storageDriveSign {
		t.Fatalf("after a signature that failed: said %x, %+v", said, take.record().Drive)
	}
	failing = false
	if err := sign(&storageCopyAnswer{LowerRepoIds: heldId.Bytes(), AllBrought: true}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(said, heldId[:]) || take.record().Drive.Stage != storageDriveDone {
		t.Fatalf("once all is signed: said %x, %+v", said, take.record().Drive)
	}

	// one that went on past its day has nothing more to say
	drive.NextMs = sidecar.clock.Now().Add(time.Hour).UnixMilli()
	if err := sidecar.updateStorageCopiesRecord(func(record *storageCopiesRecord) error { record.Drive = drive; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := sign(&storageCopyAnswer{AllBrought: true}); err != nil || said != nil || take.record().Drive != nil {
		t.Fatalf("a late end: %v, said %x, %+v", err, said, take.record().Drive)
	}
}
