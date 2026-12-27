// The conformance suite for sidecar.RecordStreams (RECORD-M2-03): what record_seam.go declares, and what §11.8's refs
// table and §11.12 require of it, run on FakeRecordStreams here and on RECORD-M3-12's EvsRepo binding on T2, so the
// fake stays honest (D-TEST-2). Every case reaches the streams through the interface and the world's setup alone, on
// a repo of its own, so one world serves the whole run.
//
// A case is a plain function returning its first failure, and RunRecordStreamsSuite loops over them, as
// dns_store_suite.go does, since one world's cases are homogeneous variations (connect/CODESTYLE.md:216). A failure in
// one does not stop the next.
//
// A vault merge's refs (D-RECORD-16; sidecar.RecordMergeStreams): a merge ref taking its own depositor's deposits,
// create-only, apart from the deposit refs, and its CONSUME; a merge stream taking its own ingester's pushes apart from
// the streams, its EvsMoved, signed by a repo admin over its head, closing it once and for good. A world whose views do
// not hold merge refs passes these cases unrun.

package sidecartest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the suite needs of a world of RecordStreams: fresh repos, scopes to grant on them, the gate, evs's clock, and
// each sidecar's view. FakeRecordStreams is one; RECORD-M3-12's harness on T2 is the other (record_evs_test.go).
type RecordStreamsWorld interface {
	// A fresh record-class repo, its refs empty and no scope granted.
	NewRepo(ctx context.Context) (sidecar.Id, error)
	// Gives sidecarId scope on repoId, as the access log and §7.8's tokens would.
	Grant(repoId sidecar.Id, sidecarId sidecar.Id, scope RecordStreamsScope) error
	// Closes or opens the repo's gate for later pushes and deposits.
	SetGateClosed(repoId sidecar.Id, closed bool)
	// Moves evs's clock forward.
	Advance(duration time.Duration)
	// What sidecarId reaches, carrying its scope.
	For(sidecarId sidecar.Id) sidecar.RecordStreams
}

// What the suite runs by.
type RecordStreamsSuiteSettings struct {
	// How long one case may wait on the world before it fails with what it was waiting for. Real time, so only ever
	// a failure's bound (§22.8): nothing here sleeps.
	CaseTimeout time.Duration
}

// 30 s a case, far past what any case takes on a loaded host.
func DefaultRecordStreamsSuiteSettings() *RecordStreamsSuiteSettings {
	return &RecordStreamsSuiteSettings{
		CaseTimeout: Scaled(30 * time.Second),
	}
}

type recordStreamsSuiteCase struct {
	name string
	run  func(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error
}

// Runs every case on world, each on a fresh repo.
func RunRecordStreamsSuite(t *testing.T, world RecordStreamsWorld, settings *RecordStreamsSuiteSettings) {
	t.Helper()
	for _, suiteCase := range recordStreamsSuiteCases() {
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), settings.CaseTimeout)
			defer cancel()
			repoId, err := world.NewRepo(ctx)
			if err != nil {
				t.Errorf("%s: a repo: %v", suiteCase.name, err)
				return
			}
			if err := suiteCase.run(ctx, world, repoId); err != nil {
				t.Errorf("%s: %v", suiteCase.name, err)
			}
		}()
	}
}

func recordStreamsSuiteCases() []recordStreamsSuiteCase {
	return []recordStreamsSuiteCase{
		{name: "a push reads back", run: caseRecordStreamsPushReadsBack},
		{name: "a stream takes creates only", run: caseRecordStreamsCreatesOnly},
		{name: "a stream takes push after push into one leaf", run: caseRecordStreamsPushesIntoOneLeaf},
		{name: "another writer is refused", run: caseRecordStreamsOwnStreamOnly},
		{name: "each step takes its scope", run: caseRecordStreamsScopes},
		{name: "a retry keeps its slot ids", run: caseRecordStreamsRetryKeepsSlotIds},
		{name: "a closed gate's refusal is recorded", run: caseRecordStreamsGateClosed},
		{name: "a receipt-only depositor keeps the budget", run: caseRecordStreamsReceiptBudget},
		{name: "deposits are read and consumed", run: caseRecordStreamsDepositConsume},
		{name: "an erased key is unreadable", run: caseRecordStreamsEraseRemovesKey},
		{name: "nothing to erase is recorded", run: caseRecordStreamsNothingToErase},
		{name: "a commit is a hint", run: caseRecordStreamsSubscribe},
		{name: "a body file lists by path and reads on demand", run: caseRecordStreamsBodiesApart},
		{name: "a merge ref takes its own depositor's deposits apart", run: caseRecordStreamsMergeRef},
		{name: "a merge stream closes once, by its EvsMoved", run: caseRecordStreamsMergeStreamCloses},
		{name: "another repo admin vouches for a closed merge stream", run: caseRecordStreamsMergeStreamVouched},
	}
}

// The merge refs of what sidecarId reaches, false where the world's views hold none.
func recordStreamsSuiteMerge(world RecordStreamsWorld, sidecarId sidecar.Id) (sidecar.RecordMergeStreams, bool) {
	merge, ok := world.For(sidecarId).(sidecar.RecordMergeStreams)
	return merge, ok
}

// A merge ref (ur/<sidecar_id>/merge/<migration_id>): deposits by its own rw depositor alone, create-only by deposit
// id, listed to that depositor by MergeRefs and never among the deposit refs, read in version order and gone once
// consumed, a CONSUME of what is gone answering PATH_CONFLICT.
func caseRecordStreamsMergeRef(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	driverId := sidecar.NewId()
	depositorId := sidecar.NewId()
	readerId := sidecar.NewId()
	err := grantRecordStreams(world, repoId, map[sidecar.Id]RecordStreamsScope{
		driverId:    {Read: true, Write: true},
		depositorId: {Deposit: true},
		readerId:    {Read: true},
	})
	if err != nil {
		return err
	}
	merge, ok := recordStreamsSuiteMerge(world, driverId)
	if !ok {
		return nil
	}
	migrationId := sidecar.NewId()
	first := recordStreamsSuiteDeposit(world, driverId, 512)
	second := recordStreamsSuiteDeposit(world, driverId, 768)
	for _, deposit := range []*sidecar.RecordStreamDeposit{first, second} {
		if _, err := merge.MergeDeposit(ctx, repoId, migrationId, deposit); err != nil {
			return fmt.Errorf("a merge deposit: %w", err)
		}
	}
	again := recordStreamsSuiteDeposit(world, driverId, 512)
	again.DepositId = first.DepositId
	if err := wantRecordStreamRefusal("a merge deposit reusing an id", errOf(merge.MergeDeposit(ctx, repoId, migrationId, again)), protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT); err != nil {
		return err
	}
	other := recordStreamsSuiteDeposit(world, depositorId, 256)
	if err := wantRecordStreamRefusal("a merge deposit as another depositor", errOf(merge.MergeDeposit(ctx, repoId, migrationId, other)), protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE); err != nil {
		return err
	}
	if depositorMerge, ok := recordStreamsSuiteMerge(world, depositorId); ok {
		// a push id of its own: evs answers a push id it refused with that refusal
		own := recordStreamsSuiteDeposit(world, depositorId, 256)
		if err := wantRecordStreamRefusal("a deposit-only sidecar's merge deposit", errOf(depositorMerge.MergeDeposit(ctx, repoId, migrationId, own)), protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE); err != nil {
			return err
		}
	}
	// the depositor's own view: a binding may keep the merge ref on its device
	heads, err := merge.MergeRefs(ctx, repoId)
	if err != nil {
		return err
	}
	if len(heads) != 1 || heads[0].SidecarId != driverId || heads[0].MigrationId != migrationId || heads[0].Version != 2 {
		return fmt.Errorf("the merge refs read %+v", heads)
	}
	refs, err := world.For(readerId).DepositRefs(ctx, repoId)
	if err != nil {
		return err
	}
	if len(refs) != 0 {
		return fmt.Errorf("a merge deposit read as a deposit ref: %+v", refs)
	}
	read := func() ([]*sidecar.RecordStreamDepositVersion, error) {
		deposits := []*sidecar.RecordStreamDepositVersion{}
		err := merge.ReadMergeDeposits(ctx, repoId, driverId, migrationId, func(deposit *sidecar.RecordStreamDepositVersion) error {
			batch, err := sidecar.RecordStreamBytes(deposit.Batch)
			if err != nil {
				return err
			}
			copied := *deposit
			copied.Batch = sidecar.BlobOf(batch)
			deposits = append(deposits, &copied)
			return nil
		})
		return deposits, err
	}
	deposits, err := read()
	if err != nil {
		return err
	}
	if len(deposits) != 2 || deposits[0].DepositId != first.DepositId || deposits[1].DepositId != second.DepositId ||
		deposits[0].Version >= deposits[1].Version || !recordStreamsSuiteHolds(deposits[1].Batch, bytes.Repeat([]byte{0x5a}, 768)) {
		return errors.New("the merge deposits did not read back in version order")
	}
	consume := &sidecar.RecordStreamConsume{PushId: sidecar.NewEvsPushId(), DepositorSidecarId: driverId, DepositIds: []sidecar.Id{first.DepositId}}
	if _, err := merge.ConsumeMerge(ctx, repoId, migrationId, consume); err != nil {
		return err
	}
	deposits, err = read()
	if err != nil {
		return err
	}
	if len(deposits) != 1 || deposits[0].DepositId != second.DepositId {
		return fmt.Errorf("%d merge deposits after a CONSUME", len(deposits))
	}
	late := &sidecar.RecordStreamConsume{PushId: sidecar.NewEvsPushId(), DepositorSidecarId: driverId, DepositIds: []sidecar.Id{first.DepositId}}
	return wantRecordStreamRefusal("a CONSUME of a consumed merge deposit", errOf(merge.ConsumeMerge(ctx, repoId, migrationId, late)), protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
}

// A merge stream: pushes by its own ingester alone, never among the streams, read back by ReadMerged; closed only by
// a repo admin's EvsMoved over its head, version, chain value and migration, which a stream with nothing in it cannot
// take; the same EvsMoved again answering as before, another PATH_CONFLICT, and a push after it REF_MODE.
func caseRecordStreamsMergeStreamCloses(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	driver := NewFakeGkmSigner()
	otherId := sidecar.NewId()
	err := grantRecordStreams(world, repoId, map[sidecar.Id]RecordStreamsScope{
		driver.SidecarId: {Read: true, Write: true, Admin: true},
		otherId:          {Read: true, Write: true},
	})
	if err != nil {
		return err
	}
	merge, ok := recordStreamsSuiteMerge(world, driver.SidecarId)
	if !ok {
		return nil
	}
	migrationId := sidecar.NewId()
	genesis := bytes.Repeat([]byte{0x47}, 32)
	keys := [][]byte{NewFakeGkmSigner().PublicKey(), NewFakeGkmSigner().PublicKey()}
	moved := func(head *sidecar.RecordMergeHead, version uint64, genesis []byte) ([]byte, error) {
		return sidecar.SignEvsMoved(driver.Sign, &sidecar.EvsMovedArgs{
			RepoId:              repoId,
			RefId:               head.RefId,
			Version:             version,
			Chain:               [32]byte(head.Chain),
			MigrationId:         migrationId,
			SourceGenesisSha256: genesis,
		})
	}
	empty := &sidecar.RecordMergeHead{RefId: sidecar.NewId(), Chain: make([]byte, 32)}
	nothing, err := moved(empty, 1, genesis)
	if err != nil {
		return err
	}
	if err := wantRecordStreamRefusal("an EvsMoved of a stream with nothing in it", merge.CloseMerged(ctx, repoId, migrationId, nothing, keys), protocol.EvsRefusalCode_EVS_REFUSAL_INVALID); err != nil {
		return err
	}
	push := recordStreamsSuitePush(world, driver.SidecarId, "e/0/0/1", "e/0/0/2")
	if _, err := merge.AppendMerged(ctx, repoId, migrationId, push); err != nil {
		return fmt.Errorf("a merge stream's push: %w", err)
	}
	forged := recordStreamsSuitePush(world, otherId, "e/0/0/3")
	if err := wantRecordStreamRefusal("a push to another's merge stream", errOf(merge.AppendMerged(ctx, repoId, migrationId, forged)), protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE); err != nil {
		return err
	}
	if version, err := recordStreamVersion(ctx, world.For(otherId), repoId, driver.SidecarId); err != nil || version != 0 {
		return fmt.Errorf("a merge stream read among the streams at %d: %v", version, err)
	}
	// the ingester's own view: a binding may list an open stream to its ingester alone
	heads, err := merge.MergedStreams(ctx, repoId)
	if err != nil {
		return err
	}
	if len(heads) != 1 || heads[0].SidecarId != driver.SidecarId || heads[0].MigrationId != migrationId || heads[0].Version != 1 ||
		len(heads[0].Chain) != 32 || heads[0].RefId == (sidecar.Id{}) || heads[0].Moved != nil {
		return fmt.Errorf("the merge streams read %+v", heads)
	}
	head := heads[0]
	otherMerge, _ := recordStreamsSuiteMerge(world, otherId)
	versions, err := otherMerge.ReadMerged(ctx, repoId, driver.SidecarId, migrationId, 0)
	if err != nil {
		return err
	}
	defer sidecar.CloseRecordStreamVersions(versions)
	if len(versions) != 1 || len(versions[0].Entries) != 2 || versions[0].Entries[0].Path != "e/0/0/1" ||
		!recordStreamsSuiteHolds(versions[0].Entries[1].Entry, []byte("entry e/0/0/2")) {
		return errors.New("the merge stream did not read back")
	}
	statement, err := moved(head, head.Version, genesis)
	if err != nil {
		return err
	}
	if err := wantRecordStreamRefusal("a close without admin", otherMerge.CloseMerged(ctx, repoId, migrationId, statement, keys), protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE); err != nil {
		return err
	}
	ahead, err := moved(head, head.Version+1, genesis)
	if err != nil {
		return err
	}
	if err := wantRecordStreamRefusal("an EvsMoved past the head", merge.CloseMerged(ctx, repoId, migrationId, ahead, keys), protocol.EvsRefusalCode_EVS_REFUSAL_INVALID); err != nil {
		return err
	}
	if err := merge.CloseMerged(ctx, repoId, migrationId, statement, keys); err != nil {
		return fmt.Errorf("the close: %w", err)
	}
	if err := merge.CloseMerged(ctx, repoId, migrationId, statement, keys); err != nil {
		return fmt.Errorf("the same close again: %w", err)
	}
	another, err := moved(head, head.Version, bytes.Repeat([]byte{0x48}, 32))
	if err != nil {
		return err
	}
	if err := wantRecordStreamRefusal("another EvsMoved", merge.CloseMerged(ctx, repoId, migrationId, another, keys), protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT); err != nil {
		return err
	}
	heads, err = otherMerge.MergedStreams(ctx, repoId)
	if err != nil {
		return err
	}
	if len(heads) != 1 || !bytes.Equal(heads[0].Moved, statement) || !slices.EqualFunc(heads[0].WriterKeys, keys, bytes.Equal) {
		return errors.New("a closed merge stream does not name its EvsMoved and its writers' keys")
	}
	if heads[0].Version != head.Version || !bytes.Equal(heads[0].Chain, head.Chain) {
		return errors.New("a closed merge stream does not keep the head its EvsMoved names")
	}
	closed, err := otherMerge.ReadMerged(ctx, repoId, driver.SidecarId, migrationId, 0)
	if err != nil {
		return err
	}
	defer sidecar.CloseRecordStreamVersions(closed)
	if len(closed) != 1 || closed[0].Version != head.Version || !bytes.Equal(closed[0].Chain, head.Chain) || len(closed[0].Entries) != 2 {
		return errors.New("a closed merge stream does not read to the head its EvsMoved names")
	}
	late := recordStreamsSuitePush(world, driver.SidecarId, "e/0/0/3")
	return wantRecordStreamRefusal("a push after the close", errOf(merge.AppendMerged(ctx, repoId, migrationId, late)), protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE)
}

// A vouch: another repo admin's own EvsMoved of the boundary that closed a merge stream, listed with the stream for
// every reader and never among the streams; none for a stream still open, by a sidecar that is no admin, of another
// head or source store, or in another's name; and the same sidecar's again changing nothing.
func caseRecordStreamsMergeStreamVouched(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	driver, admin, writer := NewFakeGkmSigner(), NewFakeGkmSigner(), NewFakeGkmSigner()
	err := grantRecordStreams(world, repoId, map[sidecar.Id]RecordStreamsScope{
		driver.SidecarId: {Read: true, Write: true, Admin: true},
		admin.SidecarId:  {Read: true, Write: true, Admin: true},
		writer.SidecarId: {Read: true, Write: true},
	})
	if err != nil {
		return err
	}
	merge, ok := recordStreamsSuiteMerge(world, driver.SidecarId)
	if !ok {
		return nil
	}
	adminMerge, _ := recordStreamsSuiteMerge(world, admin.SidecarId)
	writerMerge, _ := recordStreamsSuiteMerge(world, writer.SidecarId)
	migrationId := sidecar.NewId()
	push := recordStreamsSuitePush(world, driver.SidecarId, "e/0/0/1")
	if _, err := merge.AppendMerged(ctx, repoId, migrationId, push); err != nil {
		return fmt.Errorf("a merge stream's push: %w", err)
	}
	only := func(reader sidecar.RecordMergeStreams) (*sidecar.RecordMergeHead, error) {
		heads, err := reader.MergedStreams(ctx, repoId)
		if err == nil && len(heads) != 1 {
			err = fmt.Errorf("%d merge streams", len(heads))
		}
		if err != nil {
			return nil, err
		}
		return heads[0], nil
	}
	// an open stream may be listed to its ingester alone
	head, err := only(merge)
	if err != nil {
		return err
	}
	moved := func(signer *FakeGkmSigner, version uint64, genesis byte) []byte {
		signed, signErr := sidecar.SignEvsMoved(signer.Sign, &sidecar.EvsMovedArgs{
			RepoId: repoId, RefId: head.RefId, Version: version, Chain: [32]byte(head.Chain), MigrationId: migrationId,
			SourceGenesisSha256: bytes.Repeat([]byte{genesis}, 32),
		})
		err = errors.Join(err, signErr)
		return signed
	}
	closing, vouch := moved(driver, head.Version, 0x47), moved(admin, head.Version, 0x47)
	refused := []struct {
		what  string
		merge sidecar.RecordMergeStreams
		moved []byte
		code  protocol.EvsRefusalCode
	}{
		{"a vouch by a sidecar that is no admin", writerMerge, moved(writer, head.Version, 0x47), protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE},
		{"a vouch for another head", adminMerge, moved(admin, head.Version+1, 0x47), protocol.EvsRefusalCode_EVS_REFUSAL_INVALID},
		{"a vouch for another source store", adminMerge, moved(admin, head.Version, 0x48), protocol.EvsRefusalCode_EVS_REFUSAL_INVALID},
		{"a vouch in another's name", adminMerge, closing, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID},
	}
	if err != nil {
		return err
	}
	if err := wantRecordStreamRefusal("a vouch for an open merge stream", adminMerge.VouchMerged(ctx, repoId, driver.SidecarId, migrationId, vouch), protocol.EvsRefusalCode_EVS_REFUSAL_INVALID); err != nil {
		return err
	}
	if err := merge.CloseMerged(ctx, repoId, migrationId, closing, nil); err != nil {
		return fmt.Errorf("the close: %w", err)
	}
	for _, refusal := range refused {
		if err := wantRecordStreamRefusal(refusal.what, refusal.merge.VouchMerged(ctx, repoId, driver.SidecarId, migrationId, refusal.moved), refusal.code); err != nil {
			return err
		}
	}
	if closed, err := only(writerMerge); err != nil || len(closed.Vouches) != 0 {
		return fmt.Errorf("the closed merge stream before a vouch reads %+v, %v", closed, err)
	}
	for range 2 {
		if err := adminMerge.VouchMerged(ctx, repoId, driver.SidecarId, migrationId, vouch); err != nil {
			return fmt.Errorf("the vouch: %w", err)
		}
	}
	vouched, err := only(writerMerge)
	if err != nil {
		return err
	}
	if vouched.Version != head.Version || !bytes.Equal(vouched.Moved, closing) || len(vouched.Vouches) != 1 || !bytes.Equal(vouched.Vouches[0], vouch) {
		return fmt.Errorf("the merge stream reads %+v with its vouch", vouched)
	}
	if version, err := recordStreamVersion(ctx, world.For(writer.SidecarId), repoId, admin.SidecarId); err != nil || version != 0 {
		return fmt.Errorf("a vouch read among the streams at %d: %v", version, err)
	}
	return nil
}

// DESIGN-COMPUTE §24.5's body files: a push's s/<n> beside its e/<n>, or in a later push for an earlier header, each
// listed by path alone in its version, read only by ReadBody under its version and path, NOT_FOUND elsewhere, and
// created once, as an entry file is.
func caseRecordStreamsBodiesApart(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	writerId := sidecar.NewId()
	if err := world.Grant(repoId, writerId, RecordStreamsScope{Read: true, Write: true}); err != nil {
		return err
	}
	// the writer reads its own stream back, as the other cases do: a reader of an owner-bound repo that is not its
	// writer deposits its receipt first, which is the record's and not the binding's (§16.8)
	writer := world.For(writerId)
	reader := writer
	pathOf := func(n uint64, body bool) string {
		if body {
			path, _ := sidecar.RecordBodyPath(n)
			return path
		}
		path, _ := sidecar.RecordStreamPath(n)
		return path
	}
	first := recordStreamsSuitePush(world, writerId, pathOf(1, false), pathOf(2, false))
	first.Bodies = []*sidecar.RecordStreamBody{{Path: pathOf(1, true), Body: sidecar.BlobOf([]byte("sealed body 1"))}}
	if _, err := writer.Append(ctx, repoId, first); err != nil {
		return fmt.Errorf("a push with a body: %w", err)
	}
	// the second header's body rides a later push, beside a third header
	second := recordStreamsSuitePush(world, writerId, pathOf(3, false))
	second.Bodies = []*sidecar.RecordStreamBody{{Path: pathOf(2, true), Body: sidecar.BlobOf([]byte("sealed body 2"))}}
	if _, err := writer.Append(ctx, repoId, second); err != nil {
		return fmt.Errorf("a later push with an earlier header's body: %w", err)
	}
	// the third header's goes alone, in a push that brings no entry and so no slot
	third := recordStreamsSuitePush(world, writerId)
	third.SlotId, third.Entries, third.SlotRows = sidecar.Id{}, nil, nil
	third.Bodies = []*sidecar.RecordStreamBody{{Path: pathOf(3, true), Body: sidecar.BlobOf([]byte("sealed body 3"))}}
	if _, err := writer.Append(ctx, repoId, third); err != nil {
		return fmt.Errorf("a push of a body alone: %w", err)
	}
	versions, err := reader.ReadStream(ctx, repoId, writerId, 0)
	if err != nil {
		return err
	}
	defer sidecar.CloseRecordStreamVersions(versions)
	if len(versions) != 3 || len(versions[0].Entries) != 2 || len(versions[0].Bodies) != 1 || len(versions[1].Entries) != 1 ||
		len(versions[1].Bodies) != 1 || len(versions[2].Entries) != 0 || len(versions[2].Bodies) != 1 || versions[2].SlotId != (sidecar.Id{}) {
		return fmt.Errorf("the versions read: %d", len(versions))
	}
	for i, version := range versions {
		if len(version.Bodies) != 1 || version.Bodies[0].Path != pathOf(uint64(i+1), true) {
			return fmt.Errorf("version %d lists %d body files, not the one of entry %d", i+1, len(version.Bodies), i+1)
		}
	}
	for _, entry := range versions[0].Entries {
		if entry.Path == pathOf(1, true) || entry.Path == pathOf(2, true) {
			return fmt.Errorf("a body file read as an entry")
		}
	}
	for i, want := range []string{"sealed body 1", "sealed body 2", "sealed body 3"} {
		body, err := reader.ReadBody(ctx, repoId, writerId, versions[i].Version, pathOf(uint64(i+1), true))
		if err != nil || !recordStreamsSuiteHolds(body, []byte(want)) {
			return fmt.Errorf("body %d read: %v", i+1, err)
		}
		body.Close()
	}
	if err := wantRecordStreamRefusal("a body under another version", errOf(reader.ReadBody(ctx, repoId, writerId, versions[1].Version, pathOf(1, true))),
		protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND); err != nil {
		return err
	}
	if err := wantRecordStreamRefusal("a body no push created", errOf(reader.ReadBody(ctx, repoId, writerId, versions[0].Version, pathOf(5, true))),
		protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND); err != nil {
		return err
	}
	again := recordStreamsSuitePush(world, writerId, pathOf(4, false))
	again.Bodies = []*sidecar.RecordStreamBody{{Path: pathOf(1, true), Body: sidecar.BlobOf([]byte("another body 1"))}}
	if err := wantRecordStreamRefusal("a body file created twice", errOf(writer.Append(ctx, repoId, again)), protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT); err != nil {
		return err
	}
	return nil
}

// A world whose pushes must declare a pin of its own chain, as evs's gate and a binding's verified state hold them
// to: the T2 harness's. A world that does not implement it takes the suite's own.
type RecordStreamsWorldPin interface {
	Pin() *bridge.AuthPin
}

// A pin the suite's pushes declare.
func recordStreamsSuitePin(world RecordStreamsWorld) *bridge.AuthPin {
	if pins, ok := world.(RecordStreamsWorldPin); ok {
		return pins.Pin()
	}
	return &bridge.AuthPin{Version: 7, Chain: bytes.Repeat([]byte{0x07}, 32)}
}

// Whether source, an entry, a body or a batch a read gave, holds want.
func recordStreamsSuiteHolds(source sidecar.BlobSource, want []byte) bool {
	if source == nil {
		return false
	}
	got, err := sidecar.RecordStreamBytes(source)
	return err == nil && bytes.Equal(got, want)
}

// A push of one entry a path, each keyed by a row of RECORD.md section 5.2's 64 B at its index of a fresh slot. Push,
// slot and deposit ids are random, as the record's writer draws them: an Id's first 8 bytes repeat within a
// millisecond, and evs knows a refused push by its push id's first 8 bytes (§11.8's refusal row).
func recordStreamsSuitePush(world RecordStreamsWorld, writerId sidecar.Id, paths ...string) *sidecar.RecordStreamPush {
	push := &sidecar.RecordStreamPush{
		PushId:          sidecar.NewEvsPushId(),
		WriterSidecarId: writerId,
		SlotId:          sidecar.NewEvsSlotId(),
		AuthPin:         recordStreamsSuitePin(world),
	}
	for index, path := range paths {
		push.SlotRows = append(push.SlotRows, &sidecar.RecordSlotRow{KeyIndex: uint32(index), Row: bytes.Repeat([]byte{byte(index + 1)}, sidecar.RecordSlotRowByteCount)})
		push.Entries = append(push.Entries, &sidecar.RecordStreamEntry{Path: path, Entry: sidecar.BlobOf([]byte("entry " + path))})
	}
	return push
}

// A deposit of a batch of byteCount bytes.
func recordStreamsSuiteDeposit(world RecordStreamsWorld, depositorId sidecar.Id, byteCount int) *sidecar.RecordStreamDeposit {
	return &sidecar.RecordStreamDeposit{
		PushId:             sidecar.NewEvsPushId(),
		DepositorSidecarId: depositorId,
		DepositId:          sidecar.Id(sidecar.NewEvsRandomToken()),
		Batch:              sidecar.BlobOf(bytes.Repeat([]byte{0x5a}, byteCount)),
		AuthPin:            recordStreamsSuitePin(world),
	}
}

// Nil when err is a refusal with code, and a failure saying what came instead otherwise.
func wantRecordStreamRefusal(what string, err error, code protocol.EvsRefusalCode) error {
	got, ok := sidecar.RecordStreamRefusalCode(err)
	if !ok || got != code {
		return fmt.Errorf("%s: want %s, got %v", what, code, err)
	}
	return nil
}

// Grants each sidecar its scope, stopping at the first failure.
func grantRecordStreams(world RecordStreamsWorld, repoId sidecar.Id, sidecarScopes map[sidecar.Id]RecordStreamsScope) error {
	for sidecarId, scope := range sidecarScopes {
		if err := world.Grant(repoId, sidecarId, scope); err != nil {
			return err
		}
	}
	return nil
}

// A stream's newest version, 0 when it has none.
func recordStreamVersion(ctx context.Context, streams sidecar.RecordStreams, repoId sidecar.Id, writerId sidecar.Id) (uint64, error) {
	heads, err := streams.Streams(ctx, repoId)
	if err != nil {
		return 0, err
	}
	for _, head := range heads {
		if head.SidecarId == writerId {
			return head.Version, nil
		}
	}
	return 0, nil
}

func caseRecordStreamsPushReadsBack(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	writerId := sidecar.NewId()
	if err := world.Grant(repoId, writerId, RecordStreamsScope{Read: true, Write: true}); err != nil {
		return err
	}
	streams := world.For(writerId)
	push := recordStreamsSuitePush(world, writerId, "e/0/0/1", "e/0/0/2")
	commit, err := streams.Append(ctx, repoId, push)
	if err != nil {
		return err
	}
	if commit.Version != 1 || commit.TimeMillis <= 0 {
		return fmt.Errorf("the first push committed %+v", commit)
	}
	if version, err := recordStreamVersion(ctx, streams, repoId, writerId); err != nil || version != 1 {
		return fmt.Errorf("the stream lists version %d: %v", version, err)
	}
	versions, err := streams.ReadStream(ctx, repoId, writerId, 0)
	if err != nil {
		return err
	}
	defer sidecar.CloseRecordStreamVersions(versions)
	if len(versions) != 1 {
		return fmt.Errorf("%d versions read back", len(versions))
	}
	version := versions[0]
	if version.Version != 1 || version.PushId != push.PushId || version.SlotId != push.SlotId || version.TimeMillis != commit.TimeMillis {
		return fmt.Errorf("the push read back as %+v", version)
	}
	// the pin the push declared at least: a binding may declare its newer verified state's
	if version.AuthPin.GetVersion() < push.AuthPin.GetVersion() ||
		(version.AuthPin.GetVersion() == push.AuthPin.GetVersion() && !bytes.Equal(version.AuthPin.GetChain(), push.AuthPin.GetChain())) {
		return errors.New("the push's pin did not read back")
	}
	if len(version.Entries) != len(push.Entries) {
		return fmt.Errorf("%d entries read back", len(version.Entries))
	}
	for i, entry := range version.Entries {
		want, err := sidecar.RecordStreamBytes(push.Entries[i].Entry)
		if err != nil || entry.Path != push.Entries[i].Path || !recordStreamsSuiteHolds(entry.Entry, want) {
			return fmt.Errorf("entry %d read back as %s", i, entry.Path)
		}
	}
	if later, err := streams.ReadStream(ctx, repoId, writerId, 1); err != nil || len(later) != 0 {
		return fmt.Errorf("after version 1 read %d versions: %v", len(later), err)
	}
	slot, err := streams.ReadSlot(ctx, repoId, push.SlotId)
	if err != nil {
		return err
	}
	if len(slot.Rows) != len(push.SlotRows) {
		return fmt.Errorf("the slot holds %d rows", len(slot.Rows))
	}
	for i, row := range slot.Rows {
		if row.KeyIndex != push.SlotRows[i].KeyIndex || !bytes.Equal(row.Row, push.SlotRows[i].Row) {
			return fmt.Errorf("slot row %d read back as index %d", i, row.KeyIndex)
		}
	}
	return wantRecordStreamRefusal("a slot no push made", errOf(streams.ReadSlot(ctx, repoId, sidecar.NewId())), protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
}

// The error of a two-value call.
func errOf[T any](value T, err error) error {
	return err
}

func caseRecordStreamsCreatesOnly(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	writerId := sidecar.NewId()
	if err := world.Grant(repoId, writerId, RecordStreamsScope{Read: true, Write: true}); err != nil {
		return err
	}
	streams := world.For(writerId)
	if _, err := streams.Append(ctx, repoId, recordStreamsSuitePush(world, writerId, "e/0/0/1", "e/0/0/2")); err != nil {
		return err
	}
	rewrite := recordStreamsSuitePush(world, writerId, "e/0/0/2", "e/0/0/3")
	if err := wantRecordStreamRefusal("a push rewriting a path", errOf(streams.Append(ctx, repoId, rewrite)), protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT); err != nil {
		return err
	}
	twice := recordStreamsSuitePush(world, writerId, "e/0/0/4", "e/0/0/4")
	if _, err := streams.Append(ctx, repoId, twice); err == nil {
		return errors.New("a push creating a path twice committed")
	}
	if version, err := recordStreamVersion(ctx, streams, repoId, writerId); err != nil || version != 1 {
		return fmt.Errorf("a refused push moved the stream to %d: %v", version, err)
	}
	return nil
}

// A stream takes push after push into one leaf directory, each push creating its own entries there, as a binding over
// evs sends them with the leaf's add-only delta (QD-722), and reads them back in order.
func caseRecordStreamsPushesIntoOneLeaf(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	writerId := sidecar.NewId()
	if err := world.Grant(repoId, writerId, RecordStreamsScope{Read: true, Write: true}); err != nil {
		return err
	}
	streams := world.For(writerId)
	pushes := [][]string{{"e/0/0/1", "e/0/0/2"}, {"e/0/0/3"}, {"e/0/0/4", "e/0/0/5"}}
	for i, paths := range pushes {
		commit, err := streams.Append(ctx, repoId, recordStreamsSuitePush(world, writerId, paths...))
		if err != nil {
			return fmt.Errorf("push %d into e/0/0: %w", i+1, err)
		}
		if commit.Version != uint64(i+1) {
			return fmt.Errorf("push %d into e/0/0 committed at %d", i+1, commit.Version)
		}
	}
	versions, err := streams.ReadStream(ctx, repoId, writerId, 0)
	if err != nil {
		return err
	}
	defer sidecar.CloseRecordStreamVersions(versions)
	if len(versions) != len(pushes) {
		return fmt.Errorf("%d versions read back", len(versions))
	}
	for i, version := range versions {
		if len(version.Entries) != len(pushes[i]) {
			return fmt.Errorf("version %d reads back %d entries", version.Version, len(version.Entries))
		}
		for j, entry := range version.Entries {
			if entry.Path != pushes[i][j] || !recordStreamsSuiteHolds(entry.Entry, []byte("entry "+pushes[i][j])) {
				return fmt.Errorf("version %d's entry %d reads back as %s", version.Version, j, entry.Path)
			}
		}
	}
	return nil
}

func caseRecordStreamsOwnStreamOnly(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	writerId := sidecar.NewId()
	otherId := sidecar.NewId()
	err := grantRecordStreams(world, repoId, map[sidecar.Id]RecordStreamsScope{
		writerId: {Read: true, Write: true},
		otherId:  {Read: true, Write: true, Deposit: true},
	})
	if err != nil {
		return err
	}
	if _, err := world.For(writerId).Append(ctx, repoId, recordStreamsSuitePush(world, writerId, "e/0/0/1")); err != nil {
		return err
	}
	forged := recordStreamsSuitePush(world, writerId, "e/0/0/2")
	if err := wantRecordStreamRefusal("another writer's push", errOf(world.For(otherId).Append(ctx, repoId, forged)), protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE); err != nil {
		return err
	}
	if version, err := recordStreamVersion(ctx, world.For(writerId), repoId, writerId); err != nil || version != 1 {
		return fmt.Errorf("another writer moved the stream to %d: %v", version, err)
	}
	forgedDeposit := recordStreamsSuiteDeposit(world, writerId, 512)
	return wantRecordStreamRefusal("a deposit to another's ref", errOf(world.For(otherId).Deposit(ctx, repoId, forgedDeposit)), protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE)
}

func caseRecordStreamsScopes(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	noneId := sidecar.NewId()
	readerId := sidecar.NewId()
	if err := world.Grant(repoId, readerId, RecordStreamsScope{Read: true}); err != nil {
		return err
	}
	none := world.For(noneId)
	reader := world.For(readerId)
	// a sidecar with no scope, and a reader's push, CONSUME and ERASE, may be refused before evs is asked, by the
	// binding's key holder, which seals for writers alone, so any refusal answers; a reader's deposit reaches evs,
	// which refuses it 403 SCOPE
	refusedChecks := []struct {
		what string
		err  error
	}{
		{what: "a push with no scope", err: errOf(none.Append(ctx, repoId, recordStreamsSuitePush(world, noneId, "e/0/0/1")))},
		{what: "a stream list with no scope", err: errOf(none.Streams(ctx, repoId))},
		{what: "a stream read with no scope", err: errOf(none.ReadStream(ctx, repoId, readerId, 0))},
		{what: "an erasure read with no scope", err: errOf(none.ReadErasures(ctx, repoId, 0))},
		{what: "a deposit list with no scope", err: errOf(none.DepositRefs(ctx, repoId))},
		{what: "a push at read", err: errOf(reader.Append(ctx, repoId, recordStreamsSuitePush(world, readerId, "e/0/0/1")))},
		{
			what: "a CONSUME at read",
			err: errOf(reader.Consume(ctx, repoId, &sidecar.RecordStreamConsume{
				PushId: sidecar.NewEvsPushId(), DepositorSidecarId: noneId, DepositIds: []sidecar.Id{sidecar.NewId()},
			})),
		},
		{
			what: "an ERASE at read",
			err: errOf(reader.Erase(ctx, repoId, &sidecar.RecordStreamErase{
				PushId: sidecar.NewEvsPushId(), Keys: []*sidecar.RecordSlotKey{{SlotId: sidecar.NewId(), KeyIndex: 0}},
			})),
		},
	}
	for _, check := range refusedChecks {
		if check.err == nil {
			return fmt.Errorf("%s: not refused", check.what)
		}
	}
	checks := []struct {
		what string
		err  error
	}{
		{what: "a deposit at read", err: errOf(reader.Deposit(ctx, repoId, recordStreamsSuiteDeposit(world, readerId, 512)))},
	}
	for _, check := range checks {
		if err := wantRecordStreamRefusal(check.what, check.err, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE); err != nil {
			return err
		}
	}
	return nil
}

func caseRecordStreamsRetryKeepsSlotIds(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	writerId := sidecar.NewId()
	if err := world.Grant(repoId, writerId, RecordStreamsScope{Read: true, Write: true}); err != nil {
		return err
	}
	streams := world.For(writerId)
	push := recordStreamsSuitePush(world, writerId, "e/0/0/1")
	commit, err := streams.Append(ctx, repoId, push)
	if err != nil {
		return err
	}
	retried, err := streams.Append(ctx, repoId, push)
	if err != nil {
		return fmt.Errorf("a retry of the same statement: %v", err)
	}
	if *retried != *commit {
		return fmt.Errorf("a retry answered %+v, the push %+v", retried, commit)
	}
	reslotted := *push
	reslotted.SlotId = sidecar.NewEvsSlotId()
	if err := wantRecordStreamRefusal("a retry with new slot ids", errOf(streams.Append(ctx, repoId, &reslotted)), protocol.EvsRefusalCode_EVS_REFUSAL_PUSH_ID_REUSED); err != nil {
		return err
	}
	if version, err := recordStreamVersion(ctx, streams, repoId, writerId); err != nil || version != 1 {
		return fmt.Errorf("retries moved the stream to %d: %v", version, err)
	}
	return nil
}

func caseRecordStreamsGateClosed(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	writerId := sidecar.NewId()
	if err := world.Grant(repoId, writerId, RecordStreamsScope{Read: true, Write: true}); err != nil {
		return err
	}
	streams := world.For(writerId)
	push := recordStreamsSuitePush(world, writerId, "e/0/0/1")
	world.SetGateClosed(repoId, true)
	_, err := streams.Append(ctx, repoId, push)
	if err := wantRecordStreamRefusal("a push past a closed gate", err, protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED); err != nil {
		return err
	}
	var refusal *sidecar.RecordStreamRefusal
	if !errors.As(err, &refusal) || !refusal.Recorded {
		return errors.New("GATE_CLOSED was not recorded")
	}
	world.SetGateClosed(repoId, false)
	// The refused statement can never commit (I-EVS-3): its retry gets the recorded refusal.
	if err := wantRecordStreamRefusal("a retry after the gate opened", errOf(streams.Append(ctx, repoId, push)), protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED); err != nil {
		return err
	}
	rebuilt := *push
	rebuilt.PushId = sidecar.NewEvsPushId()
	rebuilt.SlotId = sidecar.NewEvsSlotId()
	commit, err := streams.Append(ctx, repoId, &rebuilt)
	if err != nil {
		return fmt.Errorf("a rebuilt push: %v", err)
	}
	if commit.Version != 1 {
		return fmt.Errorf("the rebuilt push committed version %d", commit.Version)
	}
	return nil
}

func caseRecordStreamsReceiptBudget(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	receiptId := sidecar.NewId()
	depositorId := sidecar.NewId()
	err := grantRecordStreams(world, repoId, map[sidecar.Id]RecordStreamsScope{
		receiptId:   {Deposit: true, ReceiptOnly: true},
		depositorId: {Deposit: true},
	})
	if err != nil {
		return err
	}
	receipts := world.For(receiptId)
	// past 8 KiB, the bound under the double signature (owner decision 821): evs answers its size cap 403 QUOTA_LIMIT
	// where §11.12 says 429, so either answers
	oversize := errOf(receipts.Deposit(ctx, repoId, recordStreamsSuiteDeposit(world, receiptId, 9*1024)))
	if wantRecordStreamRefusal("a 9 KiB receipt", oversize, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT) != nil {
		if err := wantRecordStreamRefusal("a 9 KiB receipt", oversize, protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED); err != nil {
			return err
		}
	}
	for count := 1; count <= 256; count += 1 {
		if _, err := receipts.Deposit(ctx, repoId, recordStreamsSuiteDeposit(world, receiptId, 1024)); err != nil {
			return fmt.Errorf("receipt %d: %v", count, err)
		}
	}
	if err := wantRecordStreamRefusal("receipt 257", errOf(receipts.Deposit(ctx, repoId, recordStreamsSuiteDeposit(world, receiptId, 1024))), protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED); err != nil {
		return err
	}
	// Another depositor is not a receipt-only one: no such cap.
	if _, err := world.For(depositorId).Deposit(ctx, repoId, recordStreamsSuiteDeposit(world, depositorId, 9*1024)); err != nil {
		return fmt.Errorf("a 9 KiB deposit from a writer's depositor: %v", err)
	}
	world.Advance(24 * time.Hour)
	if _, err := receipts.Deposit(ctx, repoId, recordStreamsSuiteDeposit(world, receiptId, 1024)); err != nil {
		return fmt.Errorf("a receipt the next day: %v", err)
	}
	return nil
}

func caseRecordStreamsDepositConsume(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	depositorId := sidecar.NewId()
	ingesterId := sidecar.NewId()
	err := grantRecordStreams(world, repoId, map[sidecar.Id]RecordStreamsScope{
		depositorId: {Deposit: true},
		ingesterId:  {Read: true, Write: true},
	})
	if err != nil {
		return err
	}
	depositor := world.For(depositorId)
	ingester := world.For(ingesterId)
	first := recordStreamsSuiteDeposit(world, depositorId, 512)
	second := recordStreamsSuiteDeposit(world, depositorId, 768)
	for _, deposit := range []*sidecar.RecordStreamDeposit{first, second} {
		if _, err := depositor.Deposit(ctx, repoId, deposit); err != nil {
			return err
		}
	}
	again := recordStreamsSuiteDeposit(world, depositorId, 512)
	again.DepositId = first.DepositId
	if err := wantRecordStreamRefusal("a deposit reusing an id", errOf(depositor.Deposit(ctx, repoId, again)), protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT); err != nil {
		return err
	}
	refs, err := ingester.DepositRefs(ctx, repoId)
	if err != nil {
		return err
	}
	if len(refs) != 1 || refs[0].SidecarId != depositorId || refs[0].Version != 2 {
		return fmt.Errorf("the deposit refs read %+v", refs)
	}
	deposits, err := ReadRecordDeposits(ctx, ingester, repoId, depositorId)
	if err != nil {
		return err
	}
	if len(deposits) != 2 || deposits[0].DepositId != first.DepositId || deposits[1].DepositId != second.DepositId ||
		deposits[0].Version >= deposits[1].Version || !recordStreamsSuiteHolds(deposits[1].Batch, bytes.Repeat([]byte{0x5a}, 768)) {
		return errors.New("the deposits did not read back in version order")
	}
	consume := &sidecar.RecordStreamConsume{PushId: sidecar.NewEvsPushId(), DepositorSidecarId: depositorId, DepositIds: []sidecar.Id{first.DepositId}}
	if _, err := ingester.Consume(ctx, repoId, consume); err != nil {
		return err
	}
	deposits, err = ReadRecordDeposits(ctx, ingester, repoId, depositorId)
	if err != nil {
		return err
	}
	if len(deposits) != 1 || deposits[0].DepositId != second.DepositId {
		return fmt.Errorf("%d deposits after a CONSUME", len(deposits))
	}
	// A second ingester's CONSUME of what is gone: the deposit reads as consumed either way.
	late := &sidecar.RecordStreamConsume{PushId: sidecar.NewEvsPushId(), DepositorSidecarId: depositorId, DepositIds: []sidecar.Id{first.DepositId}}
	return wantRecordStreamRefusal("a CONSUME of a consumed deposit", errOf(ingester.Consume(ctx, repoId, late)), protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
}

func caseRecordStreamsEraseRemovesKey(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	writerId := sidecar.NewId()
	adminId := sidecar.NewId()
	err := grantRecordStreams(world, repoId, map[sidecar.Id]RecordStreamsScope{
		writerId: {Read: true, Write: true},
		adminId:  {Read: true, Write: true, Admin: true},
	})
	if err != nil {
		return err
	}
	push := recordStreamsSuitePush(world, writerId, "e/0/0/1", "e/0/0/2", "e/0/0/3")
	if _, err := world.For(writerId).Append(ctx, repoId, push); err != nil {
		return err
	}
	admin := world.For(adminId)
	erase := &sidecar.RecordStreamErase{
		PushId:     sidecar.NewEvsPushId(),
		ErasureId:  sidecar.NewId(),
		Complete:   true,
		Keys:       []*sidecar.RecordSlotKey{{SlotId: push.SlotId, KeyIndex: 1}},
		SealedNote: []byte("sealed note"),
	}
	if _, err := admin.Erase(ctx, repoId, erase); err != nil {
		return err
	}
	slot, err := world.For(writerId).ReadSlot(ctx, repoId, push.SlotId)
	if err != nil {
		return err
	}
	if len(slot.Rows) != 2 || slot.Rows[0].KeyIndex != 0 || slot.Rows[1].KeyIndex != 2 {
		return fmt.Errorf("after the ERASE the slot holds %d rows", len(slot.Rows))
	}
	for _, row := range slot.Rows {
		if bytes.Equal(row.Row, push.SlotRows[1].Row) {
			return errors.New("the erased key is still readable")
		}
	}
	erasures, err := admin.ReadErasures(ctx, repoId, 0)
	if err != nil {
		return err
	}
	if len(erasures) != 1 || erasures[0].PushId != erase.PushId || erasures[0].EraserSidecarId != adminId ||
		erasures[0].ErasureId != erase.ErasureId || !erasures[0].Complete ||
		!bytes.Equal(erasures[0].SealedNote, erase.SealedNote) || len(erasures[0].Keys) != 1 ||
		*erasures[0].Keys[0] != *erase.Keys[0] {
		return errors.New("the ERASE did not read back")
	}
	// The entry files stay: headers and chains still verify after erasure (§16.8).
	versions, err := admin.ReadStream(ctx, repoId, writerId, 0)
	if err != nil {
		return err
	}
	defer sidecar.CloseRecordStreamVersions(versions)
	if len(versions) != 1 || len(versions[0].Entries) != 3 {
		return errors.New("the ERASE took entry files")
	}
	return nil
}

func caseRecordStreamsNothingToErase(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	writerId := sidecar.NewId()
	adminId := sidecar.NewId()
	err := grantRecordStreams(world, repoId, map[sidecar.Id]RecordStreamsScope{
		writerId: {Read: true, Write: true},
		adminId:  {Read: true, Admin: true},
	})
	if err != nil {
		return err
	}
	push := recordStreamsSuitePush(world, writerId, "e/0/0/1")
	if _, err := world.For(writerId).Append(ctx, repoId, push); err != nil {
		return err
	}
	admin := world.For(adminId)
	key := &sidecar.RecordSlotKey{SlotId: push.SlotId, KeyIndex: 0}
	if _, err := admin.Erase(ctx, repoId, &sidecar.RecordStreamErase{PushId: sidecar.NewEvsPushId(), Keys: []*sidecar.RecordSlotKey{key}}); err != nil {
		return err
	}
	again := &sidecar.RecordStreamErase{PushId: sidecar.NewEvsPushId(), Keys: []*sidecar.RecordSlotKey{key}}
	_, err = admin.Erase(ctx, repoId, again)
	if err := wantRecordStreamRefusal("an ERASE of an erased key", err, protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE); err != nil {
		return err
	}
	var refusal *sidecar.RecordStreamRefusal
	if !errors.As(err, &refusal) || !refusal.Recorded {
		return errors.New("NOTHING_TO_ERASE was not recorded")
	}
	if err := wantRecordStreamRefusal("its retry", errOf(admin.Erase(ctx, repoId, again)), protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE); err != nil {
		return err
	}
	unknown := &sidecar.RecordStreamErase{PushId: sidecar.NewEvsPushId(), Keys: []*sidecar.RecordSlotKey{{SlotId: sidecar.NewId(), KeyIndex: 3}}}
	if err := wantRecordStreamRefusal("an ERASE of no slot", errOf(admin.Erase(ctx, repoId, unknown)), protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE); err != nil {
		return err
	}
	erasures, err := admin.ReadErasures(ctx, repoId, 0)
	if err != nil {
		return err
	}
	if len(erasures) != 1 {
		return fmt.Errorf("%d ERASEs committed", len(erasures))
	}
	return nil
}

func caseRecordStreamsSubscribe(ctx context.Context, world RecordStreamsWorld, repoId sidecar.Id) error {
	writerId := sidecar.NewId()
	if err := world.Grant(repoId, writerId, RecordStreamsScope{Read: true, Write: true}); err != nil {
		return err
	}
	streams := world.For(writerId)
	hinted := make(chan sidecar.Id, 16)
	unsubscribe := streams.Subscribe(repoId, func(hintedRepoId sidecar.Id) {
		select {
		case hinted <- hintedRepoId:
		default:
		}
	})
	defer unsubscribe()
	if _, err := streams.Append(ctx, repoId, recordStreamsSuitePush(world, writerId, "e/0/0/1")); err != nil {
		return err
	}
	select {
	case hintedRepoId := <-hinted:
		if hintedRepoId != repoId {
			return fmt.Errorf("a hint for repo %s", hintedRepoId)
		}
	case <-ctx.Done():
		return errors.New("no hint after a commit")
	}
	return nil
}
