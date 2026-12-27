//go:build !ios_extension && !sidecar_http

// Ordinary EVS writes and signed reads of a dedicated listeners repository.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One active publisher and an independent read-only reader. The existing test transport persists signed EVS pushes.
func newListenersRepoEvsWriter(t *testing.T) (*evsTestWriter, Id) {
	t.Helper()
	writer := newEvsTestWriter(t)
	writerId := writer.world.signer.sidecarId
	readerId := evsTestId("listeners reader")
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_LISTENERS
	writer.world.config.readers = []Id{writerId, readerId}
	writer.world.config.rows = map[Id]*bridge.SidecarRow{
		writerId: {SidecarId: writerId.Bytes(), AdmittedAt: 1},
		readerId: {SidecarId: readerId.Bytes(), AdmittedAt: 1, Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)},
	}
	writer.server.format2 = true
	writer.test.client.SetFormat2Source(func() bool { return true })
	writer.test.client.EnableFormat2Reader()
	return writer, readerId
}

// Only s/<publisher> is written. A new reader must obtain both the bytes and the signer's actual identity.
func TestListenersRepoOwnSlotWritesVersionlessAndReadsSigned(t *testing.T) {
	writer, readerId := newListenersRepoEvsWriter(t)
	writerId := writer.world.signer.sidecarId
	ctx := context.Background()
	path := ListenersFilePath(writerId)
	writer.server.know(path)
	var current *protocol.ListenersFile
	var version *EvsWriteResult
	for _, description := range []string{"stage draft", "stage ready"} {
		current = &protocol.ListenersFile{
			V: ListenersFileVersion, Sidecar: writerId.Bytes(), Updated: aclTestNow.UnixMilli(),
			Entries: []*protocol.ListenersEntry{{
				Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
				Port: 3000, Bind: listenersBindAnyIpv4, Desc: description,
				DescBy: protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_LABEL,
			}},
		}
		body, err := MarshalListenersFile(current, DefaultListenersSettings())
		if err != nil {
			t.Fatal(err)
		}
		version, err = writer.repo.Write(ctx, &EvsWriteArgs{Path: path, Content: bytes.NewReader(body), Size: int64(len(body))})
		if err != nil {
			t.Fatalf("ordinary own-slot write: %v", err)
		}
	}
	reader := writer.world.reader(t, readerId)
	reader.client.EnableFormat2Reader()
	var out bytes.Buffer
	info, err := reader.client.Repo(writer.world.repoId).ReadHead(ctx, &EvsReadArgs{Path: path, Fresh: true}, &out)
	if err != nil {
		t.Fatalf("independent read: %v", err)
	}
	if version.Version != 2 || info.SignerSidecarId != writerId || info.PushId != version.PushId ||
		info.CommitVersion != version.Version || info.Versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
		t.Fatalf("reader returned unbound inventory version: %+v", info)
	}
	file, err := ParseListenersFile(out.Bytes(), writerId, DefaultListenersSettings())
	if err != nil || len(file.GetEntries()) != 1 || file.GetEntries()[0].GetDesc() != current.GetEntries()[0].GetDesc() {
		t.Fatalf("reader returned the wrong inventory: %v, %v", file, err)
	}
}

// Other slots, paths, and refs fail through the routine file writer. No upload or signed push follows a refusal.
func TestListenersRepoOrdinaryWriterRefusesOutsideOwnSlot(t *testing.T) {
	writer, readerId := newListenersRepoEvsWriter(t)
	writerId := writer.world.signer.sidecarId
	own, other := ListenersFilePath(writerId), ListenersFilePath(readerId)
	ctx := context.Background()
	for _, test := range []struct {
		name    string
		refName []byte
		paths   []string
		remove  bool
	}{
		{name: "another slot", paths: []string{other}},
		{name: "child of own slot", paths: []string{own + "/more"}},
		{name: "outside slots", paths: []string{"notes/example"}},
		{name: "unrelated ref", refName: []byte("scratch"), paths: []string{own}},
		{name: "multiple slots", paths: []string{own, other}},
		{name: "remove own slot", paths: []string{own}, remove: true},
		{name: "remove another live slot", paths: []string{other}, remove: true},
	} {
		args := &EvsWritePathsArgs{RefName: test.refName}
		for _, path := range test.paths {
			write := &EvsPathWrite{Path: path, Remove: test.remove}
			if !test.remove {
				write.Content = bytes.NewReader([]byte("private synthetic control"))
			}
			args.Writes = append(args.Writes, write)
		}
		result, err := writer.repo.WritePaths(ctx, args)
		if result != nil || !errors.Is(err, ErrEvsWriteInvalid) {
			t.Errorf("%s: %v, %v", test.name, result, err)
		}
	}
	// outside the format gate (owner decision 1551's kept lists) the slots are held alike, and a caller's versioning is
	// refused on either side
	for _, admitted := range []bool{true, false} {
		writer.test.client.SetFormat2Source(func() bool { return admitted })
		if result, err := writer.repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{
			{Path: other, Content: bytes.NewReader([]byte("another's slot"))},
		}}); result != nil || !errors.Is(err, ErrEvsWriteInvalid) {
			t.Errorf("another slot, format 2 admitted %t: %v, %v", admitted, result, err)
		}
		if result, err := writer.repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{
			{Path: own, Content: bytes.NewReader([]byte("kept")), Options: &EvsWriteOptions{Versioning: EvsVersioningOn}},
		}}); result != nil || !errors.Is(err, ErrEvsWriteInvalid) {
			t.Errorf("versioning on, format 2 admitted %t: %v, %v", admitted, result, err)
		}
	}
	if posts, uploads := writer.server.sentCounts(); posts != 0 || uploads != 0 {
		t.Fatalf("a refused write reached the service: %d posts, %d uploads", posts, uploads)
	}
}

// A previously signed and readable inventory is ignored with an alarm after the publisher loses current standing.
func TestListenersRepoReadIgnoresPastInventoryOfRevokedPublisher(t *testing.T) {
	writer, readerId := newListenersRepoEvsWriter(t)
	writerId := writer.world.signer.sidecarId
	path := ListenersFilePath(writerId)
	ctx := context.Background()
	if _, err := writer.write(t, path, []byte("sample signed inventory")); err != nil {
		t.Fatal(err)
	}
	config := writer.world.config
	config.stateLock.Lock()
	atWrite := &evsTestConfig{
		identityKeys: config.identityKeys, writers: []Id{writerId}, readers: []Id{writerId, readerId},
		repo: config.repo, rows: config.rows,
	}
	config.rows = map[Id]*bridge.SidecarRow{
		writerId: {SidecarId: writerId.Bytes(), AdmittedAt: 1, RevokedAt: 2},
		readerId: atWrite.rows[readerId],
	}
	config.writers = nil
	config.readers = []Id{readerId}
	config.states = map[uint64]GkmAuthView{1: atWrite}
	config.pinVersion = 2
	config.stateLock.Unlock()

	reader := writer.world.reader(t, readerId)
	reader.client.EnableFormat2Reader()
	var out bytes.Buffer
	if info, err := reader.client.Repo(writer.world.repoId).ReadHead(ctx, &EvsReadArgs{Path: path, Fresh: true}, &out); info != nil ||
		!errors.Is(err, ErrEvsVersionIgnored) || out.Len() != 0 {
		t.Fatalf("revoked publisher remained visible: %+v, %v, %d bytes", info, err, out.Len())
	}
	alarms := reader.eventsOf(SidecarEventEvsAlarm)
	if len(alarms) != 1 || alarms[0].EvsAlarm != SidecarEvsAlarmTamper ||
		alarms[0].SidecarId == nil || *alarms[0].SidecarId != writerId || alarms[0].Path != path {
		t.Fatalf("inventory refusal did not identify the signed writer and slot: %v", alarms)
	}
}

// Supplies the standing config writer of the test view without conflating the role with a repo admin row.
type listenersEvsConfigWriterView struct {
	GkmAuthView
	configWriterId Id
}

// Matches only the config writer that the test setup marks.
func (self *listenersEvsConfigWriterView) IsConfigWriter(sidecarId Id) bool {
	return sidecarId == self.configWriterId
}

// Preserves config writer resolution when a reader checks the signed authorization pin.
func (self *listenersEvsConfigWriterView) At(pin *bridge.AuthPin) (GkmAuthView, error) {
	at, err := self.GkmAuthView.At(pin)
	if err != nil {
		return nil, err
	}
	return &listenersEvsConfigWriterView{GkmAuthView: at, configWriterId: self.configWriterId}, nil
}

// Cleanup is narrower than repo admin. A config writer can delete a revoked slot, not a parked or live one.
func TestListenersRepoCleanupOnlyForRevokedSlot(t *testing.T) {
	writer, liveId := newListenersRepoEvsWriter(t)
	publisherId := writer.world.signer.sidecarId
	repoId := writer.world.repoId
	revokedId := evsTestId("revoked listener")
	parkedId := evsTestId("parked listener")
	memberId := evsTestId("config writer member")
	config := writer.world.config
	config.rows[publisherId] = &bridge.SidecarRow{SidecarId: publisherId.Bytes(), MemberId: memberId.Bytes(), AdmittedAt: 1}
	config.rows[revokedId] = &bridge.SidecarRow{SidecarId: revokedId.Bytes(), AdmittedAt: 1, RevokedAt: 2}
	config.rows[parkedId] = &bridge.SidecarRow{SidecarId: parkedId.Bytes(), AdmittedAt: 1, ParkedAt: 2}
	view := &listenersEvsConfigWriterView{GkmAuthView: config, configWriterId: publisherId}

	check := func(state GkmAuthView, targetId Id) error {
		writes := []*EvsPathWrite{{Path: ListenersFilePath(targetId), Remove: true}}
		return checkListenersRepoWrite(state, repoId, publisherId, nil, writes, 0, aclTestNow)
	}
	if err := check(view, revokedId); err != nil {
		t.Fatalf("config writer could not clean up a revoked slot: %v", err)
	}
	for _, targetId := range []Id{liveId, parkedId} {
		if err := check(view, targetId); !errors.Is(err, ErrEvsWriteInvalid) {
			t.Errorf("config writer cleanup of a non-revoked slot: %v", err)
		}
	}
	if err := check(config, revokedId); !errors.Is(err, ErrEvsWriteInvalid) {
		t.Errorf("member without config authority cleaned up a revoked slot: %v", err)
	}
}

// The slot is attributed by the signed EVS statement, never by the inventory's self-description.
func TestListenersRepoReadChecksVerifiedSlotIdentity(t *testing.T) {
	writer, readerId := newListenersRepoEvsWriter(t)
	publisherId := writer.world.signer.sidecarId
	verified := &EvsVerifiedPath{
		Entry: &protocol.EvsEntryVersion{
			Kind:       uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE),
			Versioning: uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS),
		},
		Statement: &EvsStatement{Push: &protocol.EvsPush{SignerSidecarId: publisherId.Bytes()}},
	}
	check := func(id Id) error {
		return checkListenersRepoReadVersion(writer.world.config, writer.world.repoId, ListenersFilePath(id), verified, aclTestNow)
	}
	// either side of the format gate, and no other versioning
	for versioning, taken := range map[protocol.EvsVersioning]bool{
		protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS: true,
		protocol.EvsVersioning_EVS_VERSIONING_KEPT:        true,
		protocol.EvsVersioning_EVS_VERSIONING_INDEX:       false,
	} {
		verified.Entry.Versioning = uint32(versioning)
		if err := check(publisherId); (err == nil) != taken || (err != nil && !errors.Is(err, ErrEvsVersionIgnored)) {
			t.Fatalf("own-slot version of %s: %v", versioning, err)
		}
	}
	verified.Entry.Versioning = uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT)
	if err := check(readerId); !errors.Is(err, ErrEvsVersionIgnored) {
		t.Fatalf("a version under a different sidecar's slot: %v", err)
	}
}

// The public planner binds both the name and id to main before reading a plan. Caller versioning flags alone
// cannot skip the format-aware options that WritePaths supplies.
func TestListenersRepoPlanBindsMainRefId(t *testing.T) {
	writer, _ := newListenersRepoEvsWriter(t)
	own := ListenersFilePath(writer.world.signer.sidecarId)
	for _, test := range []struct {
		refId   Id
		options evsWriteVersioning
	}{
		{refId: evsTestId("different listeners ref"), options: &EvsWriteOptions{}},
		{refId: writer.world.refId},
	} {
		plan, err := writer.repo.PlanWrite(context.Background(), &EvsPlanArgs{
			RefName: EvsMainRefName, RefId: test.refId, Generation: 1,
			Writes: []*EvsPathWrite{{
				Path: own, Content: bytes.NewReader([]byte("private synthetic control")),
				Versioning: uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS), Options: test.options,
			}},
		})
		if plan != nil || !errors.Is(err, ErrEvsWriteInvalid) {
			t.Errorf("invalid planner request: %v, %v", plan, err)
		}
	}
	writer.world.stateLock.Lock()
	defer writer.world.stateLock.Unlock()
	if writer.world.reads != 0 {
		t.Fatalf("a refused plan read EVS: %d reads", writer.world.reads)
	}
}

// An ordinary cleanup uses the admin scope only after the signed-state check, and another device verifies withdrawal.
func TestListenersRepoOrdinaryRevokedSlotCleanupUsesAdminScope(t *testing.T) {
	publisher, readerId := newListenersRepoEvsWriter(t)
	publisherId := publisher.world.signer.sidecarId
	admin := publisher.otherWriter(t, "listeners config writer")
	adminId := admin.test.client.args.Identity().SidecarId
	admin.test.client.SetFormat2Source(func() bool { return true })
	admin.test.client.EnableFormat2Reader()
	config := publisher.world.config
	config.stateLock.Lock()
	config.rows[adminId] = &bridge.SidecarRow{
		SidecarId: adminId.Bytes(), MemberId: evsTestId("listeners owner member").Bytes(), AdmittedAt: 1,
	}
	config.stateLock.Unlock()

	path := ListenersFilePath(publisherId)
	if _, err := publisher.write(t, path, []byte("synthetic inventory to retire")); err != nil {
		t.Fatal(err)
	}

	config.stateLock.Lock()
	atWrite := &evsTestConfig{
		identityKeys: config.identityKeys, writers: slices.Clone(config.writers), readers: slices.Clone(config.readers),
		repo: config.repo, rows: config.rows,
	}
	config.rows = map[Id]*bridge.SidecarRow{
		publisherId: {SidecarId: publisherId.Bytes(), AdmittedAt: 1, RevokedAt: 2},
		adminId:     atWrite.rows[adminId],
		readerId:    atWrite.rows[readerId],
	}
	config.writers = []Id{adminId}
	config.readers = []Id{adminId, readerId}
	config.states = map[uint64]GkmAuthView{1: atWrite}
	config.pinVersion = 2
	config.stateLock.Unlock()
	view := &listenersEvsConfigWriterView{GkmAuthView: config, configWriterId: adminId}
	admin.test.client.args.Config = func() GkmAuthView { return view }

	ctx := context.Background()
	written, err := admin.repo.Write(ctx, &EvsWriteArgs{Path: path, Remove: true})
	if err != nil || written.Version != 2 {
		t.Fatalf("ordinary cleanup: %v, %v", written, err)
	}
	requestedAdmin := func() bool {
		tokens := admin.test.tokens
		tokens.stateLock.Lock()
		defer tokens.stateLock.Unlock()
		return slices.ContainsFunc(tokens.scopes, func(scopes []string) bool {
			return slices.Contains(scopes, "repo:"+publisher.world.repoId.String()+":admin")
		})
	}()
	if !requestedAdmin {
		t.Fatal("cleanup requested no admin scope")
	}

	reader := publisher.world.reader(t, readerId)
	reader.client.args.Config = func() GkmAuthView { return view }
	reader.client.EnableFormat2Reader()
	var out bytes.Buffer
	info, err := reader.client.Repo(publisher.world.repoId).ReadHead(ctx, &EvsReadArgs{Path: path, Fresh: true}, &out)
	if info != nil || !errors.Is(err, ErrEvsPathAbsent) || out.Len() != 0 ||
		len(reader.eventsOf(SidecarEventEvsAlarm)) != 0 {
		t.Fatalf("verified cleanup: %v, %v, %d bytes", info, err, out.Len())
	}
	// the viewer that held the device's list learns that a config writer removed it
	reads, err := readListenersSlots(ctx, reader.client.Repo(publisher.world.repoId), DefaultListenersSettings(), []Id{publisherId})
	if err != nil || len(reads) != 1 || !reads[0].Removed || reads[0].SidecarId != publisherId || reads[0].Signer != adminId {
		t.Fatalf("the viewer reads a cleaned up slot as %+v, %v", reads, err)
	}
}

// The viewer reads every device's list from the repo itself, which its generic views refuse, each under the push of the
// device its path names. One slot another device forged hides no other device's list.
func TestListenersViewReadsEachDevicesSlot(t *testing.T) {
	test, me := newListenersMergeTest(t)
	other, forger := test.source.otherWriter(t, "another device"), test.source.otherWriter(t, "a forger")
	otherId, forgedId := listenersMergeTestWriterId(other), evsTestId("a device that wrote nothing")
	files := map[Id][]byte{me: listenersMergeTestFile(t, me, 3000), otherId: listenersMergeTestFile(t, otherId, 8080)}
	test.write(test.source, ListenersFilePath(me), files[me])
	test.write(other, ListenersFilePath(otherId), files[otherId])
	test.write(forger, ListenersFilePath(forgedId), listenersMergeTestFile(t, forgedId, 22))
	reads, err := readListenersSlots(t.Context(), test.args.Source, DefaultListenersSettings(), nil)
	if err != nil {
		t.Fatalf("read the listeners repo: %v", err)
	}
	found := 0
	for _, read := range reads {
		want, wrote := files[read.SidecarId]
		if !wrote {
			if 0 < len(read.Data) && read.Signer == read.SidecarId {
				t.Errorf("a forged slot reads as its device's own: %+v", read)
			}
			continue
		}
		found += 1
		if read.Kept || read.Refused || read.Removed || read.Signer != read.SidecarId || !bytes.Equal(read.Data, want) {
			t.Errorf("%s's slot reads %+v", read.SidecarId, read)
		}
	}
	if found != len(files) {
		t.Fatalf("the viewer reads %d of %d devices' lists", found, len(files))
	}
}

// A generic view that doesn't check listener attribution cannot surface metadata or copy unverified inventory.
func TestListenersRepoGenericViewsRefuseBeforeRead(t *testing.T) {
	writer, _ := newListenersRepoEvsWriter(t)
	ctx := context.Background()
	read := &EvsReadArgs{Path: ListenersFilePath(writer.world.signer.sidecarId)}
	for _, check := range []struct {
		name string
		run  func() error
	}{
		{name: "list", run: func() error {
			_, err := writer.repo.List(ctx, &EvsReadArgs{Path: "s"})
			return err
		}},
		{name: "history", run: func() error {
			_, err := writer.repo.History(ctx, read)
			return err
		}},
		{name: "provenance", run: func() error {
			_, err := writer.repo.Provenance(ctx, read)
			return err
		}},
		{name: "lookup", run: func() error {
			_, err := writer.repo.Lookup(ctx, &EvsLookupArgs{Path: read.Path, Remove: true})
			return err
		}},
		{name: "streams", run: func() error {
			_, err := writer.repo.ReadStreams(ctx, []*EvsStreamRead{{RefId: writer.world.refId}})
			return err
		}},
		{name: "export", run: func() error {
			_, err := writer.repo.Export(ctx, &EvsExportArgs{Dir: t.TempDir()})
			return err
		}},
	} {
		if err := check.run(); !errors.Is(err, ErrListenersRepoViewNotBuilt) {
			t.Errorf("%s: %v", check.name, err)
		}
	}
	writer.world.stateLock.Lock()
	defer writer.world.stateLock.Unlock()
	if writer.world.reads != 0 {
		t.Fatalf("unused view reached the storage service: %d reads", writer.world.reads)
	}
}

// Startup without signed config, or without a known repo row, cannot silently take an ordinary read route.
func TestListenersRepoUnclassifiedViewsFailBeforeIo(t *testing.T) {
	for _, configAvailable := range []bool{false, true} {
		writer, _ := newListenersRepoEvsWriter(t)
		if configAvailable {
			writer.world.config.repo = nil
		} else {
			writer.test.client.args.Config = nil
		}

		ctx := context.Background()
		dir := filepath.Join(t.TempDir(), "not-created")
		if _, err := writer.repo.Export(ctx, &EvsExportArgs{Dir: dir}); !errors.Is(err, ErrEvsNoConfig) {
			t.Errorf("export with config available %t: %v", configAvailable, err)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("an unclassified export touched the target: %v", err)
		}
		var out bytes.Buffer
		path := ListenersFilePath(writer.world.signer.sidecarId)
		if _, err := writer.repo.ReadHead(ctx, &EvsReadArgs{Path: path}, &out); !errors.Is(err, ErrEvsNoConfig) {
			t.Errorf("head with config available %t: %v", configAvailable, err)
		}
		if _, err := writer.repo.ReadVersion(ctx, &EvsReadArgs{Path: path, Version: 1}, &out); !errors.Is(err, ErrEvsNoConfig) {
			t.Errorf("version with config available %t: %v", configAvailable, err)
		}
		writer.world.stateLock.Lock()
		readCount := writer.world.reads
		writer.world.stateLock.Unlock()
		if readCount != 0 || out.Len() != 0 {
			t.Errorf("an unclassified read reached EVS or returned bytes: %d reads, %d bytes", readCount, out.Len())
		}
	}
}

// The same normal listing and file read keep working with a verified ordinary repo.
func TestListenersRepoViewGateLeavesKnownGeneralRepoUnchanged(t *testing.T) {
	writer := newEvsTestWriter(t)
	path := "example.txt"
	want := []byte("synthetic ordinary file")
	if _, err := writer.write(t, path, want); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	listing, err := writer.repo.List(ctx, &EvsReadArgs{Fresh: true})
	if err != nil || len(listing.Entries) != 1 || string(listing.Entries[0].Name) != path {
		t.Fatalf("ordinary repo listing: %v, %v", listing, err)
	}
	if got, _, err := writer.read(t, path); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ordinary repo read: %q, %v", got, err)
	}
}

// A key client that says which repo it holds a key of.
type listenersHeldKeyTestGkm struct {
	GkmClient
	heldRepoId Id
}

// Whether repoId is the one whose key is held.
func (self *listenersHeldKeyTestGkm) RepoKeyHeld(repoId Id) (bool, <-chan struct{}) {
	return repoId == self.heldRepoId, nil
}

// A read that lacks a key says that this device was given none yet only where it holds none of the repo: one that lacks
// a newer key than its own, or that failed on anything else, says what it failed on.
func TestListenersReadSaysWhetherAnyKeyOfTheRepoIsHeld(t *testing.T) {
	repoId, otherRepoId := NewId(), NewId()
	lacking, gone := fmt.Errorf("gen/3: %w", ErrGkmKeyMissing), errors.New("the store is gone")
	for _, test := range []struct {
		held  Id
		err   error
		noKey bool
	}{{held: otherRepoId, err: lacking, noKey: true}, {held: repoId, err: lacking}, {held: otherRepoId, err: gone}} {
		err := listenersRepoKeyError(&listenersHeldKeyTestGkm{heldRepoId: test.held}, repoId, test.err)
		if !errors.Is(err, test.err) || errors.Is(err, ErrListenersRepoNoKey) != test.noKey {
			t.Errorf("the repo's key held %t, %v: %v", test.held == repoId, test.err, err)
		}
	}
}
