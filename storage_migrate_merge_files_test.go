//go:build !ios_extension && !sidecar_http

// The file-shaped merges (storage-migrate-clash; §11.12's merge table's files and mailcfg rows, D-UI-6; FS-133): two
// repos on two stand-in stores, the source's merged into the destination's through this device's writes. Files: a file
// both changed keeps both, the source's beside under "(Pixel)"; a file the destination lacks is written; the same
// content is kept; a rerun writes nothing. Mailcfg: the union, the destination's record kept where both hold one, a
// mailbox that merged named again, and a record this device did not create, or whose mailbox stays behind, refusing
// the merge before it writes. The agents merge's tests are agents_merge_test.go's.

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A stand-in evs of a repo of its own, label's id: a world whose repo, main ref and config name it.
func storageMergeTestWorld(t *testing.T, label string) *evsTestWorld {
	t.Helper()
	world := newEvsTestWorld(t)
	world.repoId = evsTestId(label)
	refKey, err := NewEvsRefKey(evsTestRepoKey(world.repoId, 1))
	if err != nil {
		t.Fatal(err)
	}
	if world.refId, err = EvsRefId(refKey, EvsMainRefName); err != nil {
		t.Fatal(err)
	}
	world.config.repo = &protocol.AclRepo{RepoId: world.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL}
	return world
}

// Two repos of a merge, each on its own store, and the merge's args from the source into the destination.
type storageMergeTest struct {
	t                *testing.T
	source           *evsTestWriter
	destination      *evsTestWriter
	destinationStore *storageClashTestStore
	args             *StorageMergeArgs
}

func newStorageMergeTest(t *testing.T, kind protocol.RepoKind) *storageMergeTest {
	t.Helper()
	source, _ := storageClashTestWriter(t, storageMergeTestWorld(t, "merge source"))
	destination, destinationStore := storageClashTestWriter(t, storageMergeTestWorld(t, "merge destination"))
	return &storageMergeTest{
		t: t, source: source, destination: destination, destinationStore: destinationStore,
		args: &StorageMergeArgs{
			MigrationId: evsTestId("merge migration"), Kind: kind, Source: source.repo, Destination: destination.repo,
			Targets:     map[Id]Id{source.world.repoId: destination.world.repoId},
			SourceLabel: "Pixel", Store: newEvsTestStore(t), KeepBoth: true, Settings: DefaultStorageMergeSettings(),
		},
	}
}

// Writes content to path on writer's store, both stand-ins knowing its name.
func (self *storageMergeTest) write(writer *evsTestWriter, path string, content []byte) {
	self.t.Helper()
	self.source.server.know(path)
	self.destination.server.know(path)
	if _, err := writer.write(self.t, path, content); err != nil {
		self.t.Fatal(err)
	}
}

// Requires path to read content from the destination.
func (self *storageMergeTest) require(path string, content []byte) {
	self.t.Helper()
	got, _, err := self.destination.read(self.t, path)
	if err != nil || !bytes.Equal(got, content) {
		self.t.Fatalf("%s reads %q, %v; wanted %q", path, got, err, content)
	}
}

// The pushes the destination's store took.
func (self *storageMergeTest) posted() int {
	posted, _ := self.destination.server.sentCounts()
	return posted
}

// Merge's files row: file by file, both versions kept where both changed, the destination's own left as it was; a
// rerun after a kill takes what the last run wrote as its own and writes nothing.
func TestStorageMigrateMergeFilesKeepsBothWhereBothChanged(t *testing.T) {
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)
	test.write(test.source, "notes/report.txt", []byte("the source's report"))
	test.write(test.source, "notes/same.txt", []byte("the same on both"))
	test.write(test.source, "notes/only-source.txt", []byte("the source's alone"))
	test.write(test.source, "deep/dir/x", []byte("a file with no extension"))
	test.write(test.destination, "notes/report.txt", []byte("the destination's report"))
	test.write(test.destination, "notes/same.txt", []byte("the same on both"))
	test.write(test.destination, "notes/only-destination.txt", []byte("the destination's alone"))
	test.destination.server.know("notes/report (Pixel).txt")
	result, err := storageMergeGeneral(t.Context(), test.args)
	if err != nil {
		t.Fatal(err)
	}
	if result.Written != 2 || result.Beside != 1 || result.Kept != 1 {
		t.Fatalf("the merge: %+v", result)
	}
	test.require("notes/report.txt", []byte("the destination's report"))
	test.require("notes/report (Pixel).txt", []byte("the source's report"))
	test.require("notes/same.txt", []byte("the same on both"))
	test.require("notes/only-source.txt", []byte("the source's alone"))
	test.require("deep/dir/x", []byte("a file with no extension"))
	test.require("notes/only-destination.txt", []byte("the destination's alone"))
	posted := test.posted()
	again, err := storageMergeGeneral(t.Context(), test.args)
	if err != nil {
		t.Fatal(err)
	}
	if again.Written != 0 || again.Beside != 1 || again.Kept != 3 || test.posted() != posted {
		t.Fatalf("a rerun: %+v, %d pushes more", again, test.posted()-posted)
	}
	// a kept copy's name another file holds refuses the merge
	test.write(test.source, "notes/report.txt", []byte("the source's report, changed again"))
	if _, err := storageMergeGeneral(t.Context(), test.args); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("a kept copy over another file: %v", err)
	}
}

// Files with identical contents and differing modes survive a merge alongside one another.
func TestStorageMigrateMergeFilesKeepsDifferingFileModes(t *testing.T) {
	const filePath = "tool.sh"
	const besidePath = "tool (Pixel).sh"
	const script = "#!/bin/sh\n"
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)
	test.write(test.destination, filePath, []byte(script))
	_, err := test.source.repo.Write(t.Context(), &EvsWriteArgs{
		Path: filePath, Content: strings.NewReader(script), Size: int64(len(script)), Mode: EvsGitModeExecutable,
	})
	if err != nil {
		t.Fatal(err)
	}
	test.destination.server.know(besidePath)
	result, err := storageMergeGeneral(t.Context(), test.args)
	if err != nil || result.Beside != 1 {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	for file, mode := range map[string]uint32{filePath: EvsGitModeFile, besidePath: EvsGitModeExecutable} {
		got, info, err := test.destination.read(t, file)
		if err != nil || string(got) != script || info.Mode != mode {
			t.Fatalf("%s reads %q with metadata %+v, %v; wanted %q and mode %o", file, got, info, err, script, mode)
		}
	}
}

// A kept copy's name: the source's suffix before the extension.
func TestStorageMigrateMergeBesideName(t *testing.T) {
	for path, want := range map[string]string{
		"notes/report.txt":    "notes/report (Pixel).txt",
		"report.tar.gz":       "report.tar (Pixel).gz",
		"deep/dir/x":          "deep/dir/x (Pixel)",
		".profile":            ".profile (Pixel)",
		"notes/.config.json":  "notes/.config (Pixel).json",
		"notes/trailing.":     "notes/trailing (Pixel).",
		"notes/with space.md": "notes/with space (Pixel).md",
	} {
		if got := StorageMergeBesideName(path, "Pixel"); got != want {
			t.Errorf("%s: %q, wanted %q", path, got, want)
		}
	}
}

// A mailcfg record as its file holds it.
func storageMergeTestRecord(t *testing.T, record proto.Message) []byte {
	t.Helper()
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// Mailcfg's union: each record this device created that the destination lacks, written with its mailbox named again
// where that merged; one both hold keeping the destination's.
func TestStorageMigrateMergeMailcfgTakesTheUnion(t *testing.T) {
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_MAILCFG)
	me := test.source.world.signer.sidecarId
	merged, kept := evsTestId("source mailbox"), evsTestId("kept mailbox")
	test.args.Targets[merged] = evsTestId("destination mailbox")
	test.write(test.source, "addr/aa/sam@example.com", storageMergeTestRecord(t, &protocol.MailAddress{Mailbox: merged.Bytes(), Creator: me.Bytes()}))
	test.write(test.source, "addr/bb/ann@example.com", storageMergeTestRecord(t, &protocol.MailAddress{Mailbox: kept.Bytes(), Creator: me.Bytes()}))
	// a label paused and resumed past what one History lists
	test.source.test.client.settings.HistoryVersionCount = 2
	for range 5 {
		test.write(test.source, "burner/cc/xq7", storageMergeTestRecord(t, &protocol.MailBurner{Mailbox: merged.Bytes(), Created: 1}))
	}
	held := storageMergeTestRecord(t, &protocol.MailAddress{Mailbox: kept.Bytes(), Creator: me.Bytes(), Members: [][]byte{me.Bytes()}})
	test.write(test.destination, "addr/bb/ann@example.com", held)
	result, err := storageMergeMailcfg(t.Context(), test.args)
	if err != nil {
		t.Fatal(err)
	}
	if result.Written != 2 || result.Kept != 1 {
		t.Fatalf("the merge: %+v", result)
	}
	test.require("addr/bb/ann@example.com", held)
	test.require("addr/aa/sam@example.com", storageMergeTestRecord(t, &protocol.MailAddress{Mailbox: evsTestId("destination mailbox").Bytes(), Creator: me.Bytes()}))
	test.require("burner/cc/xq7", storageMergeTestRecord(t, &protocol.MailBurner{Mailbox: evsTestId("destination mailbox").Bytes(), Created: 1}))
}

// Mailcfg's refusals, each before anything is written: an address another device created, a record whose mailbox
// stays behind, and a path that is no record.
func TestStorageMigrateMergeMailcfgRefusesWhatWouldNotCount(t *testing.T) {
	for _, write := range map[string]func(test *storageMergeTest){
		"another creator": func(test *storageMergeTest) {
			test.write(test.source, "addr/aa/sam@example.com", storageMergeTestRecord(t, &protocol.MailAddress{
				Mailbox: evsTestId("kept mailbox").Bytes(), Creator: evsTestId("another device").Bytes(),
			}))
		},
		"a mailbox left behind": func(test *storageMergeTest) {
			behind := evsTestId("mailbox left behind")
			test.destinationStore.missing[evsUrlId(behind)] = true
			test.write(test.source, "addr/aa/sam@example.com", storageMergeTestRecord(t, &protocol.MailAddress{
				Mailbox: behind.Bytes(), Creator: test.source.world.signer.sidecarId.Bytes(),
			}))
		},
		"no record": func(test *storageMergeTest) {
			test.write(test.source, "notes.txt", []byte("not a record"))
		},
	} {
		func(t *testing.T) {
			test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_MAILCFG)
			// a record that would count, judged first, is not written either
			test.write(test.source, "addr/00/first@example.com", storageMergeTestRecord(t, &protocol.MailAddress{
				Mailbox: evsTestId("kept mailbox").Bytes(), Creator: test.source.world.signer.sidecarId.Bytes(),
			}))
			write(test)
			posted := test.posted()
			if _, err := storageMergeMailcfg(t.Context(), test.args); !errors.Is(err, ErrStorageMergeRefused) {
				t.Fatalf("the merge: %v", err)
			}
			if test.posted() != posted {
				t.Fatal("a refused merge wrote")
			}
		}(t)
	}
}

// A general repo's merge has no comparing pass, so with Compare it refuses and writes nothing.
func TestStorageMigrateMergeGeneralRefusesToCompare(t *testing.T) {
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)
	test.write(test.source, "notes/report.txt", []byte("the source's report"))
	posted := test.posted()
	args := *test.args
	args.Compare = true
	for _, forks := range [][]*StorageMigrateFork{nil, {}} {
		args.Forks = forks
		if _, err := storageMergeGeneral(t.Context(), &args); !errors.Is(err, ErrStorageMergeRefused) || test.posted() != posted {
			t.Fatalf("the merge: %v, %d pushes more", err, test.posted()-posted)
		}
	}
}

// The mailcfg merge of a device that gives its whole store over, the source knowing sisterId as another device of the
// same member.
func (self *storageMergeTest) mailcfgWhole(sisterId Id, compare bool) (*StorageMergeResult, error) {
	args := *self.args
	args.LeaveBehind, args.Compare = true, compare
	return storageMergeMailcfgOf(self.t.Context(), &args, func(creatorId Id) bool { return creatorId == sisterId })
}

// A device that gives its whole store over (decision 1347): an address of another device of the same member comes
// over as this device's own, with a label that device drew; another member's, one whose mailbox stays behind and a
// path that is no record are left out by name; an address both sides hold keeps the destination's; one taken away in
// the destination after it came over stays away; a rerun writes nothing; and a comparing pass counts and writes
// nothing.
func TestStorageMigrateMergeMailcfgWholeNamesWhatStaysBehind(t *testing.T) {
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_MAILCFG)
	me := test.source.world.signer.sidecarId
	sister := test.source.otherWriter(t, "the member's other device")
	sisterId, strangerId := sister.test.client.args.Identity().SidecarId, evsTestId("another member's device")
	merged, behind := evsTestId("source mailbox"), evsTestId("mailbox left behind")
	target := evsTestId("destination mailbox")
	test.args.Targets[merged] = target
	test.destinationStore.missing[evsUrlId(behind)] = true
	address := func(mailbox Id, creatorId Id) []byte {
		return storageMergeTestRecord(t, &protocol.MailAddress{Mailbox: mailbox.Bytes(), Creator: creatorId.Bytes()})
	}
	test.write(test.source, "addr/aa/mine@example.com", address(merged, me))
	test.write(test.source, "addr/aa/both@example.com", address(merged, me))
	test.write(test.source, "addr/bb/sister@example.com", address(merged, sisterId))
	test.write(sister, "burner/cc/xq7", storageMergeTestRecord(t, &protocol.MailBurner{Mailbox: merged.Bytes(), Created: 1}))
	test.write(test.source, "addr/dd/stranger@example.com", address(merged, strangerId))
	test.write(test.source, "addr/ee/left@example.com", address(behind, me))
	test.write(test.source, "notes.txt", []byte("not a record"))
	held := address(target, strangerId)
	test.write(test.destination, "addr/aa/both@example.com", held)
	behindNames := []string{"stranger@example.com", "left@example.com", "notes.txt"}
	slices.Sort(behindNames)
	require := func(result *StorageMergeResult, err error, written int, kept int, missing int) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		names := slices.Sorted(slices.Values(result.BehindNames))
		if result.Written != written || result.Kept != kept || result.Missing != missing || result.Behind != len(behindNames) || !slices.Equal(names, behindNames) {
			t.Fatalf("the merge: %+v; want %d written, %d kept, %d missing", result, written, kept, missing)
		}
	}
	posted := test.posted()
	result, err := test.mailcfgWhole(sisterId, true)
	require(result, err, 0, 1, 3)
	if test.posted() != posted {
		t.Fatal("the comparing pass wrote")
	}
	result, err = test.mailcfgWhole(sisterId, false)
	require(result, err, 3, 1, 0)
	test.require("addr/aa/mine@example.com", address(target, me))
	test.require("addr/bb/sister@example.com", address(target, me))
	test.require("burner/cc/xq7", storageMergeTestRecord(t, &protocol.MailBurner{Mailbox: target.Bytes(), Created: 1}))
	test.require("addr/aa/both@example.com", held)
	result, err = test.mailcfgWhole(sisterId, true)
	require(result, err, 0, 4, 0)

	// taken away since
	if _, err := test.destination.repo.WritePaths(t.Context(), &EvsWritePathsArgs{
		RefName: EvsMainRefName, Writes: []*EvsPathWrite{{Path: "addr/aa/mine@example.com", Remove: true}},
	}); err != nil {
		t.Fatal(err)
	}
	posted = test.posted()
	for _, compare := range []bool{false, true} {
		result, err = test.mailcfgWhole(sisterId, compare)
		require(result, err, 0, 4, 0)
	}
	if _, _, err := test.destination.read(t, "addr/aa/mine@example.com"); !errors.Is(err, ErrEvsPathAbsent) || test.posted() != posted {
		t.Fatalf("an address taken away came back: %v, %d pushes more", err, test.posted()-posted)
	}
}

// Without a verified state that names this device's member no record's creator can be judged, and nothing is written.
func TestStorageMigrateMergeMailcfgWholeNeedsAVerifiedMember(t *testing.T) {
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_MAILCFG)
	test.args.LeaveBehind = true
	posted := test.posted()
	if _, err := storageMergeMailcfg(t.Context(), test.args); !errors.Is(err, ErrStorageMergeRefused) || test.posted() != posted {
		t.Fatalf("the merge: %v", err)
	}
}
