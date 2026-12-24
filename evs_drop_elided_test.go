//go:build !js

// A replay past the entry versions evs withholds after a drop (evs_drop_elided.go; DESIGN-DETAILS 10.2.9's records row),
// against the stand-in evs, which zeroes them in each record as evs does: a small file's content lies in its entry
// version, so the record of every push that wrote one comes with zeros in its place. An export writes what it wrote
// before evs withheld them, refuses a zeroed entry no executed drop lists, and the checks take zeros nowhere else.

package sidecar

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// Writes each path's content in one push.
func (self *evsTestWriter) writeBeside(t *testing.T, mode uint32, contents map[string]string) {
	t.Helper()
	args := &EvsWritePathsArgs{}
	for path, content := range contents {
		self.server.know(path)
		args.Writes = append(args.Writes, &EvsPathWrite{Path: path, Content: strings.NewReader(content), Mode: mode})
	}
	if _, err := self.repo.WritePaths(t.Context(), args); err != nil {
		t.Fatal(err)
	}
}

// The newest version of path.
func (self *evsTestWriter) newest(path string) uint64 {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	return self.world.paths[path].newest
}

// Drops path's history, at once or with a week's window.
func (self *evsTestWriter) drop(t *testing.T, server *evsTestDropServer, path string, now bool) *EvsDropHistoryResult {
	t.Helper()
	server.expectPath(t, path)
	preview, err := self.repo.DropHistoryPreview(t.Context(), &EvsDropPreviewArgs{Paths: []string{path}})
	if err != nil {
		t.Fatal(err)
	}
	args := &EvsDropHistoryArgs{PreviewId: preview.PreviewId, ConfirmPath: path}
	if now {
		args.Now, args.ConfirmNow = true, EvsDropConfirmNow
	}
	result, err := self.repo.DropHistory(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// The export of the writer's world by a device that never read it before, into its own directory.
func (self *evsTestWriter) exports(t *testing.T, label string) (string, *EvsExportResult, error) {
	t.Helper()
	reader := self.provenanceReader(t, label)
	reader.client.EnableFormat2Reader()
	dir := filepath.Join(t.TempDir(), "elided.git")
	result, err := reader.client.Repo(self.world.repoId).Export(t.Context(), &EvsExportArgs{Dir: dir})
	return dir, result, err
}

// A person takes a branch out after small files' histories were dropped, one of them twice, so that the first DROP's own
// record is among those evs zeroes, and one created after other pushes. The export equals the one taken before evs
// withheld a byte: a stub for each dropped version, and everything beside them whole. An entry zeroed for no reason, or
// for a drop whose window still runs, fails it.
func TestEvsExportPastEntriesEvsWithholds(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	for _, version := range []string{"1", "2"} {
		writer.writeBeside(t, EvsGitModeExecutable, map[string]string{"notes.md": "notes " + version, "beside.md": "beside " + version})
	}
	writer.writeBeside(t, 0, map[string]string{"late.md": "late 1"})
	writer.writeBeside(t, 0, map[string]string{"late.md": "late 2", "pending.md": "pending 1"})
	first := writer.drop(t, server, "notes.md", true)
	writer.writeBeside(t, 0, map[string]string{"notes.md": "notes after a drop", "pending.md": "pending 2"})
	second := writer.drop(t, server, "notes.md", true)
	writer.drop(t, server, "late.md", true)
	writer.drop(t, server, "pending.md", false)
	hashes := evsTestEntryHashes(writer.world, "notes.md")

	_, before, err := writer.exports(t, "exporter before")
	if err != nil {
		t.Fatal(err)
	}
	writer.world.elides(t, "notes.md", writer.newest("notes.md"))
	writer.world.elides(t, "late.md", writer.newest("late.md"))
	dir, after, err := writer.exports(t, "exporter after")
	if err != nil {
		t.Fatalf("an export past entries evs withheld: %v", err)
	}
	if len(before.Refs) != 1 || len(after.Refs) != 1 || before.Refs[0].Tip != after.Refs[0].Tip {
		t.Fatalf("exported %+v before evs withheld a byte and %+v after", before.Refs, after.Refs)
	}
	evsTestGit(t, dir, "fsck", "--strict", "--no-dangling")
	show := func(rev string, path string) string {
		return evsTestGit(t, dir, "show", rev+":"+path)
	}
	// two pushes of notes.md, two of late.md, its first drop, a push, its second, late.md's and pending.md's
	revs := strings.Fields(evsTestGit(t, dir, "rev-list", "--reverse", "main"))
	if len(revs) != 9 {
		t.Fatalf("%d commits", len(revs))
	}
	for _, expected := range []struct {
		rev     int
		version uint64
		drop    *EvsDropHistoryResult
	}{{rev: 0, version: 1, drop: first}, {rev: 1, version: 2, drop: first}, {rev: 4, version: 3, drop: second}, {rev: 5, version: 4, drop: second}} {
		want := string(EvsExportDroppedStub(expected.drop.Pushes[0].DropId, hashes[expected.version]))
		if stub := show(revs[expected.rev], "notes.md"); stub != want {
			t.Errorf("version %d of notes.md exported %q, want %q", expected.version, stub, want)
		}
	}
	note := evsTestGit(t, dir, "notes", "--ref=ur", "show", revs[0])
	if unknown := strings.Count(note, "\nmode-unknown "); unknown != 1 || !strings.Contains(note, "\ndropped ") || after.Refs[0].UnknownModeCount != 6 {
		t.Errorf("%d modes noted as unknown on a commit with one dropped version, %d counted on the ref: %q", unknown, after.Refs[0].UnknownModeCount, note)
	}
	if tree := evsTestGit(t, dir, "ls-tree", revs[0]); !strings.Contains(tree, "100644 blob") || !strings.Contains(tree, "100755 blob") {
		t.Errorf("a stub is a regular file beside the executable one: %q", tree)
	}
	for rev, contents := range map[int]map[string]string{
		0: {"beside.md": "beside 1"}, 1: {"beside.md": "beside 2"}, 3: {"pending.md": "pending 1"},
		8: {"notes.md": "notes after a drop", "beside.md": "beside 2", "late.md": "late 2", "pending.md": "pending 2"},
	} {
		for path, content := range contents {
			if exported := show(revs[rev], path); exported != content {
				t.Errorf("%s at commit %d: %q, want %q", path, rev+1, exported, content)
			}
		}
	}

	for _, path := range []string{"beside.md", "pending.md", ""} {
		writer.world.elides(t, path, writer.newest(path))
		if _, _, err := writer.exports(t, "exporter of "+path); !errors.Is(err, ErrEvsEntryRefused) && !errors.Is(err, ErrEvsPushInvalid) {
			t.Errorf("an export past an entry of %q withheld for no drop: %v", path, err)
		}
		writer.world.elides(t, path, 0)
	}
	if _, _, err := writer.exports(t, "exporter at the end"); err != nil {
		t.Fatal(err)
	}
	writer.world.config.stateLock.Lock()
	writer.world.config.repo.Admins = nil
	writer.world.config.stateLock.Unlock()
	if _, _, err := writer.exports(t, "exporter who sees no admin's drop"); !errors.Is(err, ErrEvsEntryRefused) {
		t.Errorf("an export past entries withheld for drops nobody might sign: %v", err)
	}
}

// A zeroed entry, which no reader takes unless it asks, is taken as withheld and leaves every other check standing: a
// byte changed anywhere else in a record or a part fails it as before.
func TestEvsZeroedEntryIsTakenAlone(t *testing.T) {
	signer := newEvsTestSigner("writer")
	for _, changeCount := range []int{3, 1100} {
		built, whole := evsTestBuildAndCheck(t, signer, evsTestPlan(t, signer, "elided", changeCount))
		statement := built.Statement
		parts := built.Parts
		if len(parts) == 0 {
			parts = [][]byte{built.Payload}
		}
		check := func(parts [][]byte, elides bool, spool *evsChangeSpool) (*EvsCheckedPayload, error) {
			if statement.Push.GetPartCount() == 0 {
				return evsCheckPayloadOf(statement, parts[0], true, true, elides, nil)
			}
			seal, err := newEvsSealChecker(statement, len(parts), nil, true, false, true, false, spool)
			if err != nil {
				return nil, err
			}
			seal.elides = elides
			for _, part := range parts {
				if err := seal.add(part, nil); err != nil {
					return nil, err
				}
			}
			checked, _, err := seal.finish()
			return checked, err
		}
		entry := bytes.Clone(whole.Changes[1].EntryVersion)
		at := bytes.Index(parts[0], entry)
		altered := func(alter func(part []byte)) [][]byte {
			copied := append([][]byte{bytes.Clone(parts[0])}, parts[1:]...)
			alter(copied[0])
			return copied
		}
		zeroed := altered(func(part []byte) { clear(part[at : at+len(entry)]) })
		if _, err := check(zeroed, false, nil); !errors.Is(err, ErrEvsPushInvalid) {
			t.Errorf("%d changes, a zeroed entry nobody asked to take: %v", changeCount, err)
		}
		checked, err := check(zeroed, true, nil)
		if err != nil {
			t.Fatalf("%d changes, a zeroed entry: %v", changeCount, err)
		}
		for i, change := range checked.Changes {
			if change.Elided() != (i == 1) || (i != 1 && len(change.EntryVersion) == 0) {
				t.Fatalf("%d changes: change %d elided %t", changeCount, i, change.Elided())
			}
		}
		if 1 < len(built.Parts) {
			spool := newEvsChangeSpool(newEvsTestStore(t), NewBlobBudget(64*1024))
			defer spool.close()
			if _, err := check(zeroed, true, spool); err != nil {
				t.Fatal(err)
			}
			elidedCount := 0
			if err := spool.each(func(change *EvsCheckedChange) error {
				if change.Elided() {
					elidedCount += 1
				}
				return nil
			}); err != nil || elidedCount != 1 {
				t.Errorf("a spool gave %d withheld entries back: %v", elidedCount, err)
			}
		}
		metadata := bytes.Index(parts[0], evsTestBytes("sealed metadata", 32))
		if at < 0 || metadata < 0 {
			t.Fatalf("%d changes: the entry at %d, the metadata at %d", changeCount, at, metadata)
		}
		for what, alter := range map[string]func(part []byte){
			"an entry with one byte left":     func(part []byte) { clear(part[at+1 : at+len(entry)]) },
			"an entry with one byte changed":  func(part []byte) { part[at+3] ^= 1 },
			"the metadata beside zeros":       func(part []byte) { clear(part[at : at+len(entry)]); part[metadata] ^= 1 },
			"another entry changed beside it": func(part []byte) { clear(part[at : at+len(entry)]); part[at-len(entry)/2] ^= 1 },
		} {
			if _, err := check(altered(alter), true, nil); !errors.Is(err, ErrEvsPushInvalid) {
				t.Errorf("%d changes, %s: %v", changeCount, what, err)
			}
		}
	}
}
