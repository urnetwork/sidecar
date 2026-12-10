//go:build !ios_extension && !sidecar_http

// The file-shaped merges (storage-migrate-clash; §11.12's merge table's files, mailcfg and agents rows, D-UI-6,
// D-SKILL-13; FS-133): two repos on two stand-in stores, the source's merged into the destination's through this
// device's writes. Files: a file both changed keeps both, the source's beside under "(Pixel)"; a file the destination
// lacks is written; the same content is kept; a rerun writes nothing. Mailcfg: the union, the destination's record kept
// where both hold one, a mailbox that merged named again, and a record this device did not create, or whose mailbox
// stays behind, refusing the merge before it writes. Agents: the union, another agent's name taking the next free
// suffix with its card, status, summary and the cards naming it as parent.

package sidecar

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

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
	test.write(test.source, "burner/cc/xq7", storageMergeTestRecord(t, &protocol.MailBurner{Mailbox: merged.Bytes(), Created: 1}))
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
	for name, write := range map[string]func(test *storageMergeTest){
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
		t.Run(name, func(t *testing.T) {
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
		})
	}
}

// An agent's card as its file holds it.
func storageMergeTestCard(t *testing.T, name AgentName, agentId Id, parent AgentName) []byte {
	t.Helper()
	encoded, err := EncodeAgentCard(&AgentCard{
		Name: name, AgentId: agentId, SidecarId: evsTestId("agent host"), Harness: "ur-harness 1.0", Model: "a-model",
		Started: time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC), Parent: parent,
	}, DefaultSkillSettings())
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// The agents union (D-SKILL-13): another agent of a name the destination holds takes the next free suffix, its card,
// status and summary moving with it and the cards naming it as parent naming the suffix; one agent on both keeps the
// destination's files; a thread keeps its path.
func TestStorageMigrateMergeAgentsSuffixesAnotherAgentsName(t *testing.T) {
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_AGENTS)
	ana, otherAna, bob, dee := evsTestId("ana"), evsTestId("another ana"), evsTestId("bob"), evsTestId("dee")
	test.write(test.source, AgentCardPath("ana"), storageMergeTestCard(t, "ana", ana, ""))
	test.write(test.source, "status/ana.json", []byte(`{"state":"working"}`))
	test.write(test.source, "summary/ana.md", []byte("ana's summary"))
	test.write(test.source, AgentCardPath("bob"), storageMergeTestCard(t, "bob", bob, "ana"))
	test.write(test.source, AgentCardPath("dee"), storageMergeTestCard(t, "dee", dee, ""))
	test.write(test.source, "summary/dee.md", []byte("dee's summary, the source's"))
	test.write(test.source, "threads/t1/1.json", []byte("a thread's entry"))
	test.write(test.destination, AgentCardPath("ana"), storageMergeTestCard(t, "ana", otherAna, ""))
	test.write(test.destination, AgentCardPath("ana-2"), storageMergeTestCard(t, "ana-2", evsTestId("a third"), ""))
	test.write(test.destination, AgentCardPath("dee"), storageMergeTestCard(t, "dee", dee, ""))
	test.write(test.destination, "summary/dee.md", []byte("dee's summary, the destination's"))
	test.destination.server.know(AgentCardPath("ana-3"), "status/ana-3.json", "summary/ana-3.md")
	result, err := storageMergeAgents(t.Context(), test.args)
	if err != nil {
		t.Fatal(err)
	}
	if result.Written != 5 || result.Kept != 2 {
		t.Fatalf("the merge: %+v", result)
	}
	test.require(AgentCardPath("ana"), storageMergeTestCard(t, "ana", otherAna, ""))
	test.require(AgentCardPath("ana-3"), storageMergeTestCard(t, "ana-3", ana, ""))
	test.require("status/ana-3.json", []byte(`{"state":"working"}`))
	test.require("summary/ana-3.md", []byte("ana's summary"))
	test.require(AgentCardPath("bob"), storageMergeTestCard(t, "bob", bob, "ana-3"))
	test.require("summary/dee.md", []byte("dee's summary, the destination's"))
	test.require("threads/t1/1.json", []byte("a thread's entry"))
	// a rerun finds its own writes
	again, err := storageMergeAgents(t.Context(), test.args)
	if err != nil || again.Written != 0 || again.Kept != 7 {
		t.Fatalf("a rerun: %+v, %v", again, err)
	}
}
