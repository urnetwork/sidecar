//go:build !ios_extension && !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One write that a person's act or a step of an agent's run makes on writer's repo, and what must stand after it.
type evsTestOvertakenAct struct {
	writer  *evsTestWriter
	write   func(ctx context.Context) error
	require func(t *testing.T)
}

// A repo's writer in the format 2 gate, whose client reads format 2.
func newEvsTestOvertakenWriter(t *testing.T) *evsTestWriter {
	t.Helper()
	writer := newEvsTestWriter(t)
	writer.admitFormat2()
	return writer
}

func (self *evsTestWriter) admitFormat2() {
	self.server.format2 = true
	self.test.client.SetFormat2Source(func() bool { return true })
	self.test.client.EnableFormat2Reader()
}

// Requires the newest version of path on world's ref to be version.
func (self *evsTestWorld) requireNewest(t *testing.T, path string, version uint64) {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.paths[path]
	if state == nil || state.newest != version {
		t.Errorf("%s does not stand at version %d: %+v", path, version, state)
	}
}

// PROG-3, TOOL-4. The repo's other writers move an index file under every plan that one write makes, and evs refuses
// nothing. No later pass makes any of these writes again, so each starts over inside its one call: the act of a person
// or the step of an agent's run that made it ended with "an index file moved under its writer"
// (TestWritesOutlastTheVaultsOtherWriters holds the writes of a file, an approval and the member's own settings to the
// same).
func TestActsOutlastTheReposOtherWriters(t *testing.T) {
	mailStoreOf := func(writer *evsTestWriter) *mailEvsStore { return newMailEvsStore(writer.repo, nil, nil) }
	// a file at path, and its removal at the version it was read at, through a mailbox's store
	removal := func(t *testing.T, path string, remove func(writer *evsTestWriter, ctx context.Context, version uint64) error) *evsTestOvertakenAct {
		writer := newEvsTestWriter(t)
		writer.seed(t)
		if _, err := writer.write(t, path, []byte("held")); err != nil {
			t.Fatal(err)
		}
		_, info, err := writer.read(t, path)
		if err != nil {
			t.Fatal(err)
		}
		return &evsTestOvertakenAct{writer: writer, write: func(ctx context.Context) error { return remove(writer, ctx, info.Version) }, require: func(t *testing.T) {
			if _, _, err := writer.read(t, path); !errors.Is(err, ErrEvsPathAbsent) {
				t.Errorf("%s stands after its removal: %v", path, err)
			}
		}}
	}
	for _, c := range []struct {
		label string
		open  func(t *testing.T) *evsTestOvertakenAct
	}{
		{label: "a storage merge's copy", open: func(t *testing.T) *evsTestOvertakenAct {
			test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)
			test.write(test.source, "notes/a.txt", []byte("the source's"))
			return &evsTestOvertakenAct{writer: test.destination, write: func(ctx context.Context) error {
				result, err := storageMergeGeneral(ctx, test.args)
				if err == nil && (result.Written != 1 || result.Beside != 0) {
					t.Errorf("the merge: %+v", result)
				}
				return err
			}, require: func(t *testing.T) { test.require("notes/a.txt", []byte("the source's")) }}
		}},
		{label: "a storage merge's replay of a repo's later versions", open: func(t *testing.T) *evsTestOvertakenAct {
			test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)
			test.write(test.source, "notes/a.txt", []byte("one"))
			test.write(test.source, "notes/a.txt", []byte("two"))
			test.args.Forks = []*StorageMigrateFork{}
			return &evsTestOvertakenAct{writer: test.destination, write: func(ctx context.Context) error {
				result, err := storageMigrateReplay(ctx, test.args)
				if err == nil && (result.Written != 2 || result.Beside != 0) {
					t.Errorf("the replay: %+v", result)
				}
				return err
			}, require: func(t *testing.T) { test.require("notes/a.txt", []byte("two")) }}
		}},
		{label: "a git-lfs object a storage merge keeps", open: func(t *testing.T) *evsTestOvertakenAct {
			test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)
			writer := test.destination
			writer.admitFormat2()
			world := writer.world.otherRef(EvsLfsRefName)
			content, oid := evsTestLfsObject("kept by a merge", 300)
			writer.server.know(EvsLfsPath(oid))
			if _, err := NewEvsLfsStore(writer.repo).Put(t.Context(), oid, int64(len(content)), bytes.NewReader(content)); err != nil {
				t.Fatal(err)
			}
			// old enough for a prune to take it
			writer.test.client.settings.LfsFreshAge = 0
			return &evsTestOvertakenAct{writer: writer, write: func(ctx context.Context) error {
				return storageMergeLfsObject(ctx, test.args, EvsLfsPath(oid), &StorageMergeResult{})
			}, require: func(t *testing.T) { world.requireNewest(t, EvsLfsPath(oid), 2) }}
		}},
		{label: "a device's listeners file that a storage move extends", open: func(t *testing.T) *evsTestOvertakenAct {
			me := newEvsTestSigner("world writer").sidecarId
			path := ListenersFilePath(me)
			test := newStorageSameIdListenersTest(t, map[string]string{path: string(listenersMergeTestFile(t, me, 80))})
			test.useListenerRows()
			common, _ := test.source.world.head()
			mine := listenersMergeTestFile(t, me, 443)
			test.write(test.source, path, mine)
			head, _ := test.source.world.head()
			args := &StorageMergeArgs{
				Source: test.source.repo, Destination: test.destination.repo, Kind: protocol.RepoKind_REPO_KIND_LISTENERS,
				Forks: []*StorageMigrateFork{{
					RefId: test.source.world.refId, Kind: protocol.EvsRefKind_EVS_REF_SHARED, Mode: protocol.EvsRefMode_EVS_REF_FILE,
					Version: common, SourceVersion: head, DestinationVersion: common,
				}},
			}
			return &evsTestOvertakenAct{writer: test.destination, write: func(ctx context.Context) error {
				_, err := storageMergeListeners(ctx, args)
				return err
			}, require: func(t *testing.T) { storageSameIdRequire(t, test.destination, path, string(mine)) }}
		}},
		{label: "a git-lfs object's upload", open: func(t *testing.T) *evsTestOvertakenAct {
			lfs := newEvsTestLfsStore(t)
			content, oid := evsTestLfsObject("uploaded", 300)
			lfs.writer.server.know(EvsLfsPath(oid))
			return &evsTestOvertakenAct{writer: lfs.writer, write: func(ctx context.Context) error {
				_, err := lfs.store.Put(ctx, oid, int64(len(content)), bytes.NewReader(content))
				return err
			}, require: func(t *testing.T) { lfs.world.requireNewest(t, EvsLfsPath(oid), 1) }}
		}},
		{label: "the git-lfs objects a pushed branch needs", open: func(t *testing.T) *evsTestOvertakenAct {
			lfs := newEvsTestLfsStore(t)
			content, oid := evsTestLfsObject("needed", 300)
			object, err := lfs.put(t, oid, content)
			if err != nil {
				t.Fatal(err)
			}
			return &evsTestOvertakenAct{writer: lfs.writer, write: func(ctx context.Context) error {
				_, err := lfs.store.Touch(ctx, []*EvsLfsObject{object})
				return err
			}, require: func(t *testing.T) { lfs.world.requireNewest(t, EvsLfsPath(oid), 2) }}
		}},
		{label: "ur evs lfs window", open: func(t *testing.T) *evsTestOvertakenAct {
			lfs := newEvsTestLfsStore(t)
			lfs.writer.server.know(EvsLfsSettingsPath)
			return &evsTestOvertakenAct{writer: lfs.writer, write: func(ctx context.Context) error {
				_, err := lfs.store.SetWindow(ctx, 30)
				return err
			}, require: func(t *testing.T) { lfs.world.requireNewest(t, EvsLfsSettingsPath, 1) }}
		}},
		{label: "a mailbox's write", open: func(t *testing.T) *evsTestOvertakenAct {
			writer := newEvsTestWriter(t)
			writer.seed(t)
			writer.server.know("m/202612/00/a")
			return &evsTestOvertakenAct{writer: writer, write: func(ctx context.Context) error {
				_, err := mailStoreOf(writer).Write(ctx, []*mailStoreWrite{{Path: "m/202612/00/a", Content: []byte("sent")}})
				return err
			}, require: func(t *testing.T) {
				if read, _, err := writer.read(t, "m/202612/00/a"); err != nil || string(read) != "sent" {
					t.Errorf("the message reads %q: %v", read, err)
				}
			}}
		}},
		{label: "a kept password's removal", open: func(t *testing.T) *evsTestOvertakenAct {
			path := MailVaultPath(evsTestId("overtaken entry"))
			return removal(t, path, func(writer *evsTestWriter, ctx context.Context, version uint64) error {
				return (&mailVaultEvsStore{mailEvsStore: mailStoreOf(writer)}).Remove(ctx, path, version)
			})
		}},
		{label: "a mail address's removal", open: func(t *testing.T) *evsTestOvertakenAct {
			return removal(t, "addr/a", func(writer *evsTestWriter, ctx context.Context, version uint64) error {
				return (&mailConfigEvsStore{mailEvsStore: mailStoreOf(writer)}).Remove(ctx, "addr/a", version)
			})
		}},
		{label: "ur evs versioning", open: func(t *testing.T) *evsTestOvertakenAct {
			writer := newEvsTestOvertakenWriter(t)
			if _, err := writer.write(t, "build/out.bin", []byte("built")); err != nil {
				t.Fatal(err)
			}
			return &evsTestOvertakenAct{writer: writer, write: func(ctx context.Context) error {
				_, err := writer.repo.SetVersioning(ctx, &EvsSetVersioningArgs{Patterns: []string{"build"}, Versioning: EvsVersioningOff})
				return err
			}, require: func(t *testing.T) {
				if entry := writer.entry(t, "build/out.bin"); entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
					t.Errorf("the file's versioning is %d", entry.GetVersioning())
				}
			}}
		}},
		{label: "ur evs rekey", open: func(t *testing.T) *evsTestOvertakenAct {
			test := newRekeyTest(t)
			test.write("d/a.txt", 400)
			test.write("d/b.txt", 500)
			test.rotate(2, GkmCauseRequest)
			rekey := test.rekey()
			return &evsTestOvertakenAct{writer: test.writer, write: func(ctx context.Context) error {
				_, err := rekey.Run(ctx, &GkmRekeyRequest{RepoId: test.writer.world.repoId, Paths: []string{"d"}})
				return err
			}, require: func(t *testing.T) { test.requireRekeyed(2, "d/a.txt", "d/b.txt") }}
		}},
		{label: "ur evs repair", open: func(t *testing.T) *evsTestOvertakenAct {
			test := newEvsPrefixWriterTest(t)
			test.enableRepairs(DefaultAclPrefixSettings())
			if _, err := test.writer.write(t, "src/main.go", evsTestContent("good", 64*1024)); err != nil {
				t.Fatal(err)
			}
			test.breach("src/main.go", evsTestContent("breached", 64*1024))
			test.mirrorRef()
			pushes := 0
			return &evsTestOvertakenAct{writer: test.writer, write: func(ctx context.Context) error {
				result, err := test.writer.repo.RepairPath(ctx, nil, "src/main.go")
				if err == nil {
					pushes = result.PushCount
				}
				return err
			}, require: func(t *testing.T) {
				if pushes != 1 {
					t.Errorf("the repair made %d pushes", pushes)
				}
			}}
		}},
		{label: "a drop of a file's history", open: func(t *testing.T) *evsTestOvertakenAct {
			writer, server, capture := newEvsTestDropPusher(t)
			evsTestDropHistory(t, writer, server, "notes/plan.md", 300, 3)
			preview, err := writer.repo.DropHistoryPreview(t.Context(), &EvsDropPreviewArgs{Paths: []string{"notes/plan.md"}})
			if err != nil {
				t.Fatal(err)
			}
			return &evsTestOvertakenAct{writer: writer, write: func(ctx context.Context) error {
				_, err := writer.repo.DropHistory(ctx, &EvsDropHistoryArgs{PreviewId: preview.PreviewId, ConfirmPath: "notes/plan.md"})
				return err
			}, require: func(t *testing.T) {
				if drops := capture.drops(t); len(drops) != 1 {
					t.Errorf("%d DROP pushes", len(drops))
				}
			}}
		}},
		{label: "a card of the team's directory", open: func(t *testing.T) *evsTestOvertakenAct {
			writer := newEvsTestOvertakenWriter(t)
			writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_DIRECTORY
			world := writer.world.otherRef(DirectoryCardsRefName())
			cards, err := NewDirectoryEvsCards(&DirectoryEvsCardsArgs{Client: writer.test.client})
			if err != nil {
				t.Fatal(err)
			}
			path := DirectoryCardPath(writer.world.signer.sidecarId)
			writer.server.know(path)
			return &evsTestOvertakenAct{writer: writer, write: func(ctx context.Context) error {
				_, err := cards.PutCard(ctx, writer.world.repoId, &DirectoryCardWrite{
					PushId: NewId(), Path: path, Content: []byte("card"), AuthPin: writer.world.config.Pin(),
				})
				return err
			}, require: func(t *testing.T) { world.requireNewest(t, path, 1) }}
		}},
		{label: "a connection's sealed file", open: func(t *testing.T) *evsTestOvertakenAct {
			writer := newEvsTestWriter(t)
			writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_SECRET
			writer.world.config.repo.OwnerMemberId = evsTestId("overtaken seal owner").Bytes()
			writer.server.know(connectionFileName)
			return &evsTestOvertakenAct{writer: writer, write: func(ctx context.Context) error {
				return writeDeviceSealPaths(ctx, writer.test.client, writer.world.repoId,
					[]*deviceSealWrite{{Path: connectionFileName, Content: []byte("sealed")}}, nil)
			}, require: func(t *testing.T) { writer.world.requireNewest(t, connectionFileName, 1) }}
		}},
	} {
		act := c.open(t)
		// more than one write plans
		var left atomic.Int64
		left.Store(int64(2*act.writer.test.client.settings.PushRebuildCount + 3))
		act.writer.overtake(t, &left, errEvsIndexMoved)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		err := act.write(ctx)
		cancel()
		if err != nil || 0 < left.Load() {
			t.Errorf("%s whose first plans were overtaken, %d of them still to come: %v", c.label, left.Load(), err)
			continue
		}
		act.require(t)
	}
}

// evs refuses each push of a write over the directory above its path alone, which other writers changed.
func (self *evsTestWriter) refuseOver(directory string, count int) {
	parent := self.world.tokens(directory)
	self.server.pushRefusals = nil
	for range count {
		self.server.pushRefusals = append(self.server.pushRefusals, &evsTestRefusal{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{
			Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, Paths: []*protocol.EvsTokenPath{parent.Proto()},
		}})
	}
}

func (self *evsTestPushServer) refusalsLeft() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.pushRefusals)
}

// A push that evs refuses over the directory above its path says nothing of the path. A storage move that replays a
// repo's later versions took it for a file both stores had changed: it left a copy of the source's beside nothing, or
// asked the person about a clash nobody has. The version lands, and one that never does is the move's own error.
func TestAStorageMergeTakesNoDirectorysConflictForAClash(t *testing.T) {
	// the refusals one write meets before it ends, counted at the first pass, so that a copy beside would land at the next
	refusals := 1000
	for _, keepBoth := range []bool{false, true} {
		test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)
		test.args.KeepBoth = keepBoth
		test.args.Forks = []*StorageMigrateFork{}
		test.write(test.destination, "kept/theirs.txt", []byte("the destination's"))
		test.write(test.source, "kept/a.txt", []byte("the source's"))
		test.destination.server.know("kept/a (Pixel).txt")
		test.destination.refuseOver("kept", refusals)
		if _, err := storageMigrateReplay(t.Context(), test.args); err == nil || errors.Is(err, ErrStorageMergeConflict) || errors.Is(err, ErrStorageMergeRefused) {
			t.Errorf("keeping both %t, a version that never landed: %v", keepBoth, err)
		}
		refusals -= test.destination.server.refusalsLeft()
		test.destination.refuseOver("kept", 4)
		result, err := storageMigrateReplay(t.Context(), test.args)
		if err != nil || result.Written != 1 || result.Beside != 0 {
			t.Errorf("keeping both %t, a version refused over its directory: %+v, %v", keepBoth, result, err)
			continue
		}
		test.require("kept/a.txt", []byte("the source's"))
	}
}

// An approval's notice whose push evs refuses over the notices' directory alone has not landed, and no other write of it
// has: it stays owed, and the next pass writes it. It was taken for another device's write and given up, and the phones
// heard of the approval at the hourly repair.
func TestAnApprovalNoticeRefusedOverItsDirectoryStaysOwed(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.seed(t)
	vault := &ApprovalNoticeEvsVault{repo: writer.repo}
	path, other := approvalNoticePath(evsTestId("overtaken approval")), approvalNoticePath(evsTestId("another approval"))
	writer.server.know(path, other)
	standing, err := vault.PutNotice(t.Context(), other, 0, []byte("another"))
	if err != nil {
		t.Fatal(err)
	}
	writer.refuseOver(approvalNoticeDirectory, 1000)
	if _, err := vault.PutNotice(t.Context(), path, 0, []byte("pending")); err == nil || errors.Is(err, ErrApprovalNoticeConflict) {
		t.Errorf("a notice refused over its directory: %v", err)
	}
	if err := vault.RemoveNotice(t.Context(), other, standing); err == nil || errors.Is(err, ErrApprovalNoticeConflict) {
		t.Errorf("a removal refused over its directory: %v", err)
	}
	writer.refuseOver(approvalNoticeDirectory, 0)
	if version, err := vault.PutNotice(t.Context(), path, 0, []byte("pending")); err != nil || version != standing+1 {
		t.Errorf("the notice at the next pass: %d, %v", version, err)
	}
	if _, err := vault.PutNotice(t.Context(), path, 0, []byte("again")); !errors.Is(err, ErrApprovalNoticeConflict) {
		t.Errorf("a notice over one that stands: %v", err)
	}
}

// A device's offer of its open sessions, which the start of a watch ends without, starts over as well.
func TestAttachedOffersOutlastTheVaultsOtherWriters(t *testing.T) {
	vault := testAttachedVault(t, newTestAgentThreadEnv(t).laptop)
	insisted := map[string]bool{}
	vault.repo = &testAgentsInsistingRepo{AgentsRepoAccess: vault.repo, insisted: func(path string, insists bool) { insisted[path] = insists }}
	if err := vault.publish(t.Context(), "laptop", nil); err != nil {
		t.Fatal(err)
	}
	if insists, written := insisted[attachedFilePath(vault.place.sidecarId)]; !written || !insists {
		t.Fatalf("the offer's write, made %t, insists %t", written, insists)
	}
}
