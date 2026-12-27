//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The vault's other writers overtake each of the first left plans of writer's writes with err.
func (self *evsTestWriter) overtake(t *testing.T, left *atomic.Int64, err error) {
	t.Helper()
	self.test.client.SetWritePlanHook(func(context.Context, *EvsWritePlan) error {
		if left.Add(-1) < 0 {
			return nil
		}
		return err
	})
	t.Cleanup(func() { self.test.client.SetWritePlanHook(nil) })
}

// PROG-3. The vault's other writers move an index file under every plan one write makes, and nothing of it was sent or
// refused. What a person, an agent's tool, an approval or a step of a machine's making then writes lands once all the
// same: no later pass makes any of these writes again, and each ended as if the store had said no.
func TestWritesOutlastTheVaultsOtherWriters(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.seed(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	device, vaultId := writer.world.signer.sidecarId, writer.world.repoId
	place := threadArchivePlace{Member: testConfigId("overtaken member"), Holder: device, Vault: vaultId}
	authority := &testMemberConfigAuthority{
		members:         map[Id]Id{device: place.Member},
		consented:       map[Id]bool{device: true},
		approvalCapable: map[Id]bool{device: true},
		vaults:          map[Id]Id{place.Member: vaultId},
	}
	deviceOf := func() (Id, error) { return device, nil }
	judged := func() (MemberHarnessConfigAuthority, error) { return authority, nil }
	vault := func(Id) MemberHarnessConfigVault { return writer.repo }
	resolve := func() (threadArchivePlace, threadArchiveRepo, error) { return place, writer.repo, nil }

	config, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{Self: deviceOf, Authority: judged, Vault: vault})
	if err != nil {
		t.Fatal(err)
	}
	enclaves, err := NewEnclaveSettingsStore(&EnclaveSettingsStoreArgs{Self: deviceOf, Authority: judged, Vault: vault})
	if err != nil {
		t.Fatal(err)
	}
	enclave, _, _ := testEnclaveSettingsFile(t, EnclaveStepVerified)
	stacks, err := NewCloudVaultStackStore(&CloudVaultStackStoreArgs{Self: deviceOf, Authority: judged, Vault: vault})
	if err != nil {
		t.Fatal(err)
	}
	stackId := NewId()
	work := []byte("a dropped thread's work")
	archive := &threadArchiveReceipt{Label: threadArchiveLabel{Place: place, Archive: NewId(), Thread: NewId(), Revision: NewId(), Inventory: sha256.Sum256(work)}}
	practices := &threadFinishPolicies{resolve: resolve, writer: func(threadArchivePlace, Id) bool { return true }}
	practice := ThreadFinishPolicy{Repository: "example.com/app", Practice: ThreadFinishMerge}
	erased, err := writer.write(t, "erased.txt", []byte("erased"))
	if err != nil {
		t.Fatal(err)
	}

	// more than one write plans
	many := int64(2*writer.test.client.settings.PushRebuildCount + 3)
	var left atomic.Int64
	writer.overtake(t, &left, errEvsIndexMoved)
	for _, step := range []struct {
		label    string
		path     string
		versions int
		write    func() error
	}{
		{label: "a file's write", path: "notes.txt", versions: 1, write: func() error {
			_, err := writer.repo.Write(ctx, &EvsWriteArgs{Path: "notes.txt", Content: strings.NewReader("notes"), Size: 5})
			return err
		}},
		{label: "an approved write", path: "CLAUDE.md", versions: 1, write: func() error {
			_, err := (&EvsWriteEffect{Repo: writer.repo, Path: "CLAUDE.md", Content: strings.NewReader("rules")}).writePaths(ctx)
			return err
		}},
		{label: "a tool's write of an approved run", path: "report.md", versions: 1, write: func() error {
			run := context.WithValue(ctx, evsExecutionCheckKey{}, func() error { return nil })
			_, err := harnessEvsWriteFile(run, writer.repo, &harnessEvsWritePlan{repoId: vaultId, path: "report.md", content: []byte("report")}, nil, false, false)
			return err
		}},
		{label: "a file's removal that its erasure begins with", path: "erased.txt", versions: 2, write: func() error {
			_, err := writer.repo.fileEraseRemove(ctx, &evsFileEraseTarget{path: "erased.txt", versions: []*EvsHistoryVersion{{Version: erased.PathVersion}}})
			return err
		}},
		{label: "a member's config", path: MemberHarnessConfigPath, versions: 1, write: func() error {
			_, err := config.Update(ctx, testMemberConfigConfirmed, func(*MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
				return []*MemberHarnessConfigEdit{{Path: []string{"record"}, Value: []byte(`{}`)}}, nil
			})
			return err
		}},
		{label: "an enclave's settings", path: EnclaveSettingsPath(enclave.EnclaveId), versions: 1, write: func() error {
			read, err := enclaves.Read(ctx, enclave.EnclaveId)
			if err != nil {
				return err
			}
			_, err = enclaves.Write(ctx, read, enclave)
			return err
		}},
		{label: "a cloud stack's record", path: CloudStackPath(stackId), versions: 1, write: func() error {
			read, err := stacks.Read(ctx, stackId)
			if err != nil {
				return err
			}
			_, err = stacks.Write(ctx, read, testCloudStackRecord(stackId, device))
			return err
		}},
		{label: "a dropped thread's archive", path: archive.path(), versions: 1, write: func() error {
			return archive.create(ctx, resolve, work, func() error { return nil })
		}},
		{label: "a repository's way to finish", path: threadPracticePath(practice.Repository), versions: 1, write: func() error {
			return practices.writePractice(ctx, practice)
		}},
	} {
		writer.server.know(step.path)
		left.Store(many)
		if err := step.write(); err != nil || 0 < left.Load() {
			t.Errorf("%s whose first plans were overtaken, %d of them still to come: %v", step.label, left.Load(), err)
			continue
		}
		left.Store(0)
		allowed := context.WithValue(ctx, threadArchiveAccess{}, threadArchiveAccess{repo: vaultId, path: step.path})
		if history, err := writer.repo.History(allowed, &EvsReadArgs{Path: step.path, Fresh: true}); err != nil || len(history.Versions) != step.versions {
			t.Errorf("%s left %+v, not %d versions: %v", step.label, history, step.versions, err)
		}
	}
}

// A write is overtaken as well where a read that its plan is made of was, and where evs refuses it over a parent
// directory that another writer changed, whether the write creates its path or replaces it.
func TestWritesOutlastAnOvertakenReadAndAParentsConflict(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.seed(t)
	var left atomic.Int64
	left.Store(3)
	writer.overtake(t, &left, ErrEvsReadStale)
	if _, err := writer.write(t, "kept/a.txt", []byte("one")); err != nil || 0 < left.Load() {
		t.Fatalf("a write whose reads were overtaken, %d of them still to come: %v", left.Load(), err)
	}
	parent := writer.world.tokens("kept")
	for _, path := range []string{"kept/a.txt", "kept/b.txt"} {
		writer.server.pushRefusals = nil
		for range 3 {
			writer.server.pushRefusals = append(writer.server.pushRefusals, &evsTestRefusal{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{
				Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, Paths: []*protocol.EvsTokenPath{parent.Proto()},
			}})
		}
		posted := writer.server.postCount()
		if _, err := writer.write(t, path, []byte("two")); err != nil {
			t.Fatalf("%s, refused over its directory: %v", path, err)
		}
		if count := writer.server.postCount() - posted; count != 4 {
			t.Errorf("%s took %d posts", path, count)
		}
		if read, _, err := writer.read(t, path); err != nil || string(read) != "two" {
			t.Errorf("%s reads %q: %v", path, read, err)
		}
	}
}

// Another writer's version that lands while a write is overtaken stands: the write is held to the version its caller
// read, however often it is planned, and answers that the path moved.
func TestAnOvertakenWriteIsNotMadeOverAnothers(t *testing.T) {
	for _, byBase := range []bool{false, true} {
		writer := newEvsTestWriter(t)
		writer.seed(t)
		first, err := writer.write(t, "a.txt", []byte("first"))
		if err != nil {
			t.Fatal(err)
		}
		other := writer.otherWriter(t, "racing writer")
		// the other's lands past the plans one write makes, and more are overtaken after it
		lands := writer.test.client.settings.PushRebuildCount + 3
		plans := 0
		writer.test.client.SetWritePlanHook(func(context.Context, *EvsWritePlan) error {
			plans += 1
			if plans == lands {
				if _, err := other.write(t, "a.txt", []byte("theirs")); err != nil {
					t.Error(err)
				}
			}
			if plans <= lands+2 {
				return errEvsIndexMoved
			}
			return nil
		})
		write := &EvsPathWrite{Path: "a.txt", Content: strings.NewReader("mine"), IfPushId: &first.PushId}
		if byBase {
			write.IfBaseVersion = &first.PathVersion
		} else {
			write.IfVersion = &first.PathVersion
		}
		_, err = writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{write}, insists: true})
		writer.test.client.SetWritePlanHook(nil)
		// a write on a base version says that the path moved, one held as a creation is names the path as well
		var conflict *EvsPathConflictError
		named := errors.As(err, &conflict) && len(conflict.Paths) == 1 && conflict.Paths[0] == "a.txt"
		if plans != lands || !errors.Is(err, ErrEvsPathMoved) || !byBase && !named {
			t.Errorf("by base %t: a write another's version came before, after %d plans: %v", byBase, plans, err)
		}
		if read, _, err := writer.read(t, "a.txt"); err != nil || string(read) != "theirs" {
			t.Errorf("by base %t: the path reads %q: %v", byBase, read, err)
		}
	}
}

// A write that names no version is held to what its first plan found, as evs holds a plan's push to what the plan read:
// a version that another device lands while the write is overtaken stands, and the write answers a conflict naming its
// path. It went over that version, which its caller never read, whether it replaced, created or removed the path, and it
// brought back a file the other had removed.
func TestAnOvertakenWriteThatNamesNoVersionIsNotMadeOverAnothers(t *testing.T) {
	for _, c := range []struct {
		stands  bool
		content []byte
		theirs  []byte
	}{
		{stands: true, content: []byte("mine"), theirs: []byte("theirs")},
		{content: []byte("mine"), theirs: []byte("theirs")},
		{stands: true, theirs: []byte("theirs")},
		{stands: true, content: []byte("mine")},
	} {
		// the other's lands before the second plan, and past the plans of one write
		for _, lands := range []int{1, DefaultEvsSettings().PushRebuildCount + 3} {
			writer := newEvsTestWriter(t)
			writer.seed(t)
			if c.stands {
				if _, err := writer.write(t, "a.txt", []byte("first")); err != nil {
					t.Fatal(err)
				}
			}
			other := writer.otherWriter(t, "racing writer")
			plans := 0
			writer.test.client.SetWritePlanHook(func(context.Context, *EvsWritePlan) error {
				plans += 1
				if plans == lands {
					if _, err := other.write(t, "a.txt", c.theirs); err != nil {
						t.Error(err)
					}
				}
				if plans <= lands {
					return errEvsIndexMoved
				}
				return nil
			})
			_, err := writer.write(t, "a.txt", c.content)
			writer.test.client.SetWritePlanHook(nil)
			var conflict *EvsPathConflictError
			if plans < lands || !errors.As(err, &conflict) || len(conflict.Paths) != 1 || conflict.Paths[0] != "a.txt" {
				t.Errorf("%+v: a write another's version came before, after %d plans: %v", c, plans, err)
			}
			read, _, err := writer.read(t, "a.txt")
			if c.theirs == nil && !errors.Is(err, ErrEvsPathAbsent) || c.theirs != nil && err != nil || !bytes.Equal(read, c.theirs) {
				t.Errorf("%+v: the path reads %q after %d plans: %v", c, read, plans, err)
			}
		}
	}
}

// The removal of a directory lists the versionless files below it, which its caller names no version of. Where another
// device writes one of them as the removal's push goes out, evs refuses the push over that file alone, and no history
// would keep what a removal made again took away: the answer is a conflict naming the file, and its content stands.
func TestADirectorysRemovalIsNotMadeOverAnothersVersionlessFile(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.server.format2 = true
	other := writer.otherWriter(t, "racing writer")
	for _, each := range []*evsTestWriter{writer, other} {
		each.test.client.SetFormat2Source(func() bool { return true })
		each.test.client.EnableFormat2Reader()
	}
	writer.seed(t)
	put := func(each *evsTestWriter, content string) error {
		_, err := each.repo.Write(t.Context(), &EvsWriteArgs{
			Path: "out/log.bin", Content: strings.NewReader(content), Size: int64(len(content)), Versioning: EvsVersioningOff,
		})
		return err
	}
	writer.server.know("out/log.bin")
	if err := put(writer, "first"); err != nil {
		t.Fatal(err)
	}
	writer.server.raceNextPush(func() {
		if err := put(other, "theirs"); err != nil {
			t.Error(err)
		}
	})
	_, err := writer.write(t, "out", nil)
	var conflict *EvsPathConflictError
	if !errors.As(err, &conflict) || len(conflict.Paths) != 1 || conflict.Paths[0] != "out/log.bin" {
		t.Errorf("a removal that another device's write below it came before: %v", err)
	}
	if read, _, err := evsTestReadFormat2(t, writer, "out/log.bin"); err != nil || string(read) != "theirs" {
		t.Errorf("the file reads %q: %v", read, err)
	}
	// the directory asked of again, as it stands now, goes
	if _, err := writer.write(t, "out", nil); err != nil {
		t.Errorf("the removal asked again: %v", err)
	}
	if _, _, err := evsTestReadFormat2(t, writer, "out/log.bin"); !errors.Is(err, ErrEvsPathAbsent) {
		t.Errorf("the file after the removal: %v", err)
	}
}

// Another device removes the file, or the directory it is in, while a write that names no version of it is overtaken, and
// evs keeps no marker of the removal any more: it serves the path as absent, which names no version. The write is a
// conflict all the same. It took the absence for a store that had lost the file, and brought the file back.
func TestAnOvertakenWriteBringsNoRemovedFileBack(t *testing.T) {
	for _, removed := range []string{"kept/a.txt", "kept"} {
		writer := newEvsTestWriter(t)
		writer.seed(t)
		if _, err := writer.write(t, "kept/a.txt", []byte("first")); err != nil {
			t.Fatal(err)
		}
		other := writer.otherWriter(t, "racing writer")
		plans := 0
		writer.test.client.SetWritePlanHook(func(context.Context, *EvsWritePlan) error {
			if plans += 1; plans != 1 {
				return nil
			}
			if _, err := other.write(t, removed, nil); err != nil {
				t.Error(err)
			}
			evsTestServeAbsent(writer.world, "kept/a.txt", true)
			return errEvsIndexMoved
		})
		posted := writer.server.postCount()
		_, err := writer.write(t, "kept/a.txt", []byte("mine"))
		writer.test.client.SetWritePlanHook(nil)
		var conflict *EvsPathConflictError
		if !errors.As(err, &conflict) || len(conflict.Paths) != 1 || conflict.Paths[0] != "kept/a.txt" {
			t.Errorf("%s removed: a write of the file: %v", removed, err)
		}
		if count := writer.server.postCount() - posted; count != 1 {
			t.Errorf("%s removed: %d posts, the removal's among them", removed, count)
		}
	}
}

// A write overtaken at every plan ends all the same, with nothing written: one that insists after PushOvertakenCount new
// starts, and one that a later pass makes again after the plans of one.
func TestAnAlwaysOvertakenWriteEnds(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.seed(t)
	settings := writer.test.client.settings
	settings.PushOvertakenCount = 2
	plans := 0
	writer.test.client.SetWritePlanHook(func(context.Context, *EvsWritePlan) error {
		plans += 1
		return errEvsIndexMoved
	})
	defer writer.test.client.SetWritePlanHook(nil)
	if _, err := writer.write(t, "a.txt", []byte("a")); !errors.Is(err, errEvsIndexMoved) || plans != 3*(settings.PushRebuildCount+1) {
		t.Errorf("a write that insists ended after %d plans: %v", plans, err)
	}
	plans = 0
	writer.server.know("b.txt")
	_, err := writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{{Path: "b.txt", Content: bytes.NewReader([]byte("b"))}}})
	if !errors.Is(err, errEvsIndexMoved) || plans != settings.PushRebuildCount+1 {
		t.Errorf("a write that does not ended after %d plans: %v", plans, err)
	}
	for _, path := range []string{"a.txt", "b.txt"} {
		if _, _, err := writer.read(t, path); !errors.Is(err, ErrEvsPathAbsent) {
			t.Errorf("%s stands after its write ended: %v", path, err)
		}
	}
}
