//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// What a device holds waiting as its network's store leaves it: branches come onto its island, and what an island
// cannot take stays, is listed and comes out in files any program reads.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The mounts of a left device, whose island is another test world's repo, or takes no git push where to is nil.
type evsTestIslandMounts struct {
	*EvsMounts
	to    *EvsRepo
	asked int
}

// Counts the ask, and carries the push into the other world where one is set.
func (self *evsTestIslandMounts) carryGit(ctx context.Context, islandRepoId Id, records []*evsQueueRecord) error {
	self.asked += 1
	if self.to == nil {
		return fmt.Errorf("%w: a commit names an object that is not here", errEvsQueueGitStays)
	}
	mount, _ := self.Get(records[0].RepoId)
	return mount.carryGit(ctx, self.to, records)
}

// A device the network's store left holds one of each waiting: two branches pushed, a file and a message. The branches
// come onto its island whole, under their own oids, before any file; what an island cannot take stays, is listed, and
// comes out in files any program reads. Where the branches cannot come either, they stay and come out as a git bundle.
func TestEvsQueueOfALeftDeviceBringsItsGitPushesAndKeepsTheRest(t *testing.T) {
	for _, comes := range []bool{true, false} {
		func(t *testing.T) {
			ctx := t.Context()
			publisher := newEvsTestPublisher(t)
			receiver := newEvsTestReceiver(t, publisher)
			writer := &evsQueueTestWriter{evsTestWriter: publisher.writer, holder: &evsQueueTestHolder{
				holderId: evsTestId("left holder"), genesis: [32]byte{1},
			}}
			writer.hold(t)
			repoId, genesis := writer.world.repoId, writer.holder.genesis
			fileRef := []byte("files")
			writer.world.otherRef(fileRef).mode = protocol.EvsRefMode_EVS_REF_FILE
			writer.world.otherRef([]byte("topic"))
			writer.test.client.args.Gkm = evsTestDepositGkm(t, writer)
			writer.holder.goAway()

			dir := receiver.clone()
			tips := map[string]EvsGitOid{}
			for _, branch := range []string{"main", "topic"} {
				tips[branch] = receiver.commit(dir, map[string]string{"edit.txt": "on " + branch})
				if output, ok := receiver.push(dir, "origin", "HEAD:refs/heads/"+branch); !ok {
					t.Fatal(output)
				}
			}
			file, err := writer.writeWith(t, "entry.txt", []byte("a line"), func(args *EvsWriteArgs) { args.RefName = fileRef })
			if err != nil || file.Queued == nil {
				t.Fatalf("the file is %+v, %v", file, err)
			}
			message, err := writer.repo.Deposit(ctx, &EvsDepositArgs{Body: strings.NewReader("a message"), Size: 9})
			if err != nil || message.Queued == nil {
				t.Fatalf("the message is %+v, %v", message, err)
			}

			client := writer.test.client
			queue := client.writeQueue()
			island := &evsTestIslandMounts{EvsMounts: receiver.mounts}
			var own *evsTestPublisher
			if comes {
				own, _ = newEvsTestImporter(t)
				own.writer.server.know("edit.txt")
				island.to = own.writer.repo
			}
			func() {
				client.stateLock.Lock()
				defer client.stateLock.Unlock()
				client.localTier = island
			}()
			if err := queue.noteLeft(genesis, func(Id) (string, evsQueueLeftFate) { return "notes", evsQueueLeftGoes }); err != nil {
				t.Fatal(err)
			}
			ownGenesis := [32]byte{3}
			if records, _, err := queue.leftBehind(ownGenesis, true); err != nil || len(records) != 2 {
				t.Fatalf("on the way over %d changes stay, %v", len(records), err)
			}
			for range 2 {
				taken, err := queue.takeLeft(ctx, ownGenesis, evsQueueTestNoneGone, func(_ context.Context, repo *evsQueueLeftRepo) error {
					if repo.RepoId != repoId || repo.Name != "notes" {
						t.Errorf("the island's repo is made as %+v", repo)
					}
					return nil
				})
				if err != nil || !taken {
					t.Fatalf("the queue is taken %t, %v", taken, err)
				}
			}
			if island.asked != 1 {
				t.Errorf("the branches were brought over %d times", island.asked)
			}

			records, names, err := queue.leftBehind(ownGenesis, true)
			if err != nil {
				t.Fatal(err)
			}
			listed := []string{}
			for _, record := range records {
				item := storageLeftItemOf(record, names)
				listed = append(listed, fmt.Sprintf("%s %s %s %d", item.Kind, item.Repo, strings.Join(item.Names, ","), item.ByteCount))
			}
			want := []string{"file notes entry.txt 6", "message notes  9"}
			if comes {
				for branch, tip := range tips {
					if _, exported := own.export(branch); len(exported.Refs) != 1 || exported.Refs[0].Tip != tip {
						t.Errorf("%s stands on the island at %+v, want %v", branch, exported.Refs, tip)
					}
				}
				// nothing is left that a later start would send anywhere
				for _, branch := range []string{"main", "topic"} {
					journal, err := receiver.mount.receiver.engine.state.journal(publisher.ref(branch).refId)
					if err != nil || len(journal.Updates) != 0 {
						t.Errorf("%s keeps %d journal entries, %v", branch, len(journal.Updates), err)
					}
				}
			} else {
				want = append([]string{"git notes main 0", "git notes topic 0"}, want...)
			}
			if strings.Join(listed, "\n") != strings.Join(want, "\n") {
				t.Fatalf("what stays is\n%s\nwant\n%s", strings.Join(listed, "\n"), strings.Join(want, "\n"))
			}

			out := &storageLeftExporter{queue: queue, names: names, export: &StorageLeftExport{Dir: t.TempDir()}}
			if out.root, err = os.OpenRoot(out.export.Dir); err != nil {
				t.Fatal(err)
			}
			defer out.root.Close()
			if err := out.run(ctx, records, nil); err != nil {
				t.Fatal(err)
			}
			index, err := os.ReadFile(filepath.Join(out.export.Dir, "index.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			held := map[StorageLeftKind]string{}
			for _, line := range strings.Split(strings.TrimSpace(string(index)), "\n") {
				item := &storageLeftIndexLine{}
				if err := json.Unmarshal([]byte(line), item); err != nil || item.Error != "" || item.File == "" || item.Repo != "notes" {
					t.Fatalf("an index line is %s, %v", line, err)
				}
				held[item.Kind] = filepath.Join(out.export.Dir, filepath.FromSlash(item.File))
			}
			for kind, content := range map[StorageLeftKind]string{StorageLeftKindFile: "a line", StorageLeftKindMessage: "a message"} {
				if data, err := os.ReadFile(held[kind]); err != nil || string(data) != content {
					t.Errorf("the %s comes out as %q, %v", kind, data, err)
				}
			}
			if !comes {
				cloned := filepath.Join(t.TempDir(), "cloned")
				evsTestGit(t, filepath.Dir(cloned), "clone", "-q", "--mirror", held[StorageLeftKindGit], cloned)
				for branch, tip := range tips {
					if got := strings.TrimSpace(evsTestGit(t, cloned, "rev-parse", "refs/heads/"+branch)); got != tip.String() {
						t.Errorf("%s comes out at %s, want %s", branch, got, tip)
					}
				}
			}
			// a change that reads no more stops none of the others, and the index says why it is not there
			for _, record := range records {
				if record.Kind != EvsQueueKindDeposit && record.Kind != EvsQueueKindGit {
					evsTestSpoilQueued(t, queue, record.RepoId, record.Writes[0].Content)
				}
			}
			spoiled := &storageLeftExporter{queue: queue, names: names, export: &StorageLeftExport{Dir: t.TempDir()}}
			if spoiled.root, err = os.OpenRoot(spoiled.export.Dir); err != nil {
				t.Fatal(err)
			}
			defer spoiled.root.Close()
			if err := spoiled.run(ctx, records, nil); err != nil || spoiled.export.UnwrittenCount != 1 || len(spoiled.export.Items) != len(want) {
				t.Fatalf("the export beside a spoiled change is %+v, %v", spoiled.export, err)
			}
			if index, err = os.ReadFile(filepath.Join(spoiled.export.Dir, "index.jsonl")); err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(strings.TrimSpace(string(index)), "\n") {
				item := &storageLeftIndexLine{}
				if err := json.Unmarshal([]byte(line), item); err != nil {
					t.Fatal(err)
				}
				if item.Kind == StorageLeftKindFile {
					if item.Error == "" || item.File != "" {
						t.Errorf("the spoiled change's line is %s", line)
					}
					continue
				}
				if _, err := os.Stat(filepath.Join(spoiled.export.Dir, filepath.FromSlash(item.File))); err != nil || item.File == "" {
					t.Errorf("beside the spoiled change %s has no file: %v", line, err)
				}
			}
			// an export changes nothing here: both still wait
			if status, err := client.QueueStatus(); err != nil || status.Count != len(want) {
				t.Errorf("the queue holds %+v, %v", status, err)
			}
		}(t)
	}
}

// Leaves the first sealed chunk of a kept content with a header that does not read, as a power cut can.
func evsTestSpoilQueued(t *testing.T, queue *evsQueue, repoId Id, content *evsQueueContent) {
	t.Helper()
	store, err := queue.client.mirrorCache().repoStore(repoId)
	if err != nil {
		t.Fatal(err)
	}
	keychain, path, err := store.(*sealedStore).resolve(evsCacheSegmentName(content.Chunks[0]))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeBackendFile(keychain.instance.backend, networkFilePath(keychain.networkId, path), []byte("cut")); err != nil {
		t.Fatal(err)
	}
}

// Keys for a deposit to the writer's repo.
func evsTestDepositGkm(t *testing.T, writer *evsQueueTestWriter) GkmClient {
	t.Helper()
	key, err := evsTestRepoKey(writer.world.repoId, 1).DropKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return &mailSendCheckpointGkm{GkmClient: writer.gkm, drop: &GkmDropKey{
		RepoId: writer.world.repoId, GroupId: evsTestId("ordered group"), Generation: 1,
		Commitment: evsTestBytes("ordered commitment", 32), PublicKey: key.PublicKey().Bytes(),
		NotAfter: writer.test.clock.Now().Add(time.Hour),
	}}
}
