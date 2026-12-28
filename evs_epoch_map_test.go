// EVS1-M2-47's tests (DESIGN-DETAILS 9.6's mapper row, FS-4's mapper half) over the stand-in evs, whose push route
// holds map parts and commits a PATH_EPOCH by 5e's rules (evs_plan_test.go): a writer that rotated maps a ref whose
// epoch is due, from the listed index, its moves each path's tokens in the new epoch with its name sealed there and the
// root first; a kill between parts resumes from the job record, uploading the rest byte-equal; a creation after the
// map's source reaches the tail; a refused tail asks again; a batched due with two sources builds nothing; a job past
// MapMaxAge is abandoned and built again; and more runs than a merge reads merge in passes, each part and its request
// the bytes a whole marshal gives (owner decision 815). evs_epoch_map_working_set_test.go holds the mapper's memory.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A writer with a small tree in epoch 1, holding a REMOVE generation 2, that rotated to it by its own write, so its
// mapper starts at once, the due being batched as every due is (QD-1046).
func newEvsTestMapperWriter(t *testing.T) *evsTestWriter {
	t.Helper()
	writer := newEvsTestWriter(t)
	evsTestMapperRotate(t, writer)
	return writer
}

// Gives writer's world newEvsTestMapperWriter's tree, generation and due.
func evsTestMapperRotate(t *testing.T, writer *evsTestWriter) {
	t.Helper()
	writer.server.uploadMs = writer.test.clock.Now().UnixMilli()
	for _, path := range []string{"a", "d/b", "d/c"} {
		if _, err := writer.write(t, path, []byte("content of "+path)); err != nil {
			t.Fatal(err)
		}
	}
	writer.gkm.newest = 2
	writer.world.generation = 2
	writer.gkm.causes[2] = GkmCauseRemove
	// a modification at the new generation: this device's EnsureWritable returned the REMOVE generation, and the push
	// crossing it recorded the due, 24 h on, as evs's commit does
	if _, err := writer.write(t, "a", []byte("a again")); err != nil {
		t.Fatal(err)
	}
	writer.world.due = &protocol.EvsPathEpoch{DueGeneration: 2, DueByMs: writer.test.clock.Now().Add(24 * time.Hour).UnixMilli()}
}

// An index of a ref's root and count files in it, each name nameByteCount long and drawn from its number, made as Walk
// visits it and never held, so a test maps tens of thousands of paths without as many pushes: exact at head, with
// nothing created after it but created.
type evsTestMapIndex struct {
	head          *EvsNameIndexHead
	count         int
	nameByteCount int
	// what CreatedAfter answers
	created []*EvsIndexedPath
}

// An index of count files exact at the writer's ref's verified head.
func newEvsTestMapIndex(t *testing.T, writer *evsTestWriter, count int, nameByteCount int) *evsTestMapIndex {
	t.Helper()
	head, err := writer.repo.readHeadAlone(context.Background(), writer.world.refId, true)
	if err != nil {
		t.Fatal(err)
	}
	return &evsTestMapIndex{
		head:  &EvsNameIndexHead{Version: head.Version, Chain: head.Chain, PathEpoch: head.Head.GetPathEpoch()},
		count: count, nameByteCount: nameByteCount,
	}
}

func (self *evsTestMapIndex) Head(ctx context.Context) (*EvsNameIndexHead, error) {
	return self.head, nil
}

// The root, then each file in number order.
func (self *evsTestMapIndex) Walk(ctx context.Context, visit func(path *EvsIndexedPath) error) error {
	if err := visit(&EvsIndexedPath{Kind: protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY}); err != nil {
		return err
	}
	for i := range self.count {
		name := fmt.Appendf(nil, "%08d", i)
		name = append(name, bytes.Repeat([]byte("x"), max(0, self.nameByteCount-len(name)))...)
		if err := visit(&EvsIndexedPath{Names: [][]byte{name}, Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE}); err != nil {
			return err
		}
	}
	return nil
}

func (self *evsTestMapIndex) CreatedAfter(ctx context.Context, version uint64) ([]*EvsIndexedPath, error) {
	return self.created, nil
}

// Interrupts the mapper immediately after a key lookup, while the rest of the writer fixture stays live.
type evsTestMapperGkm struct {
	GkmClient
	afterCurrentRepoKey func()
	afterEnsureWritable func()
	// what the lookup of the key that names are sealed under answers instead, nil for the fixture's key
	sealing func() (*EvsRepoKey, error)
}

// The key delivered between the first eligibility check and scheduling the map.
func (self *evsTestMapperGkm) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	key, err := self.GkmClient.CurrentRepoKey(ctx, repoId)
	if self.afterCurrentRepoKey != nil {
		self.afterCurrentRepoKey()
	}
	return key, err
}

// The key that names are sealed under: asked before a map is built, before each of its parts and before its commit.
func (self *evsTestMapperGkm) EnsureWritable(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	key, err := self.GkmClient.EnsureWritable(ctx, repoId)
	if self.sealing != nil {
		key, err = self.sealing()
	}
	if self.afterEnsureWritable != nil {
		self.afterEnsureWritable()
	}
	return key, err
}

// Each part is the bytes proto.Marshal gives its Signed, whose body is those it gives the EvsPathMap: a part written
// in pieces (owner decision 815) is the part a whole marshal wrote before.
func evsTestMapPartsCanonical(t *testing.T, parts [][]byte) {
	t.Helper()
	marshal := proto.MarshalOptions{Deterministic: true}
	for k, part := range parts {
		signed, pathMap, err := ParseEvsPathMap(part)
		if err != nil {
			t.Fatal(err)
		}
		body, err := marshal.Marshal(pathMap)
		if err != nil || !bytes.Equal(body, signed.GetBody()) {
			t.Errorf("part %d's body is not its map's canonical bytes: %v", k+1, err)
		}
		whole, err := marshal.Marshal(signed)
		if err != nil || !bytes.Equal(whole, part) {
			t.Errorf("part %d is not its Signed's canonical bytes: %v", k+1, err)
		}
	}
}

// Opens every move of a committed map's parts in order.
func evsTestMapMoves(t *testing.T, parts [][]byte) []*protocol.EvsPathMove {
	t.Helper()
	moves := []*protocol.EvsPathMove{}
	for _, part := range parts {
		_, pathMap, err := ParseEvsPathMap(part)
		if err != nil {
			t.Fatal(err)
		}
		moves = append(moves, pathMap.GetMoves()...)
	}
	return moves
}

// The mapper maps the ref: one PATH_EPOCH to epoch 2 with epoch 1 its source; its map moves the root first, then every
// path, each to its token path in epoch 2 from its token path in epoch 1, its name sealed in epoch 2; the files read
// after it from the source.
func TestEvsMapperMapsAndCommits(t *testing.T) {
	writer := newEvsTestMapperWriter(t)
	if err := writer.repo.TickMapper(context.Background(), writer.world.refId); err != nil {
		t.Fatalf("the tick: %v", err)
	}
	if writer.world.currentEpoch != 2 || len(writer.world.sourceEpochs) != 1 || len(writer.server.committedMap) != 1 {
		t.Fatalf("epoch %d, sources %v, %d maps", writer.world.currentEpoch, writer.world.sourceEpochs, len(writer.server.committedMap))
	}
	evsTestMapPartsCanonical(t, writer.server.committedMap[0])
	moves := evsTestMapMoves(t, writer.server.committedMap[0])
	if len(moves) != 5 || len(moves[0].GetNewTokenPath()) != 0 || len(moves[0].GetSealedName()) != 0 {
		t.Fatalf("%d moves, the first of %d components", len(moves), len(moves[0].GetNewTokenPath()))
	}
	keys := evsTestKeys(t, writer.world.repoId, 2)
	for _, path := range []string{"a", "d", "d/b", "d/c"} {
		newPath := writer.world.tokensAt(path, 2)
		found := false
		for _, move := range moves {
			tokenPath, _ := ParseEvsChangedTokenPath(move.GetNewTokenPath())
			if !tokenPath.Equal(newPath) {
				continue
			}
			found = true
			sourcePath, _ := ParseEvsChangedTokenPath(move.GetSources()[0].GetTokenPath())
			if move.GetSources()[0].GetEpoch() != 1 || !sourcePath.Equal(writer.world.tokensAt(path, 1)) {
				t.Errorf("%s's sources %v", path, move.GetSources())
			}
			_, name := evsSplitParent(path)
			opened, err := EvsNameOpen(keys.manifest, evsTestPathKey(t, writer.world.repoId, 2), newPath.Parent(), newPath.Last(), move.GetSealedName())
			if err != nil || !bytes.Equal(opened, name) {
				t.Errorf("%s's sealed name: %q %v", path, opened, err)
			}
		}
		if !found {
			t.Errorf("no move of %s", path)
		}
	}
	for i := 1; i < len(moves); i += 1 {
		previous, _ := ParseEvsChangedTokenPath(moves[i-1].GetNewTokenPath())
		next, _ := ParseEvsChangedTokenPath(moves[i].GetNewTokenPath())
		if 0 <= bytes.Compare(previous.Bytes(), next.Bytes()) {
			t.Errorf("moves out of order at %d", i)
		}
	}
	if job, err := writer.repo.loadMapJob(writer.world.refId); err != nil || job != nil {
		t.Errorf("a job left after the commit: %v %v", job, err)
	}
	if read, _, err := writer.read(t, "d/b"); err != nil || string(read) != "content of d/b" {
		t.Fatalf("d/b after the cut-over: %q %v", read, err)
	}
}

// A kill between the map's parts: the job record and the parts are on disk, and a restarted mapper uploads the rest,
// byte-equal, and commits; nothing uploaded is uploaded twice.
func TestEvsMapperResumesAfterAKill(t *testing.T) {
	writer := newEvsTestMapperWriter(t)
	writer.test.client.settings.MapPartFillByteCount = 300
	writer.test.client.settings.MapUploadCount = 1
	killed := false
	writer.server.onMapPart = func(part uint32) error {
		if part == 2 && !killed {
			killed = true
			return errors.New("killed")
		}
		return nil
	}
	writer.test.client.settings.PushRetryCount = 0
	if err := writer.repo.TickMapper(context.Background(), writer.world.refId); err == nil {
		t.Fatal("a tick past a killed part committed")
	}
	job, err := writer.repo.loadMapJob(writer.world.refId)
	if err != nil || job == nil || job.PartCount < 3 || !job.Uploaded[0] || job.Uploaded[1] {
		t.Fatalf("the job after the kill: %+v %v", job, err)
	}
	if err := writer.repo.TickMapper(context.Background(), writer.world.refId); err != nil {
		t.Fatalf("the resumed tick: %v", err)
	}
	if writer.world.currentEpoch != 2 || writer.server.partUploads[1] != 1 {
		t.Fatalf("epoch %d, part 1 uploaded %d times", writer.world.currentEpoch, writer.server.partUploads[1])
	}
}

// A replica can lose its identity after eligibility passes, while fetching the key used to schedule the map.
func TestEvsMapperWaitsWhenIdentityWithdrawnBeforeStart(t *testing.T) {
	ctx := context.Background()
	writer := newEvsTestMapperWriter(t)
	client := writer.test.client
	// This fixture has the new generation without having rotated to it itself, so it uses the spread schedule.
	client.epochs.stateLock.Lock()
	delete(client.epochs.writable, writer.world.repoId)
	client.epochs.stateLock.Unlock()
	identity := client.args.Identity()
	client.args.Identity = func() *SidecarIdentity { return identity }
	client.args.Gkm = &evsTestMapperGkm{
		GkmClient:           writer.gkm,
		afterCurrentRepoKey: func() { identity = nil },
	}
	if err := writer.repo.TickMapper(ctx, writer.world.refId); !errors.Is(err, errEvsMapperWait) {
		t.Fatalf("tick after identity withdrawal: %v", err)
	}
	if identity != nil || len(writer.server.mapParts) != 0 {
		t.Fatalf("identity %v and %d uploaded maps after withdrawal", identity, len(writer.server.mapParts))
	}
	if job, err := writer.repo.loadMapJob(writer.world.refId); err != nil || job != nil {
		t.Fatalf("job after withdrawal: %+v %v", job, err)
	}
}

// A built map survives temporary identity withdrawal and is committed once by a restored, currently authorized writer.
func TestEvsMapperKeepsJobWhenIdentityWithdrawnBeforeCommit(t *testing.T) {
	ctx := context.Background()
	writer := newEvsTestMapperWriter(t)
	client := writer.test.client
	identity := client.args.Identity()
	activeIdentity := identity
	client.args.Identity = func() *SidecarIdentity { return activeIdentity }
	keys := &evsTestMapperGkm{
		GkmClient: writer.gkm,
		afterEnsureWritable: func() {
			// the ask that the commit makes, its one part uploaded
			if writer.server.partUploads[1] == 1 {
				activeIdentity = nil
			}
		},
	}
	client.args.Gkm = keys
	refId := writer.world.refId
	posted := len(writer.server.postedStatements)
	if err := writer.repo.TickMapper(ctx, refId); !errors.Is(err, errEvsMapperWait) {
		t.Fatalf("commit after identity withdrawal: %v", err)
	}
	job, err := writer.repo.loadMapJob(refId)
	if err != nil || job == nil || job.State != evsMapJobCommitting || job.PartCount == 0 {
		t.Fatalf("job after withdrawal: %+v %v", job, err)
	}
	if activeIdentity != nil || len(writer.server.postedStatements) != posted {
		t.Fatal("the identity withdrawal did not stop the commit")
	}
	if err := writer.repo.TickMapper(ctx, refId); !errors.Is(err, errEvsMapperWait) {
		t.Fatalf("tick while the identity is unavailable: %v", err)
	}
	if pending, err := writer.repo.loadMapJob(refId); err != nil || pending == nil || pending.PathMapSha256 != job.PathMapSha256 {
		t.Fatalf("saved job changed while the commit was deferred: %+v %v", pending, err)
	}

	activeIdentity = identity
	client.args.Gkm = writer.gkm
	if err := writer.repo.TickMapper(ctx, refId); err != nil {
		t.Fatalf("resumed tick: %v", err)
	}
	if len(writer.server.postedStatements) != posted+1 || len(writer.server.committedMap) != 1 || writer.world.currentEpoch != job.PNew {
		t.Fatalf("resumed tick posted %d times, committed %d maps, reached epoch %d", len(writer.server.postedStatements)-posted, len(writer.server.committedMap), writer.world.currentEpoch)
	}
	if !bytes.Equal(EvsPathMapSha256(writer.server.committedMap[0]), mustHex(t, job.PathMapSha256)) {
		t.Fatal("the resumed tick committed a different map")
	}
	for part := 1; part <= job.PartCount; part += 1 {
		if count := writer.server.partUploads[uint32(part)]; count != 1 {
			t.Fatalf("map part %d uploaded %d times", part, count)
		}
	}
	if pending, err := writer.repo.loadMapJob(refId); err != nil || pending != nil {
		t.Fatalf("job after commit: %+v %v", pending, err)
	}
}

// Losing write eligibility after the upload drops the job. A later grant lets a new job build on the head it reads.
func TestEvsMapperDropsJobWhenWriterRemovedBeforeCommit(t *testing.T) {
	ctx := context.Background()
	writer := newEvsTestMapperWriter(t)
	client := writer.test.client
	config := writer.world.config
	writers := config.RepoWriters(writer.world.repoId)
	client.args.Gkm = &evsTestMapperGkm{
		GkmClient: writer.gkm,
		afterEnsureWritable: func() {
			// the ask that the commit makes, its one part uploaded
			if writer.server.partUploads[1] == 0 {
				return
			}
			config.stateLock.Lock()
			defer config.stateLock.Unlock()
			config.writers = nil
		},
	}
	refId := writer.world.refId
	posted := len(writer.server.postedStatements)
	if err := writer.repo.TickMapper(ctx, refId); !errors.Is(err, ErrEvsMapperNotEligible) {
		t.Fatalf("commit after writer removal: %v", err)
	}
	if len(writer.server.mapParts) != 1 || len(writer.server.postedStatements) != posted {
		t.Fatalf("writer removal after %d uploads and %d pushed statements", len(writer.server.mapParts), len(writer.server.postedStatements)-posted)
	}
	if entries, err := client.args.Store.List(evsMapJobDirectory(writer.world.repoId, refId)); err != nil || len(entries) != 0 {
		t.Fatalf("map files after writer removal: %v %v", entries, err)
	}

	config.stateLock.Lock()
	config.writers = writers
	config.stateLock.Unlock()
	client.args.Gkm = writer.gkm
	if err := writer.repo.TickMapper(ctx, refId); err != nil {
		t.Fatalf("tick after write access returned: %v", err)
	}
	if len(writer.server.postedStatements) != posted+1 || len(writer.server.committedMap) != 1 || writer.server.partUploads[1] != 2 {
		t.Fatalf("rebuilt map posted %d times, committed %d maps, uploaded its first part %d times", len(writer.server.postedStatements)-posted, len(writer.server.committedMap), writer.server.partUploads[1])
	}
}

// Every name that the store was sent in a map or in a map's tail, which none of the generations in held opens and the
// generation sealed does.
func evsTestMapNamesSealed(t *testing.T, writer *evsTestWriter, held []uint64, sealed uint64) {
	t.Helper()
	moves := []*protocol.EvsPathMove{}
	for _, parts := range writer.server.mapParts {
		for _, part := range parts {
			moves = append(moves, evsTestMapMoves(t, [][]byte{part})...)
		}
	}
	for _, commit := range writer.world.commits {
		checked, err := EvsCheckPayload(commit.parsed, commit.built.Payload)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range checked.TailMoves {
			move := &protocol.EvsPathMove{}
			if err := proto.Unmarshal(item, move); err != nil {
				t.Fatal(err)
			}
			moves = append(moves, move)
		}
	}
	named := 0
	for _, move := range moves {
		if len(move.GetSealedName()) == 0 {
			continue
		}
		named += 1
		tokenPath, err := ParseEvsTokenPath(move.GetNewTokenPath())
		if err != nil {
			t.Fatal(err)
		}
		opens := func(generation uint64) error {
			keys := evsTestKeys(t, writer.world.repoId, generation)
			_, err := EvsNameOpen(keys.manifest, keys.path, tokenPath.Parent(), tokenPath.Last(), move.GetSealedName())
			return err
		}
		for _, generation := range held {
			if opens(generation) == nil {
				t.Errorf("a name in a map opens under generation %d, which a removed device holds", generation)
			}
		}
		if err := opens(sealed); err != nil {
			t.Errorf("a name in a map under generation %d: %v", sealed, err)
		}
	}
	if named == 0 {
		t.Error("the store was sent no map's names")
	}
}

// A device that was removed holds generation 1, and the removal's generation 2 went to the others. Until the path epoch
// lands, up to a day later, new names go on under the epoch that it knows, so that it could test a guessed one; with every
// byte that the store was sent it reads none of them, only those from before its removal. The others list them all, before
// the epoch and after.
func TestARemovedDeviceReadsNoNameWrittenAfterItsRemoval(t *testing.T) {
	ctx := context.Background()
	writer := newEvsTestMapperWriter(t)
	repoId := writer.world.repoId
	for _, path := range []string{"payroll.txt", "d/new/deep.txt"} {
		if _, err := writer.write(t, path, []byte("content of "+path)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := writer.write(t, "d/c", nil); err != nil {
		t.Fatal(err)
	}
	if writer.world.currentEpoch != 1 {
		t.Fatalf("the ref at epoch %d before its map", writer.world.currentEpoch)
	}
	// every name that generation opens, of all that the store was sent
	readWith := func(generation uint64) map[string]bool {
		read := map[string]bool{}
		open := func(epoch uint64, parent EvsToken, child EvsToken, sealed []byte) {
			keys := evsTestKeys(t, repoId, generation)
			for pathEpoch := uint64(1); pathEpoch <= generation; pathEpoch += 1 {
				if name, err := EvsNameOpen(keys.manifest, evsTestPathKey(t, repoId, pathEpoch), parent, child, sealed); err == nil {
					read[string(name)] = true
				}
			}
		}
		openMove := func(move *protocol.EvsPathMove) {
			tokenPath, err := ParseEvsTokenPath(move.GetNewTokenPath())
			if err != nil {
				t.Fatal(err)
			}
			if 0 < len(move.GetSealedName()) {
				open(0, tokenPath.Parent(), tokenPath.Last(), move.GetSealedName())
			}
		}
		for _, parts := range writer.server.mapParts {
			for _, part := range parts {
				for _, move := range evsTestMapMoves(t, [][]byte{part}) {
					openMove(move)
				}
			}
		}
		for _, commit := range writer.world.commits {
			checked, err := EvsCheckPayload(commit.parsed, commit.built.Payload)
			if err != nil {
				t.Fatal(err)
			}
			for _, item := range checked.TailMoves {
				move := &protocol.EvsPathMove{}
				if err := proto.Unmarshal(item, move); err != nil {
					t.Fatal(err)
				}
				openMove(move)
			}
			for _, change := range checked.Changes {
				entry := &protocol.EvsEntryVersion{}
				if !change.WritesEntry() || proto.Unmarshal(change.EntryVersion, entry) != nil {
					continue
				}
				for _, row := range entry.GetNames().GetNames() {
					open(commit.parsed.Push.GetPathEpoch(), change.TokenPath.Last(), EvsToken(row.GetToken()), row.GetSealedName())
				}
			}
		}
		return read
	}
	before, after := []string{"a", "d", "b", "c"}, []string{"payroll.txt", "new", "deep.txt"}
	check := func(when string, written []string) {
		t.Helper()
		removed, others := readWith(1), readWith(2)
		for _, name := range before {
			if !removed[name] {
				t.Errorf("%s: a device that held generation 1 doesn't read %q, from before its removal", when, name)
			}
		}
		for _, name := range written {
			if removed[name] || !others[name] {
				t.Errorf("%s: %q, written after a removal: the removed device reads it %t, the others %t", when, name, removed[name], others[name])
			}
		}
		for path, want := range map[string]string{"": "a d payroll.txt", "d": "b new", "d/new": "deep.txt"} {
			listing, err := writer.world.reader(t, evsTestId("lister "+when+path)).client.Repo(repoId).List(ctx, &EvsReadArgs{Path: path})
			if err != nil {
				t.Fatalf("%s: the listing of %q: %v", when, path, err)
			}
			names := []string{}
			for _, entry := range listing.Entries {
				if name := string(entry.Name); name != "later.txt" {
					names = append(names, name)
				}
			}
			slices.Sort(names)
			if strings.Join(names, " ") != want {
				t.Errorf("%s: %q lists %q", when, path, names)
			}
		}
	}
	check("before the epoch", after)

	if err := writer.repo.TickMapper(ctx, writer.world.refId); err != nil {
		t.Fatalf("the map: %v", err)
	}
	if _, err := writer.write(t, "later.txt", []byte("later")); err != nil {
		t.Fatal(err)
	}
	if writer.world.currentEpoch != 2 {
		t.Fatalf("the ref at epoch %d after its map", writer.world.currentEpoch)
	}
	check("after the epoch", append(slices.Clone(after), "later.txt"))
}

// A device removed since holds generation 1, and generation 2 where a hostile rotation was made for it, which the others
// refused. No map goes out while the removal has no generation of its own, and the map then names its files under that
// one, also where one under generation 2 was begun before: of all that the store was sent, the removed device opens no
// name.
func TestEvsMapperNamesNothingForARemovedDevice(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		// whether a map under generation 2 was half uploaded when the removal came
		begun bool
	}{{name: "no map begun"}, {name: "a map begun under the older generation", begun: true}} {
		writer := newEvsTestMapperWriter(t)
		client, refId := writer.test.client, writer.world.refId
		client.settings.MapPartFillByteCount = 300
		client.settings.MapUploadCount = 1
		client.settings.PushRetryCount = 0
		keys := &evsTestMapperGkm{GkmClient: writer.gkm}
		client.args.Gkm = keys
		held := []uint64{1, 2}
		if c.begun {
			// made while the device still read: it may hold these names
			writer.server.onMapPart = func(part uint32) error {
				if part == 2 {
					return errors.New("the connection went")
				}
				return nil
			}
			if err := writer.repo.TickMapper(ctx, refId); err == nil {
				t.Fatalf("%s: the interrupted map committed", c.name)
			}
			if job, err := writer.repo.loadMapJob(refId); err != nil || job == nil || job.PNew != 2 || !job.Uploaded[0] {
				t.Fatalf("%s: the job begun: %+v %v", c.name, job, err)
			}
			writer.server.onMapPart = nil
		}
		if _, err := writer.write(t, "after the removal", []byte("new")); err != nil {
			t.Fatal(err)
		}
		// generation 2 is what this device holds and what the removed one holds too; the removal has no generation yet
		writer.server.mapParts, writer.server.partUploads = nil, nil
		posted := len(writer.server.postedStatements)
		keys.sealing = func() (*EvsRepoKey, error) { return nil, fmt.Errorf("a removal is not covered yet: %w", ErrGkmWait) }
		if err := writer.repo.TickMapper(ctx, refId); !errors.Is(err, errEvsMapperWait) || !errors.Is(err, ErrGkmWait) {
			t.Fatalf("%s: a tick while the removal has no generation: %v", c.name, err)
		}
		if len(writer.server.mapParts) != 0 || len(writer.server.postedStatements) != posted {
			t.Fatalf("%s: a map went out while the removal has no generation", c.name)
		}

		keys.sealing = func() (*EvsRepoKey, error) { return writer.gkm.key(writer.world.repoId, 3), nil }
		if err := writer.repo.TickMapper(ctx, refId); err != nil {
			t.Fatalf("%s: the tick under the removal's generation: %v", c.name, err)
		}
		if writer.world.currentEpoch != 3 {
			t.Fatalf("%s: the ref at epoch %d", c.name, writer.world.currentEpoch)
		}
		evsTestMapNamesSealed(t, writer, held, 3)
	}
}

// A removal that comes while a map's parts go out, or while its commit is prepared, ends that map: no part and no tail
// goes out under its generation from then on, and the next one is made under the removal's.
func TestEvsMapperEndsItsMapAtARemoval(t *testing.T) {
	ctx := context.Background()
	for _, committing := range []bool{false, true} {
		writer := newEvsTestMapperWriter(t)
		client, refId := writer.test.client, writer.world.refId
		client.settings.MapPartFillByteCount = 300
		client.settings.MapUploadCount = 1
		keys := &evsTestMapperGkm{GkmClient: writer.gkm}
		client.args.Gkm = keys
		sealing := uint64(2)
		keys.sealing = func() (*EvsRepoKey, error) {
			// the removal comes after the first part, or once every part is uploaded
			if job, err := writer.repo.loadMapJob(refId); err == nil && job != nil && job.PNew == 2 {
				uploaded := 0
				for _, done := range job.Uploaded {
					if done {
						uploaded += 1
					}
				}
				if !committing && uploaded == 1 || committing && uploaded == job.PartCount {
					sealing = 3
				}
			}
			return writer.gkm.key(writer.world.repoId, sealing), nil
		}
		posted := len(writer.server.postedStatements)
		if err := writer.repo.TickMapper(ctx, refId); err != nil && !errors.Is(err, errEvsMapperWait) && !errors.Is(err, errEvsMapAbandoned) {
			t.Fatalf("the tick that a removal ends, committing %t: %v", committing, err)
		}
		if sealing != 3 || len(writer.server.postedStatements) != posted {
			t.Fatalf("the map of the older generation, committing %t: sealing at %d, %d pushes", committing, sealing, len(writer.server.postedStatements)-posted)
		}
		if job, err := writer.repo.loadMapJob(refId); err != nil || job != nil && job.PNew == 2 {
			t.Fatalf("the older map's job, committing %t: %+v %v", committing, job, err)
		}
		if (writer.server.partUploads[2] != 0) != committing {
			t.Fatalf("the second part uploaded %d times, committing %t", writer.server.partUploads[2], committing)
		}
		writer.server.mapParts, writer.server.partUploads = nil, nil
		if err := writer.repo.TickMapper(ctx, refId); err != nil {
			t.Fatalf("the tick after it, committing %t: %v", committing, err)
		}
		if writer.world.currentEpoch != 3 {
			t.Fatalf("the ref at epoch %d, committing %t", writer.world.currentEpoch, committing)
		}
		evsTestMapNamesSealed(t, writer, []uint64{1, 2}, 3)
	}
}

// A creation after the map's source, before its commit, reaches the tail from the creating push's record; a tail
// refusal asks again on a new head.
func TestEvsMapperTailCoversLaterCreations(t *testing.T) {
	writer := newEvsTestMapperWriter(t)
	created := false
	writer.server.onMapPart = func(part uint32) error {
		if !created {
			created = true
			// another writer's creation between the map's source and its commit
			writer.world.push(&evsTestChange{path: "late", content: []byte("late")}, &evsTestChange{path: "", children: []string{"late"}})
		}
		return nil
	}
	writer.server.know("late")
	writer.server.pushRefusals = []*evsTestRefusal{{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{
		Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, Paths: []*protocol.EvsTokenPath{writer.world.tokensAt("late", 1).Proto()},
	}}}
	if err := writer.repo.TickMapper(context.Background(), writer.world.refId); err != nil {
		t.Fatalf("the tick: %v", err)
	}
	statement := writer.world.commits[len(writer.world.commits)-1]
	checked, err := EvsCheckPayload(statement.parsed, statement.built.Payload)
	if err != nil || writer.world.currentEpoch != 2 || len(checked.TailMoves) != 1 {
		t.Fatalf("the commit: epoch %d, %d tail moves %v", writer.world.currentEpoch, len(checked.TailMoves), err)
	}
	move := &protocol.EvsPathMove{}
	proto.Unmarshal(checked.TailMoves[0], move)
	tokenPath, _ := ParseEvsChangedTokenPath(move.GetNewTokenPath())
	if !tokenPath.Equal(writer.world.tokensAt("late", 2)) || len(move.GetSources()) != 1 || move.GetSources()[0].GetEpoch() != 1 {
		t.Errorf("the tail move %v", move)
	}
}

// §11.6's tail row: a creation costs the mapper a longer tail, never a fresh map. A tail past one part's 1 MiB, some
// thousand creations during one map's upload, goes in parts under one seal and lands the epoch: posted as one part it
// carried no payload, was refused at every try, and the epoch waited until the map was past its age. In git mode the
// seal's lease is taken. The moves ascend by new token path, one a creation.
func TestEvsMapperSendsATailPastOnePartInParts(t *testing.T) {
	for _, mode := range []protocol.EvsRefMode{protocol.EvsRefMode_EVS_REF_FILE, protocol.EvsRefMode_EVS_REF_GIT} {
		writer := newEvsTestMapperWriter(t)
		writer.world.mode = mode
		index := newEvsTestMapIndex(t, writer, 3, 16)
		const createdCount = 6
		for i := range createdCount {
			// few long names in place of some thousand short ones
			name := append(fmt.Appendf(nil, "created %d ", i), bytes.Repeat([]byte("n"), 300*1024)...)
			index.created = append(index.created, &EvsIndexedPath{Names: [][]byte{name}, Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE})
		}
		unregister := writer.test.client.RegisterNameIndex(writer.world.repoId, writer.world.refId, index)
		defer unregister()
		if err := writer.repo.TickMapper(context.Background(), writer.world.refId); err != nil {
			t.Fatalf("%s: the tick: %v", mode, err)
		}
		commit := writer.world.commits[len(writer.world.commits)-1]
		partCount := int(commit.parsed.Push.GetPartCount())
		if writer.world.currentEpoch != 2 || partCount < 2 || len(writer.server.postedParts) != partCount {
			t.Fatalf("%s: epoch %d, %d parts posted of %d", mode, writer.world.currentEpoch, len(writer.server.postedParts), partCount)
		}
		if leased := 0 < writer.server.leases; leased != (mode == protocol.EvsRefMode_EVS_REF_GIT) {
			t.Errorf("%s: the seal lease taken %t", mode, leased)
		}
		checked, _, err := EvsCheckSeal(commit.parsed, commit.built.Parts, nil)
		if err != nil || len(checked.TailMoves) != createdCount {
			t.Fatalf("%s: the committed tail: %v", mode, err)
		}
		previous := EvsTokenPath{}
		for i, item := range checked.TailMoves {
			move := &protocol.EvsPathMove{}
			if err := proto.Unmarshal(item, move); err != nil {
				t.Fatal(err)
			}
			tokenPath, err := ParseEvsChangedTokenPath(move.GetNewTokenPath())
			if err != nil || (0 < i && 0 <= previous.Compare(tokenPath)) {
				t.Errorf("%s: move %d is not past the one before it: %v", mode, i, err)
			}
			previous = tokenPath
		}
		if left, err := blobStoreOf(writer.test.client.args.Store).List(blobDirectory); err != nil || len(left) != 0 {
			t.Errorf("%s: %d spilled files left once it landed: %v", mode, len(left), err)
		}
	}
}

// Every due waits while two sources stand, building nothing (QD-1046): one this device rotated to, and one a head
// written before QD-1046 recorded blocking, which once took the third source.
func TestEvsMapperWaitsOnSources(t *testing.T) {
	for _, blocking := range []bool{false, true} {
		writer := newEvsTestMapperWriter(t)
		writer.world.cutOver(2)
		writer.world.cutOver(3)
		writer.gkm.newest = 4
		writer.gkm.causes[4] = GkmCauseRemove
		writer.test.client.epochs.noteWritable(writer.world.repoId, 4)
		writer.world.due = &protocol.EvsPathEpoch{DueGeneration: 4, DueBlocksCreation: blocking, DueByMs: writer.test.clock.Now().UnixMilli()}
		if err := writer.repo.TickMapper(context.Background(), writer.world.refId); !errors.Is(err, errEvsMapperWait) {
			t.Fatalf("a due with two sources, recorded blocking %t: %v", blocking, err)
		}
		if job, _ := writer.repo.loadMapJob(writer.world.refId); job != nil || 0 < len(writer.server.mapParts) {
			t.Fatalf("a map built while two sources stand, the due recorded blocking %t", blocking)
		}
	}
}

// A job whose parts passed MapMaxAge is abandoned and the map built again, under another hash.
func TestEvsMapperAbandonsAnOldJob(t *testing.T) {
	writer := newEvsTestMapperWriter(t)
	writer.server.onMapPart = func(part uint32) error { return errors.New("down") }
	writer.test.client.settings.PushRetryCount = 0
	writer.repo.TickMapper(context.Background(), writer.world.refId)
	first, err := writer.repo.loadMapJob(writer.world.refId)
	if err != nil || first == nil {
		t.Fatalf("no job: %v", err)
	}
	writer.server.onMapPart = nil
	writer.test.clock.advance(21 * time.Hour)
	if err := writer.repo.TickMapper(context.Background(), writer.world.refId); err != nil {
		t.Fatalf("the tick past MapMaxAge: %v", err)
	}
	if writer.world.currentEpoch != 2 || len(writer.server.committedMap) != 1 ||
		bytes.Equal(EvsPathMapSha256(writer.server.committedMap[0]), mustHex(t, first.PathMapSha256)) {
		t.Fatalf("epoch %d, the old map committed", writer.world.currentEpoch)
	}
}

// The moves sort on disk (QD-641): runs small enough that the map's five moves span several, merged into several
// parts, every move present once, ascending by new token path within and across parts, the root first; and no run
// is left on disk once the parts are.
func TestEvsMapperSortsOnDisk(t *testing.T) {
	writer := newEvsTestMapperWriter(t)
	writer.test.client.settings.MapPartFillByteCount = 300
	if err := writer.repo.TickMapper(context.Background(), writer.world.refId); err != nil {
		t.Fatalf("the tick: %v", err)
	}
	if len(writer.server.committedMap) != 1 || len(writer.server.committedMap[0]) < 3 {
		t.Fatalf("%d maps, %d parts", len(writer.server.committedMap), len(writer.server.committedMap[0]))
	}
	evsTestMapPartsCanonical(t, writer.server.committedMap[0])
	moves := evsTestMapMoves(t, writer.server.committedMap[0])
	if len(moves) != 5 || len(moves[0].GetNewTokenPath()) != 0 {
		t.Fatalf("%d moves", len(moves))
	}
	for i := 1; i < len(moves); i += 1 {
		previous, _ := ParseEvsChangedTokenPath(moves[i-1].GetNewTokenPath())
		next, _ := ParseEvsChangedTokenPath(moves[i].GetNewTokenPath())
		if 0 <= bytes.Compare(previous.Bytes(), next.Bytes()) {
			t.Errorf("moves out of order at %d", i)
		}
	}
	entries, err := writer.test.client.args.Store.List(evsMapJobDirectory(writer.world.repoId, writer.world.refId))
	if err != nil || len(entries) != 0 {
		t.Fatalf("%d files left beside the job: %v", len(entries), err)
	}
}

// A map of more runs than one merge reads (evsMapMergeRunCount) merges them in passes: sixty paths in runs of one or
// two moves, every move present once, ascending by new token path within and across parts. Once built, the job's
// directory holds its record and its parts, no run, and no part's moves are left spilled; each part's request is its
// canonical bytes, streamed with its exact Content-Length as the protobuf type (owner decision 815).
func TestEvsMapperMergesManyRunsInPasses(t *testing.T) {
	writer := newEvsTestMapperWriter(t)
	writer.test.client.settings.MapPartFillByteCount = 300
	const pathCount = 60
	unregister := writer.test.client.RegisterNameIndex(writer.world.repoId, writer.world.refId, newEvsTestMapIndex(t, writer, pathCount, 16))
	defer unregister()
	store := writer.test.client.args.Store
	directory := evsMapJobDirectory(writer.world.repoId, writer.world.refId)
	var built sync.Once
	writer.server.onMapPart = func(part uint32) error {
		built.Do(func() {
			entries, err := store.List(directory)
			if err != nil {
				t.Errorf("listing the job: %v", err)
			}
			for _, entry := range entries {
				if name := strings.TrimPrefix(entry.Name, directory); name != "job" && !strings.HasPrefix(name, "part/") {
					t.Errorf("%s beside the built job", name)
				}
			}
			if spilled, err := blobStoreOf(store).List(blobDirectory); err != nil || len(spilled) != 0 {
				t.Errorf("%d spilled files once built: %v", len(spilled), err)
			}
		})
		return nil
	}
	var requests atomic.Int32
	server := writer.server
	writer.test.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/path-epoch") {
			requests.Add(1)
			body, err := io.ReadAll(request.Body)
			mapRequest := &protocol.EvsPathMapRequest{}
			if err == nil {
				err = proto.Unmarshal(body, mapRequest)
			}
			canonical, _ := proto.MarshalOptions{Deterministic: true}.Marshal(mapRequest)
			if err != nil || !bytes.Equal(canonical, body) || request.ContentLength != int64(len(body)) ||
				request.Header.Get("Content-Type") != evsHttpContentType {
				t.Errorf("a part's request of %d bytes, Content-Length %d, type %q, canonical %t: %v", len(body),
					request.ContentLength, request.Header.Get("Content-Type"), bytes.Equal(canonical, body), err)
			}
			request.Body = io.NopCloser(bytes.NewReader(body))
		}
		server.ServeHTTP(response, request)
	})})
	if err := writer.repo.TickMapper(context.Background(), writer.world.refId); err != nil {
		t.Fatalf("the tick: %v", err)
	}
	if len(writer.server.committedMap) != 1 || int(requests.Load()) != len(writer.server.committedMap[0]) {
		t.Fatalf("%d maps, %d requests", len(writer.server.committedMap), requests.Load())
	}
	parts := writer.server.committedMap[0]
	evsTestMapPartsCanonical(t, parts)
	moves := evsTestMapMoves(t, parts)
	if len(moves) != pathCount+1 || len(moves[0].GetNewTokenPath()) != 0 {
		t.Fatalf("%d moves in %d parts", len(moves), len(parts))
	}
	for i := 1; i < len(moves); i += 1 {
		previous, _ := ParseEvsChangedTokenPath(moves[i-1].GetNewTokenPath())
		next, _ := ParseEvsChangedTokenPath(moves[i].GetNewTokenPath())
		if 0 <= bytes.Compare(previous.Bytes(), next.Bytes()) {
			t.Errorf("moves out of order at %d", i)
		}
	}
}

// MapUploadCount parts at once: with four, a part waits at evs until a second one arrives beside it, which an
// upload of one at a time never sends; every part goes once and the map commits. The barrier opens once, at the
// second arrival or any after it, so parts that all arrive before any of them checks still open it. One deadline
// bounds every wait and the tick: past it each part refuses at once and the tick's retries stop, so an uploader that
// sends one part at a time fails the test rather than hanging it.
func TestEvsMapperUploadsPartsAtOnce(t *testing.T) {
	writer := newEvsTestMapperWriter(t)
	writer.test.client.settings.MapPartFillByteCount = 300
	writer.test.client.settings.MapUploadCount = 4
	deadline, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var arrivedCount atomic.Int32
	second := make(chan struct{})
	var once sync.Once
	writer.server.onMapPart = func(part uint32) error {
		if 2 <= arrivedCount.Add(1) {
			once.Do(func() { close(second) })
		}
		select {
		case <-second:
			return nil
		case <-deadline.Done():
			return errors.New("no second part arrived beside the first")
		}
	}
	if err := writer.repo.TickMapper(deadline, writer.world.refId); err != nil {
		t.Fatalf("the tick: %v", err)
	}
	if writer.world.currentEpoch != 2 {
		t.Fatalf("epoch %d", writer.world.currentEpoch)
	}
	for part, count := range writer.server.partUploads {
		if count != 1 {
			t.Errorf("part %d uploaded %d times", part, count)
		}
	}
}

// A git-mode ref maps as a file-mode one and commits on its tip: an attempt that loses the tip to another push answers
// 409 NON_FAST_FORWARD, and the next attempt takes the seal lease before it posts, then commits on the new tip.
func TestEvsMapperGitModeTakesTheLeaseAfterALostTip(t *testing.T) {
	writer := newEvsTestMapperWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	landed := false
	writer.server.onPush = func(statement *EvsStatement) {
		if landed || statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) == 0 {
			return
		}
		landed = true
		// another device's push takes the tip between the mapper's head read and its post
		writer.world.push(&evsTestChange{path: "a", content: []byte("a on the tip")})
	}
	if err := writer.repo.TickMapper(context.Background(), writer.world.refId); err != nil {
		t.Fatalf("the tick: %v", err)
	}
	if !landed || writer.world.currentEpoch != 2 || writer.server.leases != 1 {
		t.Fatalf("landed %v, epoch %d, %d leases", landed, writer.world.currentEpoch, writer.server.leases)
	}
	commit := writer.world.commits[len(writer.world.commits)-1]
	if commit.parsed.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) == 0 ||
		commit.parsed.Push.GetBaseVersion() != uint64(len(writer.world.commits)-1) ||
		protocol.EvsRefMode(commit.parsed.Push.GetRefMode()) != protocol.EvsRefMode_EVS_REF_GIT {
		t.Fatalf("the commit: %v", commit.parsed.Push)
	}
}

// A ref evs refuses a map, 409 REF_MODE as for an IMMUTABLE tag: the job goes and nothing more is mapped there
// through that generation.
func TestEvsMapperStopsOnARefModeRefusal(t *testing.T) {
	writer := newEvsTestMapperWriter(t)
	writer.server.pushRefusals = []*evsTestRefusal{{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{
		Code: protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE,
	}}}
	if err := writer.repo.TickMapper(context.Background(), writer.world.refId); !errors.Is(err, ErrEvsMapperNotEligible) {
		t.Fatalf("the refused tick: %v", err)
	}
	if job, _ := writer.repo.loadMapJob(writer.world.refId); job != nil {
		t.Fatal("a job left after REF_MODE")
	}
	parts := len(writer.server.partUploads)
	if err := writer.repo.TickMapper(context.Background(), writer.world.refId); !errors.Is(err, ErrEvsMapperNotEligible) {
		t.Fatalf("the next tick: %v", err)
	}
	if len(writer.server.partUploads) != parts || 1 < writer.world.currentEpoch {
		t.Fatalf("the mapper mapped again after REF_MODE: %d parts then %d, epoch %d", parts, len(writer.server.partUploads), writer.world.currentEpoch)
	}
}

// A verified head that shows a due asks the mapper's loop for a tick, once per head version and not while that ref's
// tick runs; a new generation asks one for each pinned ref of the repo.
func TestEvsMapperWakesOnAVerifiedHead(t *testing.T) {
	writer := newEvsTestMapperWriter(t)
	mapper := writer.test.client.mapper()
	drain := func() []evsRefKey {
		keys := []evsRefKey{}
		for {
			select {
			case key := <-mapper.wakeups:
				keys = append(keys, key)
			default:
				return keys
			}
		}
	}
	drain()
	if _, err := writer.repo.readHeadAlone(context.Background(), writer.world.refId, true); err != nil {
		t.Fatal(err)
	}
	if woken := drain(); len(woken) != 1 || woken[0].refId != writer.world.refId {
		t.Fatalf("woken %v by the head", woken)
	}
	if _, err := writer.repo.readHeadAlone(context.Background(), writer.world.refId, true); err != nil {
		t.Fatal(err)
	}
	if woken := drain(); len(woken) != 0 {
		t.Fatalf("woken %v by the same head again", woken)
	}
	writer.test.client.NoteGeneration(writer.world.repoId)
	if woken := drain(); len(woken) != 1 || woken[0].refId != writer.world.refId {
		t.Fatalf("woken %v by a new generation", woken)
	}
}

// The listed index is kept between ticks: a job resumed after a failed upload maps through the listing its build
// made, without listing the tree again.
func TestEvsMapperKeepsItsListingBetweenTicks(t *testing.T) {
	writer := newEvsTestMapperWriter(t)
	writer.test.client.settings.PushRetryCount = 0
	writer.server.onMapPart = func(part uint32) error { return errors.New("down") }
	if err := writer.repo.TickMapper(context.Background(), writer.world.refId); err == nil {
		t.Fatal("a tick whose upload failed committed")
	}
	mapper := writer.test.client.mapper()
	key := evsRefKey{repoId: writer.world.repoId, refId: writer.world.refId}
	listed := mapper.listed[key]
	if listed == nil {
		t.Fatal("no listing kept")
	}
	writer.server.onMapPart = nil
	// a push lands between the ticks: the job, on disk, still maps through the listing its build made
	writer.world.push(&evsTestChange{path: "a", content: []byte("a between ticks")})
	if err := writer.repo.TickMapper(context.Background(), writer.world.refId); err != nil {
		t.Fatalf("the resumed tick: %v", err)
	}
	if mapper.listed[key] != listed || writer.world.currentEpoch != 2 {
		t.Fatalf("listed again: %v, epoch %d", mapper.listed[key] != listed, writer.world.currentEpoch)
	}
}
