//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

// Erasures of paths written more often than one History answers, on real engines (§11.12's push, closure and reconcile
// rows; I-EVS-1, D-EVS-26): whoever may write a path gives it as many versions as they like, and none of that holds up
// an erasure of it. Each is stopped between two of its ERASEs, meets versions written meanwhile, and is finished by a
// device with a fresh store.

package sidecartest

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

var eraseVersionsFull = flag.Bool("erase-versions-full", false, "erase paths past History's own 1,000 versions, some 10 minutes a test, and not past a small bound")

// How many versions one History answers, how many keys an ERASE names, and how many lives a path here has, each a version
// and its removal: more than one History holds.
type eraseVersionsSize struct {
	historyVersionCount int
	portionKeyCount     int
	lifeCount           int
}

// The default settings' sizes where the run is full, and small ones otherwise.
func eraseVersionsSizeOf() *eraseVersionsSize {
	if *eraseVersionsFull {
		settings := sidecar.DefaultEvsSettings()
		return &eraseVersionsSize{historyVersionCount: settings.HistoryVersionCount, portionKeyCount: settings.ErasePortionKeyCount, lifeCount: 520}
	}
	return &eraseVersionsSize{historyVersionCount: 40, portionKeyCount: 8, lifeCount: 21}
}

// Holds a device's evs client to these.
func (self *eraseVersionsSize) limit(settings *sidecar.EvsSettings) {
	settings.HistoryVersionCount, settings.ErasePortionKeyCount = self.historyVersionCount, self.portionKeyCount
}

// A device of the world's owner under these.
func (self *eraseVersionsSize) vault(t *testing.T, world *depositWorld) (*sidecar.MailVault, *sidecar.EvsRepo, *mailVaultWorldTransport) {
	t.Helper()
	settings := sidecar.DefaultEvsSettings()
	self.limit(settings)
	return mailVaultWorldVaultOf(t, world, settings)
}

// Writes path and removes it, lifeCount times, so each life has a slot of its own, then writes it once more.
func eraseVersionsWrite(t *testing.T, repo *sidecar.EvsRepo, path string, lifeCount int) {
	t.Helper()
	write := func(content string) {
		t.Helper()
		args := &sidecar.EvsWriteArgs{Path: path, Remove: content == ""}
		if !args.Remove {
			args.Content, args.Size = strings.NewReader(content), int64(len(content))
		}
		if _, err := repo.Write(context.Background(), args); err != nil {
			t.Fatal(err)
		}
	}
	for life := range lifeCount {
		write(fmt.Sprintf("synthetic life %d", life))
		write("")
	}
	write("the standing version")
}

// Every slot a version of path names, read on a page after a page to its first version, and how many versions those are.
func eraseVersionsSlots(t *testing.T, repo *sidecar.EvsRepo, path string) (map[sidecar.Id]bool, int) {
	t.Helper()
	slotIds, versionCount := map[sidecar.Id]bool{}, 0
	args := &sidecar.EvsReadArgs{Path: path, Fresh: true}
	for {
		history, err := repo.History(context.Background(), args)
		if err != nil {
			t.Fatal(err)
		}
		for _, version := range history.Versions {
			versionCount += 1
			for _, slotId := range version.SlotIds {
				slotIds[slotId] = true
			}
		}
		if !history.More() {
			if !history.Whole {
				t.Fatalf("a walk of %s that isn't whole", path)
			}
			return slotIds, versionCount
		}
		args = &sidecar.EvsReadArgs{Path: path, After: history}
	}
}

// How many slots of path no ERASE destroyed the key of, and which ERASEs say complete. It fails where one names more keys
// than a portion's and a standing version's.
func eraseVersionsLeft(t *testing.T, size *eraseVersionsSize, repo *sidecar.EvsRepo, path string) (int, []bool) {
	t.Helper()
	erasures, err := repo.ReadErasures(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	slotIds, _ := eraseVersionsSlots(t, repo, path)
	completes := []bool{}
	for _, erasure := range erasures {
		completes = append(completes, erasure.Complete)
		if size.portionKeyCount+1 < len(erasure.Keys) {
			t.Fatalf("an ERASE names %d keys", len(erasure.Keys))
		}
		for _, key := range erasure.Keys {
			delete(slotIds, key.SlotId)
		}
	}
	return len(slotIds), completes
}

// The oldest and the newest version whose key the ERASEs so far destroyed: the first one's, no version between them left.
func eraseVersionsTaken(t *testing.T, repo *sidecar.EvsRepo, path string) (uint64, uint64) {
	t.Helper()
	erasures, err := repo.ReadErasures(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	takenSlotIds := map[sidecar.Id]bool{}
	for _, erasure := range erasures {
		for _, key := range erasure.Keys {
			takenSlotIds[key.SlotId] = true
		}
	}
	oldest, newest := uint64(0), uint64(0)
	args := &sidecar.EvsReadArgs{Path: path, Fresh: true}
	for {
		history, err := repo.History(context.Background(), args)
		if err != nil {
			t.Fatal(err)
		}
		for _, version := range history.Versions {
			if slices.ContainsFunc(version.SlotIds, func(slotId sidecar.Id) bool { return takenSlotIds[slotId] }) {
				oldest, newest = version.Version, max(newest, version.Version)
			}
		}
		if !history.More() {
			return oldest, newest
		}
		args = &sidecar.EvsReadArgs{Path: path, After: history}
	}
}

// Lets the first ERASE through and loses every ERASE and push after it, as a device that dies there does.
func eraseVersionsLoseAfterFirst(transport *mailVaultWorldTransport) error {
	lost := errors.New("an ERASE lost with its device")
	isErased := false
	transport.setBefore(func(request *http.Request) error {
		// an ERASE has a route of its own, beside every other push's
		isErase := strings.HasSuffix(request.URL.Path, "/slots/delete")
		if request.Method != http.MethodPost || !isErase && !strings.HasSuffix(request.URL.Path, "/push") {
			return nil
		}
		if isErased {
			return lost
		}
		isErased = isErase
		return nil
	})
	return lost
}

// The paths a captured request reads, none for one of another route.
func eraseVersionsReadPaths(t *testing.T, request []byte) []*protocol.EvsReadPath {
	t.Helper()
	address, body, _ := bytes.Cut(request, []byte{0})
	if route, _, _ := strings.Cut(string(address), "?"); !strings.HasSuffix(route, "/read") {
		return nil
	}
	read := &protocol.EvsReadRequest{}
	if err := proto.Unmarshal(body, read); err != nil {
		t.Fatal(err)
	}
	return read.GetPaths()
}

// How a request of repo's device names path, from one that this makes: its tokens, one a component.
func eraseVersionsTokenPath(t *testing.T, repo *sidecar.EvsRepo, transport *mailVaultWorldTransport, path string) [][]byte {
	t.Helper()
	before := len(transport.requests())
	args := &sidecar.EvsReadArgs{Path: path, VersionCount: 1, Fresh: true}
	if _, err := repo.History(context.Background(), args); err != nil && !errors.Is(err, sidecar.ErrEvsPathAbsent) {
		t.Fatal(err)
	}
	for _, request := range transport.requests()[before:] {
		for _, readPath := range eraseVersionsReadPaths(t, request) {
			for _, source := range readPath.GetTokenPaths() {
				if len(source.GetTokenPath()) == strings.Count(path, "/")+1 {
					return source.GetTokenPath()
				}
			}
		}
	}
	t.Fatalf("no request of a read of %s names it", path)
	return nil
}

// Runs finish and answers how many requests on transport were the search index's part of it: the CUT of a message's
// documents and the rewrite of the index's files (§15.7, §11.12's cut row), as every mailbox's erasure has them. They are
// as many for one version as for a thousand. A vault entry's deletion has none.
func eraseVersionsIndexRequestCount(t *testing.T, transport *mailVaultWorldTransport, finish func()) int {
	t.Helper()
	indexRequestCount, begun := 0, 0
	remove, err := InstallTestHooks(nil, func(name string, key string) {
		switch name {
		case "mail.erase.cut.before", "mail.erase.index.before":
			begun = len(transport.requests())
		case "mail.erase.cut.after", "mail.erase.index.after":
			indexRequestCount += len(transport.requests()) - begun
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	finish()
	return indexRequestCount
}

// The shared second half of both tests: after the first ERASE the erasure reads open, versions written since are taken
// too, and what finish does leaves no key of the path and one ERASE that says complete, the last.
func eraseVersionsFinish(t *testing.T, size *eraseVersionsSize, writer *sidecar.EvsRepo, fresh *sidecar.EvsRepo, freshTransport *mailVaultWorldTransport, path string, finish func()) {
	t.Helper()
	left, completes := eraseVersionsLeft(t, size, writer, path)
	if left == 0 || len(completes) != 1 || completes[0] {
		t.Fatalf("after the first ERASE %d keys are left, and its ERASEs say complete %v", left, completes)
	}
	oldest, newest := eraseVersionsTaken(t, writer, path)
	if oldest == 0 || newest < oldest+uint64(size.portionKeyCount) {
		t.Fatalf("the first ERASE took versions %d to %d, no more than a page", oldest, newest)
	}
	eraseVersionsWrite(t, writer, path, 2)
	_, versionCount := eraseVersionsSlots(t, writer, path)
	before := len(freshTransport.requests())
	indexRequestCount := eraseVersionsIndexRequestCount(t, freshTransport, finish)
	requests := freshTransport.requests()[before:]
	requestCount := len(requests)
	tokenPath := eraseVersionsTokenPath(t, fresh, freshTransport, path)
	routeCounts := map[string]int{}
	// how often each older version of the path was asked for, by its number. The index's files have versions too, whose
	// numbers may be the same
	readCounts := map[uint64]int{}
	for _, request := range requests {
		address, _, _ := bytes.Cut(request, []byte{0})
		route, _, _ := strings.Cut(string(address), "?")
		routeCounts[route[strings.LastIndex(route, "/")+1:]] += 1
		for _, readPath := range eraseVersionsReadPaths(t, request) {
			isPath := slices.ContainsFunc(readPath.GetTokenPaths(), func(source *protocol.EvsSourcePath) bool {
				return slices.EqualFunc(source.GetTokenPath(), tokenPath, bytes.Equal)
			})
			if version := readPath.GetVersion(); isPath && version != 0 {
				readCounts[version] += 1
			}
		}
	}
	t.Logf("the restart sent %d requests for %d versions, of which the first ERASE took %d to %d, and %d for the index: %v, versions read %v", requestCount, versionCount, oldest, newest, indexRequestCount, routeCounts, readCounts)
	left, completes = eraseVersionsLeft(t, size, writer, path)
	if left != 0 {
		t.Fatalf("%d keys of %s are left", left, path)
	}
	for index, complete := range completes {
		if complete != (index == len(completes)-1) {
			t.Fatalf("the ERASEs say complete %v", completes)
		}
	}
	// the restart passes over what the first ERASE took: it reads none of it but on the page that comes to it, which is
	// read whole and holds a portion's count of versions
	for version := oldest; version+uint64(size.portionKeyCount) <= newest; version += 1 {
		if 0 < readCounts[version] {
			t.Errorf("the restart read version %d, whose key was gone, %d times", version, readCounts[version])
		}
	}
	// it reads each other version once, whichever part asks, and what it asks beside them and the index's part, heads,
	// ERASEs and the log, is no more than one request a version. At the small sizes that part is as large as what the
	// restart is spared
	versionReadCount := 0
	for version, readCount := range readCounts {
		versionReadCount += readCount
		if 1 < readCount {
			t.Errorf("the restart read version %d %d times", version, readCount)
		}
	}
	if besideCount := requestCount - indexRequestCount - versionReadCount; versionCount < besideCount {
		t.Errorf("the restart sent %d requests beside its %d reads of versions and the index's %d, for %d versions", besideCount, versionReadCount, indexRequestCount, versionCount)
	}
	if versionReadCount == 0 {
		t.Errorf("no read of a version of %s was seen", path)
	}
}

// A vault entry of more versions than one History answers is deleted: the first ERASE already ends its reading, a restart goes on where
// it ended, and the path goes once the last key has.
func TestMailVaultDeletesAnEntryOfManyVersionsEndToEnd(t *testing.T) {
	world := newDepositWorld(t)
	ctx := t.Context()
	size := eraseVersionsSizeOf()
	vault, repo, transport := size.vault(t, world)
	written, err := vault.PutVaultEntry(ctx, &protocol.VaultEntry{Address: "shop@otter-4821.acme.root.example", Password: "a synthetic password"})
	if err != nil {
		t.Fatal(err)
	}
	entryId, _ := sidecar.IdFromBytes(written.GetEntryId())
	path := sidecar.MailVaultPath(entryId)
	_, writer, _ := size.vault(t, world)
	eraseVersionsWrite(t, writer, path, size.lifeCount)

	lost := eraseVersionsLoseAfterFirst(transport)
	if err := vault.DeleteVaultEntry(ctx, entryId); !errors.Is(err, lost) {
		t.Fatalf("the delete stopped after its first ERASE: %v", err)
	}
	fresh, freshRepo, freshTransport := size.vault(t, world)
	if entries, err := fresh.VaultEntries(ctx); err != nil || len(entries) != 0 {
		t.Fatalf("a fresh device lists %d entries, %v", len(entries), err)
	}
	eraseVersionsFinish(t, size, writer, freshRepo, freshTransport, path, func() {
		if err := fresh.ResumeVaultDeletions(ctx); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := freshRepo.ReadHead(ctx, &sidecar.EvsReadArgs{Path: path}, &bytes.Buffer{}); !errors.Is(err, sidecar.ErrEvsPathAbsent) {
		t.Fatalf("the path after the resume: %v", err)
	}
	if _, err := repo.History(ctx, &sidecar.EvsReadArgs{Path: path}); err != nil {
		t.Fatal(err)
	}
}

// The eraser every device of the world's owner may be.
type eraseVersionsAuthority struct{}

func (self eraseVersionsAuthority) Erases(repoId sidecar.Id, sidecarId sidecar.Id) bool {
	return true
}

// A message whose m/ path has as many is erased the same way, and its erasure reads done only when the
// last of them is.
func TestMailEraserErasesAMessageOfManyVersionsEndToEnd(t *testing.T) {
	world := newDepositWorld(t)
	ctx := t.Context()
	size := eraseVersionsSizeOf()
	newEraser := func() (*sidecar.MailEraser, *sidecar.EvsRepo, *mailVaultWorldTransport) {
		t.Helper()
		_, repo, transport := size.vault(t, world)
		eraser, err := sidecar.NewMailEraser(&sidecar.MailEraserArgs{
			Repo: repo, SidecarId: world.owner.SidecarId, Authority: eraseVersionsAuthority{}, Clock: &epochDeviceClock{clock: world.clock},
		})
		if err != nil {
			t.Fatal(err)
		}
		return eraser, repo, transport
	}
	month, messageId := sidecar.MailYearMonthOf(uint64(world.clock.Now().UnixMilli())), sidecar.NewId()
	path := sidecar.MailMessagePath(month, messageId)
	eraser, writer, transport := newEraser()
	eraseVersionsWrite(t, writer, path, size.lifeCount)

	lost := eraseVersionsLoseAfterFirst(transport)
	erasure, err := eraser.Erase(ctx, month, []sidecar.Id{messageId})
	if !errors.Is(err, lost) || erasure == nil || erasure.State != sidecar.MailErasureRewriting {
		t.Fatalf("the erasure stopped after its first ERASE: %+v, %v", erasure, err)
	}
	transport.setBefore(nil)
	fresh, freshRepo, freshTransport := newEraser()
	eraseVersionsFinish(t, size, writer, freshRepo, freshTransport, path, func() {
		resumed, err := fresh.Resume(ctx)
		if err != nil || len(resumed) != 1 || resumed[0].ErasureId != erasure.ErasureId || resumed[0].State != sidecar.MailErasureDone {
			t.Fatalf("the resume: %+v, %v", resumed, err)
		}
	})
}

// An index file written more often than one History answers is walked to its first version, so an erasure of a document it held can
// end.
func TestEvsIndexRetainedWalksAFileOfManyVersions(t *testing.T) {
	world := newEpochWorldOf(t, protocol.RepoKind_REPO_KIND_RECORD)
	size := eraseVersionsSizeOf()
	w := world.device("w", size.limit)
	const path = ".ur-index/i1/b/0/s/0"
	writeCount := size.historyVersionCount + 10
	for number := range writeCount {
		file := &sidecar.EvsPathWrite{
			Path: path, Options: &sidecar.EvsWriteOptions{Reserved: sidecar.EvsReservedIndex},
			Content: strings.NewReader(fmt.Sprintf("bucket shard %d", number)),
		}
		if _, err := w.repo.WritePaths(world.ctx, &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{file}}); err != nil {
			t.Fatal(err)
		}
	}
	listed, complete, err := sidecar.SearchTestEvsRetainedVersions(world.ctx, w.repo, nil)
	if err != nil || !complete || len(listed) != writeCount-1 {
		t.Fatalf("%d of %d older versions, complete %t: %v", len(listed), writeCount-1, complete, err)
	}
}
