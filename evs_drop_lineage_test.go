//go:build !ios_extension

// The drop engine's lineages, lists and dry run (EVS2-M10-20; FS-89's and FS-93's lineage clauses as far as one path
// epoch goes): a path's every version listed by entry hash at a written boundary, a removed path's at a removed one,
// and a path created after another push, past version 1, walked to its creation; the reserved refs, the index's root
// and a directory refused by name with nothing sent; the dry run asked with no map_parts, evs's copied, list_match false
// and linked false each stopping the command; under prefix rules (DESIGN-DETAILS 10.6's amended rows) a pending set
// stopping it before the dry run, an ignored newest version repaired first by a mirroring device and listed, a head-mode signer and a
// device the set does not name stopping with EVS_PREFIX_RULE before the dry run, and a path a breach created dropped
// at a removed boundary; and Drops listing the table's drops.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The stand-in's drop routes: the dry run answered from what the test expects of each lineage, keyed by its newest
// token path, and the drop table's listing; every other route the push server's.
type evsTestDropServer struct {
	writer *evsTestWriter

	stateLock sync.Mutex
	// each lineage's resolved count and listed_sha256, by its newest token path's bytes
	expect map[string]*protocol.EvsDropPath
	// answered for every path in place of the comparison, when set
	listMatch *bool
	linked    *bool
	// the map parts that link each lineage's older entries, all of them in the tail while nil
	mapParts []uint32
	requests []*protocol.EvsDropPreviewRequest
	drops    []*protocol.EvsDropStatus
	// the bytes of listed content held inline, as the dry run answers them
	inlineByteCount uint64
	// evs's clock as its drop list's Date gives it; none while zero
	dropsAt time.Time
	// a store that ends each dry run without an answer
	failed bool
}

func (self *evsTestDropServer) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	path := request.URL.Path
	answer := func(status int, message proto.Message) {
		body, _ := proto.Marshal(message)
		writer.WriteHeader(status)
		writer.Write(body)
	}
	switch {
	case request.Method == http.MethodPost && strings.HasSuffix(path, "/drops/preview"):
		body, _ := io.ReadAll(request.Body)
		preview := &protocol.EvsDropPreviewRequest{}
		if err := proto.Unmarshal(body, preview); err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		self.stateLock.Lock()
		self.requests = append(self.requests, preview)
		previewId := self.previewIdWithLock()
		self.stateLock.Unlock()
		answer(http.StatusAccepted, &protocol.EvsDropPreviewReply{PreviewId: previewId, State: protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_QUEUED})
	case request.Method == http.MethodGet && strings.Contains(path, "/drops/preview/"):
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.failed {
			answer(http.StatusOK, &protocol.EvsDropPreviewReply{PreviewId: evsTestBytes("preview", 16), State: protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_FAILED})
			return
		}
		last := self.requests[len(self.requests)-1]
		reply := &protocol.EvsDropPreviewReply{PreviewId: self.previewIdWithLock(), State: protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_DONE, FreedBytes: 4096, InlineBytes: self.inlineByteCount}
		for _, asked := range last.GetPaths() {
			key := string(bytes.Join(asked.GetLineage()[0].GetTokenPath(), nil))
			expected := self.expect[key]
			match := expected != nil && expected.GetCount() == asked.GetCount() && bytes.Equal(expected.GetListedSha256(), asked.GetListedSha256())
			if self.listMatch != nil {
				match = *self.listMatch
			}
			mapParts := self.mapParts
			if mapParts == nil {
				mapParts = make([]uint32, len(asked.GetLineage())-1)
			}
			// as evs judges a link: it looks for each part itself, but in a request that names them, there alone
			linked := len(asked.GetMapParts()) == 0 || slices.Equal(asked.GetMapParts(), mapParts)
			if self.linked != nil {
				linked = *self.linked
			}
			result := &protocol.EvsDropPreviewPath{ListMatch: match, Linked: linked, MapParts: mapParts}
			if expected != nil {
				result.Count = expected.GetCount()
			}
			reply.Paths = append(reply.Paths, result)
		}
		answer(http.StatusOK, reply)
	case request.Method == http.MethodGet && strings.HasSuffix(path, "/drops"):
		self.stateLock.Lock()
		reply := &protocol.EvsDropsReply{Drops: self.drops}
		if !self.dropsAt.IsZero() {
			writer.Header().Set("Date", self.dropsAt.UTC().Format(http.TimeFormat))
		}
		self.stateLock.Unlock()
		answer(http.StatusOK, reply)
	default:
		self.writer.server.ServeHTTP(writer, request)
	}
}

// The id of the dry run last asked for, its own as evs gives one, so that a client holding two tells them apart.
func (self *evsTestDropServer) previewIdWithLock() []byte {
	return evsTestBytes(fmt.Sprintf("preview %d", len(self.requests)), 16)
}

// A writer whose client reaches the drop routes too.
func newEvsTestDropWriter(t *testing.T) (*evsTestWriter, *evsTestDropServer) {
	writer := newEvsTestWriter(t)
	server := &evsTestDropServer{writer: writer, expect: map[string]*protocol.EvsDropPath{}}
	writer.test.client.args.Transport = &evsTestTransport{handler: server}
	writer.test.client.http.transport = wrapSidecarApiTransport(writer.test.client.args.Transport)
	return writer, server
}

// What the world's history makes of path's drop: its versions with entries below through, hashed.
func (self *evsTestDropServer) expectPath(t *testing.T, path string) [][]byte {
	t.Helper()
	world := self.writer.world
	world.stateLock.Lock()
	state := world.paths[path]
	listed := [][]byte{}
	for _, version := range state.versions {
		if version.entryBytes != nil {
			sum := sha256.Sum256(version.entryBytes)
			listed = append(listed, sum[:])
		}
	}
	world.stateLock.Unlock()
	dropPath := &protocol.EvsDropPath{}
	if _, err := EvsBuildDropLists([]*protocol.EvsDropPath{dropPath}, [][][]byte{listed}); err != nil {
		t.Fatal(err)
	}
	self.stateLock.Lock()
	self.expect[string(world.tokens(path).Bytes())] = dropPath
	self.stateLock.Unlock()
	slices.SortFunc(listed, bytes.Compare)
	return listed
}

// A path written five times lists its five versions at a written boundary, and its dry run copies map_parts.
func TestEvsDropLineageListsEveryVersion(t *testing.T) {
	writer, server := newEvsTestDropWriter(t)
	for i := 0; i < 5; i += 1 {
		if _, err := writer.write(t, "notes/plan.md", evsTestEdited("plan", 3000, i)); err != nil {
			t.Fatal(err)
		}
	}
	want := server.expectPath(t, "notes/plan.md")
	lineage, err := writer.repo.DropLineage(context.Background(), nil, "notes/plan.md")
	if err != nil {
		t.Fatal(err)
	}
	if lineage.DropPath.GetBoundary() != EvsDropBoundaryWritten || lineage.DropPath.GetThroughVersion() != 6 || lineage.DropPath.GetCount() != 5 {
		t.Fatalf("the lineage %v", lineage.DropPath)
	}
	if len(lineage.DropPath.GetLineage()) != 1 || !bytes.Equal(bytes.Join(lineage.DropPath.GetLineage()[0].GetTokenPath(), nil), writer.world.tokens("notes/plan.md").Bytes()) {
		t.Fatalf("the lineage's entries %v", lineage.DropPath.GetLineage())
	}
	listed, err := lineage.Listed.Values()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != len(want) || lineage.Listed.Count() != len(want) {
		t.Fatalf("listed %d, want %d", len(listed), len(want))
	}
	for i := range want {
		if !bytes.Equal(listed[i], want[i]) {
			t.Fatalf("listed value %d differs", i)
		}
	}
	preview, err := writer.repo.DropHistoryPreview(context.Background(), &EvsDropPreviewArgs{Paths: []string{"notes/plan.md"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.Lineages) != 1 || preview.VersionCount != 5 || preview.FreedBytes != 4096 || len(preview.PreviewId) != 16 {
		t.Fatalf("the preview %+v", preview)
	}
	// this client's view holds no designations to read
	if preview.FullCopies != EvsDropFullCopiesUnread {
		t.Errorf("the preview says %q of full copies", preview.FullCopies)
	}
}

// A path that has versions from before its names turned: its dry run names no map part, so that evs finds the one that
// links the older name, and the DROP is built with the part that evs answers.
func TestEvsDropPreviewLeavesEvsToFindTheMapPartOfAnOlderName(t *testing.T) {
	writer, server := newEvsTestDropWriter(t)
	ctx := context.Background()
	if _, err := writer.write(t, "notes/plan.md", evsTestEdited("plan", 3000, 0)); err != nil {
		t.Fatal(err)
	}
	server.expectPath(t, "notes/plan.md")
	refId, err := writer.repo.resolveRefId(ctx, EvsMainRefName, nil)
	if err != nil {
		t.Fatal(err)
	}
	lineage, err := writer.repo.DropLineage(ctx, nil, "notes/plan.md")
	if err != nil {
		t.Fatal(err)
	}
	defer lineage.Close()
	newest := lineage.DropPath.GetLineage()[0]
	lineage.DropPath.Lineage = []*protocol.EvsSourcePath{
		{Epoch: newest.GetEpoch() + 1, TokenPath: newest.GetTokenPath()},
		{Epoch: newest.GetEpoch(), TokenPath: EvsTokenPath{evsTestToken("older notes"), evsTestToken("older plan")}.Components()},
	}
	lineage.DropPath.MapParts = make([]uint32, 1)
	server.mapParts = []uint32{3}
	if err := writer.repo.previewBatch(ctx, refId, &EvsDropPreviewBatch{Lineages: []*EvsDropLineage{lineage}}, nil, false); err != nil {
		t.Fatalf("the dry run of a path with an older name: %v", err)
	}
	if asked := server.requests[len(server.requests)-1].GetPaths()[0]; len(asked.GetMapParts()) != 0 || len(asked.GetLineage()) != 2 {
		t.Errorf("the dry run asks %v", asked)
	}
	if parts := lineage.DropPath.GetMapParts(); !slices.Equal(parts, []uint32{3}) {
		t.Errorf("the DROP names the map parts %v, want the one that evs found", parts)
	}
}

// Before anyone agrees to a drop, the dry run says that a device away from the store still opens what it holds, and,
// where the drop lists content held inline, that this stays in storage. The size it names is the one up to which a
// file's content is held inline, and the drop's answer counts what stayed.
func TestEvsDropPreviewSaysThatSmallFilesStay(t *testing.T) {
	writer, server := newEvsTestDropWriter(t)
	limit := EvsInlineMaxByteCount - EvsWrappedKeyByteCount - int(EvsRecordByteCount(0))
	for _, c := range []struct {
		path      string
		byteCount int
		kind      protocol.EvsLocatorKind
	}{
		{path: "notes/small.md", byteCount: limit, kind: protocol.EvsLocatorKind_EVS_LOCATOR_INLINE},
		{path: "notes/larger.md", byteCount: limit + 1, kind: protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT},
	} {
		if _, err := writer.write(t, c.path, evsTestContent(c.path, c.byteCount)); err != nil {
			t.Fatal(err)
		}
		writer.world.stateLock.Lock()
		state := writer.world.paths[c.path]
		entryBytes := state.versions[state.newest].entryBytes
		writer.world.stateLock.Unlock()
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			t.Fatal(err)
		}
		if chain := entry.GetChain(); len(chain) != 1 || protocol.EvsLocatorKind(chain[0].GetKind()) != c.kind {
			t.Fatalf("a file of %d bytes is held in %v, want one of kind %v", c.byteCount, chain, c.kind)
		}
	}
	if size := fmt.Sprintf("up to about %d KB", (limit+500)/1000); !strings.Contains(EvsDropSmallFiles, size) {
		t.Errorf("%q does not say %q, for %d bytes", EvsDropSmallFiles, size, limit)
	}
	server.expectPath(t, "notes/small.md")
	for _, c := range []struct {
		inlineByteCount uint64
		want            []string
	}{
		{inlineByteCount: 0, want: []string{EvsDropFullCopiesUnread, EvsDropOfflineDevices, EvsDropRestorePoints}},
		{inlineByteCount: 64, want: []string{EvsDropSmallFiles, EvsDropFullCopiesUnread, EvsDropOfflineDevices, EvsDropRestorePoints}},
	} {
		server.stateLock.Lock()
		server.inlineByteCount = c.inlineByteCount
		server.stateLock.Unlock()
		preview, err := writer.repo.DropHistoryPreview(context.Background(), &EvsDropPreviewArgs{Paths: []string{"notes/small.md"}})
		if err != nil {
			t.Fatal(err)
		}
		if preview.InlineBytes != c.inlineByteCount || !slices.Equal(preview.Stays(), c.want) {
			t.Errorf("a drop of %d bytes held inline: %d, %q, want %q", c.inlineByteCount, preview.InlineBytes, preview.Stays(), c.want)
		}
	}
}

// Before anyone agrees to a drop, the dry run says that a full copy keeps the content where a designation names one for
// the repo, says it in general words where the designations cannot be read, and nothing where none names the repo.
func TestEvsDropPreviewSaysWhatFullCopiesKeep(t *testing.T) {
	test := newEvsMirrorTestNet(t)
	state := test.net.log.State()
	unopened := func(indexer ConfigIndexer) ([]protocol.IndexerService, bool) { return nil, false }
	for _, c := range []struct {
		what     string
		view     GkmAuthView
		repoId   Id
		services EvsMirrorServicesFunction
		want     string
	}{
		{what: "a team record the owner's device mirrors", view: state, repoId: test.teamRecord, services: test.services, want: EvsDropFullCopies},
		{what: "a vault its member's device mirrors", view: state, repoId: test.vault, services: test.services, want: EvsDropFullCopies},
		{what: "a general repo, which no mirror keeps", view: state, repoId: test.general, services: test.services, want: ""},
		{what: "a ledger no indexer keeps", view: state, repoId: test.unwatched, services: test.services, want: ""},
		{what: "designations that do not open", view: state, repoId: test.teamRecord, services: unopened, want: EvsDropFullCopiesUnread},
		{what: "no key to open them with", view: state, repoId: test.teamRecord, services: nil, want: EvsDropFullCopiesUnread},
		{what: "designations that do not open, for a repo no mirror keeps", view: state, repoId: test.general, services: unopened, want: ""},
		{what: "no verified state", view: nil, repoId: test.teamRecord, services: test.services, want: EvsDropFullCopiesUnread},
	} {
		if got := evsDropFullCopiesOf(c.view, c.repoId, c.services); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
	// an indexer for search alone keeps no copy
	for _, sidecarId := range []Id{test.net.owner.sidecarId, test.laptopA.sidecarId} {
		test.designation[sidecarId] = []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_SEARCH}
	}
	if got := evsDropFullCopiesOf(state, test.teamRecord, test.services); got != "" {
		t.Errorf("a network with search indexers alone: %q", got)
	}
}

// A removed path lists the versions of its removed life at a removed boundary, through_version its removal.
func TestEvsDropLineageRemovedPath(t *testing.T) {
	writer, server := newEvsTestDropWriter(t)
	for i := 0; i < 3; i += 1 {
		if _, err := writer.write(t, "old.txt", evsTestEdited("old", 2000, i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := writer.write(t, "old.txt", nil); err != nil {
		t.Fatal(err)
	}
	server.expectPath(t, "old.txt")
	lineage, err := writer.repo.DropLineage(context.Background(), nil, "old.txt")
	if err != nil {
		t.Fatal(err)
	}
	if lineage.DropPath.GetBoundary() != EvsDropBoundaryRemoved || lineage.DropPath.GetThroughVersion() != 4 || lineage.DropPath.GetCount() != 3 {
		t.Fatalf("the removed path's lineage %v", lineage.DropPath)
	}
}

// The reserved refs, the index's root and a directory are refused by name, and nothing reaches evs's drop routes.
func TestEvsDropLineageRefusesReservedPaths(t *testing.T) {
	writer, server := newEvsTestDropWriter(t)
	if _, err := writer.write(t, "docs/a.md", []byte("a")); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		refName []byte
		path    string
	}{
		{refName: EvsIndexRefName, path: "x"},
		{refName: EvsLfsRefName, path: "ab/cd/x"},
		{refName: nil, path: ".ur-index/settings"},
		{refName: nil, path: "docs"},
	}
	for _, c := range cases {
		if _, err := writer.repo.DropHistoryPreview(context.Background(), &EvsDropPreviewArgs{RefName: c.refName, Paths: []string{c.path}}); !errors.Is(err, ErrEvsDropPath) {
			t.Errorf("%s on %s: %v", c.path, c.refName, err)
		}
	}
	if len(server.requests) != 0 {
		t.Fatal("a refused drop reached evs")
	}
}

// A dry run whose list does not match, or whose lineage evs cannot follow, stops the command.
func TestEvsDropPreviewStopsOnMismatchOrUnlinked(t *testing.T) {
	writer, server := newEvsTestDropWriter(t)
	for i := 0; i < 2; i += 1 {
		if _, err := writer.write(t, "a.txt", evsTestEdited("a", 1000, i)); err != nil {
			t.Fatal(err)
		}
	}
	server.expectPath(t, "a.txt")
	no := false
	server.listMatch = &no
	if _, err := writer.repo.DropHistoryPreview(context.Background(), &EvsDropPreviewArgs{Paths: []string{"a.txt"}}); !errors.Is(err, ErrEvsDropListMismatch) {
		t.Fatalf("list_match false: %v", err)
	}
	server.listMatch = nil
	server.linked = &no
	if _, err := writer.repo.DropHistoryPreview(context.Background(), &EvsDropPreviewArgs{Paths: []string{"a.txt"}}); !errors.Is(err, ErrEvsDropUnlinked) {
		t.Fatalf("linked false: %v", err)
	}
	// a dry run the store ended early, as under an unsure clock, found nothing wrong with the list
	server.failed = true
	if _, err := writer.repo.DropHistoryPreview(context.Background(), &EvsDropPreviewArgs{Paths: []string{"a.txt"}}); !errors.Is(err, ErrEvsDropPreviewFailed) || errors.Is(err, ErrEvsDropListMismatch) {
		t.Fatalf("a dry run that failed: %v", err)
	}
}

// In a repo whose rows hold a rule set, a client that nothing gave a judge can't tell which version its rules allow: the
// command stops with EVS_PREFIX_RULE pending, and no dry run is sent.
func TestEvsDropPreviewStopsWithoutAJudgeOfTheRules(t *testing.T) {
	writer, server := newEvsTestDropWriter(t)
	for i := 0; i < 2; i += 1 {
		if _, err := writer.write(t, "a.txt", evsTestEdited("a", 1000, i)); err != nil {
			t.Fatal(err)
		}
	}
	writer.world.config.stateLock.Lock()
	repo := proto.Clone(writer.world.config.repo).(*protocol.AclRepo)
	repo.PrefixRules = []*protocol.AclRepoPrefixRulesRow{{}}
	writer.world.config.repo = repo
	writer.world.config.stateLock.Unlock()
	if writer.test.client.prefixJudge() != nil {
		t.Fatal("the client has a judge")
	}
	var ruleErr *EvsPrefixRuleError
	if _, err := writer.repo.DropHistoryPreview(context.Background(), &EvsDropPreviewArgs{Paths: []string{"a.txt"}}); !errors.As(err, &ruleErr) || ruleErr.Detail != EvsPrefixDetailPending {
		t.Fatalf("a preview that nothing judged: %v", err)
	}
	if len(server.requests) != 0 {
		t.Fatal("the dry run was sent")
	}
}

// Drops lists the table's drops; a drop whose body this device cannot read names no path.
func TestEvsDropsListsTheTable(t *testing.T) {
	writer, server := newEvsTestDropWriter(t)
	server.drops = []*protocol.EvsDropStatus{{DropId: evsTestBytes("drop", 16), RefId: writer.world.refId.Bytes(), Version: 7, State: protocol.EvsDropState_EVS_DROP_PENDING}}
	drops, err := writer.repo.Drops(context.Background(), &EvsDropsArgs{KnownPaths: []string{"a.txt"}})
	if err != nil || len(drops) != 1 || drops[0].Status.GetVersion() != 7 || len(drops[0].Paths) != 0 {
		t.Fatalf("drops %+v %v", drops, err)
	}
}

// A path dropped twice is named by both its drops: evs withholds the kept head in the first DROP's own record once the
// second ran, and the body beside it says what the drop took.
func TestEvsDropsNamesThePathOfAnEarlierDrop(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	statuses := []*protocol.EvsDropStatus{}
	for _, version := range []string{"1", "2"} {
		writer.writeBeside(t, 0, map[string]string{"notes.md": "notes " + version})
		statuses = append(statuses, writer.dropStatus(writer.drop(t, server, "notes.md", true), protocol.EvsDropState_EVS_DROP_DONE))
	}
	writer.world.elides(t, "notes.md", writer.newest("notes.md"))
	server.stateLock.Lock()
	server.drops = statuses
	server.stateLock.Unlock()
	drops, err := writer.repo.Drops(t.Context(), &EvsDropsArgs{KnownPaths: []string{"notes.md"}})
	if err != nil || len(drops) != 2 {
		t.Fatalf("drops %+v %v", drops, err)
	}
	for i, drop := range drops {
		if len(drop.Paths) != 1 || drop.Paths[0] != "notes.md" {
			t.Errorf("drop %d names %q", i+1, drop.Paths)
		}
	}
}

// A writer of a world under prefix rules (evs_prefix_repair_test.go's) whose client reaches the drop routes too: the
// world's admin, held to nothing, beside a second writer held to agents/build whose writes outside it are breaches.
func newEvsPrefixDropTest(t *testing.T) (*evsPrefixWriterTest, *evsTestDropServer) {
	t.Helper()
	test := newEvsPrefixWriterTest(t)
	server := &evsTestDropServer{writer: test.writer, expect: map[string]*protocol.EvsDropPath{}}
	test.writer.test.client.args.Transport = &evsTestTransport{handler: server}
	test.writer.test.client.http.transport = wrapSidecarApiTransport(test.writer.test.client.args.Transport)
	return test, server
}

// DESIGN-DETAILS 10.2.4's prefix rules row (10.7's amended item, 10.6's amended test): under a rule set, a path whose
// newest version the builder ignores, a breach, is written back first by the repair form on a device that mirrors
// the ref, one push, and the lineage is built on the head it left: the repair's version newest and at
// through_version, the breach's version listed with every other, and the dry run sent after it.
func TestEvsDropLineageRepairsAnIgnoredNewestVersionFirst(t *testing.T) {
	test, server := newEvsPrefixDropTest(t)
	writer := test.writer
	ctx := context.Background()
	test.enableRepairs(DefaultAclPrefixSettings())
	test.mirrorRef()
	good := evsTestContent("good", 64*1024)
	if _, err := writer.write(t, "src/main.go", good); err != nil {
		t.Fatal(err)
	}
	breached := bytes.Clone(good)
	breached[10] ^= 0xff
	test.breach("src/main.go", breached)
	statements, _ := writer.server.sentCounts()
	lineage, err := writer.repo.DropLineage(ctx, nil, "src/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if after, _ := writer.server.sentCounts(); after != statements+1 {
		t.Fatalf("%d statements before the lineage, not the repair's one", after-statements)
	}
	head, _ := writer.world.head()
	if lineage.DropPath.GetBoundary() != EvsDropBoundaryWritten || lineage.DropPath.GetThroughVersion() != head+1 || lineage.DropPath.GetCount() != 3 {
		t.Fatalf("the lineage on the repair's head %d: %v", head, lineage.DropPath)
	}
	if len(lineage.Versions) == 0 || lineage.Versions[0].Version != head {
		t.Fatalf("the newest version walked is not the repair's at %d", head)
	}
	want := server.expectPath(t, "src/main.go")
	listed, err := lineage.Listed.Values()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != len(want) {
		t.Fatalf("listed %d, the path's versions %d", len(listed), len(want))
	}
	for i := range want {
		if !bytes.Equal(listed[i], want[i]) {
			t.Fatalf("listed value %d is not the path's", i)
		}
	}
	// the repair wrote the effective content back: a ruled reader reads it with nothing ignored
	content, info, err := test.read(test.ruledReader("reader"), "src/main.go")
	if err != nil || !bytes.Equal([]byte(content), good) || info.IgnoredAbove != 0 {
		t.Fatalf("after the repair: %+v %v", info, err)
	}
	// the dry run follows on the repaired head, and nothing more is written
	if _, err := writer.repo.DropHistoryPreview(ctx, &EvsDropPreviewArgs{Paths: []string{"src/main.go"}}); err != nil {
		t.Fatal(err)
	}
	if after, _ := writer.server.sentCounts(); after != statements+1 || len(server.requests) != 1 {
		t.Fatalf("the preview wrote again or sent no dry run: %d statements, %d dry runs", after-statements, len(server.requests))
	}
}

// A device that cannot repair the path stops before the dry run with EVS_PREFIX_RULE detail refused naming the path
// and `ur evs repair`: one that does not mirror the ref, as a head-mode signer, and one the set does not give the
// path. Nothing is pushed and no dry run is sent.
func TestEvsDropLineageIgnoredNewestVersionRefusedWithoutARepair(t *testing.T) {
	test, server := newEvsPrefixDropTest(t)
	writer := test.writer
	ctx := context.Background()
	test.enableRepairs(DefaultAclPrefixSettings())
	good := evsTestContent("good", 64*1024)
	if _, err := writer.write(t, "src/main.go", good); err != nil {
		t.Fatal(err)
	}
	breached := bytes.Clone(good)
	breached[10] ^= 0xff
	test.breach("src/main.go", breached)
	statements, _ := writer.server.sentCounts()
	refused := func(what string) {
		t.Helper()
		_, err := writer.repo.DropHistoryPreview(ctx, &EvsDropPreviewArgs{Paths: []string{"src/main.go"}})
		var ruleErr *EvsPrefixRuleError
		if evsPrefixTestDetail(err) != EvsPrefixDetailRefused || !errors.As(err, &ruleErr) || ruleErr.Path != "src/main.go" {
			t.Fatalf("%s: %v", what, err)
		}
		if after, _ := writer.server.sentCounts(); after != statements || len(server.requests) != 0 {
			t.Fatalf("%s: %d statements and %d dry runs sent", what, after-statements, len(server.requests))
		}
		if what == "a head-mode signer" && !strings.Contains(err.Error(), "ur evs repair") {
			t.Fatalf("%s: the refusal names no repair: %v", what, err)
		}
	}
	// no mirror of the ref: the signer reads in head mode
	refused("a head-mode signer")
	// mirroring, but the set does not give this device the path
	test.mirrorRef()
	test.refuse = &AclPrefixWriteDecision{AclDecision: AclDecision{Reason: AclReasonPrefixRule}, Detail: AclPrefixDetailRefused, Path: "src/main.go"}
	refused("a device the set does not name")
}

// A path only a breach created is removed by the repair, its effective state being absent, and dropped at a removed
// boundary through the repair's removal, the breach's version listed.
func TestEvsDropLineageBreachCreatedPathDropsAtARemovedBoundary(t *testing.T) {
	test, _ := newEvsPrefixDropTest(t)
	writer := test.writer
	ctx := context.Background()
	test.enableRepairs(DefaultAclPrefixSettings())
	test.mirrorRef()
	if _, err := writer.write(t, "src/main.go", evsTestContent("good", 4096)); err != nil {
		t.Fatal(err)
	}
	test.breach("src/new.go", evsTestContent("breach", 4096))
	lineage, err := writer.repo.DropLineage(ctx, nil, "src/new.go")
	if err != nil {
		t.Fatal(err)
	}
	head, _ := writer.world.head()
	// a removed boundary's through_version is the standing removal's version, the repair's
	if lineage.DropPath.GetBoundary() != EvsDropBoundaryRemoved || lineage.DropPath.GetThroughVersion() != head || lineage.DropPath.GetCount() != 1 {
		t.Fatalf("the breach-created path's lineage on the repair's head %d: %v", head, lineage.DropPath)
	}
	if _, _, err := test.read(test.ruledReader("reader"), "src/new.go"); !errors.Is(err, ErrEvsPathAbsent) {
		t.Fatalf("after the repair the path reads %v, not absent", err)
	}
}

// A path created after another push takes max(b, m) + 1, past 1, with nothing at the number below it: the walk ends at
// its creation and lists its versions alone. The walk once asked History for that number and failed on the absence.
func TestEvsDropLineagePathCreatedAfterAnotherPush(t *testing.T) {
	writer, server := newEvsTestDropWriter(t)
	if _, err := writer.write(t, "first.txt", []byte("first")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i += 1 {
		if _, err := writer.write(t, "later.txt", evsTestEdited("later", 2000, i)); err != nil {
			t.Fatal(err)
		}
	}
	want := server.expectPath(t, "later.txt")
	lineage, err := writer.repo.DropLineage(context.Background(), nil, "later.txt")
	if err != nil {
		t.Fatal(err)
	}
	head, _ := writer.world.head()
	if lineage.DropPath.GetBoundary() != EvsDropBoundaryWritten || lineage.DropPath.GetThroughVersion() != head+1 || lineage.DropPath.GetCount() != 3 || len(want) != 3 {
		t.Fatalf("the later path's lineage: %v", lineage.DropPath)
	}
	if oldest := lineage.Versions[len(lineage.Versions)-1]; oldest.Version <= 1 {
		t.Fatalf("the later path's creation at version %d, not past 1", oldest.Version)
	}
}
