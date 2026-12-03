//go:build !js

// The working set of a push's parts and what rides in them (R-EVS-14; §11's evs working set row; owner decision 815):
// a push of 32 parts of about 1 MiB read and verified a part at a time; a push of tens of thousands of changes walked
// from disk; a cards read's directory deltas sorted by depth in blobs; a push in parts built with each part going to
// a blob as it is built; a DROP whose lists pass 1 MiB sorted in blobs, built into its parts and read back; and a
// mirror's hash check over segments and a map's parts of 8 MiB each. Each runs in the heap probe's stopped-world child (evsHeapProbeInChild), and the heap grows less than
// evsTestWorkingSetByteCount while the call runs; content is generated as it is used, and every result is held to its
// SHA-256. What spills goes to a sealed store on disk, and what a stand-in evs serves is encoded before the call. A
// part's POST streams from its blob with its exact length, the same bytes on every attempt.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One operation's blob budget, the client's default (EvsSettings.DeltaBaseMemoryByteCount).
func evsTestBudget() *BlobBudget {
	return NewBlobBudget(DefaultEvsSettings().DeltaBaseMemoryByteCount)
}

// A sealed store on disk for an enrolled test network, so what a call spills goes to the disk, never the heap.
func evsTestDiskStore(t *testing.T) SidecarStore {
	t.Helper()
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	return storeOf(t, instance, testNetworkId, evsComponentName)
}

// A transport that serves each request from a handler in this process as the handler writes it, through a pipe, so
// no reply is held whole beside the call reading it.
type evsTestPipeTransport struct {
	handler http.Handler
}

func (self *evsTestPipeTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	reader, writer := io.Pipe()
	response := &evsTestPipeResponse{writer: writer, header: http.Header{}, status: make(chan int, 1)}
	go func() {
		self.handler.ServeHTTP(response, request)
		response.WriteHeader(http.StatusOK)
		writer.Close()
	}()
	status := <-response.status
	return &http.Response{
		StatusCode: status, Status: http.StatusText(status), Header: response.header, Body: reader, Request: request,
		ProtoMajor: 1, ProtoMinor: 1,
	}, nil
}

// The handler's side of a pipe transport's reply.
type evsTestPipeResponse struct {
	writer *io.PipeWriter
	header http.Header
	status chan int
	sent   bool
}

func (self *evsTestPipeResponse) Header() http.Header {
	return self.header
}

func (self *evsTestPipeResponse) WriteHeader(status int) {
	if self.sent {
		return
	}
	self.sent = true
	self.status <- status
}

func (self *evsTestPipeResponse) Write(p []byte) (int, error) {
	self.WriteHeader(http.StatusOK)
	return self.writer.Write(p)
}

// A client of handler through a pipe transport on store, its config and keys the world's when world is not nil.
func evsTestPipeClient(t *testing.T, handler http.Handler, store SidecarStore, world *evsTestWorld) *EvsClient {
	t.Helper()
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: evsTestId("parts reader"), ClientId: evsTestId("parts client")}
	tokens := &evsTestTokens{}
	args := &EvsClientArgs{
		NetworkId:    testNetworkId,
		EvsUrl:       "https://evs.example",
		Transport:    &evsTestPipeTransport{handler: handler},
		ServiceToken: tokens.token,
		Sign: func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			return nil, errors.New("no signer in this test")
		},
		Identity:      func() *SidecarIdentity { return identity },
		Gkm:           &evsTestGkm{},
		Store:         store,
		FileStatement: (&evsTestPoster{}).file,
		Emit:          func(event SidecarEvent) {},
		Clock:         newEvsTestClock(),
		Log:           NewNoopLogger(),
		Settings:      DefaultEvsSettings(),
	}
	if world != nil {
		args.Gkm = world.gkm
		args.Config = func() GkmAuthView { return world.config }
	}
	client, err := NewEvsClient(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// count DROP list values, value i the 32-byte big-endian i, so the list ascends as it is made.
func evsTestDropValue(i int) [sha256.Size]byte {
	var value [sha256.Size]byte
	binary.BigEndian.PutUint64(value[sha256.Size-8:], uint64(i)+1)
	return value
}

// A DROP of one removed lineage listing count values (evsTestDropValue), its body and the push it rides on: no change,
// its body in part 1 and its lists after it, DropListPartValueCount values a part.
func evsTestPartsDrop(t *testing.T, signer *evsTestSigner, count int) (*EvsPushPlan, *protocol.EvsDropPath) {
	t.Helper()
	path := evsTestDropPath("parts", uint64(count)+1, evsDropBoundaryRemoved)
	digest := sha256.New()
	for i := range count {
		value := evsTestDropValue(i)
		digest.Write(value[:])
	}
	path.Count, path.ListedSha256 = uint32(count), digest.Sum(nil)
	plan := evsTestPlan(t, signer, "drop in parts", 0)
	plan.PathEpoch = evsTestDropPathEpoch
	plan.Flags = uint32(protocol.EvsPushFlag_EVS_PUSH_DROP)
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsDropHistory{
		DropId: evsTestId("parts drop").Bytes(), Action: evsDropActionDrop, NotBeforeMs: plan.TimeMs, Paths: []*protocol.EvsDropPath{path},
	})
	if err != nil {
		t.Fatal(err)
	}
	plan.DropBody = body
	return plan, path
}

// A stand-in evs serving one push's part records as read replies, each record in 64 KiB frames encoded before the
// call, so a reply allocates nothing on the server's side.
type evsTestPartServer struct {
	head  []byte
	end   []byte
	parts map[uint32][][]byte
}

// The stand-in for statement's parts, held where Parts or a spilling builder holds them.
func newEvsTestPartServer(t *testing.T, built *EvsBuiltPush, version uint64) *evsTestPartServer {
	t.Helper()
	server := &evsTestPartServer{parts: map[uint32][][]byte{}}
	frame := func(frame *protocol.EvsReadFrame) []byte {
		encoded, err := EncodeEvsReadFrame(frame)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	push := built.Statement.Push
	server.head = frame(&protocol.EvsReadFrame{Head: &protocol.EvsHeadSummary{RefId: push.GetRefId(), Version: version}})
	server.end = frame(&protocol.EvsReadFrame{End: true})
	for index := range built.Parts {
		partBytes, err := built.Part(index)
		if err != nil {
			t.Fatal(err)
		}
		record := (&EvsBatchRecord{
			Type: protocol.EvsBatchRecordType_EVS_BATCH_PART, RepoId: Id(push.GetRepoId()), RefId: Id(push.GetRefId()),
			PushId: Id(push.GetPushId()), SignerSidecarId: Id(push.GetSignerSidecarId()), TimeMs: push.GetTimeMs(),
			Body: EvsPartRecordBody(built.Statement.Bytes, partBytes, nil, version),
		}).encode()
		frames := [][]byte{}
		for at := 0; at < len(record); at += 64 * 1024 {
			frames = append(frames, frame(&protocol.EvsReadFrame{Object: &protocol.EvsReadObject{
				Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_BATCH_RECORD, Id: push.GetPushId(), Number: uint64(index + 1),
				Offset: uint32(at), Body: record[at:min(len(record), at+64*1024)],
			}}))
		}
		server.parts[uint32(index+1)] = frames
	}
	return server
}

func (self *evsTestPartServer) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/read") {
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	body, _ := io.ReadAll(request.Body)
	read := &protocol.EvsReadRequest{}
	if err := proto.Unmarshal(body, read); err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	writer.WriteHeader(http.StatusOK)
	writer.Write(self.head)
	for _, push := range read.GetPushes() {
		for _, frame := range self.parts[push.GetPart()] {
			writer.Write(frame)
		}
	}
	writer.Write(self.end)
}

// What pushContent answers for built's push at version, read through a part server from a client on a disk store,
// a part a round, and the heap's growth while it read.
func evsTestReadParts(t *testing.T, built *EvsBuiltPush, version uint64) (*EvsCheckedPayload, uint64) {
	t.Helper()
	server := newEvsTestPartServer(t, built, version)
	client := evsTestPipeClient(t, server, evsTestDiskStore(t), nil)
	client.EnableFormat2Reader()
	// a part a round: a round's reply is the read layer's to hold within its own bound (owner decision 814), and this
	// measures what the parts reader holds of a push
	client.settings.PushPartReadCount = 1
	repo := client.Repo(Id(built.Statement.Push.GetRepoId()))
	head := &EvsVerifiedHead{RepoId: repo.repoId, RefId: Id(built.Statement.Push.GetRefId()), Version: version}
	statement := &EvsVerifiedStatement{Version: version, Statement: built.Statement}
	var payload *EvsCheckedPayload
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		payload, err = repo.pushContent(context.Background(), head, statement)
	})
	runtime.KeepAlive(server)
	if err != nil {
		t.Fatal(err)
	}
	return payload, growth
}

// A DROP of 32 parts of about 1 MiB of lists, 32 MiB in all, read a part at a time: the lists stream through their
// checks, the payload is the DROP's own, and the heap grows less than 4 MiB while it is read (owner decision 815).
func TestEvsPushContentReadsPartsWithinTheWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	signer := newEvsTestSigner("parts writer")
	const partCount = 32
	count := partCount * DefaultEvsFormatSettings().DropListPartValueCount
	plan, path := evsTestPartsDrop(t, signer, count)
	lists := make([]byte, 0, count*sha256.Size)
	for i := range count {
		value := evsTestDropValue(i)
		lists = append(lists, value[:]...)
	}
	plan.DropLists = lists
	built, err := NewEvsStatementBuilder(signer.sign).BuildFormat2(plan)
	if err != nil {
		t.Fatal(err)
	}
	plan.DropLists, lists = nil, nil
	if len(built.Parts) < partCount {
		t.Fatalf("CONTROL FAILED: the DROP went in %d parts", len(built.Parts))
	}
	payload, growth := evsTestReadParts(t, built, 1)
	t.Logf("%d parts read with the heap %d bytes past its start", len(built.Parts), growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("reading %d parts grew the heap %d bytes", len(built.Parts), growth)
	}
	if payload.Drop == nil {
		t.Fatal("the payload read holds no DROP")
	}
	bodySha256 := sha256.Sum256(payload.Drop.Body)
	if !bytes.Equal(bodySha256[:], built.Statement.Push.GetDropSha256()) || len(payload.Drop.History.GetPaths()) != 1 ||
		!bytes.Equal(payload.Drop.History.GetPaths()[0].GetListedSha256(), path.GetListedSha256()) {
		t.Fatal("the payload read is not the DROP built")
	}
}

// A push in parts whose sealed metadata, 32 MiB, fills 32 changeless parts, built by a builder that writes each part to
// a blob as it is built: the heap grows less than 4 MiB, and the parts read back hash to its parts_sha256 and check as
// its seal does (owner decision 815).
func TestEvsStatementBuilderSpillsPartsWithinTheWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	signer := newEvsTestSigner("spilling writer")
	store := evsTestDiskStore(t)
	plan := evsTestPlan(t, signer, "spilled parts", 3)
	plan.SealedMetadata = make([]byte, 32*1024*1024)
	for i := 0; i < len(plan.SealedMetadata); i += 8 {
		binary.BigEndian.PutUint64(plan.SealedMetadata[i:], uint64(i))
	}
	metadataSha256 := sha256.Sum256(plan.SealedMetadata)
	var built *EvsBuiltPush
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		built, err = NewEvsStatementBuilder(signer.sign).spillingTo(store, evsTestBudget()).Build(plan)
	})
	runtime.KeepAlive(plan)
	if err != nil {
		t.Fatal(err)
	}
	defer built.Close()
	t.Logf("%d parts built with the heap %d bytes past its start", len(built.Parts), growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("building %d parts grew the heap %d bytes", len(built.Parts), growth)
	}
	if len(built.Parts) < 32 {
		t.Fatalf("CONTROL FAILED: %d parts", len(built.Parts))
	}
	parts := make([][]byte, len(built.Parts))
	for index, held := range built.Parts {
		if held != nil {
			t.Errorf("part %d held in memory", index+1)
		}
		if parts[index], err = built.Part(index); err != nil {
			t.Fatal(err)
		}
	}
	checked, _, err := EvsCheckSeal(built.Statement, parts, built.SlotBodies)
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256.Sum256(checked.SealedMetadata); got != metadataSha256 || len(checked.Changes) != 3 {
		t.Fatal("the parts spell another push")
	}
	built.Close()
	if _, err := built.Part(0); err == nil {
		t.Error("a part outlived Close")
	}
}

// A DROP's lists, 8 MiB of values in a scattered order, sorted in runs of blobs: the heap grows less than 4 MiB while
// they sort, the list reads back ascending with every value once, its listed_sha256 the sorted values', no run is
// left, and a value listed twice is refused as EvsBuildDropLists refuses it, leaving nothing (owner decision 815).
func TestEvsDropListsSortOnDiskWithinTheWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	store := evsTestDiskStore(t)
	const count = 256 * 1024
	// i * 7919 mod count visits every value once, in no order
	scattered := func(i int) [sha256.Size]byte {
		return evsTestDropValue(i * 7919 % count)
	}
	var listed *EvsDropListed
	var listedSha256 []byte
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		sorter := newEvsDropListSorter(store, evsTestBudget())
		for i := range count {
			value := scattered(i)
			if err = sorter.add(value[:]); err != nil {
				return
			}
		}
		listed, listedSha256, err = sorter.finish()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listed.Close()
	t.Logf("%d values sorted with the heap %d bytes past its start", count, growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("sorting %d values grew the heap %d bytes", count, growth)
	}
	want := sha256.New()
	for i := range count {
		value := evsTestDropValue(i)
		want.Write(value[:])
	}
	reader, err := listed.Open()
	if err != nil {
		t.Fatal(err)
	}
	got := sha256.New()
	if _, err := io.Copy(got, reader); err != nil {
		t.Fatal(err)
	}
	reader.Close()
	if listed.Count() != count || !bytes.Equal(got.Sum(nil), want.Sum(nil)) || !bytes.Equal(listedSha256, want.Sum(nil)) {
		t.Fatalf("the list read back: %d values, other bytes or another listed_sha256", listed.Count())
	}
	// the list's chunks alone, past its budget: every run is gone
	entries, err := blobStoreOf(store).List(blobDirectory)
	if want := (count*sha256.Size + blobChunkByteCount - 1) / blobChunkByteCount; err != nil || len(entries) != want {
		t.Fatalf("%d chunks beside the list's %d: %v", len(entries), want, err)
	}

	// a repeat across runs, seven runs of three so the merges take two passes
	sorter := newEvsDropListSorter(store, NewBlobBudget(0))
	sorter.runValueCount = 3
	for _, i := range []int{5, 1, 9, 2, 8, 3, 7, 4, 6, 12, 17, 10, 16, 11, 15, 13, 14, 1, 0} {
		value := evsTestDropValue(i)
		if err := sorter.add(value[:]); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := sorter.finish(); !errors.Is(err, ErrEvsDropList) {
		t.Fatalf("a value listed twice: %v", err)
	}
	if after, err := blobStoreOf(store).List(blobDirectory); err != nil || len(after) != len(entries) {
		t.Fatalf("%d chunks after a refused list, %d before: %v", len(after), len(entries), err)
	}
}

// A DROP whose lists pass 1 MiB, 8 MiB of them, built from its lineage's list in a blob into parts a spilling builder
// writes as it goes, then read back a part at a time: the heap grows less than 4 MiB while it is built and while it is
// read, and the DROP read is the one built (owner decision 815).
func TestEvsDropPushBuildsAndReadsWithinTheWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	store := evsTestDiskStore(t)
	signer := newEvsTestSigner("drop writer")
	count := 8 * DefaultEvsFormatSettings().DropListPartValueCount
	plan, path := evsTestPartsDrop(t, signer, count)
	sorter := newEvsDropListSorter(store, evsTestBudget())
	for i := count - 1; 0 <= i; i -= 1 {
		value := evsTestDropValue(i)
		if err := sorter.add(value[:]); err != nil {
			t.Fatal(err)
		}
	}
	listed, listedSha256, err := sorter.finish()
	if err != nil {
		t.Fatal(err)
	}
	defer listed.Close()
	if !bytes.Equal(listedSha256, path.GetListedSha256()) {
		t.Fatal("CONTROL FAILED: the list sorted on disk is not the lineage's")
	}
	lineage := &EvsDropLineage{Path: "parts", DropPath: path, Listed: listed}
	var built *EvsBuiltPush
	growth := evsHeapGrowthWhile(t, func() {
		var spec *evsDropSpec
		if spec, err = newEvsDropSpec([]*EvsDropLineage{lineage}, nil, true); err != nil {
			return
		}
		plan.DropBody = nil
		if err = spec.fill(plan); err != nil {
			return
		}
		if built, err = NewEvsStatementBuilder(signer.sign).spillingTo(store, evsTestBudget()).BuildFormat2(plan); err != nil {
			return
		}
		err = spec.check(built.Statement, plan)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer built.Close()
	t.Logf("a DROP of %d parts built with the heap %d bytes past its start", len(built.Parts), growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("building a DROP of %d parts grew the heap %d bytes", len(built.Parts), growth)
	}
	if len(built.Parts) < 8 || plan.DropLists != nil {
		t.Fatalf("CONTROL FAILED: %d parts, lists in memory %v", len(built.Parts), plan.DropLists != nil)
	}
	payload, growth := evsTestReadParts(t, built, 1)
	t.Logf("the DROP read with the heap %d bytes past its start", growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("reading a DROP of %d parts grew the heap %d bytes", len(built.Parts), growth)
	}
	if payload.Drop == nil || len(payload.Drop.History.GetPaths()) != 1 ||
		!bytes.Equal(payload.Drop.History.GetPaths()[0].GetListedSha256(), path.GetListedSha256()) {
		t.Fatal("the DROP read is not the one built")
	}
}

// count bytes of deterministic content, label its seed, as a reader that makes them as they are read.
type evsTestStreamContent struct {
	seed  [sha256.Size]byte
	count int64
	at    int64
	block [sha256.Size]byte
}

func newEvsTestStreamContent(label string, count int64) *evsTestStreamContent {
	return &evsTestStreamContent{seed: sha256.Sum256([]byte(label)), count: count}
}

func (self *evsTestStreamContent) Read(p []byte) (int, error) {
	if self.count <= self.at {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) && self.at < self.count {
		offset := int(self.at % sha256.Size)
		if offset == 0 {
			var counter [8]byte
			binary.BigEndian.PutUint64(counter[:], uint64(self.at/sha256.Size))
			self.block = sha256.Sum256(append(self.seed[:], counter[:]...))
		}
		taken := copy(p[n:], self.block[offset:min(sha256.Size, offset+int(self.count-self.at))])
		n += taken
		self.at += int64(taken)
	}
	return n, nil
}

// The SHA-256 of label's content of count bytes.
func evsTestStreamContentSha256(t *testing.T, label string, count int64) []byte {
	t.Helper()
	digest := sha256.New()
	if _, err := io.Copy(digest, newEvsTestStreamContent(label, count)); err != nil {
		t.Fatal(err)
	}
	return digest.Sum(nil)
}

// A mirror's hash check over three segments of 8 MiB and a map of four 8 MiB parts, 56 MiB the mirror holds: every
// object rehashes to what its statement names, no failure, and the heap grows less than 4 MiB while the check runs,
// each segment and part streamed through its hash (owner decision 815).
func TestEvsMirrorCheckHashesWithinTheWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	const segmentByteCount = 8 * 1024 * 1024
	const mapPartByteCount = 8 * 1024 * 1024
	const segmentCount = 3
	const mapPartCount = 4
	world := newEvsTestWorld(t)
	segmentIds := [][]byte{}
	for i := range segmentCount {
		label := fmt.Sprint("segment ", i)
		segmentId := evsTestStreamContentSha256(t, label, segmentByteCount)
		segmentIds = append(segmentIds, segmentId)
		world.nextNewObjects = append(world.nextNewObjects, &EvsNewObject{
			Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT, Id: segmentId, PaddedSize: segmentByteCount, UploadDay: 20454,
		})
	}
	world.push(&evsTestChange{path: "a.txt", content: []byte("a\n")})
	// a PATH_EPOCH whose map is mapPartCount parts the mirror holds, path_map_sha256 over them in part order
	mapHash := sha256.New()
	for part := range mapPartCount {
		if _, err := io.Copy(mapHash, newEvsTestStreamContent(fmt.Sprint("map part ", part), mapPartByteCount)); err != nil {
			t.Fatal(err)
		}
	}
	mapSha256 := mapHash.Sum(nil)
	// as a cut-over raises it (evsTestWorld.cutOver)
	world.generation = max(world.generation, 2)
	baseVersion, baseChain := world.head()
	pushId := evsTestId("mirror path epoch")
	epochPlan := &EvsPushPlan{
		RepoId: world.repoId, RefId: world.refId, RefKind: protocol.EvsRefKind_EVS_REF_SHARED, RefMode: world.mode,
		PushId: pushId, BaseVersion: baseVersion, BaseChain: baseChain, Generation: world.generation,
		GroupId: evsTestId("world group"), GenerationCommitment: evsTestBytes(fmt.Sprint("commitment ", world.generation), 32),
		PathEpoch: 2, Auth: &bridge.AuthPin{Version: 1, Chain: evsTestBytes("auth chain", 32)},
		SignerSidecarId: world.signer.sidecarId, ClientId: evsTestId("world client"), TimeMs: 1767225600000 + int64(baseVersion+1),
		Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH), PathMapSha256: mapSha256,
		MapSourceVersion: baseVersion, MapSourceChain: baseChain[:],
		SealedMetadata: append(evsTestBytes("path epoch metadata", 32), evsTestBytes("path epoch metadata tail", 16)...),
	}
	epochBuilt, err := NewEvsStatementBuilder(world.signer.sign).Build(epochPlan)
	if err != nil {
		t.Fatal(err)
	}
	world.stateLock.Lock()
	world.commits = append(world.commits, &evsTestCommit{
		statement: epochBuilt.Statement.Bytes, parsed: epochBuilt.Statement, built: epochBuilt,
		chain: EvsChainNext(baseChain, pushId, epochBuilt.Statement.Sha256),
	})
	world.stateLock.Unlock()

	store := evsTestDiskStore(t)
	client := evsTestPipeClient(t, world, store, world)
	mirror, err := NewEvsMirror(client, world.repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	head, chain := world.head()
	world.stateLock.Lock()
	for version := uint64(1); version <= head; version += 1 {
		commit := world.commits[version-1]
		if err := mirror.store.Put(EvsMirrorStatementKey(world.refId, version), bytes.NewReader(commit.statement)); err != nil {
			t.Fatal(err)
		}
		record, ok := world.pushRecordWithLock(commit.parsed.Push.GetPushId(), version, 0)
		if !ok {
			t.Fatal("no record")
		}
		if err := mirror.store.Put(EvsMirrorRecordKey(Id(commit.parsed.Push.GetPushId()), 0), bytes.NewReader(record)); err != nil {
			t.Fatal(err)
		}
	}
	world.stateLock.Unlock()
	for i, segmentId := range segmentIds {
		if err := mirror.store.Put(EvsMirrorSegmentKey(segmentId), newEvsTestStreamContent(fmt.Sprint("segment ", i), segmentByteCount)); err != nil {
			t.Fatal(err)
		}
	}
	for part := range mapPartCount {
		key := EvsMirrorMapPartKey(world.refId, 2, mapSha256, uint32(part+1))
		if err := mirror.store.Put(key, newEvsTestStreamContent(fmt.Sprint("map part ", part), mapPartByteCount)); err != nil {
			t.Fatal(err)
		}
	}
	if err := mirror.store.RaiseRef(&EvsMirrorRef{RefId: world.refId, Version: head, Chain: chain, MirroredAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	var result *EvsMirrorCheckResult
	growth := evsHeapGrowthWhile(t, func() {
		result, err = mirror.Check(context.Background())
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d objects checked with the heap %d bytes past its start", result.ObjectCount, growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the check grew the heap %d bytes", growth)
	}
	if len(result.Failures) != 0 || result.ObjectCount != int(head)*2+segmentCount+mapPartCount {
		t.Fatalf("the check found %v over %d objects", result.Failures, result.ObjectCount)
	}

	// a map part that is not the map's, and a segment whose bytes are not its id, each fail the check by name
	brokenPart := EvsMirrorMapPartKey(world.refId, 2, mapSha256, uint32(mapPartCount))
	if err := mirror.store.Remove(brokenPart); err != nil {
		t.Fatal(err)
	}
	if err := mirror.store.Put(brokenPart, newEvsTestStreamContent("another map part", mapPartByteCount)); err != nil {
		t.Fatal(err)
	}
	// a segment the mirror would refuse to put, written past its check
	brokenSegment, _ := EvsMirrorSegmentKey(segmentIds[0]).Name()
	if err := mirror.store.store.Remove(brokenSegment); err != nil {
		t.Fatal(err)
	}
	writer, err := mirror.store.store.Create(brokenSegment)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(writer, newEvsTestStreamContent("another segment", segmentByteCount)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	if result, err = mirror.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	failures := strings.Join(result.Failures, "\n")
	if len(result.Failures) != 2 || !strings.Contains(failures, "the map held is not its statement's") ||
		!strings.Contains(failures, "its bytes are not its id") {
		t.Fatalf("the broken mirror's check found %v", result.Failures)
	}
}

// A change's bytes as a digest takes them: its leaf, entry version, token path and each source path.
func evsTestChangeDigest(digest io.Writer, change *EvsCheckedChange) {
	fields := [][]byte{change.Leaf, change.EntryVersion, change.TokenPath.Bytes()}
	fields = append(fields, change.SourcePaths...)
	for _, field := range fields {
		binary.Write(digest, binary.BigEndian, uint32(len(field)))
		digest.Write(field)
	}
}

// A push of 20,000 changes, each with its entry version and a source path, many MiB in parts, walked from disk a change
// at a time: the heap grows less than 4 MiB while it is read and walked, the walk meets every change the whole seal
// check holds, in order and the same, and nothing of it is left on disk once the content closes (owner decision 815's
// answer on a push's decoded changes: stream them).
func TestEvsPushContentWalksChangesWithinTheWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	signer := newEvsTestSigner("walked writer")
	const changeCount = 20000
	plan := evsTestPlan(t, signer, "walked changes", changeCount)
	plan.SourcesStand = true
	for _, change := range plan.Changes {
		source, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsSourcePath{Epoch: 1, TokenPath: change.TokenPath.Components()})
		if err != nil {
			t.Fatal(err)
		}
		change.SourcePaths = [][]byte{source}
	}
	built, err := NewEvsStatementBuilder(signer.sign).Build(plan)
	if err != nil {
		t.Fatal(err)
	}
	if len(built.Parts) < 8 {
		t.Fatalf("CONTROL FAILED: %d parts", len(built.Parts))
	}
	// what the whole seal check holds, which the walk is held to
	checked, _, err := EvsCheckRecordSeal(built.Statement, built.Parts)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.New()
	for _, change := range checked.Changes {
		evsTestChangeDigest(want, change)
	}
	if len(checked.Changes) != changeCount || len(checked.Changes[0].SourcePaths) != 1 {
		t.Fatalf("CONTROL FAILED: %d changes", len(checked.Changes))
	}
	checked = nil
	partByteCount := 0
	for _, part := range built.Parts {
		partByteCount += len(part)
	}
	server := newEvsTestPartServer(t, built, 1)
	store := evsTestDiskStore(t)
	client := evsTestPipeClient(t, server, store, nil)
	client.settings.PushPartReadCount = 1
	repo := client.Repo(Id(built.Statement.Push.GetRepoId()))
	head := &EvsVerifiedHead{RepoId: repo.repoId, RefId: Id(built.Statement.Push.GetRefId()), Version: 1}
	statement := &EvsVerifiedStatement{Version: 1, Statement: built.Statement}
	got := sha256.New()
	walked := 0
	var walkErr error
	growth := evsHeapGrowthWhile(t, func() {
		content, err := repo.pushContentWalked(context.Background(), head, statement)
		if err != nil {
			walkErr = err
			return
		}
		defer content.Close()
		walkErr = content.EachChange(func(change *EvsCheckedChange) error {
			evsTestChangeDigest(got, change)
			walked += 1
			return nil
		})
	})
	runtime.KeepAlive(server)
	runtime.KeepAlive(built)
	if walkErr != nil {
		t.Fatal(walkErr)
	}
	t.Logf("%d changes in %d parts, %d bytes, walked with the heap %d bytes past its start", walked, len(built.Parts), partByteCount, growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("walking %d changes grew the heap %d bytes", walked, growth)
	}
	if walked != changeCount || !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
		t.Fatalf("the walk met %d changes, not the seal's", walked)
	}
	if entries, err := blobStoreOf(store).List(blobDirectory); err != nil || len(entries) != 0 {
		t.Fatalf("%d chunks left after the content closed: %v", len(entries), err)
	}
}

// The tokens of a depth sort's changes, one a level.
func evsTestDepthTokens() EvsTokenPath {
	tokens := make(EvsTokenPath, 32)
	for level := range tokens {
		tokens[level] = evsTestToken(fmt.Sprintf("depth %d", level))
	}
	return tokens
}

// The i'th change a depth sort takes: depth 1 to 32 as depth gives it, its token path that many of tokens, its leaf a
// change there whose base is i, and an entry version of 200 bytes that names i.
func evsTestDepthChange(t *testing.T, i int, depth func(i int) int, tokens EvsTokenPath) *EvsCheckedChange {
	tokenPath := tokens[:depth(i)]
	entry := bytes.Repeat([]byte{byte(i)}, 200)
	binary.BigEndian.PutUint64(entry, uint64(i))
	digest := sha256.Sum256(entry)
	change := &protocol.EvsChange{TokenPath: tokenPath.Components(), BaseEntryVersion: uint64(i), EntrySha256: digest[:]}
	leaf, err := proto.MarshalOptions{Deterministic: true}.Marshal(change)
	if err != nil {
		t.Fatal(err)
	}
	return &EvsCheckedChange{Change: change, Leaf: leaf, TokenPath: tokenPath, EntryVersion: entry}
}

// A cards read's directory deltas sorted by depth on disk (directory_evs.go's cards row; owner decision 815): 24,000
// changes, about 12 MiB as the spool writes them, sorted in runs of 256 KiB merged in two passes, the heap growing less
// than 4 MiB while they are taken and given back, the shallowest first and those of a depth in the order they came,
// as a stable sort gives them; nothing of the runs is left after, whatever the reader answers.
func TestEvsChangeDepthSortOnDiskWithinTheWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	store := evsTestDiskStore(t)
	tokens := evsTestDepthTokens()
	const count = 24000
	depth := func(i int) int {
		return 1 + i*7919%32
	}
	got := sha256.New()
	sorted := 0
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		sorter := newEvsChangeDepthSorter(store, evsTestBudget())
		for i := range count {
			if err = sorter.add(evsTestDepthChange(t, i, depth, tokens)); err != nil {
				return
			}
		}
		if len(sorter.runs) <= evsChangeDepthMergeCount {
			err = fmt.Errorf("CONTROL FAILED: %d runs, which one merge takes", len(sorter.runs))
			return
		}
		err = sorter.each(func(change *EvsCheckedChange) error {
			evsTestChangeDigest(got, change)
			sorted += 1
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d changes sorted by depth with the heap %d bytes past its start", sorted, growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("sorting %d changes by depth grew the heap %d bytes", sorted, growth)
	}
	want := sha256.New()
	for level := 1; level <= 32; level++ {
		for i := range count {
			if depth(i) == level {
				evsTestChangeDigest(want, evsTestDepthChange(t, i, depth, tokens))
			}
		}
	}
	if sorted != count || !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
		t.Fatalf("%d changes given back, not in a stable sort's order", sorted)
	}
	if entries, err := blobStoreOf(store).List(blobDirectory); err != nil || len(entries) != 0 {
		t.Fatalf("%d chunks left after the sort: %v", len(entries), err)
	}

	// three depths across runs of one change each, all on disk, against a stable sort; a reader's error ends it
	few := func(i int) int {
		return 1 + i*5%3
	}
	changes := []*EvsCheckedChange{}
	for i := range 30 {
		changes = append(changes, evsTestDepthChange(t, i, few, tokens))
	}
	stable := slices.Clone(changes)
	slices.SortStableFunc(stable, func(a *EvsCheckedChange, b *EvsCheckedChange) int {
		return len(a.TokenPath) - len(b.TokenPath)
	})
	for _, stop := range []int{-1, 7} {
		sorter := newEvsChangeDepthSorter(store, NewBlobBudget(0))
		sorter.runByteCount = 1
		for _, change := range changes {
			if err := sorter.add(change); err != nil {
				t.Fatal(err)
			}
		}
		given := 0
		stopped := errors.New("the reader stops")
		err := sorter.each(func(change *EvsCheckedChange) error {
			if given == stop {
				return stopped
			}
			if !bytes.Equal(change.Leaf, stable[given].Leaf) || !bytes.Equal(change.EntryVersion, stable[given].EntryVersion) {
				t.Fatalf("change %d given back out of a stable sort's order", given)
			}
			given += 1
			return nil
		})
		if (stop < 0 && (err != nil || given != len(changes))) || (0 <= stop && !errors.Is(err, stopped)) {
			t.Fatalf("a sort the reader stops at %d: %d given, %v", stop, given, err)
		}
		if entries, err := blobStoreOf(store).List(blobDirectory); err != nil || len(entries) != 0 {
			t.Fatalf("%d chunks left after a sort the reader stops at %d: %v", len(entries), stop, err)
		}
	}
}

// A part's POST streams from the blob its builder put it in: its body an EvsPartRequest whose part is that part's
// bytes, its Content-Length the body's exact length, the same bytes on the attempt a 503 sends again, and a part that
// cannot be read ending the post after one attempt with errEvsRawBodyUnread (owner decision 815).
func TestEvsPartPostStreamsFromItsBlob(t *testing.T) {
	signer := newEvsTestSigner("posting writer")
	store := evsTestDiskStore(t)
	plan := evsTestPlan(t, signer, "posted parts", 3)
	plan.SealedMetadata = bytes.Repeat(evsTestBytes("posted metadata", 32), (2*1024*1024)/32)
	built, err := NewEvsStatementBuilder(signer.sign).spillingTo(store, NewBlobBudget(0)).Build(plan)
	if err != nil {
		t.Fatal(err)
	}
	defer built.Close()
	if len(built.Parts) < 3 || built.Parts[1] != nil {
		t.Fatalf("CONTROL FAILED: %d parts, held in memory", len(built.Parts))
	}
	type posted struct {
		contentLength int64
		contentType   string
		body          []byte
	}
	postedLock := sync.Mutex{}
	posts := []*posted{}
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		postedLock.Lock()
		posts = append(posts, &posted{contentLength: request.ContentLength, contentType: request.Header.Get("Content-Type"), body: body})
		count := len(posts)
		postedLock.Unlock()
		switch {
		case err != nil:
			writer.WriteHeader(http.StatusBadRequest)
		case count == 1:
			// refuses nothing: the post goes again
			reply, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE})
			writer.WriteHeader(http.StatusServiceUnavailable)
			writer.Write(reply)
		default:
			reply, _ := proto.Marshal(&protocol.EvsPushReply{Place: &protocol.EvsPlace{Minute: 7, Seq: uint32(count)}})
			writer.WriteHeader(http.StatusOK)
			writer.Write(reply)
		}
	})
	client := evsTestPipeClient(t, handler, store, nil)
	repo := client.Repo(Id(built.Statement.Push.GetRepoId()))
	attempt := &evsPushAttempt{
		pushId: Id(built.Statement.Push.GetPushId()), built: built, refMode: protocol.EvsRefMode_EVS_REF_FILE, scope: evsScopeWrite,
		partReceipts: make([][]*protocol.EvsUploadReceipt, len(built.Parts)), partStaged: make([][]byte, len(built.Parts)),
	}
	place, err := repo.postPart(context.Background(), attempt, 1)
	if err != nil || place.GetSeq() != 2 {
		t.Fatalf("the post: %v %v", place, err)
	}
	partBytes, err := built.Part(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(posts) != 2 || !bytes.Equal(posts[0].body, posts[1].body) {
		t.Fatalf("%d posts, the same bytes each time: %v", len(posts), len(posts) == 2 && bytes.Equal(posts[0].body, posts[1].body))
	}
	request := &protocol.EvsPartRequest{}
	if err := proto.Unmarshal(posts[1].body, request); err != nil {
		t.Fatal(err)
	}
	if posts[1].contentLength != int64(len(posts[1].body)) || posts[1].contentType != evsHttpContentType ||
		!bytes.Equal(request.GetPart(), partBytes) || !bytes.Equal(request.GetStatement(), built.Statement.Bytes) {
		t.Fatalf("a post of %d bytes saying %d, %q, its part or statement another's", len(posts[1].body), posts[1].contentLength, posts[1].contentType)
	}

	// the part's blob gone: one attempt, and the read's failure
	built.Close()
	posts = nil
	if _, err := repo.postPart(context.Background(), attempt, 1); !errors.Is(err, errEvsRawBodyUnread) {
		t.Fatalf("a post whose part cannot be read: %v", err)
	}
	if len(posts) != 1 {
		t.Fatalf("a post whose part cannot be read went %d times", len(posts))
	}
}
