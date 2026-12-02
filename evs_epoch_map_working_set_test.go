//go:build !js && !ios_extension

// The memory use of the path-epoch mapper (owner decision 815; R-EVS-14; §11's evs working set row: at most 4 MiB in
// the iOS app process, never a whole file, segment or delta base over 1 MiB in RAM; DESIGN-DETAILS 9.2.7): a map of
// parts of about 7 MiB, uploaded MapUploadCount at a time, each streamed from part/<k> on disk, grows the heap by less
// than evsTestWorkingSetByteCount; a part answered 503 or 401 goes again with its same bytes and its exact
// Content-Length; a part that fails its seal mid-upload ends the call after that one attempt, and one that fails it
// before sends nothing; and a build, its moves sorted in runs on disk and each part's moves in a Blob, holds beside its
// runs and readers only the part it signs, which Sign takes whole and copies, so a phone's parts of 1 MiB build within
// the 4 MiB.
//
// evs is the write tests' stand-in (evs_plan_test.go) with its path-epoch POST replaced (evsMapWorkingSetEvs): each
// body read into a SHA-256 as it arrives and held to its Content-Length, its bytes kept nowhere, where the stand-in
// keeps each part in memory. The index is drawn from its numbers as the build walks it (evsTestMapIndex), and the
// store is on disk with its syncs skipped (evsWriteWorkingSetStore). Not on js, which has no files to spill to.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A file's name length in these maps: a 200-byte name's move is 339 bytes, its 16-byte tokens and its name sealed in
// 296.
const evsMapWorkingSetNameByteCount = 200

// About the files whose moves fill one part of MapPartFillByteCount's 7 MiB, each counted at 347 bytes.
const evsMapWorkingSetPartPathCount = 21000

// One path-epoch POST as the stand-in took it.
type evsMapWorkingSetPost struct {
	// what the request's Content-Length and Content-Type said and whether it came in chunks; what its body held, and
	// its SHA-256
	contentLength int64
	contentType   string
	chunked       bool
	byteCount     int64
	sha256        string
	// whether the body could not be read, and the status answered
	cut    bool
	status int
}

// The write tests' stand-in evs (evsTestPushServer), its path-epoch POST replaced: each body read into a SHA-256 as it
// arrives, its bytes kept nowhere, and answered 200, or 400 when it is not its Content-Length or came in chunks.
// refusals[k] are the answers the k-th body to arrive gets first, in order; a body that cannot be read is answered 503
// refusing nothing, which a retry would send again.
type evsMapWorkingSetEvs struct {
	server *evsTestPushServer

	stateLock sync.Mutex
	posts     []*evsMapWorkingSetPost
	// the bodies' SHA-256s in the order they first arrived
	arrived     []string
	refusals    [][]*evsTestRefusal
	inFlight    int
	maxInFlight int
}

func (self *evsMapWorkingSetEvs) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/path-epoch") {
		self.server.ServeHTTP(writer, request)
		return
	}
	self.stateLock.Lock()
	self.inFlight += 1
	self.maxInFlight = max(self.maxInFlight, self.inFlight)
	self.stateLock.Unlock()
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.inFlight -= 1
	}()
	digest := sha256.New()
	byteCount, err := io.Copy(digest, request.Body)
	post := &evsMapWorkingSetPost{
		contentLength: request.ContentLength, contentType: request.Header.Get("Content-Type"),
		chunked: slices.Contains(request.TransferEncoding, "chunked"), byteCount: byteCount,
		sha256: hex.EncodeToString(digest.Sum(nil)), cut: err != nil,
	}
	refusal := func() *evsTestRefusal {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.posts = append(self.posts, post)
		var refusal *evsTestRefusal
		switch {
		case post.cut:
			refusal = &evsTestRefusal{status: http.StatusServiceUnavailable, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}}
		case post.contentLength != post.byteCount || post.chunked:
			// as evs refuses a body that is not its stated length, which each test holds its POSTs to
			refusal = &evsTestRefusal{status: http.StatusBadRequest, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_INVALID}}
		default:
			arrival := slices.Index(self.arrived, post.sha256)
			if arrival < 0 {
				arrival = len(self.arrived)
				self.arrived = append(self.arrived, post.sha256)
			}
			if arrival < len(self.refusals) && 0 < len(self.refusals[arrival]) {
				refusal = self.refusals[arrival][0]
				self.refusals[arrival] = self.refusals[arrival][1:]
			}
		}
		post.status = http.StatusOK
		if refusal != nil {
			post.status = refusal.status
		}
		return refusal
	}()
	if refusal != nil {
		evsTestRefuse(writer, refusal)
		return
	}
	writer.WriteHeader(http.StatusOK)
}

// Every POST so far, and the most that were under way at once.
func (self *evsMapWorkingSetEvs) taken() ([]*evsMapWorkingSetPost, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.posts), self.maxInFlight
}

// The POSTs whose body's SHA-256 is sha256, in the order they came.
func (self *evsMapWorkingSetEvs) postsOf(sha256 string) []*evsMapWorkingSetPost {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.posts), func(post *evsMapWorkingSetPost) bool { return post.sha256 != sha256 })
}

// Moves writer's calls onto a socket, as evsWriteWorkingSetEvs.overSocket does, so the stand-in sees what goes on the
// wire, a Content-Length or chunks. Close waits for its handlers.
func (self *evsMapWorkingSetEvs) overSocket(t *testing.T, writer *evsTestWriter) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(self)
	t.Cleanup(server.Close)
	writer.test.client.http.baseUrl = server.URL
	writer.test.client.http.transport = wrapSidecarApiTransport(server.Client().Transport)
	return server
}

// A writer of newEvsTestMapperWriter's world, on a sealed store on disk, calling evs through the stand-in whose
// path-epoch POSTs only hash what they take (evsMapWorkingSetEvs).
func newEvsMapWorkingSetWriter(t *testing.T) (*evsTestWriter, *evsMapWorkingSetEvs, *evsWriteWorkingSetStore) {
	t.Helper()
	world := newEvsTestWorld(t)
	server := newEvsTestPushServer(t, world)
	evs := &evsMapWorkingSetEvs{server: server}
	gkm := newEvsTestWriteGkm()
	store := newEvsWriteWorkingSetStore(t)
	test := newEvsTestClient(t, evs, store.store)
	test.client.args.Gkm = gkm
	test.client.args.Config = func() GkmAuthView { return world.config }
	test.client.args.Sign = world.signer.sign
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: world.signer.sidecarId, ClientId: evsTestId("world client")}
	test.client.args.Identity = func() *SidecarIdentity { return identity }
	writer := &evsTestWriter{world: world, server: server, gkm: gkm, test: test, repo: test.client.Repo(world.repoId)}
	evsTestMapperRotate(t, writer)
	return writer, evs, store
}

// Builds writer's map of pathCount files to epoch 2 as a tick does (buildMap), unmeasured: its job.
func evsMapWorkingSetBuild(t *testing.T, writer *evsTestWriter, pathCount int) *EvsMapJob {
	t.Helper()
	index := newEvsTestMapIndex(t, writer, pathCount, evsMapWorkingSetNameByteCount)
	head, err := writer.repo.readHeadAlone(context.Background(), writer.world.refId, true)
	if err != nil {
		t.Fatal(err)
	}
	job, err := writer.repo.buildMap(context.Background(), writer.world.refId, head, index, 2)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

// Checks the job's parts, each read whole from disk once a measure is done, one at a time: signed by the world's
// signer as part k of the job's count, each the bytes a whole marshal gives (evsTestMapPartsCanonical), and the map's
// hash over them the job's. Answers each part's size, and the SHA-256 of the request proto.Marshal gives it, which
// every POST of it must have.
func evsMapWorkingSetParts(t *testing.T, writer *evsTestWriter, job *EvsMapJob) ([]int, []string) {
	t.Helper()
	mapSha256 := mustHex(t, job.PathMapSha256)
	hasher := NewEvsPathMapHasher()
	sizes, requests := []int{}, []string{}
	for k := 1; k <= job.PartCount; k += 1 {
		reader, err := writer.test.client.args.Store.Open(evsMapJobDirectory(writer.world.repoId, writer.world.refId) + "part/" + strconv.Itoa(k))
		if err != nil {
			t.Fatal(err)
		}
		part, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		signed, pathMap, err := ParseEvsPathMap(part)
		if err != nil || !ed25519Verify(writer.world.signer.publicKey(), signed) || pathMap.GetPart() != uint32(k) ||
			pathMap.GetParts() != uint32(job.PartCount) {
			t.Fatalf("part %d: %v", k, err)
		}
		evsTestMapPartsCanonical(t, [][]byte{part})
		hasher.Add(part)
		request, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsPathMapRequest{PathMapSha256: mapSha256, Part: part})
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(request)
		sizes, requests = append(sizes, len(part)), append(requests, hex.EncodeToString(digest[:]))
	}
	if !bytes.Equal(hasher.Sum(), mapSha256) {
		t.Fatal("the parts' hash is not the job's")
	}
	return sizes, requests
}

// R-EVS-14 on the mapper's uploads (owner decision 815): a map of four parts of about 7 MiB and a fifth, each streamed
// from part/<k> as it uploads, MapUploadCount at a time, never grows the heap by 4 MiB, where four parts held whole,
// each beside its request's copy, would show fourteen times over. Each part goes once, as the request proto.Marshal
// gives it, its exact Content-Length and the protobuf type, and the job is marked for its commit.
func TestEvsMapperUploadStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	writer, evs, _ := newEvsMapWorkingSetWriter(t)
	job := evsMapWorkingSetBuild(t, writer, 4*evsMapWorkingSetPartPathCount+evsMapWorkingSetPartPathCount/2)
	var err error
	start := time.Now()
	growth := evsHeapGrowthWhile(t, func() {
		err = writer.repo.uploadMap(context.Background(), writer.world.refId, job)
	})
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	sizes, requests := evsMapWorkingSetParts(t, writer, job)
	if len(sizes) != 5 || slices.Min(sizes[:4]) < 6*1024*1024 {
		t.Fatalf("parts of %v bytes", sizes)
	}
	posts, maxInFlight := evs.taken()
	if len(posts) != len(sizes) {
		t.Errorf("%d POSTs for %d parts", len(posts), len(sizes))
	}
	for k, request := range requests {
		if posted := evs.postsOf(request); len(posted) != 1 || posted[0].status != http.StatusOK || posted[0].contentType != evsHttpContentType {
			t.Errorf("part %d: %d POSTs", k+1, len(posted))
		}
	}
	if job.State != evsMapJobCommitting || slices.Contains(job.Uploaded, false) {
		t.Errorf("the job after its uploads: %s, %v", job.State, job.Uploaded)
	}
	if uploadCount := writer.test.client.settings.MapUploadCount; uploadCount < maxInFlight {
		t.Errorf("%d uploads at once, past %d", maxInFlight, uploadCount)
	}
	t.Logf("%d parts of %v bytes, at most %d uploads at once: the heap grew %d bytes at most, in %v", len(sizes), sizes,
		maxInFlight, growth, took)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("uploading %d parts grew the heap %d bytes", len(sizes), growth)
	}
}

// A part answered 503, refusing nothing, goes again after ReadRetryWait, and one answered 401 goes again at once under
// a new token: each attempt its request streamed from part/<k> afresh, its exact Content-Length on the wire, never
// chunked, the protobuf type, the same SHA-256 every time, and no copy of the part in memory, each part past 4 MiB
// (owner decision 815). Both parts are marked.
func TestEvsMapperPartRetriesSendTheSameBytes(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	writer, evs, _ := newEvsMapWorkingSetWriter(t)
	// a part of about 7 MiB and one of about 5 MiB
	job := evsMapWorkingSetBuild(t, writer, evsMapWorkingSetPartPathCount*17/10)
	evs.overSocket(t, writer)
	evs.refusals = [][]*evsTestRefusal{
		{{status: http.StatusServiceUnavailable, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}}},
		{{status: http.StatusUnauthorized, reply: &protocol.EvsRefusalReply{}}},
	}
	waits := len(writer.test.clock.waited())
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		err = writer.repo.uploadMap(context.Background(), writer.world.refId, job)
	})
	if err != nil {
		t.Fatal(err)
	}
	sizes, requests := evsMapWorkingSetParts(t, writer, job)
	if len(sizes) != 2 || slices.Min(sizes) <= 4*1024*1024 {
		t.Fatalf("parts of %v bytes", sizes)
	}
	evs.stateLock.Lock()
	arrived := slices.Clone(evs.arrived)
	evs.stateLock.Unlock()
	if len(arrived) != 2 || !slices.Contains(requests, arrived[0]) || !slices.Contains(requests, arrived[1]) {
		t.Fatalf("%d bodies arrived for 2 parts", len(arrived))
	}
	for k, refused := range []int{http.StatusServiceUnavailable, http.StatusUnauthorized} {
		posts := evs.postsOf(arrived[k])
		if len(posts) != 2 || posts[0].status != refused || posts[1].status != http.StatusOK {
			t.Errorf("part %d to arrive: %d POSTs", k+1, len(posts))
			continue
		}
		for attempt, post := range posts {
			if post.contentLength != post.byteCount || post.chunked || post.contentType != evsHttpContentType ||
				post.byteCount != posts[0].byteCount {
				t.Errorf("part %d to arrive, attempt %d: %d bytes, Content-Length %d, chunked %t, type %q", k+1, attempt,
					post.byteCount, post.contentLength, post.chunked, post.contentType)
			}
		}
	}
	if job.State != evsMapJobCommitting || slices.Contains(job.Uploaded, false) {
		t.Errorf("the job after its uploads: %s, %v", job.State, job.Uploaded)
	}
	if after := writer.test.clock.waited()[waits:]; len(after) != 1 || after[0] != writer.test.client.settings.ReadRetryWait {
		t.Errorf("waits %v, not ReadRetryWait once", after)
	}
	t.Logf("parts of %v bytes, each sent twice: the heap grew %d bytes at most", sizes, growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the uploads grew the heap %d bytes", growth)
	}
}

// A part that fails its seal mid-upload is no answer of evs's and no lost one: the call ends after that one attempt
// with the store's error, nothing waited and nothing sent again, whether net/http fails the request with it (over a
// socket) or evs answers the cut body 503 (in process), and the upload holds no copy of the part meanwhile. A part that
// fails its seal before its upload ends the call as its length is counted, with nothing sent.
func TestEvsMapperPartUploadEndsOnALocalReadFailure(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	cases := []struct {
		name   string
		socket bool
		before bool
	}{
		{name: "mid-upload over a socket", socket: true},
		{name: "mid-upload in process"},
		{name: "before the upload", before: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			writer, evs, store := newEvsMapWorkingSetWriter(t)
			// one part of about 6 MiB
			job := evsMapWorkingSetBuild(t, writer, evsMapWorkingSetPartPathCount*9/10)
			if job.PartCount != 1 {
				t.Fatalf("%d parts", job.PartCount)
			}
			partName := evsMapJobDirectory(writer.world.repoId, writer.world.refId) + "part/1"
			var server *httptest.Server
			if c.socket {
				server = evs.overSocket(t, writer)
			}
			if c.before {
				store.damage(t, partName)
			} else {
				// halfway through the part's sealed file, once its request has opened it and before a byte is sent
				inner := writer.test.client.http.transport
				damaged := false
				writer.test.client.http.transport = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
					if !damaged && strings.HasSuffix(request.URL.Path, "/path-epoch") {
						damaged = true
						store.damage(t, partName)
					}
					return inner.RoundTrip(request)
				})
			}
			waits := len(writer.test.clock.waited())
			var err error
			growth := evsHeapGrowthWhile(t, func() {
				err = writer.repo.uploadMapPart(context.Background(), writer.world.refId, mustHex(t, job.PathMapSha256), 1)
			})
			if server != nil {
				// the handler of a request cut short finishes on its own
				server.Close()
			}
			if !errors.Is(err, ErrSidecarStoreFailed) || errors.Is(err, errEvsRawBodyUnread) != !c.before {
				t.Errorf("the upload ended %v", err)
			}
			if _, ok := EvsErrorOf(err); ok {
				t.Errorf("a local failure read as evs's answer: %v", err)
			}
			posts, _ := evs.taken()
			wantPosts := 1
			if c.before {
				wantPosts = 0
			}
			if len(posts) != wantPosts || (0 < len(posts) && posts[0].status == http.StatusOK) {
				t.Errorf("%d POSTs", len(posts))
			}
			if after := writer.test.clock.waited()[waits:]; len(after) != 0 {
				t.Errorf("waits %v", after)
			}
			t.Logf("a part failing its seal %s: the heap grew %d bytes at most", c.name, growth)
			if evsTestWorkingSetByteCount <= growth {
				t.Errorf("the failed upload grew the heap %d bytes", growth)
			}
		})
	}
}

// The build's working set (owner decision 815): its moves sort in runs on disk and each part's moves go to disk in a
// Blob, so a build holds the part it signs, which Sign takes whole and copies, a run of the build's 1 MiB budget, or a
// merge's readers, and nothing more. A phone's parts of 1 MiB, the size phones close them at so the part signed fits
// (the owner's answer, 2026-12-01), build within R-EVS-14's 4 MiB; a desktop's of 7 MiB grow the heap by less than
// twice a part and 2 MiB. Once built, no run is left and no part's moves are spilled.
func TestEvsMapperBuildHoldsTheSignedPartOnly(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	cases := []struct {
		name string
		fill int
		// the most the heap may grow by
		bound uint64
	}{
		{name: "a phone's parts of 1 MiB", fill: 1024 * 1024, bound: evsTestWorkingSetByteCount},
		{name: "a desktop's parts of 7 MiB", fill: 7 * 1024 * 1024, bound: 2*7*1024*1024 + 2*1024*1024},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fill := c.fill
			writer, _, _ := newEvsMapWorkingSetWriter(t)
			writer.test.client.settings.MapPartFillByteCount = fill
			// about 14 MiB of moves: more runs of the build's 1 MiB than one merge reads
			pathCount := 2 * evsMapWorkingSetPartPathCount
			index := newEvsTestMapIndex(t, writer, pathCount, evsMapWorkingSetNameByteCount)
			head, err := writer.repo.readHeadAlone(context.Background(), writer.world.refId, true)
			if err != nil {
				t.Fatal(err)
			}
			var job *EvsMapJob
			start := time.Now()
			growth := evsHeapGrowthWhile(t, func() {
				job, err = writer.repo.buildMap(context.Background(), writer.world.refId, head, index, 2)
			})
			took := time.Since(start)
			if err != nil {
				t.Fatal(err)
			}
			sizes, _ := evsMapWorkingSetParts(t, writer, job)
			store := writer.test.client.args.Store
			if entries, err := store.List(evsMapJobDirectory(writer.world.repoId, writer.world.refId)); err != nil || len(entries) != job.PartCount+1 {
				t.Errorf("%d files beside %d parts: %v", len(entries), job.PartCount, err)
			}
			if spilled, err := blobStoreOf(store).List(blobDirectory); err != nil || len(spilled) != 0 {
				t.Errorf("%d spilled files once built: %v", len(spilled), err)
			}
			t.Logf("%d paths in %d parts of at most %d bytes: the heap grew %d bytes at most, under %d, in %v", pathCount,
				len(sizes), slices.Max(sizes), growth, c.bound, took)
			if c.bound <= growth {
				t.Errorf("building parts of %d bytes grew the heap %d bytes", fill, growth)
			}
		})
	}
}
