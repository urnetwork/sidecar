//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// What a test server does with one request.
type testInferDownloadAnswer int

const (
	// the bytes asked for
	testInferDownloadServe testInferDownloadAnswer = iota
	// the bytes with one flipped
	testInferDownloadAlter
	// half the bytes under the whole one's Content-Length, then the connection closed
	testInferDownloadDrop
	// the bytes and one more, with a Content-Length to match
	testInferDownloadLonger
	// the bytes and one more, with no Content-Length
	testInferDownloadLongerUnsized
	// a byte short, with a Content-Length to match
	testInferDownloadShorter
	// 503
	testInferDownloadUnavailable
	// 404
	testInferDownloadNotFound
	// 429, with a Retry-After of 0
	testInferDownloadLimited
)

// The publisher's path of the test file, at a pinned commit.
const testInferPublisherPath = "/test-org/test-model/resolve/0123456789abcdef0123456789abcdef01234567/test-model.litertlm"

// One request a test server saw.
type testInferDownloadRequest struct {
	server string
	header http.Header
	query  string
}

// A local api, and the publisher's host the manifest names, each an httptest TLS server, reached by synthetic names
// through one transport, and the file they serve. Nothing may ask the publisher: one request there fails the test.
type testInferDownloadWorld struct {
	content   []byte
	index     *InferModelIndex
	file      *InferManifestModelFile
	settings  *InferSettings
	directory string
	transport *http.Transport
	// each server's listening address, by its name
	addresses map[string]string
	// whether a dial to the api is refused
	apiRefused atomic.Bool

	stateLock sync.Mutex
	// requests by what they asked: "api index", "api chunk 3"
	counts   map[string]int
	requests []*testInferDownloadRequest
	// each request's answer, by what it asked and its attempt from 1; nil serves every one
	answer func(asked string, attempt int) testInferDownloadAnswer
	// called in each chunk request's handler before it is counted, outside the world's lock
	entryGate func(asked string)
	// called in each chunk request's handler before its answer, outside the world's lock
	gate func(asked string)
	// what the api answers for the index, nil for the file's own
	indexData     []byte
	freeByteCount int64
	// the connections the servers hold, each from its accept to its close, and a channel closed and replaced at each
	// change
	openConns    map[net.Conn]bool
	connsChanged chan struct{}
}

// A world serving a file of byteCount bytes in chunks of chunkByteCount, whose byte i is i mod 251.
func newTestInferDownloadWorld(t *testing.T, byteCount int64, chunkByteCount int64) *testInferDownloadWorld {
	t.Helper()
	settings := DefaultInferSettings()
	settings.ModelChunkMinByteCount = 1
	// the release's chunks are of its settings' size, by which a listing counts what is done
	settings.ModelChunkByteCount = chunkByteCount
	settings.ModelFetchRetryInterval = 0
	settings.ModelRetryAfterMaxDuration = 0
	content := testInferModelIndexContent(byteCount)
	index, err := InferModelIndexBuild(bytes.NewReader(content), chunkByteCount, settings)
	if err != nil {
		t.Fatal(err)
	}
	world := &testInferDownloadWorld{
		content:  content,
		index:    index,
		settings: settings,
		file: &InferManifestModelFile{
			InferManifestFile: InferManifestFile{
				Name:      "test-model.litertlm",
				Url:       "https://publisher.example" + testInferPublisherPath,
				ByteCount: byteCount,
				Sha256:    index.FileSha256(),
			},
			IndexSha256: index.IndexSha256(),
		},
		directory:     t.TempDir(),
		addresses:     map[string]string{},
		counts:        map[string]int{},
		freeByteCount: 1024 * 1024 * 1024 * 1024,
		openConns:     map[net.Conn]bool{},
		connsChanged:  make(chan struct{}),
	}
	servers := map[string]http.HandlerFunc{
		"api.example": world.serveApi,
		"publisher.example": func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("the publisher's host was asked for %s", r.URL.Path)
			http.NotFound(w, r)
		},
	}
	pool := x509.NewCertPool()
	for name, handler := range servers {
		server := httptest.NewUnstartedServer(handler)
		// a connection the download drops mid-handshake is its business, not the log's
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.Config.ConnState = world.connState
		server.StartTLS()
		t.Cleanup(server.Close)
		world.addresses[name] = server.Listener.Addr().String()
		// every httptest server presents the same certificate, for 127.0.0.1
		pool.AddCert(server.Certificate())
	}
	world.transport = &http.Transport{
		DialContext:       world.dial,
		TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"},
		DisableKeepAlives: true,
	}
	t.Cleanup(world.transport.CloseIdleConnections)
	return world
}

// Dials a server by its name: refused for the api while apiRefused is set, no name for a name no server has.
func (self *testInferDownloadWorld) dial(ctx context.Context, network string, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if host == "api.example" && self.apiRefused.Load() {
		return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
	}
	target, ok := self.addresses[host]
	if !ok {
		return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}}
	}
	return (&net.Dialer{}).DialContext(ctx, network, target)
}

// Counts a request for asked, and gives its attempt, from 1.
func (self *testInferDownloadWorld) count(asked string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.counts[asked] += 1
	return self.counts[asked]
}

// How many requests asked for asked.
func (self *testInferDownloadWorld) countOf(asked string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.counts[asked]
}

// The requests for server's chunks, by chunk.
func (self *testInferDownloadWorld) chunkCounts(server string) map[int]int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	chunkCounts := map[int]int{}
	for asked, count := range self.counts {
		if numberText, ok := strings.CutPrefix(asked, server+" chunk "); ok {
			n, _ := strconv.Atoi(numberText)
			chunkCounts[n] = count
		}
	}
	return chunkCounts
}

// Starts the counts again, as for a restart.
func (self *testInferDownloadWorld) resetCounts() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.counts = map[string]int{}
}

// The answer to a request for asked at attempt.
func (self *testInferDownloadWorld) answerOf(asked string, attempt int) testInferDownloadAnswer {
	self.stateLock.Lock()
	answer := self.answer
	self.stateLock.Unlock()
	if answer == nil {
		return testInferDownloadServe
	}
	return answer(asked, attempt)
}

// Sets the answers.
func (self *testInferDownloadWorld) setAnswer(answer func(asked string, attempt int) testInferDownloadAnswer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answer = answer
}

// Sets the gate each chunk request passes.
func (self *testInferDownloadWorld) setGate(gate func(asked string)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.gate = gate
}

// Sets the gate each chunk request passes before it is counted.
func (self *testInferDownloadWorld) setEntryGate(entryGate func(asked string)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.entryGate = entryGate
}

// Keeps each server connection from its accept to its close, as its server reports them.
func (self *testInferDownloadWorld) connState(conn net.Conn, state http.ConnState) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch state {
	case http.StateNew:
		self.openConns[conn] = true
	case http.StateClosed, http.StateHijacked:
		delete(self.openConns, conn)
	default:
		return
	}
	close(self.connsChanged)
	self.connsChanged = make(chan struct{})
}

// Waits until the servers hold no connection open, so the requests any fetch sent, a stopped fetch's among them, have
// all been answered or never will be, and the counts are still. A request reaches a handler only over a connection its
// server accepted before the client's TLS handshake finished, so before the fetch that sent it returned; the handler
// runs on that connection's goroutine before the server closes it; and the test transport keeps no connection, so each
// closes once its one request is answered or dropped, or once its dial ends where no request took it.
func (self *testInferDownloadWorld) waitConnectionsClosed() {
	for {
		changed := func() chan struct{} {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if len(self.openConns) == 0 {
				return nil
			}
			return self.connsChanged
		}()
		if changed == nil {
			return
		}
		<-changed
	}
}

// Sets what the api answers for the index, nil for the file's own.
func (self *testInferDownloadWorld) setIndexData(data []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.indexData = data
}

// Sets the room the volume reports, negative for a volume that reports none.
func (self *testInferDownloadWorld) setFreeByteCount(freeByteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.freeByteCount = freeByteCount
}

// How many requests the servers saw.
func (self *testInferDownloadWorld) requestCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.requests)
}

// Keeps what a request carried, and sets a cookie on its answer, which no later request may carry.
func (self *testInferDownloadWorld) record(server string, w http.ResponseWriter, r *http.Request) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.requests = append(self.requests, &testInferDownloadRequest{server: server, header: r.Header.Clone(), query: r.URL.RawQuery})
	}()
	http.SetCookie(w, &http.Cookie{Name: "test-session", Value: server})
}

// The api's model routes, for the world's file.
func (self *testInferDownloadWorld) serveApi(w http.ResponseWriter, r *http.Request) {
	self.record("api", w, r)
	rest, ok := strings.CutPrefix(r.URL.Path, "/compute/models/"+self.file.Sha256+"/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	if rest == "index" {
		attempt := self.count("api index")
		data := self.index.Bytes()
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.indexData != nil {
				data = bytes.Clone(self.indexData)
			}
		}()
		switch self.answerOf("api index", attempt) {
		case testInferDownloadAlter:
			data[len(data)/2] ^= 1
		case testInferDownloadUnavailable:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		case testInferDownloadNotFound:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Write(data)
		return
	}
	numberText, ok := strings.CutPrefix(rest, "chunks/")
	n, err := strconv.Atoi(numberText)
	chunk, inIndex := self.index.Chunk(n)
	if !ok || err != nil || !inIndex {
		http.NotFound(w, r)
		return
	}
	asked := "api chunk " + strconv.Itoa(n)
	self.passEntryGate(asked)
	attempt := self.count(asked)
	self.passGate(asked)
	self.writeChunk(w, self.answerOf(asked, attempt), chunk)
}

// Runs the gate a test set, if any.
func (self *testInferDownloadWorld) passGate(asked string) {
	self.stateLock.Lock()
	gate := self.gate
	self.stateLock.Unlock()
	if gate != nil {
		gate(asked)
	}
}

// Runs the entry gate a test set, if any.
func (self *testInferDownloadWorld) passEntryGate(asked string) {
	self.stateLock.Lock()
	entryGate := self.entryGate
	self.stateLock.Unlock()
	if entryGate != nil {
		entryGate(asked)
	}
}

// Answers chunk as answer says.
func (self *testInferDownloadWorld) writeChunk(w http.ResponseWriter, answer testInferDownloadAnswer, chunk *InferModelChunk) {
	data := bytes.Clone(self.content[chunk.Offset : chunk.Offset+chunk.ByteCount])
	switch answer {
	case testInferDownloadAlter:
		data[len(data)/2] ^= 0xff
	case testInferDownloadLonger:
		data = append(data, 0)
	case testInferDownloadLongerUnsized:
		// no Content-Length: the answer goes chunked, its length known only as it is read
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		w.Write(append(data, 0))
		return
	case testInferDownloadShorter:
		data = data[:len(data)-1]
	case testInferDownloadUnavailable:
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	case testInferDownloadNotFound:
		http.NotFound(w, nil)
		return
	case testInferDownloadLimited:
		w.Header().Set("Retry-After", "0")
		http.Error(w, "limited", http.StatusTooManyRequests)
		return
	case testInferDownloadDrop:
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		w.Write(data[:len(data)/2])
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	w.Write(data)
}

// A Range header's one range, bytes=start-end.
func testInferParseRange(value string) (int64, int64, bool) {
	span, ok := strings.CutPrefix(value, "bytes=")
	if !ok {
		return 0, 0, false
	}
	first, last, ok := strings.Cut(span, "-")
	if !ok {
		return 0, 0, false
	}
	start, err := strconv.ParseInt(first, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	end, err := strconv.ParseInt(last, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return start, end, true
}

// A download of the world's file into directory.
func (self *testInferDownloadWorld) newDownload(t *testing.T, directory string) *InferModelDownload {
	t.Helper()
	return self.newDownloadOn(t, directory, nil)
}

// A download of the world's file into directory, on clock, nil for real time.
func (self *testInferDownloadWorld) newDownloadOn(t *testing.T, directory string, clock Clock) *InferModelDownload {
	t.Helper()
	download, err := NewInferModelDownload(&InferModelDownloadArgs{
		ApiUrl:    "https://api.example",
		Transport: self.transport,
		Directory: directory,
		Settings:  self.settings,
		Clock:     clock,
		Log:       NewNoopLogger(),
		FreeByteCount: func(directory string) (int64, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.freeByteCount < 0 {
				return 0, errors.New("the volume tells nothing")
			}
			return self.freeByteCount, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return download
}

// The whole file opens and holds the world's content.
func (self *testInferDownloadWorld) assertWhole(t *testing.T, file *InferModelFile) {
	t.Helper()
	opened, err := file.OpenWhole(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	data, err := io.ReadAll(opened)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, self.content) {
		t.Fatal("the whole file is not the content")
	}
}

// The chunks the done list in directory marks, in order.
func (self *testInferDownloadWorld) doneChunks(t *testing.T, directory string) []int {
	t.Helper()
	done, _, err := readInferModelDoneList(newInferModelFilePaths(directory, self.file.Sha256).done, testInferPinDigest(t, self.file), self.index.ChunkCount())
	if err != nil {
		t.Fatal(err)
	}
	chunks := []int{}
	for n, isDone := range done {
		if isDone {
			chunks = append(chunks, n)
		}
	}
	return chunks
}

// The index pin's bytes.
func testInferPinDigest(t *testing.T, file *InferManifestModelFile) [32]byte {
	t.Helper()
	modelFile, err := (&InferModelDownload{settings: DefaultInferSettings()}).File(file)
	if err != nil {
		t.Fatal(err)
	}
	return modelFile.pinDigest
}

// The numbers from first to last.
func testInferRange(first int, last int) []int {
	numbers := []int{}
	for n := first; n <= last; n += 1 {
		numbers = append(numbers, n)
	}
	return numbers
}

// The chunks a count map holds, in order, and whether each was asked for once.
func testInferAskedOnce(counts map[int]int) ([]int, bool) {
	chunks := []int{}
	once := true
	for n, count := range counts {
		chunks = append(chunks, n)
		once = once && count == 1
	}
	slices.Sort(chunks)
	return chunks, once
}

// Copies the files of from into to, their modification times kept, as a crash would leave them.
func testInferCopyFiles(from string, to string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(from, entry.Name()))
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		target := filepath.Join(to, entry.Name())
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return err
		}
		if err := os.Chtimes(target, info.ModTime(), info.ModTime()); err != nil {
			return err
		}
	}
	return nil
}

// A download fetches every chunk once from the api, writes the file whole, and keeps nothing but the whole file, its
// mark and its index; a second fetch asks nothing, even with the kept index gone, since the mark matches.
func TestModelDownloadFetchesWholeFile(t *testing.T) {
	world := newTestInferDownloadWorld(t, 10*1024+300, 1024)
	download := world.newDownload(t, world.directory)
	progresses := []*InferModelDownloadProgress{}
	file, err := download.Fetch(context.Background(), world.file, func(progress *InferModelDownloadProgress) {
		progresses = append(progresses, progress)
	})
	if err != nil {
		t.Fatal(err)
	}
	world.assertWhole(t, file)
	if chunks, once := testInferAskedOnce(world.chunkCounts("api")); !slices.Equal(chunks, testInferRange(0, 10)) || !once {
		t.Fatalf("the api was asked for %v", world.chunkCounts("api"))
	}
	if world.countOf("api index") != 1 {
		t.Fatalf("the index was asked for %d times", world.countOf("api index"))
	}
	last := progresses[len(progresses)-1]
	if len(progresses) != 12 || progresses[0].DoneChunkCount != 0 || last.DoneChunkCount != 11 || last.ChunkCount != 11 ||
		last.DoneByteCount != int64(len(world.content)) || last.ByteCount != int64(len(world.content)) {
		t.Fatalf("%d progresses, the last %+v", len(progresses), last)
	}
	for i := 1; i < len(progresses); i += 1 {
		if progresses[i].DoneChunkCount != progresses[i-1].DoneChunkCount+1 || progresses[i].DoneByteCount <= progresses[i-1].DoneByteCount {
			t.Fatalf("progress %d after %d: %+v after %+v", i, i-1, progresses[i], progresses[i-1])
		}
	}
	entries, err := os.ReadDir(world.directory)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sha := world.file.Sha256
	// the engine opens no model whose name has another ending
	if want := []string{sha + ".index", sha + ".litertlm", sha + ".whole"}; !slices.Equal(names, want) {
		t.Fatalf("the directory holds %v", names)
	}

	world.resetCounts()
	if _, err := download.Fetch(context.Background(), world.file, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(world.directory, sha+".index")); err != nil {
		t.Fatal(err)
	}
	again := world.newDownload(t, world.directory)
	file, err = again.Fetch(context.Background(), world.file, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.assertWhole(t, file)
	if len(world.chunkCounts("api")) != 0 || world.countOf("api index") != 0 {
		t.Fatalf("a whole file asked for %v", world.counts)
	}
}

// After the connection drops mid-file and the download stops, a restart resumes at the first chunk not marked done:
// the chunks done are not fetched again, and every other chunk is fetched once.
func TestModelDownloadResumesAtFirstMissingChunk(t *testing.T) {
	world := newTestInferDownloadWorld(t, 10*1024+300, 1024)
	world.settings.ModelChunkFetchConcurrency = 1
	world.setAnswer(func(asked string, attempt int) testInferDownloadAnswer {
		if asked == "api chunk 5" && attempt == 1 {
			// the connection drops mid-chunk, and the api is gone after it
			world.apiRefused.Store(true)
			return testInferDownloadDrop
		}
		return testInferDownloadServe
	})
	download := world.newDownload(t, world.directory)
	if _, err := download.Fetch(context.Background(), world.file, nil); !errors.Is(err, ErrInferDownloadUnavailable) {
		t.Fatalf("a download whose api went away answered %v", err)
	}
	if done := world.doneChunks(t, world.directory); !slices.Equal(done, testInferRange(0, 4)) {
		t.Fatalf("done before the drop: %v", done)
	}
	firstCounts := world.chunkCounts("api")

	// a restart: a new download on the same directory, the api back
	world.setAnswer(nil)
	world.apiRefused.Store(false)
	world.resetCounts()
	restarted := world.newDownload(t, world.directory)
	askedLock := sync.Mutex{}
	asked := []int{}
	world.setGate(func(name string) {
		if numberText, ok := strings.CutPrefix(name, "api chunk "); ok {
			n, _ := strconv.Atoi(numberText)
			askedLock.Lock()
			defer askedLock.Unlock()
			asked = append(asked, n)
		}
	})
	file, err := restarted.Fetch(context.Background(), world.file, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.assertWhole(t, file)
	askedLock.Lock()
	defer askedLock.Unlock()
	if !slices.Equal(asked, testInferRange(5, 10)) {
		t.Fatalf("the restart asked for %v", asked)
	}
	for n := 0; n <= 4; n += 1 {
		if firstCounts[n] != 1 || world.chunkCounts("api")[n] != 0 {
			t.Fatalf("chunk %d, done before the drop, was asked for again", n)
		}
	}
	if world.countOf("api index") != 0 {
		t.Fatal("the restart asked for the index it kept")
	}
}

// A chunk that fails its check is fetched again and accepted; one that fails every time stops the download with
// download_corrupt naming it after two more fetches, its part kept, and the next fetch takes it and what was not done.
// A longer answer, with or without its length, and a shorter one fail the check alike, and none is cut to fit. The
// stop leaves two requests in flight, which reach the api's count only after the fetch returned, as a stopped fetch's
// requests can; the next fetch is counted from once the api has answered them.
func TestModelDownloadFailingChunkFetchedAgain(t *testing.T) {
	world := newTestInferDownloadWorld(t, 10*1024+300, 1024)
	world.setAnswer(func(asked string, attempt int) testInferDownloadAnswer {
		switch {
		case asked == "api chunk 3" && attempt == 1:
			return testInferDownloadAlter
		case asked == "api chunk 6" && attempt == 1:
			return testInferDownloadLonger
		case asked == "api chunk 7" && attempt == 1:
			return testInferDownloadLongerUnsized
		case asked == "api chunk 8" && attempt == 1:
			return testInferDownloadShorter
		}
		return testInferDownloadServe
	})
	download := world.newDownload(t, world.directory)
	file, err := download.Fetch(context.Background(), world.file, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.assertWhole(t, file)
	counts := world.chunkCounts("api")
	for n := 0; n <= 10; n += 1 {
		want := 1
		if slices.Contains([]int{3, 6, 7, 8}, n) {
			want = 2
		}
		if counts[n] != want {
			t.Errorf("chunk %d was asked for %d times, not %d", n, counts[n], want)
		}
	}

	// altered every time
	altered := newTestInferDownloadWorld(t, 10*1024+300, 1024)
	altered.setAnswer(func(asked string, attempt int) testInferDownloadAnswer {
		if asked == "api chunk 4" {
			return testInferDownloadAlter
		}
		return testInferDownloadServe
	})
	// chunk 4's last fetch is answered once chunks 0 to 3 and 5 to 8 are done and 9 and 10 wait at the api's entry,
	// uncounted, so the fetch stops with exactly those two in flight
	stopLock := sync.Mutex{}
	doneChunkCount := 0
	lateAskeds := map[string]bool{}
	stopping := make(chan struct{})
	stop := sync.OnceFunc(func() { close(stopping) })
	checkStopWithLock := func() {
		if doneChunkCount == 8 && len(lateAskeds) == 2 {
			stop()
		}
	}
	admitting := make(chan struct{})
	admitLate := sync.OnceFunc(func() { close(admitting) })
	// before the servers close, which wait for every handler a gate holds
	t.Cleanup(func() {
		stop()
		admitLate()
	})
	altered.setEntryGate(func(asked string) {
		if asked != "api chunk 9" && asked != "api chunk 10" {
			return
		}
		func() {
			stopLock.Lock()
			defer stopLock.Unlock()
			lateAskeds[asked] = true
			checkStopWithLock()
		}()
		<-admitting
	})
	altered.setGate(func(asked string) {
		if asked == "api chunk 4" && altered.countOf(asked) == 3 {
			<-stopping
		}
	})
	download = altered.newDownload(t, altered.directory)
	_, err = download.Fetch(context.Background(), altered.file, func(progress *InferModelDownloadProgress) {
		stopLock.Lock()
		defer stopLock.Unlock()
		doneChunkCount = progress.DoneChunkCount
		checkStopWithLock()
	})
	downloadError := &InferDownloadError{}
	if !errors.Is(err, ErrInferDownloadCorrupt) || !errors.As(err, &downloadError) || downloadError.Chunk != 4 ||
		downloadError.Sha256 != altered.file.Sha256 || !strings.Contains(err.Error(), "chunk 4") {
		t.Fatalf("a chunk altered every time answered %v", err)
	}
	if count := altered.countOf("api chunk 4"); count != 3 {
		t.Fatalf("the altered chunk was asked for %d times, not 3", count)
	}
	paths := newInferModelFilePaths(altered.directory, altered.file.Sha256)
	if _, err := os.Stat(paths.part); err != nil {
		t.Fatalf("the part was not kept: %v", err)
	}
	modelFile, err := download.File(altered.file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := modelFile.OpenWhole(context.Background()); !errors.Is(err, ErrInferModelNotWhole) {
		t.Fatalf("a download stopped corrupt opened: %v", err)
	}
	done := altered.doneChunks(t, altered.directory)
	if !slices.Equal(done, []int{0, 1, 2, 3, 5, 6, 7, 8}) {
		t.Fatalf("done at the stop: %v", done)
	}
	// the stopped fetch's requests for chunks 9 and 10 reach the api's count only now, after the fetch returned, and
	// the next fetch is counted from once no server holds a connection, so they are not charged to it
	if count := altered.countOf("api chunk 9") + altered.countOf("api chunk 10"); count != 0 {
		t.Fatalf("the api counted %d of the requests held at its entry", count)
	}
	admitLate()
	altered.waitConnectionsClosed()
	if count := altered.countOf("api chunk 9") + altered.countOf("api chunk 10"); count != 2 {
		t.Fatalf("the api counted %d of the stopped fetch's two late requests", count)
	}
	altered.setAnswer(nil)
	altered.resetCounts()
	file, err = download.Fetch(context.Background(), altered.file, nil)
	if err != nil {
		t.Fatal(err)
	}
	altered.assertWhole(t, file)
	if chunks, once := testInferAskedOnce(altered.chunkCounts("api")); !slices.Equal(chunks, []int{4, 9, 10}) || !once {
		t.Errorf("the next fetch asked for %v, done before: %v", altered.chunkCounts("api"), done)
	}
}

// OpenWhole refuses at every step before the whole mark: while the fetch runs, and in what a crash at each chunk's
// mark would leave, the last chunk's included; then the file opens. A download that stops corrupt leaves no whole file.
func TestModelDownloadNoFileOpenedBeforeEveryChunkPasses(t *testing.T) {
	world := newTestInferDownloadWorld(t, 10*1024+300, 1024)
	download := world.newDownload(t, world.directory)
	live, err := download.File(world.file)
	if err != nil {
		t.Fatal(err)
	}
	crashRoot := t.TempDir()
	crashes := []string{}
	file, err := download.Fetch(context.Background(), world.file, func(progress *InferModelDownloadProgress) {
		if _, err := live.OpenWhole(context.Background()); !errors.Is(err, ErrInferModelNotWhole) {
			t.Errorf("at %d chunks done, the running download's file opened: %v", progress.DoneChunkCount, err)
		}
		// what a crash at this step would leave, checked once the fetch is done
		crash := filepath.Join(crashRoot, strconv.Itoa(progress.DoneChunkCount))
		if err := os.Mkdir(crash, 0o700); err != nil {
			t.Error(err)
			return
		}
		if err := testInferCopyFiles(world.directory, crash); err != nil {
			t.Error(err)
			return
		}
		crashes = append(crashes, crash)
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(crashes) != 12 {
		t.Fatalf("%d steps", len(crashes))
	}
	for i, crash := range crashes {
		crashed, err := world.newDownload(t, crash).File(world.file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := crashed.OpenWhole(context.Background()); !errors.Is(err, ErrInferModelNotWhole) {
			t.Errorf("at %d chunks done, what a crash would leave opened: %v", i, err)
		}
		if _, err := os.Stat(crashed.Path()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("at %d chunks done, a whole file is in place", i)
		}
	}
	world.assertWhole(t, file)

	// the last chunk failing every time: no whole file, ever
	corrupt := newTestInferDownloadWorld(t, 10*1024+300, 1024)
	corrupt.setAnswer(func(asked string, attempt int) testInferDownloadAnswer {
		if asked == "api chunk 10" {
			return testInferDownloadAlter
		}
		return testInferDownloadServe
	})
	download = corrupt.newDownload(t, corrupt.directory)
	if _, err := download.Fetch(context.Background(), corrupt.file, nil); !errors.Is(err, ErrInferDownloadCorrupt) {
		t.Fatalf("the last chunk altered every time answered %v", err)
	}
	modelFile, err := download.File(corrupt.file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := modelFile.OpenWhole(context.Background()); !errors.Is(err, ErrInferModelNotWhole) {
		t.Fatalf("a file whose last chunk failed opened: %v", err)
	}
	if _, err := os.Stat(modelFile.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a whole file is in place")
	}
}

// An index off its pin is refused, fetched again twice and then download_corrupt naming the index, with no chunk asked
// for and no part made; a kept index changed on disk is fetched again.
func TestModelDownloadIndexOffPinRefused(t *testing.T) {
	world := newTestInferDownloadWorld(t, 10*1024+300, 1024)
	// another file's index, well formed, which the pin does not name
	other, err := InferModelIndexBuild(bytes.NewReader(bytes.Repeat([]byte{7}, 10*1024+300)), 1024, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.setIndexData(other.Bytes())
	download := world.newDownload(t, world.directory)
	_, err = download.Fetch(context.Background(), world.file, nil)
	downloadError := &InferDownloadError{}
	if !errors.Is(err, ErrInferDownloadCorrupt) || !errors.Is(err, ErrInferModelIndexInvalid) || !errors.As(err, &downloadError) || downloadError.Chunk != -1 {
		t.Fatalf("an index off its pin answered %v", err)
	}
	if world.countOf("api index") != 3 || len(world.chunkCounts("api")) != 0 {
		t.Fatalf("an index off its pin: %v", world.counts)
	}
	paths := newInferModelFilePaths(world.directory, world.file.Sha256)
	for _, path := range []string{paths.index, paths.part, paths.done, paths.whole} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s is in place after an index off its pin", filepath.Base(path))
		}
	}
	// an altered index once, then the pinned one
	world.setIndexData(nil)
	world.resetCounts()
	world.setAnswer(func(asked string, attempt int) testInferDownloadAnswer {
		if asked == "api index" && attempt == 1 {
			return testInferDownloadAlter
		}
		return testInferDownloadServe
	})
	file, err := download.Fetch(context.Background(), world.file, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.assertWhole(t, file)
	if world.countOf("api index") != 2 {
		t.Fatalf("the index was asked for %d times", world.countOf("api index"))
	}

	// a kept index changed on disk is fetched again, and the download takes the pinned one
	world.setAnswer(nil)
	world.resetCounts()
	if err := os.Remove(paths.whole); err != nil {
		t.Fatal(err)
	}
	kept, err := os.ReadFile(paths.index)
	if err != nil {
		t.Fatal(err)
	}
	kept[len(kept)/2] ^= 1
	if err := os.WriteFile(paths.index, kept, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err = download.Fetch(context.Background(), world.file, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.assertWhole(t, file)
	if world.countOf("api index") != 1 {
		t.Fatalf("a changed kept index: the index was asked for %d times", world.countOf("api index"))
	}
}

// At most ModelChunkFetchConcurrency chunks are asked for at once: the api holds each request until four are in
// flight, or every chunk left is, and never sees a fifth.
func TestModelDownloadConcurrencyBound(t *testing.T) {
	world := newTestInferDownloadWorld(t, 10*1024+300, 1024)
	total := world.index.ChunkCount()
	width := world.settings.ModelChunkFetchConcurrency
	if width != 4 {
		t.Fatalf("the default concurrency is %d, not 4", width)
	}
	gateLock := sync.Mutex{}
	inFlight := 0
	maxInFlight := 0
	passed := 0
	// the batch a request waits in, closed once four, or every chunk left, are in flight together
	batch := make(chan struct{})
	world.setGate(func(asked string) {
		if !strings.HasPrefix(asked, "api chunk ") {
			return
		}
		mine := func() chan struct{} {
			gateLock.Lock()
			defer gateLock.Unlock()
			inFlight += 1
			maxInFlight = max(maxInFlight, inFlight)
			mine := batch
			if min(width, total-passed) <= inFlight {
				close(batch)
				batch = make(chan struct{})
			}
			return mine
		}()
		select {
		case <-mine:
		case <-time.After(30 * time.Second):
			t.Errorf("%s waited for company that never came", asked)
		}
		gateLock.Lock()
		defer gateLock.Unlock()
		inFlight -= 1
		passed += 1
	})
	download := world.newDownload(t, world.directory)
	file, err := download.Fetch(context.Background(), world.file, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.assertWhole(t, file)
	gateLock.Lock()
	defer gateLock.Unlock()
	if maxInFlight != width || passed != total {
		t.Fatalf("at most %d in flight of %d, %d passed", maxInFlight, width, passed)
	}
}

// No request carries a credential, though every answer set a cookie; each carries no query, and nothing but the
// identity encoding and the client's name.
func TestModelDownloadSendsNoCredential(t *testing.T) {
	world := newTestInferDownloadWorld(t, 10*1024+300, 1024)
	world.settings.ModelChunkFetchConcurrency = 1
	download := world.newDownload(t, world.directory)
	file, err := download.Fetch(context.Background(), world.file, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.assertWhole(t, file)
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	// the index and the 11 chunks
	if len(world.requests) != 12 {
		t.Fatalf("the api saw %d requests", len(world.requests))
	}
	for _, request := range world.requests {
		if request.query != "" {
			t.Errorf("a request to the %s carried a query", request.server)
		}
		for name := range request.header {
			// Connection is the test transport's, which keeps no connection so a refused dial takes at once
			if !slices.Contains([]string{"Accept-Encoding", "User-Agent", "Connection"}, name) {
				t.Errorf("a request to the %s carried %s", request.server, name)
			}
		}
		if request.header.Get("Accept-Encoding") != "identity" {
			t.Errorf("a request to the %s took encodings %q", request.server, request.header.Get("Accept-Encoding"))
		}
	}
}

// The api holding no copy of the file, at its index or at a chunk, stops the download at once with download_absent, not
// the code of an api that cannot be reached, and what was done before stands.
func TestModelDownloadAbsentWhereTheApiHoldsNoCopy(t *testing.T) {
	for asked, done := range map[string][]int{"api index": {}, "api chunk 0": {}, "api chunk 3": {0, 1, 2}} {
		world := newTestInferDownloadWorld(t, 6*1024+300, 1024)
		world.settings.ModelChunkFetchConcurrency = 1
		world.setAnswer(func(request string, attempt int) testInferDownloadAnswer {
			if request == asked {
				return testInferDownloadNotFound
			}
			return testInferDownloadServe
		})
		download := world.newDownload(t, world.directory)
		_, err := download.Fetch(context.Background(), world.file, nil)
		if !errors.Is(err, ErrInferDownloadAbsent) || errors.Is(err, ErrInferDownloadUnavailable) {
			t.Fatalf("%s answered 404: %v", asked, err)
		}
		if code := InferPullErrorOf(err).Code; code != "download_absent" {
			t.Errorf("%s: the pull shows the code %q", asked, code)
		}
		if count := world.countOf(asked); count != 1 {
			t.Errorf("%s was asked for %d times", asked, count)
		}
		if got := world.doneChunks(t, world.directory); !slices.Equal(got, done) {
			t.Errorf("%s: the chunks %v are done, not %v", asked, got, done)
		}
		// once the api holds it, the same download goes on
		world.setAnswer(nil)
		file, err := download.Fetch(context.Background(), world.file, nil)
		if err != nil {
			t.Fatal(err)
		}
		world.assertWhole(t, file)
	}
}

// ModelApiUnreachableCount 5xx answers or dropped connections in a row stop the download with download_unavailable, an
// answer between them starting the count again; an api that refuses the connection stops it at once.
func TestModelDownloadStopsWhereTheApiDoesNotAnswer(t *testing.T) {
	world := newTestInferDownloadWorld(t, 6*1024+300, 1024)
	world.settings.ModelChunkFetchConcurrency = 1
	limit := world.settings.ModelApiUnreachableCount
	world.setAnswer(func(asked string, attempt int) testInferDownloadAnswer {
		switch {
		// one short of the limit, twice over, with an answer between
		case (asked == "api chunk 1" || asked == "api chunk 2") && attempt < limit:
			return testInferDownloadDrop
		case asked == "api chunk 4":
			return testInferDownloadUnavailable
		}
		return testInferDownloadServe
	})
	download := world.newDownload(t, world.directory)
	if _, err := download.Fetch(context.Background(), world.file, nil); !errors.Is(err, ErrInferDownloadUnavailable) {
		t.Fatalf("an api that does not answer: %v", err)
	}
	if count := world.countOf("api chunk 4"); count != limit {
		t.Fatalf("the api was asked for chunk 4 %d times, not %d", count, limit)
	}
	if done := world.doneChunks(t, world.directory); !slices.Equal(done, testInferRange(0, 3)) {
		t.Fatalf("the chunks done are %v", done)
	}

	refused := newTestInferDownloadWorld(t, 6*1024+300, 1024)
	refused.apiRefused.Store(true)
	if _, err := refused.newDownload(t, refused.directory).Fetch(context.Background(), refused.file, nil); !errors.Is(err, ErrInferDownloadUnavailable) {
		t.Fatalf("an api that refuses the connection: %v", err)
	}
}

// A download refuses to start without what is left to write free and a tenth of the file more, asking nothing of any
// server; one resumed needs room only for what is left.
func TestModelDownloadRefusesWithoutSpace(t *testing.T) {
	world := newTestInferDownloadWorld(t, 10*1024+300, 1024)
	byteCount := int64(len(world.content))
	margin := int64(math.Ceil(world.settings.ModelFreeSpaceMarginFraction * float64(byteCount)))
	if margin != 1054 {
		t.Fatalf("a tenth of %d bytes is %d", byteCount, margin)
	}
	download := world.newDownload(t, world.directory)
	for _, freeByteCount := range []int64{byteCount + margin - 1, 0, -1} {
		world.setFreeByteCount(freeByteCount)
		if _, err := download.Fetch(context.Background(), world.file, nil); !errors.Is(err, ErrInferDownloadNoSpace) {
			t.Fatalf("with %d bytes free: %v", freeByteCount, err)
		}
	}
	if count := world.requestCount(); count != 0 {
		t.Fatalf("a download without room asked %d requests", count)
	}
	// a listing says the same before anyone begins
	world.setFreeByteCount(byteCount + margin - 1)
	if download.HasRoom(world.file) {
		t.Error("a volume a byte short has room")
	}
	world.setFreeByteCount(byteCount + margin)
	if !download.HasRoom(world.file) {
		t.Error("a volume with the room has none")
	}

	// stopped at chunk 5, then resumed with room for what is left
	world.settings.ModelChunkFetchConcurrency = 1
	world.setFreeByteCount(byteCount + margin)
	world.setAnswer(func(asked string, attempt int) testInferDownloadAnswer {
		if asked == "api chunk 5" && attempt == 1 {
			world.apiRefused.Store(true)
			return testInferDownloadDrop
		}
		return testInferDownloadServe
	})
	if _, err := download.Fetch(context.Background(), world.file, nil); !errors.Is(err, ErrInferDownloadUnavailable) {
		t.Fatalf("a download whose api went away answered %v", err)
	}
	world.apiRefused.Store(false)
	left := byteCount - 5*1024
	world.setFreeByteCount(left + margin)
	if !download.HasRoom(world.file) {
		t.Error("the room for what is left is not enough for a listing")
	}
	world.setFreeByteCount(left + margin - 1)
	if download.HasRoom(world.file) {
		t.Error("a byte short of what is left is enough for a listing")
	}
	if _, err := download.Fetch(context.Background(), world.file, nil); !errors.Is(err, ErrInferDownloadNoSpace) {
		t.Fatalf("a resume with %d bytes free: %v", left+margin-1, err)
	}
	world.setFreeByteCount(left + margin)
	file, err := download.Fetch(context.Background(), world.file, nil)
	if err != nil {
		t.Fatalf("a resume with %d bytes free: %v", left+margin, err)
	}
	world.assertWhole(t, file)
}

// A volume another app fills after the room was checked stops the download as download_no_space, naming no path, with
// the chunks before it kept: once there is room the next fetch asks for the rest alone (MODEL-1).
func TestModelDownloadVolumeFillsMidway(t *testing.T) {
	world := newTestInferDownloadWorld(t, 10*1024+300, 1024)
	world.settings.ModelChunkFetchConcurrency = 1
	download := world.newDownload(t, world.directory)
	const fullAtOffset = 4 * 1024
	full, diskFull := true, syscall.ENOSPC
	if runtime.GOOS == "windows" {
		// ERROR_DISK_FULL
		diskFull = syscall.Errno(112)
	}
	download.writeChunkAt = func(part *os.File, data []byte, offset int64) (int, error) {
		if full && fullAtOffset <= offset {
			return 0, &os.PathError{Op: "write", Path: part.Name(), Err: diskFull}
		}
		return part.WriteAt(data, offset)
	}
	_, err := download.Fetch(context.Background(), world.file, nil)
	if !errors.Is(err, ErrInferDownloadNoSpace) || !errors.Is(err, diskFull) {
		t.Fatalf("a volume that filled answered %v", err)
	}
	shown := InferPullErrorOf(err)
	if shown.Code != string(InferDownloadErrorNoSpace) || shown.Chunk != nil || strings.Contains(shown.Message, world.directory) {
		t.Fatalf("the surfaces show %+v", shown)
	}
	full = false
	file, err := download.Fetch(context.Background(), world.file, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.assertWhole(t, file)
	for n := range world.index.ChunkCount() {
		want := 1
		if n == fullAtOffset/1024 {
			want = 2
		}
		if got := world.counts[fmt.Sprintf("api chunk %d", n)]; got != want {
			t.Errorf("chunk %d was asked for %d times, want %d", n, got, want)
		}
	}

	// a failure that is not the volume's keeps its own error
	other := world.newDownload(t, t.TempDir())
	other.writeChunkAt = func(part *os.File, data []byte, offset int64) (int, error) { return 0, syscall.EIO }
	if _, err := other.Fetch(context.Background(), world.file, nil); errors.Is(err, ErrInferDownloadNoSpace) || !errors.Is(err, syscall.EIO) {
		t.Fatalf("a failing disk answered %v", err)
	}
}

// A download is refused an api url that is not https with a host, no transport and a relative directory, and a file
// whose pins are not whole.
func TestModelDownloadRefusesUnfitArgs(t *testing.T) {
	world := newTestInferDownloadWorld(t, 100, 10)
	for _, args := range []*InferModelDownloadArgs{
		{ApiUrl: "http://api.example", Transport: world.transport, Directory: world.directory},
		{ApiUrl: "https://", Transport: world.transport, Directory: world.directory},
		{ApiUrl: "https://user:pass@api.example", Transport: world.transport, Directory: world.directory},
		{ApiUrl: "https://api.example?x=1", Transport: world.transport, Directory: world.directory},
		{ApiUrl: "https://api.example", Directory: world.directory},
		{ApiUrl: "https://api.example", Transport: world.transport, Directory: "models"},
		{ApiUrl: "https://api.example", Transport: world.transport},
	} {
		if _, err := NewInferModelDownload(args); err == nil {
			t.Errorf("%+v made a download", args)
		}
	}
	download := world.newDownload(t, world.directory)
	for _, change := range []func(file *InferManifestModelFile){
		func(file *InferManifestModelFile) { file.Sha256 = "" },
		func(file *InferManifestModelFile) { file.IndexSha256 = strings.ToUpper(file.IndexSha256) },
		func(file *InferManifestModelFile) { file.ByteCount = -1 },
		func(file *InferManifestModelFile) { file.ByteCount = world.settings.ManifestFileMaxByteCount + 1 },
	} {
		file := *world.file
		change(&file)
		if _, err := download.Fetch(context.Background(), &file, nil); !errors.Is(err, ErrInferManifestInvalid) {
			t.Errorf("a file whose pins are not whole: %v", err)
		}
	}
	if count := world.requestCount(); count != 0 {
		t.Fatalf("unfit files asked %d requests", count)
	}
}

// A clock a test fires: its time stands still, an After of no time fires at once and any other never, and each
// AfterFunc waits for the test to fire the timers armed for its timeout.
type testInferDownloadClock struct {
	stateLock sync.Mutex
	now       time.Time
	timers    map[*testInferDownloadTimer]bool
}

// One armed AfterFunc.
type testInferDownloadTimer struct {
	timeout  time.Duration
	function func()
}

// A clock at a fixed instant.
func newTestInferDownloadClock() *testInferDownloadClock {
	return &testInferDownloadClock{
		now:    time.Date(2026, time.November, 25, 12, 0, 0, 0, time.UTC),
		timers: map[*testInferDownloadTimer]bool{},
	}
}

// The fixed instant.
func (self *testInferDownloadClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

// Fires at once for no time, and never for any other.
func (self *testInferDownloadClock) After(timeout time.Duration) <-chan time.Time {
	fire := make(chan time.Time, 1)
	if timeout <= 0 {
		fire <- self.Now()
	}
	return fire
}

// Arms function until fire is called with timeout, or stop.
func (self *testInferDownloadClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	timer := &testInferDownloadTimer{timeout: timeout, function: function}
	self.stateLock.Lock()
	self.timers[timer] = true
	self.stateLock.Unlock()
	return func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		armed := self.timers[timer]
		delete(self.timers, timer)
		return armed
	}
}

// Fires every timer armed for timeout, outside the clock's lock, and says how many.
func (self *testInferDownloadClock) fire(timeout time.Duration) int {
	functions := []func(){}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for timer := range self.timers {
			if timer.timeout == timeout {
				functions = append(functions, timer.function)
				delete(self.timers, timer)
			}
		}
	}()
	for _, function := range functions {
		function()
	}
	return len(functions)
}

// A chunk whose answer does not come within ModelChunkTimeout is asked for again, on the download's clock: the api
// holds chunk 2's first request, the test fires its timeout, and the second request gives the file whole.
func TestModelDownloadTimeoutAskedAgain(t *testing.T) {
	world := newTestInferDownloadWorld(t, 4*1024+10, 1024)
	world.settings.ModelChunkFetchConcurrency = 1
	held := make(chan struct{})
	release := make(chan struct{})
	releaseOnce := sync.Once{}
	releaseHeld := func() {
		releaseOnce.Do(func() {
			close(release)
		})
	}
	// before the servers close, which waits for the held handler
	defer releaseHeld()
	world.setGate(func(asked string) {
		if asked == "api chunk 2" && world.countOf(asked) == 1 {
			close(held)
			<-release
		}
	})
	clock := newTestInferDownloadClock()
	download := world.newDownloadOn(t, world.directory, clock)
	type answer struct {
		file *InferModelFile
		err  error
	}
	answered := make(chan answer, 1)
	go func() {
		file, err := download.Fetch(context.Background(), world.file, nil)
		answered <- answer{file: file, err: err}
	}()
	<-held
	if fired := clock.fire(world.settings.ModelChunkTimeout); fired != 1 {
		t.Fatalf("%d chunk timeouts were armed", fired)
	}
	result := <-answered
	releaseHeld()
	if result.err != nil {
		t.Fatal(result.err)
	}
	world.assertWhole(t, result.file)
	if count := world.countOf("api chunk 2"); count != 2 {
		t.Fatalf("the chunk that timed out was asked for %d times", count)
	}
}

// A 429 is waited out and the chunk asked for again; one past ModelRateLimitedMaxCount in a row stops the download with
// download_unavailable, the api never counted unreachable for it.
func TestModelDownloadRateLimitWaitedOut(t *testing.T) {
	world := newTestInferDownloadWorld(t, 4*1024+10, 1024)
	world.setAnswer(func(asked string, attempt int) testInferDownloadAnswer {
		if asked == "api chunk 1" && attempt <= 2 {
			return testInferDownloadLimited
		}
		return testInferDownloadServe
	})
	download := world.newDownload(t, world.directory)
	file, err := download.Fetch(context.Background(), world.file, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.assertWhole(t, file)
	if count := world.countOf("api chunk 1"); count != 3 {
		t.Fatalf("the limited chunk was asked for %d times", count)
	}

	limited := newTestInferDownloadWorld(t, 4*1024+10, 1024)
	limited.settings.ModelRateLimitedMaxCount = 2
	limited.setAnswer(func(asked string, attempt int) testInferDownloadAnswer {
		if asked == "api chunk 0" {
			return testInferDownloadLimited
		}
		return testInferDownloadServe
	})
	download = limited.newDownload(t, limited.directory)
	if _, err := download.Fetch(context.Background(), limited.file, nil); !errors.Is(err, ErrInferDownloadUnavailable) {
		t.Fatalf("a chunk limited every time answered %v", err)
	}
	if count := limited.countOf("api chunk 0"); count != 3 {
		t.Fatalf("the limited chunk was asked for %d times, not 3", count)
	}
}
