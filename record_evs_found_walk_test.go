//go:build !sidecar_http

// How often a sync over the real client and the real engine asks evs for a stream's signed statements: a read takes the
// walk its discovery verified (record_evs.go's found row), and walks for itself where there is none for its head.

package sidecar_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The world's transport, with the statements its log pages carried and its other reads counted.
type recordEvsCountedTransport struct {
	t     *testing.T
	world *recordEvsWorld

	stateLock      sync.Mutex
	statementCount int
	// bytes of the log pages, and of every other reply
	statementByteCount int
	otherByteCount     int
	requests           []string
}

func (self *recordEvsCountedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := self.world.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	statementCount := 0
	if strings.HasSuffix(request.URL.Path, "/log") && response.StatusCode == http.StatusOK {
		page := &protocol.EvsLogReply{}
		if err := proto.Unmarshal(body, page); err != nil {
			self.t.Errorf("a log page that does not parse: %v", err)
		}
		statementCount = len(page.GetStatements())
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.statementCount += statementCount
	if strings.HasSuffix(request.URL.Path, "/log") {
		self.statementByteCount += len(body)
	} else {
		self.otherByteCount += len(body)
	}
	self.requests = append(self.requests, request.Method+" "+request.URL.Path[strings.LastIndex(request.URL.Path, "/"):])
	return response, nil
}

// What was read since the last take, as text.
func (self *recordEvsCountedTransport) take() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kinds := map[string]int{}
	for _, request := range self.requests {
		if len(request) > len("GET /slots/delete") {
			request = request[:strings.Index(request, "/")] + "/{id}"
		}
		kinds[request] += 1
	}
	read := fmt.Sprintf("%d statements of %d bytes, other replies of %d bytes, requests %v",
		self.statementCount, self.statementByteCount, self.otherByteCount, kinds)
	self.statementCount, self.statementByteCount, self.otherByteCount, self.requests = 0, 0, 0, nil
	return read
}

// How many statements the log pages since the last take carried.
func (self *recordEvsCountedTransport) takeStatementCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	statementCount := self.statementCount
	self.statementCount, self.statementByteCount, self.otherByteCount, self.requests = 0, 0, 0, nil
	return statementCount
}

// A stream's versions as text, closed.
func recordEvsWalkVersions(t *testing.T, streams sidecar.RecordStreams, repoId sidecar.Id, writerId sidecar.Id, after uint64) string {
	t.Helper()
	versions, err := streams.ReadStream(t.Context(), repoId, writerId, after)
	if err != nil {
		t.Fatal(err)
	}
	defer sidecar.CloseRecordStreamVersions(versions)
	text := ""
	for _, version := range versions {
		text += fmt.Sprintf("%d %s %x pin %d", version.Version, version.PushId, version.Chain, version.AuthPin.GetVersion())
		for _, entry := range version.Entries {
			entryBytes, err := sidecar.RecordStreamBytes(entry.Entry)
			if err != nil {
				t.Fatal(err)
			}
			text += fmt.Sprintf(" %s=%s", entry.Path, entryBytes)
		}
		text += "\n"
	}
	return text
}

// One read after a discovery asks for no statement a second time, whatever version it reads after; a read with no
// discovery before it, one whose head moved since, one past the bound, and one the config log moved before, which may
// have revoked a writer, ask for the statements themselves, past those that an earlier read walked; and each gives the
// same versions.
func TestRecordEvsStreamsReadTakesItsDiscoverysWalk(t *testing.T) {
	world := newRecordEvsWorld(t)
	repoId, err := world.NewRepo(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	writerId, readerId := sidecar.NewId(), sidecar.NewId()
	for sidecarId, scope := range map[sidecar.Id]sidecartest.RecordStreamsScope{writerId: {Read: true, Write: true}, readerId: {Read: true, Write: true}} {
		if err := world.Grant(repoId, sidecarId, scope); err != nil {
			t.Fatal(err)
		}
	}
	writer := world.For(writerId)
	pushCount := uint64(0)
	push := func() {
		pushCount += 1
		if _, err := writer.Append(t.Context(), repoId, recordEvsWorldCounterPush(world, writerId, pushCount, pushCount)); err != nil {
			t.Fatal(err)
		}
	}
	for range 5 {
		push()
	}
	transport := &recordEvsCountedTransport{t: t, world: world}
	open := func(walkByteCount int64) sidecar.RecordStreams {
		settings := sidecar.DefaultRecordEvsStreamsSettings()
		settings.StreamWalkByteCount = walkByteCount
		client := world.newClient(readerId, sidecartest.NewFakeStore().Root(), func(args *sidecar.EvsClientArgs) { args.Transport = transport })
		streams, err := sidecar.NewRecordEvsStreams(&sidecar.RecordEvsStreamsArgs{
			Client: client, Store: sidecartest.NewFakeStore().Root(), Settings: settings,
		})
		if err != nil {
			t.Fatal(err)
		}
		return streams
	}
	discover := func(streams sidecar.RecordStreams) uint64 {
		heads, err := streams.Streams(t.Context(), repoId)
		if err != nil {
			t.Fatal(err)
		}
		if len(heads) != 1 {
			t.Fatalf("%d streams", len(heads))
		}
		return heads[0].Version
	}
	// what a read past after gives, holding it to the statements it may ask for
	read := func(what string, streams sidecar.RecordStreams, after uint64, statementCount int) string {
		transport.takeStatementCount()
		text := recordEvsWalkVersions(t, streams, repoId, writerId, after)
		if asked := transport.takeStatementCount(); asked != statementCount {
			t.Errorf("%s asked for %d statements, not %d", what, asked, statementCount)
		}
		return text
	}
	defaults := sidecar.DefaultRecordEvsStreamsSettings().StreamWalkByteCount
	twice := open(0)
	discover(twice)
	whole := read("a read with no walk kept", twice, 0, 5)
	streams := open(defaults)
	if version := discover(streams); version != 5 {
		t.Fatalf("head %d after 5 pushes", version)
	}
	if once := read("a read after its discovery", streams, 0, 0); once != whole {
		t.Errorf("the discovery's walk gave\n%s\nand the read's own\n%s", once, whole)
	}
	if again := read("a second read after one discovery", streams, 0, 5); again != whole {
		t.Errorf("a second read gave\n%s", again)
	}
	push()
	discover(streams)
	newest := read("a read of one push more", streams, 5, 0)
	push()
	// a stream that moved between the two: the discovery's walk is short of the read's head
	discover(streams)
	push()
	if moved := read("a read whose head moved", streams, 5, 8); !strings.HasPrefix(moved, newest) || strings.Count(moved, "\n") != 3 {
		t.Errorf("a read whose head moved gave\n%s", moved)
	}
	push()
	discover(streams)
	fresh := open(defaults)
	discover(fresh)
	if err := world.Grant(repoId, sidecar.NewId(), sidecartest.RecordStreamsScope{Read: true}); err != nil {
		t.Fatal(err)
	}
	// it asks anew for the one push past those it read before, which it goes on from (record_evs_walk.go)
	judged := read("a read after the config log moved", streams, 8, 1)
	if strings.Count(judged, "\n") != 1 {
		t.Errorf("a read after the config log moved gave\n%s", judged)
	}
	if all := read("a first read after the config log moved", fresh, 0, 9); !strings.HasPrefix(all, whole) || !strings.HasSuffix(all, judged) || strings.Count(all, "\n") != 9 {
		t.Errorf("a first read after the config log moved gave\n%s", all)
	}
}
