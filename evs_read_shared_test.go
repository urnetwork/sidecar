//go:build !ios_extension

// EVS reads done once and used by every caller that asks for the same thing (DESIGN-THIRD-PASS §53.4; MANY-4, MANY-5,
// MANY-6; evs_read_shared.go), on the stand-in evs. Work is counted by the requests that reach evs: a path's reply with
// the ref's head, a file's ranges and slots, a push's record, a head alone. Callers are held at evs, never timed.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What one read request asks evs for.
type evsTestReadKind string

const (
	// the ref's head with no path
	evsTestReadsHead evsTestReadKind = "head"
	// paths' entries at the head
	evsTestReadsPath evsTestReadKind = "path"
	// a version's segment ranges and slots
	evsTestReadsContent evsTestReadKind = "content"
	// a push's record
	evsTestReadsPush evsTestReadKind = "push"
)

// The kind of one read request.
func evsTestReadKindOf(read *protocol.EvsReadRequest) evsTestReadKind {
	switch {
	case 0 < len(read.GetPushes()):
		return evsTestReadsPush
	case 0 < len(read.GetRanges()), 0 < len(read.GetSlotIds()):
		return evsTestReadsContent
	case 0 < len(read.GetPaths()):
		return evsTestReadsPath
	}
	return evsTestReadsHead
}

// evs in front of a handler: each read request counted by what it asks, and each answer held where a test asks. An
// answer is made before it is held, so a held one is evs's state from before the hold.
type evsTestReadCounts struct {
	handler http.Handler

	stateLock sync.Mutex
	counts    map[evsTestReadKind]int
	// called with each answered read, with no lock held, before the answer goes back
	answered func(kind evsTestReadKind, request *http.Request)
}

func newEvsTestReadCounts(handler http.Handler) *evsTestReadCounts {
	return &evsTestReadCounts{handler: handler, counts: map[evsTestReadKind]int{}}
}

func (self *evsTestReadCounts) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/read") {
		self.handler.ServeHTTP(writer, request)
		return
	}
	body, err := io.ReadAll(request.Body)
	read := &protocol.EvsReadRequest{}
	if err != nil || proto.Unmarshal(body, read) != nil {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	kind := evsTestReadKindOf(read)
	answered := func() func(kind evsTestReadKind, request *http.Request) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.counts[kind] += 1
		return self.answered
	}()
	answer := httptest.NewRecorder()
	self.handler.ServeHTTP(answer, request)
	if answered != nil {
		answered(kind, request)
	}
	for name, values := range answer.Header() {
		writer.Header()[name] = values
	}
	writer.WriteHeader(answer.Code)
	writer.Write(answer.Body.Bytes())
}

// Sets what each answer waits in, nil for nothing.
func (self *evsTestReadCounts) hold(answered func(kind evsTestReadKind, request *http.Request)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answered = answered
}

// How many requests of each kind came since the last take.
func (self *evsTestReadCounts) take() map[evsTestReadKind]int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	counts := self.counts
	self.counts = map[evsTestReadKind]int{}
	return counts
}

// Requires counts to be exactly want, a kind left out being none.
func evsTestRequireReads(t *testing.T, when string, counts map[evsTestReadKind]int, want map[evsTestReadKind]int) {
	t.Helper()
	for _, kind := range []evsTestReadKind{evsTestReadsHead, evsTestReadsPath, evsTestReadsContent, evsTestReadsPush} {
		if counts[kind] != want[kind] {
			t.Errorf("%s: %d %s reads, not %d (all: %v)", when, counts[kind], kind, want[kind], counts)
		}
	}
}

// Sends a client's requests through a counter in front of handler.
func (self *evsTestClient) countReads(handler http.Handler) *evsTestReadCounts {
	counts := newEvsTestReadCounts(handler)
	self.client.args.Transport = &evsTestTransport{handler: counts}
	self.client.http.transport = wrapSidecarApiTransport(self.client.args.Transport)
	return counts
}

// evs_list with settings reads each child's setting once a head (B4): the same listing at the same head asks for the
// directory alone, a push that moves the head reads them again, and what one caller does to its answer reaches no
// other.
func TestEvsAListingAgainAtItsHeadReadsNoSettings(t *testing.T) {
	world := newEvsTestWorld(t)
	changes := []*evsTestChange{{path: "docs", children: []string{"a.md", "b.md", "c.md"}}}
	for _, name := range []string{"a.md", "b.md", "c.md"} {
		changes = append(changes, &evsTestChange{path: "docs/" + name, content: []byte(name)})
	}
	world.push(changes...)
	reader := world.reader(t, evsTestId("reader"))
	counts := reader.countReads(world)
	repo := reader.client.Repo(world.repoId)
	list := func(when string, args *EvsReadArgs, want map[evsTestReadKind]int) *EvsListing {
		t.Helper()
		listing, err := repo.List(t.Context(), args)
		if err != nil || evsTestListedNames(listing) != "a.md,b.md,c.md" {
			t.Fatalf("%s: %+v %v", when, listing, err)
		}
		evsTestRequireReads(t, when, counts.take(), want)
		return listing
	}
	settings := &EvsReadArgs{Path: "docs", Settings: true}
	listed := list("the first listing", settings, map[evsTestReadKind]int{evsTestReadsHead: 1, evsTestReadsPath: 2})
	listed.Entries[0].Versioning, listed.Entries[1].Name = 99, []byte("changed")
	again := list("the listing again", settings, map[evsTestReadKind]int{evsTestReadsPath: 1})
	for _, entry := range again.Entries {
		if entry.Versioning != 0 {
			t.Errorf("%s: versioning %d from another caller's answer", entry.Name, entry.Versioning)
		}
	}
	list("the listing without settings", &EvsReadArgs{Path: "docs"}, map[evsTestReadKind]int{evsTestReadsPath: 1})
	list("the listing with settings after one without", settings, map[evsTestReadKind]int{evsTestReadsPath: 1})
	world.push(&evsTestChange{path: "docs/a.md", content: []byte("a again")})
	list("the listing at a newer head", settings, map[evsTestReadKind]int{evsTestReadsPath: 2})
}

// evs_list with settings over a large directory asks for each file's setting once a head, 64 to a request. Settings
// read while the ref moved are not kept for the listing's head.
func TestEvsAListingKeepsSettingsOfItsOwnHeadAlone(t *testing.T) {
	world := newEvsTestWorld(t)
	const fileCount = 130
	names, changes := []string{}, []*evsTestChange{}
	for i := range fileCount {
		names = append(names, fmt.Sprintf("%03d.md", i))
		changes = append(changes, &evsTestChange{path: "docs/" + names[i], content: []byte(names[i])})
	}
	world.push(append(changes, &evsTestChange{path: "docs", children: names})...)
	reader := world.reader(t, evsTestId("reader"))
	counts := reader.countReads(world)
	repo := reader.client.Repo(world.repoId)
	args := &EvsReadArgs{Path: "docs", Settings: true}
	list := func(when string, pathReads int) {
		t.Helper()
		listing, err := repo.List(t.Context(), args)
		if err != nil || len(listing.Entries) != fileCount {
			t.Fatalf("%s: %v %v", when, listing, err)
		}
		if got := counts.take()[evsTestReadsPath]; got != pathReads {
			t.Errorf("%s: %d path reads, not %d", when, got, pathReads)
		}
	}
	// the ref moves between the listing's own read and its settings
	var once sync.Once
	counts.hold(func(kind evsTestReadKind, request *http.Request) {
		if kind == evsTestReadsPath {
			once.Do(func() { world.push(&evsTestChange{path: "docs/000.md", content: []byte("moved")}) })
		}
	})
	list("the ref moved during it", 1+3)
	list("at the new head", 1+3)
	list("again at that head", 1)
	list("and again", 1)
}

// The receipt gate still refuses a listing whose rows this device has opened at this head.
func TestEvsAKeptListingStillAsksTheReceiptGate(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "docs", children: []string{"a.md"}}, &evsTestChange{path: "docs/a.md", content: []byte("a")})
	reader := world.reader(t, evsTestId("reader"))
	repo := reader.client.Repo(world.repoId)
	if _, err := repo.List(t.Context(), &EvsReadArgs{Path: "docs"}); err != nil {
		t.Fatal(err)
	}
	reader.client.SetPreDecrypt(func(context.Context, Id, Id, [][]byte) error { return ErrEvsReceiptGate })
	if listing, err := repo.List(t.Context(), &EvsReadArgs{Path: "docs"}); !errors.Is(err, ErrEvsReceiptGate) || listing != nil {
		t.Fatalf("a kept listing past a closed gate: %+v %v", listing, err)
	}
}
