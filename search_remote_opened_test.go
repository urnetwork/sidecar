//go:build !sidecar_http && !ios_extension

package sidecar

// The open check as a read makes it: every read of a document an indexer said matches is held against that claim,
// after the search's last page too, and once.

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// What a test's device keeps of ended searches: the drops a lock would call.
type testSearchRemoteKept struct {
	locked bool
	drops  map[int]func()
	next   int
}

// Keeps drop until it is let go; nil once the device is locked.
func (self *testSearchRemoteKept) keep(drop func()) func() {
	if self.locked {
		return nil
	}
	if self.drops == nil {
		self.drops = map[int]func(){}
	}
	id := self.next
	self.next += 1
	self.drops[id] = drop
	return func() { delete(self.drops, id) }
}

// An asker whose opened hits are checked: the fake corpus names a document's file after its label.
func newTestSearchRemoteOpener(t *testing.T, team *testConfigSearchTeam) (*testSearchRemoteAsker, *testSearchRemoteKept) {
	t.Helper()
	fixture := newTestSearchRemoteAsker(t, team, team.danaPhone)
	kept := &testSearchRemoteKept{}
	fixture.client.args.Keep = kept.keep
	fixture.client.args.DocKey = func(_ Id, _ Id, name []byte, chunk uint32) ([16]byte, error) {
		label := strings.TrimSuffix(strings.TrimPrefix(string(name), "notes/"), ".md")
		if chunk != 0 {
			label = fmt.Sprintf("%s chunk %d", label, chunk)
		}
		return testSearchRemoteKey(label), nil
	}
	return fixture, kept
}

// A head read of the document label that shows version, on a head at headVersion.
func (self *testSearchRemoteAsker) read(t *testing.T, label string, version uint64, headVersion uint64, content string) {
	t.Helper()
	self.readAs(t, label, version, headVersion, false, content)
}

// A read of the document label, of the head or of the version by its number.
func (self *testSearchRemoteAsker) readAs(t *testing.T, label string, version uint64, headVersion uint64, numbered bool, content string) {
	t.Helper()
	repoId := self.team.danaVault
	info := &EvsFileInfo{RefId: repoId, Path: "notes/" + label + ".md", Version: version, HeadVersion: headVersion}
	if err := self.client.checkRead(t.Context(), info, repoId, numbered, []byte(content)); err != nil {
		t.Fatal(err)
	}
}

// Whether a read of the document label would be checked.
func (self *testSearchRemoteAsker) waits(label string) bool {
	_, wants := self.client.openedCheck().wants(self.team.danaVault, self.team.danaVault, "notes/"+label+".md")
	return wants
}

// A file opened after a search is held to what the indexer said of it: only a text of that very version that disproves
// the hit raises the alarm, and once.
func TestAReadChecksWhatAnIndexerSaidOfTheFile(t *testing.T) {
	team := newTestConfigSearchTeam(t)
	fixture, _ := newTestSearchRemoteOpener(t, team)
	docs := testSearchRemoteDocs("doc ", 900, 800, 700, 600, 500, 400)
	docs[3].version = 3
	docs[4].textHeld = false
	fixture.serve(t, team.danaNas).corpus.serveText(team.danaVault, 5, docs...)
	stream := fixture.search(t, team.danaVault)
	if page := testSearchRemoteNext(t, stream); len(page.hits) != len(docs) {
		t.Fatalf("hits %+v", page.hits)
	}
	// the person opens the hits once the list is whole
	stream.Close()
	alarms := 0
	expect := func(label string, raised bool) {
		t.Helper()
		if raised {
			alarms += 1
		}
		events := fixture.alarms(SidecarEventSearchAlarm)
		if len(events) != alarms {
			t.Fatalf("%s: %d alarms, wanted %d", label, len(events), alarms)
		}
		if raised {
			last := events[len(events)-1]
			if last.SearchAlarm != SidecarSearchAlarmMismatch || *last.SidecarId != team.danaNas.sidecarId || *last.RepoId != team.danaVault {
				t.Fatalf("%s: %+v", label, last)
			}
		}
	}
	fixture.read(t, "doc a", 1, 5, "the plan for the quarter")
	expect("the text holds the word", false)
	fixture.read(t, "doc c", 2, 6, "nothing of the kind")
	expect("the file changed since", false)
	fixture.read(t, "doc e", 1, 5, "nothing of the kind")
	expect("the indexer said only that it may match", false)
	held := &EvsFileInfo{RefId: team.danaVault, Path: "notes/doc b.md", Version: 1, HeadVersion: 5, IgnoredAbove: 1}
	if err := fixture.client.checkRead(t.Context(), held, team.danaVault, false, []byte("nothing of the kind")); err != nil {
		t.Fatal(err)
	}
	expect("a rule holds a newer version back", false)
	fixture.read(t, "doc b", 1, 5, "nothing of the kind")
	expect("the text disproves it", true)
	fixture.read(t, "doc b", 1, 5, "nothing of the kind")
	expect("the same read again", false)
	fixture.read(t, "doc d", 2, 4, "nothing of the kind")
	expect("a head older than the indexer's", false)
	fixture.readAs(t, "doc d", 2, 5, true, "nothing of the kind")
	expect("an older version by its number", false)
	fixture.read(t, "doc d", 2, 5, "nothing of the kind")
	expect("a version the file never had", true)
	fixture.readAs(t, "doc f", 1, 7, true, "nothing of the kind")
	expect("the hit's own version by its number", true)
	for _, label := range []string{"doc a", "doc b", "doc c", "doc d", "doc e", "doc f"} {
		if fixture.waits(label) {
			t.Errorf("%s still waits for a read", label)
		}
	}
}

// Two indexers of Dana's say the same false thing in two searches: one read names both.
func TestAReadNamesEachIndexerThatLied(t *testing.T) {
	team := newTestConfigSearchTeam(t)
	second := testSearchRemoteMoreOwn(t, team, "dana nas two")[0]
	fixture, _ := newTestSearchRemoteOpener(t, team)
	for _, indexer := range []testConfigDevice{team.danaNas, second} {
		fixture.serve(t, indexer).corpus.serveText(team.danaVault, 5, testSearchRemoteDocs("doc ", 900)...)
	}
	for _, slower := range []testConfigDevice{second, team.danaNas} {
		release := fixture.transport.hold(slower.sidecarId)
		stream := fixture.search(t, team.danaVault)
		if page := testSearchRemoteNext(t, stream); len(page.hits) != 1 || page.hits[0].State != SearchVerified {
			t.Fatalf("hits %+v", page.hits)
		}
		stream.Close()
		release()
	}
	fixture.read(t, "doc a", 1, 5, "nothing of the kind")
	named := []Id{}
	for _, event := range fixture.alarms(SidecarEventSearchAlarm) {
		named = append(named, *event.SidecarId)
	}
	if len(named) != 2 || !slices.Contains(named, team.danaNas.sidecarId) || !slices.Contains(named, second.sidecarId) {
		t.Fatalf("named %v", named)
	}
}

// What an ended search still has to check is bounded, holds no text of its hits, and goes with a lock and with its
// repo's cache.
func TestAnEndedSearchKeepsItsClaimsWithinBounds(t *testing.T) {
	team := newTestConfigSearchTeam(t)
	fixture, kept := newTestSearchRemoteOpener(t, team)
	server := fixture.serve(t, team.danaNas)
	search := func(label string) {
		t.Helper()
		server.corpus.serveText(team.danaVault, 5, testSearchRemoteDocs(label+" ", 900)...)
		stream := fixture.search(t, team.danaVault)
		if page := testSearchRemoteNext(t, stream); len(page.hits) != 1 {
			t.Fatalf("%s: hits %+v", label, page.hits)
		}
		stream.Close()
	}
	for i := range fixture.settings.RemoteOpenedSearchCount + 1 {
		search(fmt.Sprintf("search %d", i))
	}
	if fixture.waits("search 0 a") || !fixture.waits("search 1 a") || len(kept.drops) != fixture.settings.RemoteOpenedSearchCount {
		t.Fatalf("the oldest waits %t, the next %t, %d are kept", fixture.waits("search 0 a"), fixture.waits("search 1 a"), len(kept.drops))
	}
	last := fixture.client.endedSearches()[0]
	for _, sources := range last.merge.claims {
		for _, claim := range sources {
			if claim.hit.Snippet != "" || len(claim.hit.Fields) != 0 {
				t.Fatalf("an ended search keeps %+v", claim.hit)
			}
		}
	}
	// a lock drops them all, and a search that ends while it lasts keeps nothing
	for _, drop := range kept.drops {
		drop()
	}
	if fixture.waits("search 1 a") || len(kept.drops) != 0 || len(fixture.client.endedSearches()) != 0 {
		t.Fatalf("after a lock %d are kept", len(kept.drops))
	}
	kept.locked = true
	search("locked")
	if fixture.waits("locked a") {
		t.Fatal("a locked device keeps an ended search")
	}
	// and so does dropping the repo's cache
	kept.locked = false
	search("dropped")
	fixture.client.forgetEnded(&team.teamRepo)
	if !fixture.waits("dropped a") {
		t.Fatal("another repo's cache drop took the claims")
	}
	fixture.client.forgetEnded(&team.danaVault)
	if fixture.waits("dropped a") {
		t.Fatal("the repo's cache drop left the claims")
	}
}

// A file's content reaches its reader whole, and the copy kept for the check ends at its bound.
func TestAnOpenedFileIsCopiedUpToItsBound(t *testing.T) {
	for _, test := range []struct {
		writes []string
		copied string
		over   bool
	}{
		{writes: []string{"abcd", "efgh"}, copied: "abcdefgh"},
		{writes: []string{"abcd", "efghi"}, over: true},
		{writes: []string{"abcdefghi", "a"}, over: true},
	} {
		out := &bytes.Buffer{}
		copied := &evsOpenedCopy{out: out, maxByteCount: 8}
		for _, write := range test.writes {
			if n, err := copied.Write([]byte(write)); err != nil || n != len(write) {
				t.Fatalf("wrote %d, %v", n, err)
			}
		}
		if out.String() != strings.Join(test.writes, "") || copied.over != test.over || copied.content.String() != test.copied {
			t.Errorf("%q: read %q, copied %q, over %t", test.writes, out, copied.content.String(), copied.over)
		}
	}
}
