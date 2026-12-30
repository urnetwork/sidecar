//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A search over a few files of the person's, one of a stranger's and one that a guard refuses.
type testSearchNearWorld struct {
	tools  *SearchTools
	repoId Id
}

func newTestSearchNearWorld(t *testing.T, texts ...string) *testSearchNearWorld {
	t.Helper()
	world := newTestSyncWorld(t, true)
	world.head.push(t, evsTestId("my laptop"),
		testEngineDocument(t, "near", 1, 1, "hull.md", "pitch and rope for the hull"),
		testEngineDocument(t, "near", 2, 1, "deck.md", "paint and rope"),
		testEngineDocument(t, "near", 3, 1, "denied.md", "pitch rope kiln that nobody may find"),
	)
	// what outsiders wrote is withheld, whichever way it is marked
	tainted := testEngineDocument(t, "near", 4, 1, "foreign.md", "a stranger's pitch rope paint and varnish")
	tainted.row.flags |= indexRowTainted
	outside := testEngineDocument(t, "near", 5, 1, "imported.md", "an import's pitch rope paint and varnish")
	outside.row.flags |= indexRowOutside
	world.head.push(t, evsTestId("stranger"), tainted, outside)
	for i, text := range texts {
		world.head.push(t, evsTestId("my laptop"), testEngineDocument(t, "near", 6+i, 1, fmt.Sprintf("more-%d.md", i+1), text))
	}
	world.round(t)
	settings := DefaultSearchToolSettings()
	// a busy machine is no reason to say less here
	settings.Near.Time = time.Hour
	tools, err := NewSearchTools(newTestEngineWorldOver(t, world).engine, evsTestId("network"), testTrustReader, settings)
	if err != nil {
		t.Fatal(err)
	}
	return &testSearchNearWorld{tools: tools, repoId: world.repoId}
}

func (self *testSearchNearWorld) env() *SearchToolEnv {
	return &SearchToolEnv{Session: NewId(), Admit: func(_ Id, path string) bool { return path != "denied.md" },
		Near: &SearchNearEnv{Repo: func(Id) bool { return true }, Places: NewEvsPlaces(&EvsPlacesArgs{
			Names: func() (map[Id]string, error) { return map[Id]string{self.repoId: "boat"}, nil },
			Kinds: func() map[Id]protocol.RepoKind {
				return map[Id]protocol.RepoKind{self.repoId: protocol.RepoKind_REPO_KIND_GENERAL}
			},
		})}}
}

func (self *testSearchNearWorld) search(t *testing.T, env *SearchToolEnv, args *SearchToolArgs) *SearchToolResult {
	t.Helper()
	result, err := self.tools.Search(t.Context(), env, args)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// A search in vain names the files with the most of its words and counts the files with each. A file that the guard refuses
// and one that a stranger wrote are neither named nor counted, and what is said of a private repository is nothing.
func TestSearchSaysWhatIsNear(t *testing.T) {
	world := newTestSearchNearWorld(t)
	const counted = "\nFiles that hold each word, mail and private repositories aside: "
	for query, want := range map[string]string{
		"pitch rope kiln":  "Nothing holds \"pitch rope kiln\". The nearest files:\n  /evs/boat/hull.md  2 of 3 words: pitch, rope\n  /evs/boat/deck.md  1 of 3 words: rope" + counted + "pitch 1, rope 2, kiln 0",
		"hull paint":       "Nothing holds \"hull paint\". The nearest files:\n  /evs/boat/deck.md  1 of 2 words: paint\n  /evs/boat/hull.md  1 of 2 words: hull" + counted + "hull 1, paint 1",
		"kiln stranger":    "Nothing holds \"kiln stranger\", nor does a file hold one of its words" + counted + "kiln 0, stranger 0",
		`"rope for pitch"`: "Nothing holds \"\\\"rope for pitch\\\"\". The nearest files:\n  /evs/boat/hull.md  2 of 2 words: rope, pitch\n  /evs/boat/deck.md  1 of 2 words: rope" + counted + "rope 2, pitch 1",
		// nor does a word that a stranger alone wrote come back as the nearest one
		"varnesh hull": "Nothing holds \"varnesh hull\". The nearest files:\n  /evs/boat/hull.md  1 of 2 words: hull" + counted + "varnesh 0, hull 1",
		// but one of the person's own does
		"hulk deck":        "Nothing holds \"hulk deck\", nor does a file hold one of its words" + counted + "hulk 0 (nearest: hull), deck 0",
		"rope hull pitch":  "",
		"kiln":             "",
		"title:kiln rope":  "",
		"rope -pitch kiln": "",
		"kiln OR stranger": "",
	} {
		result := world.search(t, world.env(), &SearchToolArgs{Query: query})
		if got := strings.ReplaceAll(result.Near, ", by the index alone", ""); got != want {
			t.Errorf("%s: got\n%s\nwant\n%s", query, got, want)
		}
	}
	// nor where nobody asked, a repository is private or the text holds a secret
	silent := world.env()
	silent.Near = nil
	secret := world.env()
	// what is said of all the words together, which no hit holds
	secret.Secret = func(text []byte) bool { return strings.Contains(string(text), "Files that hold each word") }
	for name, env := range map[string]*SearchToolEnv{"unasked": silent, "a secret": secret} {
		if result := world.search(t, env, &SearchToolArgs{Query: "pitch rope kiln"}); result.Near != "" {
			t.Errorf("%s: %s", name, result.Near)
		}
	}
	// a file whose own hit holds one is as good as none
	hidden := world.env()
	hidden.Secret = func(text []byte) bool { return strings.Contains(string(text), "hull.md") }
	if near := world.search(t, hidden, &SearchToolArgs{Query: "pitch rope kiln"}).Near; strings.Contains(near, "hull.md") || !strings.HasSuffix(near, "pitch 0, rope 1, kiln 0") {
		t.Errorf("a file with a secret: %s", near)
	}
	private := world.env()
	private.Near.Repo = func(Id) bool { return false }
	if near := world.search(t, private, &SearchToolArgs{Query: "pitch rope kiln"}).Near; strings.Contains(near, "hull.md") || !strings.HasSuffix(near, "pitch 0, rope 0, kiln 0") {
		t.Errorf("a private repository: %s", near)
	}
}

// A time without an offset is the network's in what is looked up beside, as it is in the search itself.
func TestSearchNearHasTheNetworksTimes(t *testing.T) {
	world := newTestSearchNearWorld(t)
	written, err := time.Parse(time.RFC3339, world.search(t, world.env(), &SearchToolArgs{Query: "hull"}).Hits[0].Time)
	if err != nil {
		t.Fatal(err)
	}
	env := world.env()
	env.Zone = &TimeZone{Location: time.FixedZone("", 12*3600)}
	hourBefore := written.Add(-time.Hour).In(env.Zone.Location).Format("2006-01-02T15:04:05")
	near := world.search(t, env, &SearchToolArgs{Query: "pitch rope kiln", Filters: &SearchToolFilters{Since: hourBefore}}).Near
	if !strings.HasSuffix(near, "pitch 1, rope 2, kiln 0") {
		t.Errorf("since %s there: %s", hourBefore, near)
	}
}

// What a search in vain looks up beside takes no cursor from the session that asked, so a hit it was given before still opens.
func TestSearchNearKeepsTheSessionsHits(t *testing.T) {
	world := newTestSearchNearWorld(t)
	env := world.env()
	found := world.search(t, env, &SearchToolArgs{Query: "hull"})
	if len(found.Hits) != 1 {
		t.Fatalf("%+v", found.Hits)
	}
	if result := world.search(t, env, &SearchToolArgs{Query: "pitch rope kiln deck lamp"}); result.Near == "" {
		t.Fatal("nothing is near")
	}
	if _, err := world.tools.OpenHit(env.Session, found.Hits[0].HitId); err != nil {
		t.Errorf("the hit doesn't open any more: %v", err)
	}
}

// A word that more files hold than are counted says so, and a file's words are then the least that it holds. A file that
// holds them all together but one is found past the end of the lists.
func TestSearchNearSaysWhereItStoppedCounting(t *testing.T) {
	world := newTestSearchNearWorld(t, "rope and lamps", "rope and lamps", "rope and lamps", "rope, lamps and a kettle", "rope and tar")
	world.tools.settings.Near.HitCount = 2
	near := world.search(t, world.env(), &SearchToolArgs{Query: "rope lamps kettle anvil"}).Near
	for _, want := range []string{
		"\n  /evs/boat/more-4.md  3 of 4 words: rope, lamps, kettle\n", "  at least 1 of 4 words: ", "rope 2 or more", "lamps 2 or more", "kettle 1", "anvil 0",
	} {
		if !strings.Contains(strings.ReplaceAll(near, ", by the index alone", ""), want) {
			t.Errorf("%q isn't in\n%s", want, near)
		}
	}
	if 3 < strings.Count(near, "/evs/boat/") {
		t.Errorf("too many files:\n%s", near)
	}
}
