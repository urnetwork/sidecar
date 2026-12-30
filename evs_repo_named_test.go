//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A network that a person calls plum-home, with repositories of every kind of name.
type testEvsPlaces struct {
	networkId, notes, garden, plum, otherPlum, press, drawings, vault, vaultToo Id
	names                                                                       map[Id]string
	asked                                                                       int
}

func newTestEvsPlaces(t *testing.T) *testEvsPlaces {
	id := func(text string) Id {
		parsed, err := ParseId(text)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	world := &testEvsPlaces{
		networkId: id("019a0000-0000-7000-8000-0000000000aa"), notes: id("710cf990-1111-4222-8333-000000000001"), garden: id("710cf990-1111-4222-8333-000000000002"),
		plum: id("22220000-0000-4000-8000-000000000003"), otherPlum: id("33330000-0000-4000-8000-000000000004"), press: id("44440000-0000-4000-8000-000000000005"),
		drawings: id("55550000-0000-4000-8000-000000000006"), vault: id("66660000-0000-4000-8000-000000000007"), vaultToo: id("77770000-0000-4000-8000-000000000008"),
	}
	world.names = map[Id]string{world.notes: "notes", world.garden: "garden plan", world.plum: "plum", world.otherPlum: "plum", world.press: "print/press", world.drawings: "a@b"}
	return world
}

func (self *testEvsPlaces) places(kinds map[Id]protocol.RepoKind) *EvsPlaces {
	return NewEvsPlaces(&EvsPlacesArgs{
		NetworkId: self.networkId, IsNetwork: func(text string) bool { return text == "plum-home" },
		Names: func() (map[Id]string, error) {
			self.asked += 1
			return self.names, nil
		},
		Kinds: func() map[Id]protocol.RepoKind { return kinds },
	})
}

func (self *testEvsPlaces) kinds() map[Id]protocol.RepoKind {
	kinds := map[Id]protocol.RepoKind{self.vault: protocol.RepoKind_REPO_KIND_VAULT}
	for repoId := range self.names {
		kinds[repoId] = protocol.RepoKind_REPO_KIND_GENERAL
	}
	return kinds
}

func TestARepositoryIsMeantByItsNameOrId(t *testing.T) {
	world := newTestEvsPlaces(t)
	places := world.places(world.kinds())
	notes := world.notes.String()
	network := world.networkId.String()
	bare := strings.ReplaceAll(notes, "-", "")
	for _, text := range []string{notes, strings.ToUpper(notes), bare, "id:" + notes, "id:" + bare, "ur://plum-home/" + notes, "ur://plum-home/id:" + notes,
		"ur://" + network + "/id:" + notes, "ur://" + network + "/" + bare, "/evs/id:" + notes, "/evs/" + notes + "/"} {
		if repoId, err := places.RepoId(text); err != nil || repoId != world.notes || world.asked != 0 {
			t.Errorf("%s: %s, %v, %d names asked for", text, repoId, err, world.asked)
		}
	}
	for text, want := range map[string]Id{
		"notes": world.notes, "/evs/notes": world.notes, "ur://plum-home/notes": world.notes, "garden plan": world.garden, "/evs/garden plan/": world.garden,
		// as ur bash shows one of two, and a name that a path can't hold
		"plum~22": world.plum, "/evs/plum~3333": world.otherPlum, "print/press": world.press, "print-press~4444": world.press, "/evs/print-press~4444": world.press,
		"a@b": world.drawings, "/evs/a@b": world.drawings, "vault": world.vault,
		// without its first /, and as an address that has no network
		"evs/notes": world.notes, "./evs/garden plan": world.garden, "ur://notes": world.notes,
		// the start of one that the caller reads
		"22220000": world.plum, "id:4444000000": world.press, "/evs/66660000-0000": world.vault,
	} {
		if repoId, err := places.RepoId(text); err != nil || repoId != want {
			t.Errorf("%s: %s, %v; want %s", text, repoId, err, want)
		}
	}
	for text, want := range map[string]error{
		"plum": ErrRepoNameShared, "/evs/plum": ErrRepoNameShared, "710cf990": ErrRepoNameShared, "zebra": ErrRepoNameUnknown, "": ErrRepoNameUnknown, "2222": ErrRepoNameUnknown,
		Id{}.String(): ErrRepoNameUnknown, "notes~9999": ErrRepoNameUnknown, "Notes": ErrRepoNameUnknown, "/evs": ErrRepoNameUnknown, "/evs/notes/a.md": ErrRepoNameUnknown,
		"/evs/mail": ErrEvsPlaceMail,
	} {
		if repoId, err := places.RepoId(text); !errors.Is(err, want) || repoId != (Id{}) {
			t.Errorf("%q: %s, %v; want %v", text, repoId, err, want)
		}
	}
	if world.asked != 1 {
		t.Errorf("the names were asked for %d times", world.asked)
	}
	// the start of an id that the caller can't read says nothing of it
	if _, err := world.places(nil).RepoId("22220000"); !errors.Is(err, ErrRepoNameUnknown) {
		t.Errorf("an unreadable repository's start: %v", err)
	}
}

func TestAnAddressOfAnotherNetworkIsRefused(t *testing.T) {
	world := newTestEvsPlaces(t)
	for _, text := range []string{"ur://fig-home/notes", "ur://" + NewId().String() + "/id:" + world.notes.String(), "ur://zebra", "ur://notes/a.md"} {
		_, err := world.places(world.kinds()).Place("", text)
		network := (*EvsPlaceNetworkError)(nil)
		if !errors.As(err, &network) || network.Own != "ur://"+world.networkId.String() || !strings.Contains(err.Error(), network.Own) || !IsEvsPlaceError(err) {
			t.Errorf("%s: %v", text, err)
		}
	}
	// the repository here that it may have meant is said, and not taken
	for text, want := range map[string]string{
		"ur://net/notes": "/evs/notes", "ur://net/id:notes": "/evs/notes", "ur://notes/a.md": "/evs/notes", "ur://zebra/zebra": "", "ur://" + NewId().String() + "/notes": "",
	} {
		_, err := world.places(world.kinds()).Place("", text)
		if network := (*EvsPlaceNetworkError)(nil); !errors.As(err, &network) || network.Here != want || want != "" && !strings.Contains(err.Error(), want+" is a repository of it") {
			t.Errorf("%s: %v; want %q", text, err, want)
		}
	}
	// a usage line's own words mean the session's network, and a name behind id: the repository
	for _, text := range []string{"ur://<net>/id:notes/a.md", "ur://<net>/notes/a.md", "ur://plum-home/id:notes/a.md", "/evs/id:notes/a.md"} {
		if place, err := world.places(world.kinds()).Place("", text); err != nil || *place != (EvsPlace{RepoId: world.notes, Path: "a.md"}) {
			t.Errorf("%s: %+v, %v", text, place, err)
		}
	}
	for _, text := range []string{"ur://<net>/id:<repo>", "ur://<net>/id:zebra", "ur://<net>/id:710cf990", "ur://<net>/id:plum"} {
		if place, err := world.places(world.kinds()).Place("", text); err == nil {
			t.Errorf("%s: %+v", text, place)
		}
	}
	network := (*EvsPlaceNetworkError)(nil)
	if _, err := world.places(nil).Place("", "ur://net/notes"); !errors.As(err, &network) || network.Here != "" {
		t.Errorf("a repository that the caller can't read is told of: %v", err)
	}
}

// CO-261, CO-277: every form of an evs path is one place, and what is no evs path, or names nothing here, is an error of its
// own that says nothing of what there is.
func TestAnEvsPathIsReadInEveryForm(t *testing.T) {
	world := newTestEvsPlaces(t)
	places := world.places(world.kinds())
	id, network := world.notes.String(), world.networkId.String()
	bare := strings.ReplaceAll(id, "-", "")
	for _, start := range []string{"/evs/notes", "evs/notes", "./evs/notes", "//evs//notes", " /evs/notes", "/notes", "//notes/.", "\t/notes", "ur://plum-home/notes", "ur://" + network + "/notes",
		"ur://<net>/notes", "ur://notes", "ur:///notes", " ur://notes", "/evs/id:" + id, "/evs/" + id, "/evs/" + bare, "/id:" + id, "/" + bare, "id:" + id, "id:" + bare, "ur://plum-home/id:" + id,
		"ur://id:" + id, "ur://" + id, "ur://" + bare} {
		place, err := places.PathPlace(start+"/2026//a b.md", false)
		if err != nil || *place != (EvsPlace{RepoId: world.notes, Path: "2026/a b.md"}) {
			t.Errorf("%q: %+v, %v", start, place, err)
		}
		want := evsPathNetwork
		if strings.HasPrefix(start, "evs/") || strings.HasPrefix(start, "./evs/") {
			want = evsPathEither
		}
		if form := evsPathFormOf(start + "/2026/a.md"); form != want {
			t.Errorf("%q has the form %d, not %d", start, form, want)
		}
	}
	for _, text := range []string{"notes/a.md", "a.md", "", "evs", "evs/", "./evs", "id:notes/a.md", "id:710cf990/a.md", "evsnotes/a.md", "ur:/notes/a.md"} {
		if form := evsPathFormOf(text); form != evsPathOwn {
			t.Errorf("%q has the form %d", text, form)
		}
	}
	for text, want := range map[string]EvsPlace{
		"/garden plan/a.md": {RepoId: world.garden, Path: "a.md"}, "ur://garden plan": {RepoId: world.garden}, "/print/press/a.md": {RepoId: world.press, Path: "a.md"},
		"/plum~2222/a.md": {RepoId: world.plum, Path: "a.md"}, "/22220000/a.md": {RepoId: world.plum, Path: "a.md"}, "/notes@draft/a.md": {RepoId: world.notes, Ref: "draft", Path: "a.md"},
		"/evs": {}, "/": {}, "ur://plum-home/": {},
	} {
		if place, err := places.PathPlace(text, false); err != nil || *place != want {
			t.Errorf("%q: %+v, %v; want %+v", text, place, err, want)
		}
	}
	for text, want := range map[string]error{
		"visits.md": ErrEvsPlaceRepo, "id:notes/a.md": ErrEvsPlaceRepo, "/evs/notes/../plum/a.md": ErrEvsPlacePath, "ur://notes/../a.md": ErrEvsPlacePath, "/mail/a.eml": ErrEvsPlaceMail,
		"/evs/mail/a.eml": ErrEvsPlaceMail, "/plum/a.md": ErrRepoNameShared, "ur://plum/a.md": ErrRepoNameShared, "/zebra/a.md": ErrRepoNameUnknown, "ur://plum-home/zebra/a.md": ErrRepoNameUnknown,
	} {
		if place, err := places.PathPlace(text, false); !errors.Is(err, want) || !IsEvsPlaceError(err) || err.Error() != want.Error() {
			t.Errorf("%q: %+v, %v; want %v", text, place, err, want)
		}
	}
	for _, text := range []string{"ur://zebra/a.md", "ur://" + NewId().String() + "/notes/a.md", "ur://id:" + NewId().String() + "/a.md"} {
		network := (*EvsPlaceNetworkError)(nil)
		if place, err := places.PathPlace(text, false); !errors.As(err, &network) {
			t.Errorf("%q: %+v, %v", text, place, err)
		}
	}
	if _, err := places.PathPlace("/22220000/a.md", true); !errors.Is(err, ErrRepoIdStart) {
		t.Errorf("a deletion by the start of an id: %v", err)
	}
	// what the network and a repository are both called is the network, as addresses are read
	world.names[world.garden] = "plum-home"
	if place, err := world.places(world.kinds()).PathPlace("ur://plum-home/notes/a.md", false); err != nil || place.RepoId != world.notes {
		t.Errorf("an address of a network that a repository is called like: %+v, %v", place, err)
	}
}

func TestAFileIsMeantByOneTextOrTwo(t *testing.T) {
	world := newTestEvsPlaces(t)
	places := world.places(world.kinds())
	id := world.notes.String()
	for _, one := range []struct {
		repo, path string
		want       EvsPlace
	}{
		{path: "/evs/notes/2026/visits.md", want: EvsPlace{RepoId: world.notes, Path: "2026/visits.md"}},
		{repo: "notes", path: "2026/visits.md", want: EvsPlace{RepoId: world.notes, Path: "2026/visits.md"}},
		{repo: "/evs/notes/2026/visits.md", want: EvsPlace{RepoId: world.notes, Path: "2026/visits.md"}},
		{path: "ur://plum-home/id:" + id + "/2026/visits.md", want: EvsPlace{RepoId: world.notes, Path: "2026/visits.md"}},
		{repo: id, path: "/evs/notes/2026/visits.md", want: EvsPlace{RepoId: world.notes, Path: "2026/visits.md"}},
		{repo: id, path: "./2026//visits.md", want: EvsPlace{RepoId: world.notes, Path: "2026/visits.md"}},
		{repo: "notes", path: "/2026/", want: EvsPlace{RepoId: world.notes, Path: "2026"}},
		{repo: "notes", want: EvsPlace{RepoId: world.notes}},
		{path: "/evs/notes@draft/a.md", want: EvsPlace{RepoId: world.notes, Ref: "draft", Path: "a.md"}},
		{path: "/evs/a@b@draft/a.md", want: EvsPlace{RepoId: world.drawings, Ref: "draft", Path: "a.md"}},
		{path: "/evs/print/press/a.md", want: EvsPlace{RepoId: world.press, Path: "a.md"}},
		{path: "/evs/garden plan/a b.md", want: EvsPlace{RepoId: world.garden, Path: "a b.md"}},
		{path: "evs/notes/2026/visits.md", want: EvsPlace{RepoId: world.notes, Path: "2026/visits.md"}},
		{path: "././evs/notes/a.md", want: EvsPlace{RepoId: world.notes, Path: "a.md"}}, {path: "//evs/notes/a.md", want: EvsPlace{RepoId: world.notes, Path: "a.md"}},
		{path: " /evs/notes/a.md", want: EvsPlace{RepoId: world.notes, Path: "a.md"}},
		// a folder called evs in the repository that is named beside it
		{repo: "notes", path: "evs/plum/a.md", want: EvsPlace{RepoId: world.notes, Path: "evs/plum/a.md"}},
		{path: "/evs"}, {path: "/evs/"}, {repo: "/evs"}, {path: "evs"}, {},
	} {
		place, err := places.Place(one.repo, one.path)
		if err != nil || *place != one.want {
			t.Errorf("%q %q: %+v, %v; want %+v", one.repo, one.path, place, err, one.want)
			continue
		}
		// what is written for it means it again
		if again, err := places.Place("", places.File(*place)); err != nil || *again != one.want {
			t.Errorf("%s: %+v, %v", places.File(*place), again, err)
		}
	}
	for _, one := range []struct {
		repo, path string
		want       error
	}{
		{path: "visits.md", want: ErrEvsPlaceRepo}, {repo: "notes", path: "/evs/garden plan/a.md", want: ErrEvsPlaceTwice}, {repo: "/evs/notes/2026", path: "a.md", want: ErrEvsPlaceTwice},
		{repo: "notes", path: "../a.md", want: ErrEvsPlacePath}, {path: "/evs/notes/../plum/a.md", want: ErrEvsPlacePath}, {path: "/evs/mail/2026/a.eml", want: ErrEvsPlaceMail},
		{path: "/evs/plum/a.md", want: ErrRepoNameShared}, {repo: "zebra", path: "a.md", want: ErrRepoNameUnknown},
	} {
		if place, err := places.Place(one.repo, one.path); !errors.Is(err, one.want) || !IsEvsPlaceError(err) {
			t.Errorf("%q %q: %+v, %v; want %v", one.repo, one.path, place, err, one.want)
		}
	}
}

// What ur bash shows for a name with a / in it may be another's name, or what it shows for another: then each is written by
// its id, and the text means neither.
func TestAShownNameThatTwoHaveIsNeithers(t *testing.T) {
	world := newTestEvsPlaces(t)
	shown := evsShownName(world.press, "print/press")
	for _, name := range []string{shown, "print/press"} {
		world.names[world.notes] = name
		id := world.press
		if name != shown {
			// two names that are shown alike, by ids that begin alike
			copy(id[4:], world.notes[4:])
			delete(world.names, world.press)
			world.names[id], world.names[world.notes] = "print/press/old", "notes"
			other := id
			other[15] += 1
			world.names[other] = "print/press-old"
			shown = evsShownName(id, world.names[id])
		}
		places := world.places(world.kinds())
		if repoId, err := places.RepoId(shown); !errors.Is(err, ErrRepoNameShared) {
			t.Errorf("%s means %s, %v", shown, repoId, err)
		}
		for repoId := range world.names {
			if again, err := places.RepoId(places.Repo(repoId)); err != nil || again != repoId {
				t.Errorf("%s is written %q, which means %s, %v", repoId, places.Repo(repoId), again, err)
			}
		}
	}
}

// A branch of one repository is never written as another repository is called.
func TestABranchIsWrittenAsNoOtherRepository(t *testing.T) {
	world := newTestEvsPlaces(t)
	world.names[world.garden] = "a"
	places := world.places(world.kinds())
	for _, want := range []EvsPlace{{RepoId: world.garden, Ref: "b", Path: "a.md"}, {RepoId: world.garden, Ref: "draft", Path: "a.md"}, {RepoId: world.drawings, Path: "a.md"}} {
		if place, err := places.Place("", places.File(want)); err != nil || *place != want {
			t.Errorf("%s: %+v, %v; want %+v", places.File(want), place, err, want)
		}
	}
}

func TestADeletionTakesNoStartOfAnId(t *testing.T) {
	world := newTestEvsPlaces(t)
	places := world.places(world.kinds())
	for _, text := range []string{"/evs/22220000/a.md", "ur://plum-home/22220000/a.md"} {
		if _, err := places.PlaceWhole("", text); !errors.Is(err, ErrRepoIdStart) {
			t.Errorf("%s: %v", text, err)
		}
	}
	if _, err := places.PlaceWhole("22220000", "a.md"); !errors.Is(err, ErrRepoIdStart) {
		t.Errorf("repo: %v", err)
	}
	if place, err := places.PlaceWhole("notes", "a.md"); err != nil || place.RepoId != world.notes {
		t.Errorf("a name: %+v, %v", place, err)
	}
}

func TestAPlaceIsWrittenOneWay(t *testing.T) {
	world := newTestEvsPlaces(t)
	kinds := world.kinds()
	places := world.places(kinds)
	for repoId, want := range map[Id]string{
		world.notes: "notes", world.garden: "garden plan", world.press: "print-press~4444", world.drawings: "a@b",
		// two that share a name, one with none and one that nothing is known of
		world.plum: "id:" + world.plum.String(), world.otherPlum: "id:" + world.otherPlum.String(), world.vault: "id:" + world.vault.String(), world.vaultToo: "id:" + world.vaultToo.String(),
	} {
		if got := places.Repo(repoId); got != want {
			t.Errorf("%s is written %q, want %q", repoId, got, want)
		}
		if again, err := places.RepoId(places.Repo(repoId)); err != nil || again != repoId {
			t.Errorf("%q means %s, %v", places.Repo(repoId), again, err)
		}
	}
	if got := places.Path(world.notes, "2026/a.md"); got != "/evs/notes/2026/a.md" {
		t.Errorf("a file: %s", got)
	}
	if got := places.File(EvsPlace{RepoId: world.plum, Ref: "draft", Path: "a.md"}); got != "/evs/id:"+world.plum.String()+"@draft/a.md" {
		t.Errorf("a file on a branch: %s", got)
	}
	// names that would mean something else in a path
	for _, name := range []string{"mail", "..", " notes", "id:notes", "710cf990-1111", "710cf990111142228333000000000001", "a\nb"} {
		world.names[world.notes] = name
		if got := world.places(kinds).Repo(world.notes); got != "id:"+world.notes.String() {
			t.Errorf("one named %q is written %q", name, got)
		}
	}
}
