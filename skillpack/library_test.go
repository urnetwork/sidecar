package skillpack

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// An api with one pack, whose files come into a folder, and which counts what it is asked.
type testApi struct {
	t         *testing.T
	keys      *testKeys
	directory string
	document  []byte
	content   []byte
	asked     []string
	// Ends a download.
	err error
}

func (self *testApi) publish(counter uint64, source fs.FS) {
	self.t.Helper()
	_, content, _ := makePack(self.t, source, KindFull)
	statement, err := (&Statement{Format: 1, Counter: counter, MadeMillis: 1800000000000, Files: []*StatementFile{{Kind: KindFull, ByteCount: int64(len(content)), Sha256: hexDigest(content), IndexSha256: hexDigest(nil)}}}).Encode(DefaultSettings())
	if err != nil {
		self.t.Fatal(err)
	}
	document, err := Publish(statement, self.keys.sign(self.t, self.keys, statement))
	if err != nil {
		self.t.Fatal(err)
	}
	self.content, self.document = content, document
}

func (self *testApi) Statement(context.Context) ([]byte, error) {
	self.asked = append(self.asked, "statement")
	return self.document, nil
}

func (self *testApi) Fetch(_ context.Context, file *StatementFile) error {
	self.asked = append(self.asked, "file")
	if self.err != nil {
		return self.err
	}
	return errors.Join(os.MkdirAll(self.directory, 0o700), os.WriteFile(self.Path(file), self.content, 0o600))
}

func (self *testApi) Path(file *StatementFile) string {
	return filepath.Join(self.directory, file.Sha256)
}

func (self *testApi) Keep(_ context.Context, files []*StatementFile) error {
	for _, name := range self.files() {
		if !slices.ContainsFunc(files, func(file *StatementFile) bool { return self.Path(file) == name }) {
			if err := os.Remove(name); err != nil {
				return err
			}
		}
	}
	return nil
}

func (self *testApi) files() []string {
	names, err := filepath.Glob(filepath.Join(self.directory, "*"))
	if err != nil {
		self.t.Fatal(err)
	}
	return names
}

func newTestLibrary(t *testing.T) (*Library, *testApi) {
	t.Helper()
	keys, trusted := newTestKeys(t)
	api := &testApi{t: t, keys: keys, directory: filepath.Join(t.TempDir(), "files")}
	return NewLibrary(&LibraryArgs{Directory: filepath.Join(t.TempDir(), "library"), Kind: KindFull, Keys: trusted, Source: api, Now: func() time.Time { return time.UnixMilli(1800000000000) }}), api
}

// A newer pack is taken whole and used from then on, an older one never, and who had the pack before reads on in it.
func TestLibraryTakesOnlyANewerPack(t *testing.T) {
	library, api := newTestLibrary(t)
	if _, _, err := library.Pack(); !errors.Is(err, ErrNoLibrary) {
		t.Fatalf("a library before the first download: %v", err)
	}
	api.publish(3, testSource(testSkill{id: "wick", text: skillText("wick", "Care of lamps", strings.Repeat("Trim it. ", 200))}))
	if taken, err := library.Update(t.Context()); err != nil || !taken {
		t.Fatalf("the first: %t, %v", taken, err)
	}
	first, statement, err := library.Pack()
	if err != nil || statement.Counter != 3 || first.Catalog.Skill("wick") == nil {
		t.Fatalf("the first pack: %v", err)
	}
	api.asked = nil
	if taken, err := library.Update(t.Context()); err != nil || taken || len(api.asked) != 1 {
		t.Errorf("the same again: %t, asked %v, %v", taken, api.asked, err)
	}
	api.publish(2, testSource(testSkill{id: "older", text: skillText("older", "d", "w")}))
	if taken, err := library.Update(t.Context()); err != nil || taken {
		t.Errorf("an older one: %t, %v", taken, err)
	}
	// the skill was withdrawn
	api.publish(4, testSource(testSkill{id: "gate", text: skillText("gate", "Mend a gate", "Hinges.")}))
	if taken, err := library.Update(t.Context()); err != nil || !taken {
		t.Fatalf("a newer one: %t, %v", taken, err)
	}
	if next, _, err := library.Pack(); err != nil || next.Catalog.Skill("wick") != nil || len(next.Search("trim lamps", 3)) != 0 {
		t.Errorf("a withdrawn skill is still found, %v", err)
	}
	if _, err := first.Text(first.Catalog.Skill("wick")); err != nil {
		t.Errorf("a run lost the pack it began with: %v", err)
	}
	// another process of the device finds it as it is
	again := NewLibrary(library.args)
	if pack, statement, err := again.Pack(); err != nil || statement.Counter != 4 || pack.Catalog.Skill("gate") == nil {
		t.Errorf("after a restart: %v", err)
	}
	if err := library.Delete(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := library.Pack(); !errors.Is(err, ErrNoLibrary) || len(api.files()) != 0 {
		t.Errorf("after it was deleted: %v, files %v", err, api.files())
	}
}

// What came must be what was signed, and what is on the disk stays so: anything else isn't opened, and the pack before is
// in use until the new one is.
func TestLibraryOpensOnlyWhatWasSigned(t *testing.T) {
	library, api := newTestLibrary(t)
	wick := testSkill{id: "wick", text: skillText("wick", "Care of lamps", "Trim it.")}
	api.publish(1, testSource(wick))
	if taken, err := library.Update(t.Context()); err != nil || !taken {
		t.Fatalf("the first: %t, %v", taken, err)
	}
	stands := func(when string) {
		t.Helper()
		for _, one := range []*Library{library, NewLibrary(library.args)} {
			if pack, statement, err := one.Pack(); err != nil || statement.Counter != 1 || pack.Catalog.Skill("wick") == nil {
				t.Errorf("%s: the pack before isn't in use, %v", when, err)
			}
		}
	}
	api.publish(2, testSource(wick, testSkill{id: "gate", text: skillText("gate", "Mend a gate", "Hinges.")}))
	api.err = errors.New("the connection ended")
	if taken, err := library.Update(t.Context()); taken || !errors.Is(err, api.err) {
		t.Errorf("a cut download: %t, %v", taken, err)
	}
	stands("after a cut download")
	api.err = nil
	content := api.content
	api.content = bytes.Clone(content)
	api.content[len(content)/2] ^= 1
	if taken, err := library.Update(t.Context()); taken || !errors.Is(err, ErrAltered) {
		t.Errorf("another file: %t, %v", taken, err)
	}
	stands("after another file came")
	api.content = content
	if taken, err := library.Update(t.Context()); !taken || err != nil {
		t.Errorf("the right one: %t, %v", taken, err)
	}
	if _, statement, err := library.Pack(); err != nil || statement.Counter != 2 || len(api.files()) != 2 {
		t.Errorf("then: %+v, %v, files %v", statement, err, api.files())
	}
	// changed on the disk, by whomever
	if err := os.WriteFile(api.Path(&StatementFile{Sha256: hexDigest(content)}), content[:len(content)-1], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewLibrary(library.args).Pack(); !errors.Is(err, ErrNoLibrary) || !errors.Is(err, ErrAltered) {
		t.Errorf("a changed file: %v", err)
	}
}

// An own skill is ranked among the library's, takes the place of one of its name, and is all there is with the library
// off.
func TestFindRanksOwnSkillsAmongTheLibrarys(t *testing.T) {
	settings := DefaultSettings()
	pack, _, _ := makePack(t, testSource(append(lamps(30),
		testSkill{id: "wick", text: skillText("wick", "Care of oil lamps", "Trim the wick of an oil lamp evenly.")},
		testSkill{id: "gate", text: skillText("gate", "Mend a gate", "Oil the hinges of a garden gate.")})...), KindFull)
	own := []*OwnSkill{
		ReadOwnSkill("our-lamps", "yours", skillText("our-lamps", "How we trim lamps at Plum", "Trim the wick, oil the lamp, and log the lamp in lamps.csv.")),
		ReadOwnSkill("gate", "yours", skillText("gate", "Our gate", "Call Ines about the gate.")),
	}
	names := func(words string, pack *Pack) string {
		found := []string{}
		for _, one := range Find(words, own, pack, 3, settings) {
			name := one.Name()
			if one.Own != nil {
				name += "*"
			}
			found = append(found, name)
		}
		return strings.Join(found, " ")
	}
	for _, one := range []struct {
		words string
		on    string
		off   string
	}{
		{words: "trim the lamps", on: "our-lamps* wick", off: "our-lamps*"},
		{words: "the gate is stuck", on: "gate*", off: "gate*"},
		{words: "evenly", on: "wick", off: ""},
		{words: "zebra", on: "", off: ""},
	} {
		if on, off := names(one.words, pack), names(one.words, nil); on != one.on || off != one.off {
			t.Errorf("%q: on %q, want %q; off %q, want %q", one.words, on, one.on, off, one.off)
		}
	}
	if ReadOwnSkill("x", "yours", "no front matter") != nil {
		t.Error("a text without a description is a skill")
	}
}
