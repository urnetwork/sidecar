package skillpack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect/releasesig"
)

// An api with one pack, in parts of 512 bytes, which counts what it is asked.
type testSourceApi struct {
	t          *testing.T
	keys       *testKeys
	statement  []byte
	signatures []byte
	content    []byte
	index      []byte
	asked      []string
	// Changes a part on its way, or ends the connection.
	part func(number int, part []byte) ([]byte, error)
}

func (self *testSourceApi) publish(counter uint64, source fs.FS) {
	self.t.Helper()
	settings := DefaultSettings()
	_, content, _ := makePack(self.t, source, KindFull)
	index := &chunkIndex{ByteCount: int64(len(content)), ChunkByteCount: 512, Sha256: hexDigest(content), Version: 1}
	for from := 0; from < len(content); from += 512 {
		index.Chunks = append(index.Chunks, hexDigest(content[from:min(from+512, len(content))]))
	}
	encoded, err := json.Marshal(index)
	if err != nil {
		self.t.Fatal(err)
	}
	self.content, self.index = content, encoded
	self.statement, err = (&Statement{Format: 1, Counter: counter, MadeMillis: 1800000000000, Files: []*StatementFile{{Kind: KindFull, ByteCount: int64(len(content)), Sha256: hexDigest(content), IndexSha256: hexDigest(encoded)}}}).Encode(settings)
	if err != nil {
		self.t.Fatal(err)
	}
	if self.signatures, err = Sign(self.statement, self.keys.classic, self.keys.quantum); err != nil {
		self.t.Fatal(err)
	}
}

func (self *testSourceApi) Statement(context.Context) ([]byte, []byte, error) {
	self.asked = append(self.asked, "statement")
	return self.statement, self.signatures, nil
}

func (self *testSourceApi) Index(_ context.Context, sha256 string) ([]byte, error) {
	self.asked = append(self.asked, "index")
	return self.index, nil
}

func (self *testSourceApi) Chunk(_ context.Context, sha256 string, number int) ([]byte, error) {
	self.asked = append(self.asked, "chunk")
	part := bytes.Clone(self.content[number*512 : min(number*512+512, len(self.content))])
	if self.part != nil {
		return self.part(number, part)
	}
	return part, nil
}

func newTestLibrary(t *testing.T) (*Library, *testSourceApi, releasesig.Keys, string) {
	t.Helper()
	keys, trusted := newTestKeys(t)
	directory := filepath.Join(t.TempDir(), "library")
	now := func() time.Time { return time.UnixMilli(1800000000000) }
	return NewLibrary(&LibraryArgs{Directory: directory, Kind: KindFull, Keys: trusted, Now: now}), &testSourceApi{t: t, keys: keys}, trusted, directory
}

// A newer pack is taken whole and used from then on, an older one never, and who had the pack before reads on in it.
func TestLibraryTakesOnlyANewerPack(t *testing.T) {
	library, api, trusted, directory := newTestLibrary(t)
	if _, _, err := library.Pack(); !errors.Is(err, ErrNoLibrary) {
		t.Fatalf("a library before the first download: %v", err)
	}
	api.publish(3, testSource(testSkill{id: "wick", text: skillText("wick", "Care of lamps", strings.Repeat("Trim it. ", 200))}))
	if taken, err := library.Update(t.Context(), api); err != nil || !taken {
		t.Fatalf("the first: %t, %v", taken, err)
	}
	first, statement, err := library.Pack()
	if err != nil || statement.Counter != 3 || first.Catalog.Skill("wick") == nil {
		t.Fatalf("the first pack: %v", err)
	}
	api.asked = nil
	if taken, err := library.Update(t.Context(), api); err != nil || taken || len(api.asked) != 1 {
		t.Errorf("the same again: %t, asked %v, %v", taken, api.asked, err)
	}
	api.publish(2, testSource(testSkill{id: "older", text: skillText("older", "d", "w")}))
	if taken, err := library.Update(t.Context(), api); err != nil || taken {
		t.Errorf("an older one: %t, %v", taken, err)
	}
	// the skill was withdrawn
	api.publish(4, testSource(testSkill{id: "gate", text: skillText("gate", "Mend a gate", "Hinges.")}))
	if taken, err := library.Update(t.Context(), api); err != nil || !taken {
		t.Fatalf("a newer one: %t, %v", taken, err)
	}
	if next, _, err := library.Pack(); err != nil || next.Catalog.Skill("wick") != nil || len(next.Search("trim lamps", 3)) != 0 {
		t.Errorf("a withdrawn skill is still found, %v", err)
	}
	if _, err := first.Text(first.Catalog.Skill("wick")); err != nil {
		t.Errorf("a run lost the pack it began with: %v", err)
	}
	// another process of the device finds it as it is
	again := NewLibrary(&LibraryArgs{Directory: directory, Kind: KindFull, Keys: trusted, Now: time.Now})
	if pack, statement, err := again.Pack(); err != nil || statement.Counter != 4 || pack.Catalog.Skill("gate") == nil {
		t.Errorf("after a restart: %v", err)
	}
	if err := library.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := library.Pack(); !errors.Is(err, ErrNoLibrary) {
		t.Errorf("after it was deleted: %v", err)
	}
}

// A download that was cut goes on where it stopped, and a part that isn't what was signed is refused, whoever changed it.
func TestLibraryChecksEachPart(t *testing.T) {
	library, api, _, directory := newTestLibrary(t)
	skills := lamps(40)
	api.publish(1, testSource(skills...))
	partCount := (len(api.content) + 511) / 512
	cut := errors.New("the connection ended")
	api.part = func(number int, part []byte) ([]byte, error) {
		if number == partCount/2 {
			return nil, cut
		}
		return part, nil
	}
	if taken, err := library.Update(t.Context(), api); taken || !errors.Is(err, cut) {
		t.Fatalf("a cut download: %t, %v", taken, err)
	}
	api.asked = nil
	api.part = func(number int, part []byte) ([]byte, error) {
		part[0] ^= 1
		return part, nil
	}
	if taken, err := library.Update(t.Context(), api); taken || !errors.Is(err, errDownload) {
		t.Fatalf("a changed part: %t, %v", taken, err)
	}
	api.asked, api.part = nil, nil
	if taken, err := library.Update(t.Context(), api); !taken || err != nil {
		t.Fatalf("the rest: %t, %v", taken, err)
	}
	if asked := strings.Count(strings.Join(api.asked, " "), "chunk"); asked != partCount-partCount/2 {
		t.Errorf("%d parts came again, want %d", asked, partCount-partCount/2)
	}
	// what is changed on the disk isn't opened, and comes again
	files, err := filepath.Glob(filepath.Join(directory, "*"+packEnding))
	if err != nil || len(files) != 1 {
		t.Fatalf("the files: %v, %v", files, err)
	}
	content, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	content[len(content)/2] ^= 1
	if err := os.WriteFile(files[0], content, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened := NewLibrary(library.args)
	if _, _, err := reopened.Pack(); !errors.Is(err, ErrNoLibrary) || !errors.Is(err, ErrAltered) {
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
