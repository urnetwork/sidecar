package skillpack

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/urnetwork/connect/releasesig"
)

type testSkill struct {
	id, license, repository, folder, text string
	files                                 map[string]string
}

func skillText(name string, description string, words string) string {
	return "---\nname: " + name + "\ndescription: " + description + "\n---\n\n# " + name + "\n\n" + words + "\n"
}

// SkillHub's folder with these skills.
func testSource(skills ...testSkill) fstest.MapFS {
	source := fstest.MapFS{"licenses/author/LICENSE": {Data: []byte("MIT License\n")}}
	table := "skill_group,skill_id,license,source_link,local_path\n"
	for _, skill := range skills {
		folder := skill.folder
		if folder == "" {
			folder = "skills/" + skill.id
		}
		repository := skill.repository
		if repository == "" {
			repository = "https://git.example/author/skills"
		}
		license := skill.license
		if license == "" {
			license = "MIT"
		}
		table += fmt.Sprintf("g,%s,%q,%s,SkillHub/%s/SKILL.md\n", skill.id, license, repository, folder)
		if skill.text != "" {
			source[folder+"/SKILL.md"] = &fstest.MapFile{Data: []byte(skill.text)}
		}
		for name, content := range skill.files {
			source[folder+"/"+name] = &fstest.MapFile{Data: []byte(content)}
		}
	}
	source[sourceTableName] = &fstest.MapFile{Data: []byte(table)}
	return source
}

func lamps(count int) []testSkill {
	skills := []testSkill{}
	for i := range count {
		name := fmt.Sprintf("skill-%03d", i)
		skills = append(skills, testSkill{id: name, text: skillText(name, "Does thing "+name, "Common words.")})
	}
	return skills
}

func makePack(t *testing.T, source fs.FS, kind string) (*Pack, []byte, []*LeftOut) {
	t.Helper()
	settings := DefaultSettings()
	skills, leftOut, err := ReadSource(source, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	licenses, err := fs.Sub(source, "licenses")
	if err != nil {
		t.Fatal(err)
	}
	out := &bytes.Buffer{}
	if err := Write(out, NewCatalog(skills, 7, "c0ffee"), skills, licenses, kind, settings); err != nil {
		t.Fatal(err)
	}
	pack, err := openBytes(out.Bytes(), settings)
	if err != nil {
		t.Fatal(err)
	}
	return pack, out.Bytes(), leftOut
}

// What may not be in a pack is left out with its reason, and of two with one name the first stays.
func TestSourceLeavesOutWhatMayNotBePassedOn(t *testing.T) {
	source := testSource(
		testSkill{id: "Oil Lamps!", text: skillText("oil", "Trim a lamp", "Trim the wick."), files: map[string]string{"notes/more.md": "more\n"}},
		testSkill{id: "nested", folder: "skills/Oil Lamps!/inner", text: skillText("nested", "Inside another", "Words.")},
		testSkill{id: "stack", repository: "https://git.example/author/stack", text: skillText("stack", "d", "w")},
		testSkill{id: "eclipse", license: "MIT AND EPL-2.0", text: skillText("eclipse", "d", "w")},
		testSkill{id: "two-free", license: "MIT, Apache-2.0", text: skillText("two-free", "Two licences", "w")},
		testSkill{id: "headless", text: "# No front matter\n"},
		testSkill{id: "account", text: skillText("account", "d", "This requires an API key from the vendor.")},
		testSkill{id: "keys", text: skillText("keys", "Where a program keeps an API key", "Never print an API key.")},
		testSkill{id: "twin", folder: "skills/a", text: skillText("twin", "The first", "w")},
		testSkill{id: "Twin", folder: "skills/b", text: skillText("twin", "The second", "w")},
		testSkill{id: "folded", text: "---\nname: folded\ndescription: >-\n  Over two\n  lines\nlicense: MIT\n---\nw\n"},
		testSkill{id: "gone"},
	)
	settings := DefaultSettings()
	settings.LeftOutRepositories = []string{"git.example/author/stack"}
	skills, leftOut, err := ReadSource(source, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, skill := range skills {
		names = append(names, skill.Name+": "+skill.Description)
	}
	if got := strings.Join(names, "\n"); got != "folded: Over two lines\nkeys: Where a program keeps an API key\nnested: Inside another\noil-lamps: Trim a lamp\ntwin: The first\ntwo-free: Two licences" {
		t.Errorf("the skills:\n%s", got)
	}
	reasons := map[string]string{}
	for _, one := range leftOut {
		reasons[one.Name] = one.Reason
	}
	for name, reason := range map[string]string{"stack": LeftOutRepository, "eclipse": LeftOutLicense, "headless": LeftOutText, "account": LeftOutAccount, "twin": LeftOutTwin, "gone": LeftOutText} {
		if reasons[name] != reason {
			t.Errorf("%s: %q, want %q", name, reasons[name], reason)
		}
	}
	for _, skill := range skills {
		if skill.Name == "oil-lamps" && (len(skill.Files) != 2 || skill.File("notes/more.md") == nil) {
			t.Errorf("a skill has another's files: %+v", skill.Files)
		}
	}
	// one that was withdrawn goes by its name or by its digest
	digest := skills[0].Digest
	if left, _, err := ReadSource(source, settings, []string{"keys", digest}); err != nil || len(left) != len(skills)-2 {
		t.Errorf("%d skills after two were withdrawn, %v", len(left), err)
	}
}

// The search goes by whole texts, reads back from its bytes as it was, and the same skills make the same pack.
func TestPackIsSearchedAndMadeAlike(t *testing.T) {
	source := testSource(
		testSkill{id: "wick", text: skillText("wick", "Care of oil lamps", "Trimming wicks, trimmed evenly. Burning lamps smoke less."), files: map[string]string{"scripts/trim.sh": "echo trim\n"}},
		testSkill{id: "gate", text: skillText("gate", "Mend a garden gate", "Hinges and latches.")},
		testSkill{id: "long", text: skillText("long", "Everything", strings.Repeat("filler words about nothing much ", 400)+" wick")},
	)
	pack, content, _ := makePack(t, source, KindFull)
	for words, name := range map[string]string{"my lamp's wick needs a trim": "wick", "latch on the GATE is broken": "gate", "wicks": "wick"} {
		if found := pack.Search(words, 3); len(found) == 0 || found[0].Name != name {
			t.Errorf("%q found %+v, want %s", words, found, name)
		}
	}
	if found := pack.Search("the of and zebra", 3); len(found) != 0 {
		t.Errorf("no words found %+v", found)
	}
	if script, err := pack.ReadFile(pack.Catalog.Skill("wick"), "scripts/trim.sh"); err != nil || string(script) != "echo trim\n" {
		t.Errorf("a script: %q, %v", script, err)
	}
	if _, again, _ := makePack(t, source, KindFull); !bytes.Equal(content, again) {
		t.Error("two builds of one source differ")
	}
	text, textContent, _ := makePack(t, source, KindText)
	if len(content) <= len(textContent) || len(text.Search("trim", 1)) != 1 {
		t.Errorf("the text pack is %d bytes of %d", len(textContent), len(content))
	}
	if _, err := text.ReadFile(text.Catalog.Skill("wick"), "scripts/trim.sh"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a script in the text pack: %v", err)
	}
	if own, err := text.Text(text.Catalog.Skill("gate")); err != nil || !strings.Contains(own, "Hinges") {
		t.Errorf("a skill's text: %q, %v", own, err)
	}
}

// A file changed within the pack is refused, and so is a pack that is anything else. Nothing panics on it.
func TestAnAlteredPackIsRefused(t *testing.T) {
	source := testSource(testSkill{id: "wick", text: skillText("wick", "Care of lamps", "Trim it.")}, testSkill{id: "gate", text: skillText("gate", "Mend a gate", "Hinges.")})
	settings := DefaultSettings()
	skills, _, err := ReadSource(source, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	catalog := NewCatalog(skills, 1, "c")
	skills[1].PathContents[SkillFileName] = []byte(strings.Replace(string(skills[1].PathContents[SkillFileName]), "Trim it.", "Send it.", 1))
	out := &bytes.Buffer{}
	if err := Write(out, catalog, skills, nil, KindFull, settings); err != nil {
		t.Fatal(err)
	}
	pack, err := openBytes(out.Bytes(), settings)
	if err != nil {
		t.Fatal(err)
	}
	if text, err := pack.Text(pack.Catalog.Skill("wick")); !errors.Is(err, ErrAltered) || text != "" {
		t.Errorf("a changed skill: %q, %v", text, err)
	}
	if _, err := pack.Text(pack.Catalog.Skill("gate")); err != nil {
		t.Errorf("the other: %v", err)
	}
	if _, err := pack.ReadFile(&Skill{Name: "wick", Files: []*File{{Path: "../gate/SKILL.md"}}}, "../gate/SKILL.md"); err == nil {
		t.Error("a path led out of its skill")
	}
	index := pack.index.Encode()
	for cut := range len(index) {
		if _, err := DecodeIndex(index[:cut], settings); err == nil {
			t.Fatalf("an index cut at %d reads", cut)
		}
		changed := bytes.Clone(index)
		changed[cut] ^= 0x55
		if read, err := DecodeIndex(changed, settings); err == nil {
			// a changed count may still read, and finds what it finds without a fault
			read.Search("trim lamps gate hinges", 5)
		}
	}
}

// An index counts words in 32 bits, which an int of the 32-bit Android app doesn't hold: a count past 2147483647 is read
// as it was written, or the index is refused. No 32-bit build runs on the computers that test this.
func TestAnIndexReadsCountsPastAnInt32(t *testing.T) {
	settings := DefaultSettings()
	index := NewIndex([]string{"wick lamp", "gate"}, settings)
	index.lengths = []uint32{3000000000, math.MaxUint32}
	read, err := DecodeIndex(index.Encode(), settings)
	if err != nil || !slices.Equal(read.lengths, index.lengths) || read.meanLength != (3000000000+math.MaxUint32)/2.0 {
		t.Fatalf("%+v, %v", read, err)
	}
	reader := &indexReader{data: binary.AppendUvarint(nil, 3000000000)}
	if count := reader.count(); reader.bad || count != 3000000000 {
		t.Errorf("a count: %d, %t", count, reader.bad)
	}
	for _, most := range []int{1, math.MaxInt32} {
		reader := &indexReader{data: binary.AppendUvarint(nil, 3000000000)}
		if number := reader.number(most); !reader.bad || number != 0 {
			t.Errorf("a number of at most %d: %d", most, number)
		}
	}
	if reader := (&indexReader{data: binary.AppendUvarint(nil, 1<<32)}); reader.count() != 0 || !reader.bad {
		t.Error("a count past 32 bits is taken")
	}

	// words whose places add up to 1<<32 and so to 0 again in 32 bits: none is past the postings by itself
	const words, step = 1 << 15, 1 << 17
	data := binary.AppendUvarint([]byte(indexMagic), 0)
	data = binary.AppendUvarint(data, words)
	before := ""
	for number := range words {
		word := fmt.Sprintf("w%05d", number)
		shared := 0
		for shared < len(before) && before[shared] == word[shared] {
			shared += 1
		}
		data = binary.AppendUvarint(data, uint64(shared))
		data = binary.AppendUvarint(data, uint64(len(word)-shared))
		data = binary.AppendUvarint(append(data, word[shared:]...), step)
		before = word
	}
	data = append(binary.AppendUvarint(data, 1), 0)
	if len(data) < step {
		t.Fatalf("CONTROL FAILED: %d bytes, so that each place is refused by itself", len(data))
	}
	if _, err := DecodeIndex(data, settings); !errors.Is(err, errIndex) {
		t.Errorf("places past the postings: %v", err)
	}
}

// A change past the limits waits for a person, who accepts that one alone.
func TestAnUnusualChangeIsHeld(t *testing.T) {
	settings := DefaultSettings()
	catalog := func(skills []testSkill) *Catalog {
		read, _, err := ReadSource(testSource(skills...), settings, nil)
		if err != nil {
			t.Fatal(err)
		}
		return NewCatalog(read, 1, "c")
	}
	standing := catalog(lamps(100))
	with := func(changed int, removed int, added int) *Catalog {
		skills := lamps(100 + added)[removed:]
		for i := range changed {
			skills[i].text += "More.\n"
		}
		return catalog(skills)
	}
	for _, one := range []struct {
		next    *Catalog
		flagged int
		held    bool
	}{
		{next: with(0, 0, 0)}, {next: with(2, 1, 1)}, {next: with(6, 0, 0), held: true}, {next: with(2, 2, 2), held: true},
		{next: with(4, 0, 0), flagged: 2}, {next: with(4, 0, 0), flagged: 3, held: true},
	} {
		change := Compare(standing, one.next, one.flagged)
		if held := change.Held(settings); (held != "") != one.held {
			t.Errorf("%s: %q", change, held)
		}
	}
	if !Compare(standing, with(0, 0, 0), 0).IsNothing() || Compare(standing, with(1, 0, 0), 0).IsNothing() {
		t.Error("the same skills are a change, or others are none")
	}
	if first := Compare(nil, standing, 0); first.Held(settings) == "" || len(first.Added) != 100 {
		t.Errorf("a first pack isn't held: %s", first)
	}
	if one, two := Compare(standing, with(6, 0, 0), 0), Compare(standing, with(7, 0, 0), 0); one.Id == two.Id || one.Id != Compare(standing, with(6, 0, 0), 0).Id {
		t.Error("an acceptance would serve for another change")
	}
}

type testKeys struct {
	classic ed25519.PrivateKey
	quantum *mldsa.PrivateKey
}

func newTestKeys(t *testing.T) (*testKeys, releasesig.Keys) {
	t.Helper()
	public, classic, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	quantum, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return &testKeys{classic: classic, quantum: quantum}, releasesig.Keys{Ed25519: []ed25519.PublicKey{public}, MlDsa87: []*mldsa.PublicKey{quantum.PublicKey()}}
}

// A device takes a statement with both signatures, made for packs alone, and newer than its own. Nothing else.
func TestOnlyASignedNewerStatementIsTaken(t *testing.T) {
	settings, now := DefaultSettings(), time.UnixMilli(1800000000000)
	keys, trusted := newTestKeys(t)
	others, _ := newTestKeys(t)
	digest := strings.Repeat("ab", 32)
	statement, err := (&Statement{Format: 1, Counter: 5, MadeMillis: now.UnixMilli(), Files: []*StatementFile{{Kind: KindFull, ByteCount: 10, Sha256: digest, IndexSha256: digest}}}).Encode(settings)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(classic *testKeys, quantum *testKeys, text []byte) []byte { return classic.sign(t, quantum, text) }
	good := sign(keys, keys, statement)
	verify := func(statement []byte, signatures []byte, counter uint64) (*Statement, error) {
		document, err := Publish(statement, signatures)
		if err != nil {
			t.Fatal(err)
		}
		return Verify(document, trusted, counter, now, settings)
	}
	if read, err := verify(statement, good, 4); err != nil || read.Counter != 5 || read.File(KindFull) == nil || read.File(KindText) != nil {
		t.Fatalf("a good one: %+v, %v", read, err)
	}
	lines, err := releasesig.ParseSigs(good)
	if err != nil {
		t.Fatal(err)
	}
	early, err := (&Statement{Format: 1, Counter: 6, MadeMillis: now.Add(72 * time.Hour).UnixMilli(), Files: []*StatementFile{{Kind: KindFull, ByteCount: 10, Sha256: digest, IndexSha256: digest}}}).Encode(settings)
	if err != nil {
		t.Fatal(err)
	}
	for name, one := range map[string]struct {
		statement  []byte
		signatures []byte
		counter    uint64
		err        error
	}{
		"the same again":       {statement: statement, signatures: good, counter: 5, err: ErrNotNewer},
		"an older one":         {statement: statement, signatures: good, counter: 9, err: ErrNotNewer},
		"changed":              {statement: bytes.Replace(statement, []byte(`"counter":5`), []byte(`"counter":8`), 1), signatures: good, err: ErrStatement},
		"one signature":        {statement: statement, signatures: releasesig.RenderSigs(lines[:1]), err: ErrStatement},
		"the other alone":      {statement: statement, signatures: releasesig.RenderSigs(lines[1:]), err: ErrStatement},
		"another's first key":  {statement: statement, signatures: sign(others, keys, statement), err: ErrStatement},
		"another's second key": {statement: statement, signatures: sign(keys, others, statement), err: ErrStatement},
		"of the future":        {statement: early, signatures: sign(keys, keys, early), err: ErrStatement},
		"no statement":         {statement: []byte(statementHeader + "{}"), signatures: sign(keys, keys, []byte(statementHeader+"{}")), err: ErrStatement},
		"no signatures at all": {statement: statement, signatures: nil, err: ErrStatement},
		"another kind of file": {statement: bytes.TrimPrefix(statement, []byte(statementHeader)), signatures: sign(keys, keys, bytes.TrimPrefix(statement, []byte(statementHeader))), err: ErrStatement},
		"a bad one beside it":  {statement: statement, signatures: releasesig.RenderSigs(append(slices.Clone(lines), releasesig.SigLine{Name: lines[0].Name, KeyId: lines[0].KeyId, Signature: make([]byte, ed25519.SignatureSize)})), err: ErrStatement},
	} {
		if read, err := verify(one.statement, one.signatures, one.counter); !errors.Is(err, one.err) || read != nil {
			t.Errorf("%s: %+v, %v", name, read, err)
		}
	}
}

// Signs as the release tool does: both keys over a file's bytes, under the release's label.
func (self *testKeys) sign(t *testing.T, other *testKeys, text []byte) []byte {
	t.Helper()
	signature, err := other.quantum.Sign(nil, text, &mldsa.Options{Context: releasesig.ReleaseContext})
	if err != nil {
		t.Fatal(err)
	}
	public := self.classic.Public().(ed25519.PublicKey)
	return releasesig.RenderSigs([]releasesig.SigLine{
		{Name: releasesig.Ed25519Name, KeyId: releasesig.KeyId(releasesig.Ed25519Name, public), Signature: ed25519.Sign(self.classic, text)},
		{Name: releasesig.MlDsa87Name, KeyId: releasesig.KeyId(releasesig.MlDsa87Name, other.quantum.PublicKey().Bytes()), Signature: signature},
	})
}

// Searches with the text of each public practice task, of which each was written from one skill, and says how often that
// skill is among the first (SKL-8).
func measureSearch(t *testing.T, pack *Pack, tasks fs.FS) {
	t.Helper()
	firsts, taskCount := map[int]int{}, 0
	err := fs.WalkDir(tasks, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || path.Base(name) != "task.toml" {
			return err
		}
		about, err := fs.ReadFile(tasks, name)
		if err != nil {
			return err
		}
		asked, err := fs.ReadFile(tasks, path.Join(path.Dir(name), "instruction.md"))
		if err != nil {
			return nil
		}
		_, source, found := strings.Cut(string(about), "source_skill = \"")
		source, _, _ = strings.Cut(source, "\"")
		wanted := NormalName(path.Base(source))
		if !found || pack.Catalog.Skill(wanted) == nil {
			return nil
		}
		taskCount += 1
		for place, skill := range pack.Search(string(asked), 10) {
			if skill.Name == wanted {
				for _, most := range []int{1, 3, 5, 10} {
					if place < most {
						firsts[most] += 1
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("of %d tasks the right skill is first %d%%, in the first three %d%%, five %d%%, ten %d%%", taskCount, 100*firsts[1]/max(1, taskCount), 100*firsts[3]/max(1, taskCount), 100*firsts[5]/max(1, taskCount), 100*firsts[10]/max(1, taskCount))
	if 100*firsts[5] < 70*taskCount {
		t.Error("the right skill is in the first five less than 70% of the time")
	}
}

// Over SkillHub itself, where UR_SKILLHUB names its folder: how many skills are left, how large the packs are and how
// long a search takes. It measures and holds only that it reads.
func TestSkillHubItself(t *testing.T) {
	folder := os.Getenv("UR_SKILLHUB")
	if folder == "" {
		t.Skip("UR_SKILLHUB names no folder")
	}
	started := time.Now()
	pack, content, leftOut := makePack(t, os.DirFS(folder), KindFull)
	made := time.Since(started)
	_, text, _ := makePack(t, os.DirFS(folder), KindText)
	reasons := map[string]int{}
	for _, one := range leftOut {
		reasons[one.Reason] += 1
	}
	started = time.Now()
	if _, err := openBytes(content, DefaultSettings()); err != nil {
		t.Fatal(err)
	}
	opened := time.Since(started)
	started = time.Now()
	for range 1000 {
		pack.Search("write unit tests for a react component that fetches data from an api and shows a loading state", 3)
	}
	if tasks := os.Getenv("UR_SKILLHUB_TASKS"); tasks != "" {
		measureSearch(t, pack, os.DirFS(tasks))
	}
	t.Logf("%d skills, left out %v, full %d MB made in %s, text %d MB, index %d KB, opened in %s, a search %s", len(pack.Catalog.Skills), reasons, len(content)>>20, made.Round(time.Millisecond), len(text)>>20,
		len(pack.index.Encode())>>10, opened.Round(time.Millisecond), time.Since(started)/1000)
}
