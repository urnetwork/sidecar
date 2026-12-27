//go:build !ios_extension && !sidecar_http

package sidecar

// A git host's fetch answers and packs (oauth_git_fetch.go).

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"maps"
	"slices"
	"testing"
)

// The objects a fetch wrote, by id.
type serviceGitFetchTestStore struct {
	kinds    map[EvsGitOid]string
	contents map[EvsGitOid]string
}

// None.
func newServiceGitFetchTestStore() *serviceGitFetchTestStore {
	return &serviceGitFetchTestStore{kinds: map[EvsGitOid]string{}, contents: map[EvsGitOid]string{}}
}

// Keeps an object under its own id.
func (self *serviceGitFetchTestStore) WriteGitObject(kind string, content []byte) (EvsGitOid, error) {
	oid := evsGitObjectOid(kind, content)
	self.kinds[oid], self.contents[oid] = kind, string(content)
	return oid, nil
}

// Whether it is kept.
func (self *serviceGitFetchTestStore) Local(oid EvsGitOid) bool {
	return self.kinds[oid] != ""
}

// Answers a kept object.
func (self *serviceGitFetchTestStore) ReadGitObject(ctx context.Context, oid EvsGitOid) (string, []byte, error) {
	if !self.Local(oid) {
		return "", nil, ErrEvsGitObjectMissing
	}
	return self.kinds[oid], []byte(self.contents[oid]), ctx.Err()
}

// One entry of a test's pack.
type serviceGitFetchTestEntry struct {
	kind int
	// A ref delta's base, or an offset delta's distance in entries back.
	base    EvsGitOid
	back    int
	content []byte
}

// A version 2 pack of the entries, as a host writes it.
func serviceGitFetchTestPack(t *testing.T, entries ...serviceGitFetchTestEntry) []byte {
	t.Helper()
	pack := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte("PACK"), 2), uint32(len(entries)))
	offsets := []int{}
	for _, entry := range entries {
		offsets = append(offsets, len(pack))
		size, first := len(entry.content)>>4, byte(entry.kind<<4|len(entry.content)&15)
		for ; size != 0; size >>= 7 {
			pack = append(pack, first|0x80)
			first = byte(size & 0x7f)
		}
		pack = append(pack, first)
		switch entry.kind {
		case serviceGitPackRefDelta:
			pack = append(pack, entry.base[:]...)
		case serviceGitPackOfsDelta:
			distance := offsets[len(offsets)-1] - offsets[len(offsets)-1-entry.back]
			encoded := []byte{byte(distance & 0x7f)}
			for distance >>= 7; distance != 0; distance >>= 7 {
				distance--
				encoded = append([]byte{0x80 | byte(distance&0x7f)}, encoded...)
			}
			pack = append(pack, encoded...)
		}
		var deflated bytes.Buffer
		writer := zlib.NewWriter(&deflated)
		if _, err := writer.Write(entry.content); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		pack = append(pack, deflated.Bytes()...)
	}
	sum := sha1.Sum(pack)
	return append(pack, sum[:]...)
}

// A host's pack read into the store: whole objects, a delta by its base's id before and after that base, and one by its
// offset. Any other pack is refused, and no object is ever kept under an id that is not its own.
func TestServiceGitFetchPack(t *testing.T) {
	first, second := []byte("one line of a file\n"), []byte("one line of a file\nand another\n")
	// copies the whole base and adds the rest
	delta := append([]byte{byte(len(first)), byte(len(second)), 0x90, byte(len(first)), byte(len(second) - len(first))}, second[len(first):]...)
	third := append(slices.Clone(second), "and a third\n"...)
	last := append([]byte{byte(len(second)), byte(len(third)), 0x90, byte(len(second)), byte(len(third) - len(second))}, third[len(second):]...)
	pack := serviceGitFetchTestPack(t,
		serviceGitFetchTestEntry{kind: serviceGitPackRefDelta, base: evsGitObjectOid(evsGitBlobKind, second), content: last},
		serviceGitFetchTestEntry{kind: 3, content: first},
		serviceGitFetchTestEntry{kind: serviceGitPackOfsDelta, back: 1, content: delta},
		serviceGitFetchTestEntry{kind: 3, content: nil},
	)
	store := newServiceGitFetchTestStore()
	if err := readServiceGitPack(t.Context(), bytes.NewReader(pack), store, 4); err != nil {
		t.Fatal(err)
	}
	want := map[EvsGitOid]string{}
	for _, content := range [][]byte{first, second, third, nil} {
		want[evsGitObjectOid(evsGitBlobKind, content)] = string(content)
	}
	if !maps.Equal(store.contents, want) {
		t.Fatalf("the pack holds %d objects, want %d", len(store.contents), len(want))
	}
	flipped := slices.Clone(pack)
	flipped[len(flipped)-1] ^= 1
	lost := serviceGitFetchTestPack(t, serviceGitFetchTestEntry{kind: serviceGitPackRefDelta, base: evsGitObjectOid(evsGitBlobKind, second), content: last})
	unknown := serviceGitFetchTestPack(t, serviceGitFetchTestEntry{kind: 5, content: first})
	for name, bad := range map[string][]byte{"a wrong checksum": flipped, "a cut pack": pack[:len(pack)-30], "a base that is nowhere": lost, "a type git has not": unknown, "nothing": nil} {
		if err := readServiceGitPack(t.Context(), bytes.NewReader(bad), newServiceGitFetchTestStore(), 4); !errors.Is(err, ErrServiceGitPack) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := readServiceGitPack(t.Context(), bytes.NewReader(pack), newServiceGitFetchTestStore(), 3); ServiceErrorCodeOf(err) != ServiceCodeTooLarge {
		t.Errorf("a pack of too many objects: %v", err)
	}
}

// The lines of an answer in git's packet form, a nil one a flush and an empty one a delimiter.
func serviceGitFetchTestLines(t *testing.T, lines ...[]byte) []byte {
	t.Helper()
	var out bytes.Buffer
	for _, text := range lines {
		line := EvsPktLine{Kind: EvsPktLineData, Payload: text}
		switch {
		case text == nil:
			line = EvsPktLine{Kind: EvsPktLineFlush}
		case len(text) == 0:
			line = EvsPktLine{Kind: EvsPktLineDelim}
		}
		encoded, err := line.Encode()
		if err != nil {
			t.Fatal(err)
		}
		out.Write(encoded)
	}
	return out.Bytes()
}

// What a host says it can do, with the first version's own opening and without, and a pack between an answer's other
// sections and its progress. A host of another version, format or command has nothing to read, nor has an answer without a
// pack or one the host broke off.
func TestServiceGitFetchAnswers(t *testing.T) {
	can := [][]byte{[]byte("version 2\n"), []byte("agent=git/2.49.0\n"), []byte("ls-refs=unborn\n"), []byte("fetch=shallow wait-for-done filter\n"), []byte("object-format=sha1\n"), nil}
	opened := append([][]byte{[]byte("# service=git-upload-pack\n"), nil}, can...)
	for name, lines := range map[string][][]byte{"plain": can, "opened": opened} {
		reader := &serviceGitReader{}
		if err := reader.parse(serviceGitFetchTestLines(t, lines...)); err != nil || !reader.shallow || !reader.filter {
			t.Errorf("%s: %+v %v", name, reader, err)
		}
	}
	for name, lines := range map[string][][]byte{
		"the first version": {[]byte("version 1\n"), []byte("fetch=shallow\n"), nil},
		"no fetch":          {[]byte("version 2\n"), []byte("ls-refs\n"), nil},
		"another format":    {[]byte("version 2\n"), []byte("fetch=shallow\n"), []byte("object-format=sha256\n"), nil},
		"no end":            {[]byte("version 2\n"), []byte("fetch=shallow\n")},
	} {
		if err := (&serviceGitReader{}).parse(serviceGitFetchTestLines(t, lines...)); !threadHostRefused(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	pack := serviceGitFetchTestPack(t, serviceGitFetchTestEntry{kind: 3, content: []byte("text\n")})
	band := func(number byte, data []byte) []byte { return append([]byte{number}, data...) }
	answer := serviceGitFetchTestLines(t, []byte("shallow-info\n"), []byte("shallow 1111111111111111111111111111111111111111\n"), []byte{}, []byte("packfile\n"),
		band(2, []byte("counting\n")), band(1, pack[:9]), band(1, pack[9:]), nil)
	read := func(answer []byte) error {
		pack, err := newServiceGitPackBand(bytes.NewReader(answer))
		if err != nil {
			return err
		}
		return readServiceGitPack(t.Context(), pack, newServiceGitFetchTestStore(), 1)
	}
	if err := read(answer); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{
		"the host's error": serviceGitFetchTestLines(t, []byte("ERR upload-pack: not our ref\n")),
		"no pack":          serviceGitFetchTestLines(t, []byte("shallow-info\n"), nil),
		"broken off":       serviceGitFetchTestLines(t, []byte("packfile\n"), band(1, pack[:9]), band(3, []byte("it died\n")), nil),
	} {
		if err := read(bad); !errors.Is(err, ErrServiceGitPack) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
