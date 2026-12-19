// Format 1 names use an all shard and registered fields, but cannot
// appear among ordinary documents or in a writer's slot.
package fault

import (
	"bytes"
	"strings"
	"testing"
)

// Exercise the independent reader on both root forms and on well-framed
// changes that preserve a canonical header and dictionary.
func TestFi22NamesPartition(t *testing.T) {
	settings := DefaultOracleIndexFormatSettings()
	for _, path := range []string{
		".ur-index/i1/n/00", "i1/n/-1", "i1/n/4294967296", "i1/n/0/1", "i1/n/m/1",
	} {
		if _, ok := oracleIndexParsePath(path, settings); ok {
			t.Errorf("accepted %s as a names file", path)
		}
	}
	const path = ".ur-index/i1/n/0"
	parsed, ok := oracleIndexParsePath(path, settings)
	if !ok || parsed.kind != oracleIndexPathNamesShard {
		t.Fatal("missing names shard")
	}
	doc := fiSearchFull("notes/a.txt", 3, "notes/a.txt")
	doc.row.docKind = oracleIndexDocName
	doc.row.fields = [16]string{
		6: strings.Repeat("ab", 16), 7: "file", 8: "hidden ignored binary", 9: strings.Repeat("cd", 16),
	}
	file := &oracleIndexFile{
		path: parsed, header: fiSearchFileHeader(oracleIndexTypeAllShard, 0, [16]byte{}, 0),
		documents: []*oracleIndexEntry{doc},
	}
	encode := func(file *oracleIndexFile) []byte {
		t.Helper()
		data, err := oracleIndexEncode(file, settings)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	for _, root := range []string{".ur-index/i1", "i1"} {
		doc.row.refId = nil
		if root == "i1" {
			doc.row.refId = fiSearchWriterA[:]
		}
		data := encode(file)
		read, err := oracleIndexDecode(root+"/n/0", data, settings)
		if err != nil || len(read.documents) != 1 || !bytes.Equal(encode(read), data) {
			t.Fatalf("%s names did not round trip: %v", root, err)
		}
		if _, err := oracleIndexDecode(root+"/a/0", data, settings); err == nil {
			t.Errorf("%s accepted a name as content", root)
		}
	}
	doc.row.refId = nil
	slot := fiSearchSlot(fiSearchBucket1, fiSearchWriterA, 0, 1, doc)
	if _, err := oracleIndexDecode(slot.path, encode(slot.file), settings); err == nil {
		t.Error("accepted a name in a slot")
	}
	valid := *doc.row
	for _, change := range []func(*oracleIndexRow){
		func(row *oracleIndexRow) { row.docKind = oracleIndexDocRecord },
		func(row *oracleIndexRow) { row.fields[6] = strings.Repeat("0", 32) },
		func(row *oracleIndexRow) { row.fields[9] = strings.Repeat("AB", 16) },
		func(row *oracleIndexRow) { row.fields[7] = "symlink" },
		func(row *oracleIndexRow) { row.fields[8] = "ignored hidden" },
		func(row *oracleIndexRow) { row.fields[4] = "title" },
		func(row *oracleIndexRow) { row.fields[10] = "extra" },
		func(row *oracleIndexRow) { row.locator = "a/.Ur-InDeX/i1/n/m" },
		func(row *oracleIndexRow) { row.locator = "../escape" },
		func(row *oracleIndexRow) { row.chunk = 1 },
		func(row *oracleIndexRow) { row.flags = 1 << 18 },
	} {
		*doc.row = valid
		change(doc.row)
		if _, err := oracleIndexDecode(path, encode(file), settings); err == nil {
			t.Errorf("accepted invalid name %+v", doc.row)
		}
	}
}

// A name leaves the current snapshot when the manifest and its last shard
// change together. A missing shard and a surviving erased row must still fail.
func TestFiSearchNamesSnapshot(t *testing.T) {
	const shard = ".ur-index/i1/n/0"
	const manifest = ".ur-index/i1/n/m"
	write := func(index *fiSearchIndex) {
		doc := fiSearchFull("notes.txt", 1, "notes.txt")
		doc.row.docKind = oracleIndexDocName
		doc.row.fields = [16]string{6: strings.Repeat("ab", 16), 7: "file", 9: strings.Repeat("cd", 16)}
		index.push(SearchIndexPushIndex, []*fiSearchWrite{fiSearchAll(0, 0).at(manifest), fiSearchShard(fiSearchAllShard, doc).at(shard)})
	}
	remove := func(index *fiSearchIndex) {
		index.push(SearchIndexPushIndex, []*fiSearchWrite{fiSearchAll(0).at(manifest)}, shard)
	}
	lost := func(index *fiSearchIndex) {
		index.push(SearchIndexPushIndex, nil, shard)
	}
	cut := func(index *fiSearchIndex) {
		index.push(SearchIndexPushCut, []*fiSearchWrite{fiSearchErasures(map[string]map[string]uint64{"e1": {"notes.txt": 1}})})
	}
	complete := func(index *fiSearchIndex) {
		index.push(SearchIndexPushCut, []*fiSearchWrite{fiSearchErasures(map[string]map[string]uint64{})})
	}
	wantPass(t, fiSearchRun(t, []fiSearchStep{write, remove}, 18, 19, 20, 22))
	wantFailure(t, fiSearchRun(t, []fiSearchStep{write, lost}, 18), "missing names shard")
	wantFailure(t, fiSearchRun(t, []fiSearchStep{write, cut, complete}, 19), "is complete and "+shard+" still holds")
}

// Names have the same wire layout as all shards and manifests.
func (self *fiSearchWrite) at(path string) *fiSearchWrite {
	self.path = path
	self.file.path, _ = oracleIndexParsePath(path, DefaultOracleIndexFormatSettings())
	return self
}
