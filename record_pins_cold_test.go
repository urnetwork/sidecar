//go:build !js && !ios_extension && !sidecar_http

// Synthetic v1 documents with an explicit encounter order, independent of Go's map iteration.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"testing"
)

// Both arrays use the same id set, in different orders. Include zero, the
// maximal row width, and values that vary in both halves of the counter.
func coldPinDocument(t *testing.T, streams, writers int) (Id, []byte) {
	t.Helper()
	doc := &recordPinDocument{Version: recordPinVersion, LogId: Id{0xaf, 15: 0xeb}}
	counter := func(i int) uint64 {
		switch i {
		case 0:
			return math.MaxUint64
		case 1:
			return 0
		}
		return uint64(i)<<32 | uint64(7*i+3)
	}
	for i := range streams {
		var id Id
		binary.BigEndian.PutUint64(id[8:], uint64(streams-i-1))
		doc.Streams = append(doc.Streams, &recordPinStream{SidecarId: id, Version: counter(i)})
	}
	for i := range writers {
		var id Id
		binary.BigEndian.PutUint64(id[8:], uint64(i))
		leaf := sha256.Sum256(id[:])
		doc.Writers = append(doc.Writers, &recordPinWriterHead{SidecarId: id, Seq: counter(i), Leaf: leaf[:]})
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return doc.LogId, raw
}

// Observe both recognition and the exact bytes which would reach the old decoder.
func coldPinRoundTrip(t *testing.T, logId Id, raw []byte, canonical bool) {
	t.Helper()
	scan := &recordPinPrefix{streams: map[Id]uint64{}, writers: map[Id]RecordChainHead{}}
	id, _ := json.Marshal(logId)
	complete, consumed, tail, err := scan.read(io.NopCloser(bytes.NewReader(raw)), recordPinName(logId), id)
	if err != nil || complete != canonical || consumed+len(tail) != len(raw) {
		t.Fatalf("input %d, consumed %d, tail %d, complete %v, error %v", len(raw), consumed, len(tail), complete, err)
	}
	if complete && (len(tail) != 0 || len(scan.pages) != (len(scan.streams)+len(scan.writers)+recordPinPageRows-1)/recordPinPageRows) {
		t.Fatal("canonical input kept a suffix or the wrong page count")
	}
	got, err := scan.replay(id, consumed, tail)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("exact replay failed at input length %d after %d bytes, error %v", len(raw), consumed, err)
	}
}

// The complete v1 decoder and the streaming route must yield the same maps.
func TestRecordPinsColdCanonical(t *testing.T) {
	disk := evsTestDiskStore(t)
	chain := NewRecordChainStore(disk, Id{1})
	if !recordPinsOnDisk(disk) || recordPinsOnDisk(scratchStoreOf(disk)) || recordPinsOnDisk(newEvsTestStore(t)) ||
		recordPinsOnDisk(&coldPinStore{SidecarStore: disk}) {
		t.Fatal("wrong durable read selection")
	}
	for _, counts := range [][2]int{{0, 0}, {0, 2}, {2, 0}, {2, 2}, {1023, 1026}} {
		logId, raw := coldPinDocument(t, counts[0], counts[1])
		coldPinRoundTrip(t, logId, raw, true)
		coldPinRoundTrip(t, logId, append(bytes.Clone(raw), ' '), false)
		if err := chain.writeFile(recordPinName(logId), raw); err != nil {
			t.Fatal(err)
		}
		want, err := readRecordPins(chain, logId)
		if err != nil {
			t.Fatal(err)
		}
		got, err := readRecordPinsOrdinary(chain, logId)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("wrong restored counters for %v, error %v", counts, err)
		}
	}
}

// Cut or break every byte, including every array delimiter and partial row.
func TestRecordPinsColdExactReplay(t *testing.T) {
	logId, raw := coldPinDocument(t, 2, 2)
	for i := range raw {
		coldPinRoundTrip(t, logId, raw[:i], false)
		broken := bytes.Clone(raw)
		broken[i] = '!'
		coldPinRoundTrip(t, logId, broken, false)
	}
}

// One logical Open. Return short reads and a final error alongside the last byte.
// The source refuses a second read after that error, even following a short Peek.
type coldPinStore struct {
	SidecarStore
	content                            []byte
	width, padding                     int
	openErr, finalErr                  error
	opens, closes, afterEnd, delivered int
	ended                              bool
}

func (self *coldPinStore) Open(name string) (io.ReadCloser, error) {
	self.opens++
	if self.openErr != nil {
		return nil, self.openErr
	}
	return self, nil
}

func (self *coldPinStore) Read(p []byte) (int, error) {
	if self.ended {
		self.afterEnd++
		return 0, errors.New("read after terminal result")
	}
	if self.width > 0 {
		p = p[:min(self.width, len(p))]
	}
	n := copy(p, self.content)
	self.content = self.content[n:]
	fill := min(self.padding, len(p)-n)
	clear(p[n : n+fill])
	n += fill
	self.padding -= fill
	self.delivered += n
	if len(self.content)+self.padding != 0 {
		return n, nil
	}
	self.ended = true
	if self.finalErr != nil {
		return n, self.finalErr
	}
	return n, io.EOF
}

func (self *coldPinStore) Close() error {
	self.closes++
	return errors.New("fixture close fault")
}

// Noncanonical documents still consult the old decoder. Repeated fields can
// reuse earlier array elements, while repeated ids overwrite in encounter order.
func TestRecordPinsColdLegacy(t *testing.T) {
	logId, raw := coldPinDocument(t, 2, 2)
	prefix := string(raw[:len(raw)-1])
	one := Id{15: 1}
	stream := fmt.Sprintf(`{"sidecar_id":"%s","version":1}`, one)
	writer := fmt.Sprintf(`{"sidecar_id":"%s","seq":1,"leaf":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`, Id{})
	streamEnd := bytes.Index(raw, []byte(`],"writers":`))
	writerEnd := len(raw) - 2
	cases := []string{
		"", "{}", " " + string(raw), string(raw) + "]", string(raw) + "}", string(raw) + "x", string(raw) + "{}",
		prefix + `,"streams":[{"version":5}],"writers":[{"seq":7}]}`,
		prefix + `,"STREAMS":null,"writers":[]}`,
		prefix + `,"writers":[{"leaf":""},null]}`,
		prefix + `,"writers":[{"leaf":[0,1]}]}`,
		prefix + `,"writers":[{"leaf":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31]}]}`,
		prefix + `,"writers":[{"seq":18446744073709551616}]}`,
		prefix + `,"other":true}`,
		string(raw[:streamEnd]) + "," + stream + string(raw[streamEnd:]),
		string(raw[:writerEnd]) + "," + writer + string(raw[writerEnd:]),
		string(bytes.Replace(raw, []byte(`"version":1`), []byte(`"Version":1`), 1)),
		string(bytes.Replace(raw, []byte(`"seq":0`), []byte(`"seq": 0`), 1)),
		string(bytes.Replace(raw, []byte(logId.String()), []byte(Id{}.String()), 1)),
	}
	for i, item := range cases {
		coldPinRoundTrip(t, logId, []byte(item), false)
		old := &coldPinStore{content: []byte(item), width: 7}
		want, oldErr := readRecordPins(NewRecordChainStore(old, Id{1}), logId)
		probe := &coldPinStore{content: []byte(item), width: 1}
		got, err := readRecordPinRows(probe, logId)
		if !reflect.DeepEqual(got, want) || fmt.Sprint(err) != fmt.Sprint(oldErr) ||
			errors.Is(err, ErrRecordChainCorrupt) != errors.Is(oldErr, ErrRecordChainCorrupt) ||
			probe.opens != 1 || probe.closes != 1 || probe.afterEnd != 0 || probe.delivered != len(item) {
			t.Fatalf("legacy case %d, got %v, want %v, opens %d closes %d", i, err, oldErr, probe.opens, probe.closes)
		}
	}
}

// Distinguish empty and absent, including absence reported by Read. Exercise
// both final-error paths at the limit, with the extra byte delivered or withheld.
func TestRecordPinsColdReadOrder(t *testing.T) {
	logId, raw := coldPinDocument(t, 2, 2)
	fault := errors.New("fixture read fault")
	absent := fmt.Errorf("fixture: %w", ErrSidecarStoreAbsent)
	past := recordChainMaxByteCount + 1
	empty := &recordPins{streamVersions: map[Id]uint64{}, writerHeads: map[Id]RecordChainHead{}}
	for i, c := range []struct {
		probe *coldPinStore
		want  error
	}{
		{probe: &coldPinStore{openErr: absent}},
		{probe: &coldPinStore{openErr: fault}, want: fault},
		{probe: &coldPinStore{content: raw, width: 1, finalErr: fault}, want: fault},
		{probe: &coldPinStore{content: raw[:len(raw)-1], finalErr: absent}, want: absent},
		{probe: &coldPinStore{content: []byte("bad"), finalErr: fault}, want: fault},
		{probe: &coldPinStore{padding: past, finalErr: fault}, want: fault},
		{probe: &coldPinStore{padding: past + 1, finalErr: fault}, want: ErrRecordChainCorrupt},
	} {
		got, err := readRecordPinRows(c.probe, logId)
		closes := 1
		if c.probe.openErr != nil {
			closes = 0
		}
		if !errors.Is(err, c.want) || !reflect.DeepEqual(got, empty) ||
			c.probe.opens != 1 || c.probe.closes != closes || c.probe.afterEnd != 0 {
			t.Fatalf("case %d got %v, want %v, opens %d closes %d", i, err, c.want, c.probe.opens, c.probe.closes)
		}
		if c.want == ErrRecordChainCorrupt && (c.probe.delivered != past || err.Error() != fmt.Sprintf("%s: %s is past its bound", ErrRecordChainCorrupt, recordPinName(logId))) {
			t.Fatal("read past the old limit or lost the size error")
		}
	}
}

// A failed cold read leaves no pins. A successful cold read remains installed
// through a later Streams failure, even if the file changes before the retry.
func TestRecordPinsColdSync(t *testing.T) {
	disk := evsTestDiskStore(t)
	logId, raw := coldPinDocument(t, 1023, 1026)
	name := recordPinName(logId)
	reader := NewRecordReader(&RecordReaderArgs{
		SidecarId: Id{1}, Store: disk,
		Auth: func() RecordAuthView { return &fuzzRecordAuth{logId: logId} },
	})
	if err := reader.chain.writeFile(name, raw[:len(raw)-1]); err != nil {
		t.Fatal(err)
	}
	if err := reader.Sync(t.Context(), logId); !errors.Is(err, ErrRecordChainCorrupt) || reader.readLog(logId).pins != nil {
		t.Fatalf("incomplete file installed, error %v", err)
	}
	if err := reader.chain.writeFile(name, raw); err != nil {
		t.Fatal(err)
	}
	want, err := readRecordPins(reader.chain, logId)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Sync(t.Context(), logId); err != ErrRecordStreamsUnavailable || !reflect.DeepEqual(reader.readLog(logId).pins, want) {
		t.Fatalf("failed to install cold result before Streams, error %v", err)
	}
	if err := reader.chain.writeFile(name, []byte("bad")); err != nil {
		t.Fatal(err)
	}
	if err := reader.Sync(t.Context(), logId); err != ErrRecordStreamsUnavailable || !reflect.DeepEqual(reader.readLog(logId).pins, want) {
		t.Fatalf("lost cached pins on retry, error %v", err)
	}
}
