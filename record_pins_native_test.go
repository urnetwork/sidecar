//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"iter"
	"maps"
	"math"
	"reflect"
	"testing"
)

// Feed explicit orders so the full byte comparison never depends on two Go map iterations agreeing.
func recordPinFixtureRows(doc *recordPinDocument) (iter.Seq2[Id, uint64], iter.Seq2[Id, RecordChainHead]) {
	streams := func(yield func(Id, uint64) bool) {
		for _, row := range doc.Streams {
			if !yield(row.SidecarId, row.Version) {
				return
			}
		}
	}
	writers := func(yield func(Id, RecordChainHead) bool) {
		for _, row := range doc.Writers {
			if !yield(row.SidecarId, RecordChainHead{Seq: row.Seq, Leaf: [sha256.Size]byte(row.Leaf)}) {
				return
			}
		}
	}
	return streams, writers
}

func TestRecordPinsNativeMatchesV1(t *testing.T) {
	disk := evsTestDiskStore(t)
	chain := NewRecordChainStore(disk, Id{1})
	for _, counts := range [][2]int{{0, 0}, {1, 0}, {0, 1}, {2, 3}, {1025, 1025}} {
		doc := &recordPinDocument{Version: recordPinVersion, LogId: Id{0xfa, 15: 0xdf}}
		for i := range counts[0] {
			var id Id
			binary.BigEndian.PutUint64(id[8:], uint64(counts[0]-i))
			doc.Streams = append(doc.Streams, &recordPinStream{SidecarId: id, Version: math.MaxUint64 - uint64(i)})
		}
		for i := range counts[1] {
			var id Id
			binary.BigEndian.PutUint64(id[:8], uint64(i))
			leaf := sha256.Sum256(id[:])
			seq := uint64(i)
			if i == 1 {
				seq = math.MaxUint64
			}
			doc.Writers = append(doc.Writers, &recordPinWriterHead{SidecarId: id, Seq: seq, Leaf: leaf[:]})
		}
		want, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		streams, writers := recordPinFixtureRows(doc)
		if err := writeRecordPinRows(disk, doc.LogId, streams, writers); err != nil {
			t.Fatal(err)
		}
		got, err := chain.readFile(recordPinName(doc.LogId))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("counts %v returned %d bytes, want %d, err %v", counts, len(got), len(want), err)
		}
		if counts[0] > 1000 && len(got) <= 2*sealChunkByteCount {
			t.Fatal("large case missed the second chunk boundary")
		}
	}
}

// The streaming helper is reached directly for fault injection. Production must decline this wrapper.
type recordPinWriteProbe struct {
	SidecarStore
	createErr, writeErr, commitErr, closeErr error
	failWrite                                int
	creates, writes, commits, closes, widest int
}
type recordPinFileProbe struct {
	SidecarStoreWriter
	probe *recordPinWriteProbe
}

func (self *recordPinWriteProbe) Create(name string) (SidecarStoreWriter, error) {
	self.creates++
	if self.createErr != nil {
		return nil, self.createErr
	}
	file, err := self.SidecarStore.Create(name)
	if err != nil {
		return nil, err
	}
	return &recordPinFileProbe{SidecarStoreWriter: file, probe: self}, nil
}
func (self *recordPinFileProbe) Write(p []byte) (int, error) {
	probe := self.probe
	probe.writes++
	probe.widest = max(probe.widest, len(p))
	if probe.writes == probe.failWrite {
		return 0, probe.writeErr
	}
	return self.SidecarStoreWriter.Write(p)
}
func (self *recordPinFileProbe) Commit() error {
	self.probe.commits++
	if self.probe.commitErr != nil {
		return self.probe.commitErr
	}
	return self.SidecarStoreWriter.Commit()
}
func (self *recordPinFileProbe) Close() error {
	self.probe.closes++
	if err := self.SidecarStoreWriter.Close(); err != nil {
		return err
	}
	return self.probe.closeErr
}

func recordPinManyRows() *recordPins {
	pins := &recordPins{streamVersions: map[Id]uint64{}, writerHeads: map[Id]RecordChainHead{}}
	for i := range 1024 {
		var id Id
		binary.BigEndian.PutUint64(id[8:], uint64(i))
		pins.streamVersions[id] = uint64(i)
		pins.writerHeads[id] = RecordChainHead{Seq: uint64(i + 1), Leaf: sha256.Sum256(id[:])}
	}
	return pins
}

func TestRecordPinsNativeSelection(t *testing.T) {
	disk := evsTestDiskStore(t)
	wrapper := &recordPinWriteProbe{SidecarStore: disk}
	logId, pins := Id{7}, recordPinManyRows()
	for _, store := range []SidecarStore{newEvsTestStore(t), scratchStoreOf(disk), wrapper} {
		if used, err := writeRecordPinsNative(store, logId, pins); used || err != nil {
			t.Fatalf("selected %T, err %v", store, err)
		}
	}
	if used, err := writeRecordPinsNative(disk, logId, pins); !used || err != nil {
		t.Fatalf("disk selected %v, err %v", used, err)
	}
	for _, store := range []SidecarStore{disk, wrapper} {
		if err := writeRecordPins(NewRecordChainStore(store, Id{1}), logId, pins); err != nil {
			t.Fatal(err)
		}
		got, err := readRecordPins(NewRecordChainStore(disk, Id{1}), logId)
		if err != nil || !reflect.DeepEqual(got, pins) {
			t.Fatalf("v1 readback from %T failed, err %v", store, err)
		}
	}
	if wrapper.creates != 1 || wrapper.writes != 1 || wrapper.commits != 1 || wrapper.closes != 1 || wrapper.widest <= sealChunkByteCount {
		t.Fatal("wrapper did not receive one complete document")
	}
}

func TestRecordPinsNativeWriteFailures(t *testing.T) {
	disk := evsTestDiskStore(t)
	logId, pins := Id{8}, recordPinManyRows()
	prior := &recordPins{streamVersions: map[Id]uint64{{7}: 42}, writerHeads: map[Id]RecordChainHead{}}
	fault := errors.New("fixture pin write stopped")
	closeFault := errors.New("fixture close stopped")
	for _, mode := range []string{"create", "late write", "final flush", "commit", "close"} {
		func(t *testing.T) {
			t.Logf("case %v", mode)
			chain := NewRecordChainStore(disk, Id{1})
			if err := writeRecordPins(chain, logId, prior); err != nil {
				t.Fatal(err)
			}
			probe := &recordPinWriteProbe{SidecarStore: disk, closeErr: closeFault}
			input := pins
			want := prior
			commits, closes := 0, 1
			wantErr := fault
			switch mode {
			case "create":
				probe.createErr = fault
				closes = 0
			case "late write":
				// More than one seal chunk reached the writer before this failure.
				probe.failWrite, probe.writeErr = 18, fault
			case "final flush":
				input = &recordPins{}
				probe.failWrite, probe.writeErr = 1, fault
			case "commit":
				probe.commitErr = fault
				commits = 1
			case "close":
				want, wantErr, commits = input, nil, 1
			}
			err := writeRecordPinRows(probe, logId, maps.All(input.streamVersions), maps.All(input.writerHeads))
			if err != wantErr || probe.creates != 1 || probe.commits != commits || probe.closes != closes ||
				probe.widest > 4096 || probe.failWrite > 0 && probe.writes != probe.failWrite {
				t.Fatalf("got %v after %d creates, %d writes, %d commits, %d closes", err, probe.creates, probe.writes, probe.commits, probe.closes)
			}
			got, err := readRecordPins(chain, logId)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("wrong visible document, err %v", err)
			}
		}(t)
	}
}

// Both actual reader paths must leave the original v1 maps visible to the next reader.
// The private path retains the legacy writer even on a durable disk store.
func TestRecordPinsNativeReaderPaths(t *testing.T) {
	disk := evsTestDiskStore(t)
	pins := recordPinManyRows()
	for _, private := range []bool{false, true} {
		logId := Id{9}
		if private {
			logId[15] = 1
		}
		log := &recordReadLog{
			logId: logId, pins: &recordPins{},
			streamVersions: pins.streamVersions,
			writerChains:   map[Id]*recordReadChain{},
		}
		for id, head := range pins.writerHeads {
			log.writerChains[id] = &recordReadChain{head: head.Seq, seqLeafs: map[uint64][sha256.Size]byte{head.Seq: head.Leaf}}
		}
		reader := &RecordReader{chain: NewRecordChainStore(disk, Id{1}), forVaultMerge: private}
		if err := reader.pin(log); err != nil {
			t.Fatal(err)
		}
		got, err := readRecordPins(NewRecordChainStore(disk, Id{1}), logId)
		if err != nil || !reflect.DeepEqual(got, pins) || !reflect.DeepEqual(log.pins, pins) {
			t.Fatalf("private %v, wrong v1 pins after reader write, err %v", private, err)
		}
	}
}
