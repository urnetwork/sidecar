//go:build !js

// R-EVS-14's working set where nothing asserted it yet (§11's evs working set row: at most 4 MiB in the iOS app
// process, §18.4, and never a whole file, segment or delta base over 1 MiB in RAM). Owner decision 814 asked for tests
// that assert the memory of decryption and encryption: the record codec and the kind-5 builder have theirs
// (TestEvsRecordWorkingSetStaysUnder4MiB, TestEvsKind5WorkingSetStaysUnder4MiB), and this covers format 1's segment
// builder and reader and the format-2 reader of either header; the blobs a reconstruction holds its ranges and results
// in have theirs (TestBlobWorkingSetStaysUnderItsBudget). It streams through files, which js has none of.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The heap past a baseline at points a test chooses. Each sample collects first, so what is held counts and what was
// let go of does not, as TestEvsKind5WorkingSetStaysUnder4MiB samples.
type evsWorkingSetProbe struct {
	stats    runtime.MemStats
	baseline uint64
}

// A probe whose baseline is the heap now, collected twice: one collection only moves sync.Pool's caches aside and
// the next frees them, so once would leave them in the baseline, and the first sample after would read that much low.
func newEvsWorkingSetProbe() *evsWorkingSetProbe {
	probe := &evsWorkingSetProbe{}
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&probe.stats)
	probe.baseline = probe.stats.HeapAlloc
	return probe
}

// Raises peak to the heap past the baseline, collected.
func (self *evsWorkingSetProbe) sample(peak *uint64) {
	runtime.GC()
	runtime.ReadMemStats(&self.stats)
	*peak = max(*peak, self.stats.HeapAlloc-min(self.stats.HeapAlloc, self.baseline))
}

// Every byte allocated so far, freed or not: the churn a stretch of a test caused, as two readings' difference.
func (self *evsWorkingSetProbe) allocated() uint64 {
	runtime.ReadMemStats(&self.stats)
	return self.stats.TotalAlloc
}

// Fills piece with a body's bytes from offset at on: the top byte of a multiplicative hash of the position and seed,
// so each body and each place in it reads its own bytes.
func evsWorkingSetFill(piece []byte, seed uint32, at int) {
	position := seed*0x9e3779b9 + uint32(at)
	for i := range piece {
		piece[i] = byte((position * 2654435761) >> 24)
		position += 1
	}
}

// The longest body whose record fits in byteCount bytes.
func evsWorkingSetFillerBody(byteCount uint64) int {
	body := byteCount - EvsRecordByteCount(0)
	for byteCount < EvsRecordByteCount(body) {
		body -= 1
	}
	return int(body)
}

// A hash taking a record's plaintext, which samples the heap each time a MiB more has passed, so samples land
// mid-record.
type evsSampledDigest struct {
	digest    hash.Hash
	sample    func()
	byteCount int
}

// Hashes p, sampling first when p ends past another MiB.
func (self *evsSampledDigest) Write(p []byte) (int, error) {
	if (self.byteCount+len(p))/(1024*1024) != self.byteCount/(1024*1024) {
		self.sample()
	}
	self.byteCount += len(p)
	return self.digest.Write(p)
}

// R-EVS-14 and owner decision 814: 320 MiB each way through the segment codec, as 40 full segments of 8 MiB: 32 of
// format 1, general and slot-keyed by turns, then 8 of kind 5 by the same turns, which the format-2 reader opens. Each
// is built into a SHA-256 and a file under t.TempDir(), then opened record by record through that file as the
// io.ReaderAt, its plaintext read into a SHA-256. Neither direction holds a segment or a record: the heap past its
// baseline stays under 4 MiB. Every segment holds a record past 4 MiB, so a builder or reader that kept a record fails
// as well as one that kept its segment. Samples land every MiB of plaintext either way, as each record opens and ends,
// and before each Finish, where a builder that kept its segment holds most.
func TestEvsSegmentWorkingSetStaysUnder4MiB(t *testing.T) {
	if testing.Short() {
		t.Skip("320 MiB each way through the segment codec")
	}
	const segmentCount = 40
	const kind5From = 32
	const mebibyte = 1024 * 1024
	const keyIndex = 3
	keys := evsTestKeys(t, evsTestId("repo"), 1)
	fileId := evsTestId("file")
	pushId := evsFormat2TestPushId()
	slotId := evsTestId("slot")
	slotKey := evsObjectKeyOf(evsTestBytes("slot object key", 32))
	slotKeyOf := func(namedSlotId Id, namedKeyIndex uint16, generation uint64) (*EvsObjectKey, error) {
		if namedSlotId != slotId || namedKeyIndex != keyIndex || generation != keys.manifest.generation {
			return nil, ErrEvsKeyMissing
		}
		return slotKey, nil
	}
	segmentPath := filepath.Join(t.TempDir(), "segment")
	// writes that cross the frames' edges, and reads of io.Copy's 32 KiB
	piece := make([]byte, 40*1024+1)
	copyBuffer := make([]byte, 32*1024)
	segmentDigest := sha256.New()
	written := sha256.New()
	read := sha256.New()
	byteCount := 0

	probe := newEvsWorkingSetProbe()
	encryptPeak, decryptPeak := uint64(0), uint64(0)
	encryptAllocated, decryptAllocated := uint64(0), uint64(0)
	readDigest := &evsSampledDigest{digest: read, sample: func() { probe.sample(&decryptPeak) }}

	newBuilder := func(out io.Writer, kind5 bool, slotKeyed bool) (*EvsSegmentBuilder, error) {
		switch {
		case kind5 && slotKeyed:
			return NewEvsSlotKeyedKind5SegmentBuilder(out, keys.manifest, pushId)
		case kind5:
			return NewEvsKind5SegmentBuilder(out, keys.manifest, keys.fek, pushId)
		case slotKeyed:
			return NewEvsSlotKeyedSegmentBuilder(out, keys.manifest)
		default:
			return NewEvsSegmentBuilder(out, keys.manifest, keys.fek)
		}
	}
	newReader := func(in io.ReaderAt, size uint64, kind5 bool, slotKeyed bool) (*EvsSegmentReader, error) {
		switch {
		case kind5 && slotKeyed:
			return NewEvsSlotKeyedSegmentReaderFormat2(in, size)
		case kind5:
			return NewEvsSegmentReaderFormat2(in, size, keys.fek)
		case slotKeyed:
			return NewEvsSlotKeyedSegmentReader(in, size)
		default:
			return NewEvsSegmentReader(in, size, keys.fek)
		}
	}
	writeRecord := func(builder *EvsSegmentBuilder, slotKeyed bool, label string, bodyLength int, seed uint32) {
		header := evsTestHeader(label, protocol.EvsRecordKind_EVS_RECORD_CHUNK, bodyLength)
		var record io.WriteCloser
		var err error
		if slotKeyed {
			header.KeyRefKind = protocol.EvsKeyRefKind_EVS_KEY_REF_SLOT
			header.SlotId = slotId
			header.KeyIndex = keyIndex
			header.Generation = keys.manifest.generation
			record, err = builder.BeginSlotRecord(keys.manifest, slotKey, fileId, header)
		} else {
			record, err = builder.BeginRecord(fileId, header)
		}
		if err != nil {
			t.Fatal(err)
		}
		for at := 0; at < bodyLength; at += len(piece) {
			part := piece[:min(len(piece), bodyLength-at)]
			evsWorkingSetFill(part, seed, at)
			written.Write(part)
			if _, err := record.Write(part); err != nil {
				t.Fatal(err)
			}
			if (at+len(part))/mebibyte != at/mebibyte {
				probe.sample(&encryptPeak)
			}
		}
		if err := record.Close(); err != nil {
			t.Fatal(err)
		}
		byteCount += bodyLength
		probe.sample(&encryptPeak)
	}

	for segment := range segmentCount {
		kind5 := kind5From <= segment
		slotKeyed := segment%2 == 1
		// format 1's record past 4 MiB and one at each frame edge; kind 5's one record is its filler
		bodyLengths := []int{5*mebibyte + 333, 0, 1, EvsRecordFrameByteCount - 1, EvsRecordFrameByteCount, EvsRecordFrameByteCount + 1}
		if kind5 {
			bodyLengths = nil
		}
		// what the filler leaves of 8 MiB: under Padmé's 128 KiB step there, so the segment pads to 8 MiB
		gap := uint64(segment*40009) % (96 * 1024)
		file, err := os.Create(segmentPath)
		if err != nil {
			t.Fatal(err)
		}
		segmentDigest.Reset()

		allocatedBefore := probe.allocated()
		builder, err := newBuilder(io.MultiWriter(file, segmentDigest), kind5, slotKeyed)
		if err != nil {
			t.Fatal(err)
		}
		for record, bodyLength := range bodyLengths {
			writeRecord(builder, slotKeyed, fmt.Sprint("segment ", segment, " record ", record), bodyLength, uint32(segment*8+record))
		}
		filler := evsWorkingSetFillerBody(EvsSegmentMaxByteCount - gap - builder.length)
		writeRecord(builder, slotKeyed, fmt.Sprint("segment ", segment, " filler"), filler, uint32(segment*8+7))
		// where a builder that kept its segment holds it all
		probe.sample(&encryptPeak)
		summary, err := builder.Finish()
		if err != nil {
			t.Fatal(err)
		}
		encryptAllocated += probe.allocated() - allocatedBefore
		info, err := file.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if summary.PaddedSize != EvsSegmentMaxByteCount || info.Size() != int64(summary.PaddedSize) ||
			summary.Id != [sha256.Size]byte(segmentDigest.Sum(nil)) {
			t.Fatalf("segment %d: %d B padded, %d B in its file, or an id that is not its bytes' hash", segment, summary.PaddedSize, info.Size())
		}

		allocatedBefore = probe.allocated()
		reader, err := newReader(file, summary.PaddedSize, kind5, slotKeyed)
		if err != nil {
			t.Fatal(err)
		}
		if namedPushId, ok := reader.Kind5PushId(); ok != kind5 || (kind5 && namedPushId != pushId) {
			t.Fatalf("segment %d read as kind 5: %t", segment, ok)
		}
		for _, place := range summary.Places {
			_, body, err := reader.OpenRecord(keys.manifest, place, fileId, slotKeyOf)
			if err != nil {
				t.Fatal(err)
			}
			probe.sample(&decryptPeak)
			if _, err := io.CopyBuffer(readDigest, body, copyBuffer); err != nil {
				t.Fatal(err)
			}
			probe.sample(&decryptPeak)
		}
		decryptAllocated += probe.allocated() - allocatedBefore
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(written.Sum(nil), read.Sum(nil)) {
		t.Fatal("the segments read back as other bytes")
	}
	mebibytes := uint64(byteCount / mebibyte)
	t.Logf("%d MiB each way: building held at most %d B past its baseline and allocated %d B a MiB; reading held %d B and allocated %d B a MiB",
		mebibytes, encryptPeak, encryptAllocated/mebibytes, decryptPeak, decryptAllocated/mebibytes)
	if evsTestWorkingSetByteCount <= encryptPeak {
		t.Errorf("building held %d B past its baseline", encryptPeak)
	}
	if evsTestWorkingSetByteCount <= decryptPeak {
		t.Errorf("reading held %d B past its baseline", decryptPeak)
	}
}
