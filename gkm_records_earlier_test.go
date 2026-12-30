//go:build !sidecar_http

package sidecar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// The three records of a repo whose form changed on 2026-12-27, as the build before wrote them, read for what they
// still say; and today's own, and a cut or a lengthened one, are never taken for an earlier one.
func TestGkmReadsTheRecordsOfAnEarlierBuild(t *testing.T) {
	groupId, commitment := NewId(), bytes.Repeat([]byte{7}, 32)
	pinsOf := func(authenticator, header []byte) []byte {
		encoded := binary.BigEndian.AppendUint64(append([]byte{1}, groupId.Bytes()...), 3)
		for _, field := range [][]byte{authenticator, header} {
			encoded = append(binary.BigEndian.AppendUint16(encoded, uint16(len(field))), field...)
		}
		encoded = binary.BigEndian.AppendUint64(encoded, 12)
		return append(binary.BigEndian.AppendUint16(encoded, uint16(len(commitment))), commitment...)
	}
	for _, earlier := range [][]byte{pinsOf(nil, nil), pinsOf(bytes.Repeat([]byte{1}, 32), []byte("header"))} {
		pins, err := decodeGkmRepoPins(earlier)
		if err != nil || pins.groupId != groupId || pins.generation != 12 || !bytes.Equal(pins.commitment, commitment) {
			t.Fatalf("an earlier build's pins read as %+v, %v", pins, err)
		}
		if again, err := decodeGkmRepoPins(pins.encode()); err != nil || again.generation != 12 || again.groupId != groupId {
			t.Errorf("the pins written again read as %+v, %v", again, err)
		}
		for _, broken := range [][]byte{earlier[:len(earlier)-1], append(bytes.Clone(earlier), 0)} {
			if pins, err := decodeGkmRepoPins(broken); !errors.Is(err, ErrGkmMalformed) {
				t.Errorf("a broken pins record read as %+v, %v", pins, err)
			}
		}
	}

	syncOf := func(flags byte) []byte {
		encoded := binary.BigEndian.AppendUint64([]byte{1, flags}, 1_798_000_000_000)
		return binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(encoded, 5), 12)
	}
	for flags, forked := range map[byte]bool{0: false, 1: false, 4: true, 5: true} {
		if record, err := decodeGkmSyncRecord(syncOf(flags)); err != nil || record.generationFork != forked || record.forkedGeneration != 12 {
			t.Errorf("an earlier sync record with the flags %d read as %+v, %v", flags, record, err)
		}
	}
	if record, err := decodeGkmSyncRecord(syncOf(2)); !errors.Is(err, ErrGkmMalformed) {
		t.Errorf("a stop at a forked epoch read as %+v, %v", record, err)
	}

	repoKey, request := bytes.Repeat([]byte{9}, gkmRepoKeyByteCount), []byte("a signed request")
	for _, signed := range [][]byte{nil, request} {
		create := append(append(groupId.Bytes(), repoKey...), signed...)
		earlier := append(append(binary.BigEndian.AppendUint32([]byte{1}, uint32(len(create))), create...), 0, 0)
		record, err := decodeGkmPendingRecord(earlier)
		if err != nil || record.create == nil || record.create.groupId != groupId || !bytes.Equal(record.create.repoKey, repoKey) ||
			!bytes.Equal(record.create.request, signed) {
			t.Fatalf("an earlier build's draft read as %+v, %v", record, err)
		}
		today, err := decodeGkmPendingRecord(record.encode())
		if err != nil || today.create.groupId != groupId || !bytes.Equal(today.create.request, signed) {
			t.Errorf("the draft written again read as %+v, %v", today, err)
		}
	}
	if record, err := decodeGkmPendingRecord([]byte{1, 0, 0, 0, 0, 0, 0}); err != nil || record.create != nil {
		t.Errorf("an earlier record of no draft read as %+v, %v", record, err)
	}
}
