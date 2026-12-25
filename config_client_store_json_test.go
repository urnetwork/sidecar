package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestConfigClientStoreWritesTheExistingDocumentFields(t *testing.T) {
	leftOutMemberId := NewId()
	for _, document := range []*configClientDocument{
		{Version: configClientDocumentVersion},
		{Version: configClientDocumentVersion, SignedGenesis: []byte{}, Entries: [][]byte{}},
		{
			Version:       configClientDocumentVersion,
			NetworkId:     NewId(),
			SignedGenesis: []byte("signed genesis"),
			Pin:           &sidecarConfigPinReply{N: 4, Chain: bytes.Repeat([]byte{0x12}, 32)},
			Entries:       [][]byte{[]byte("entry"), nil, {}},
			Rows:          [][]byte{[]byte("rows"), nil},
			AuthFeatures:  7,
			LeftOut:       []*ConfigLeftOutRecord{{Record: ConfigHeadServiceSettingsPath, ConfigVersion: 3, LeftOutVersion: 4, SignerId: NewId(), MemberId: &leftOutMemberId}, {}},
			RefusedBase:   &configRefusedBase{N: 5, Chain: bytes.Repeat([]byte{0xbc}, 32), SignerId: &leftOutMemberId, Reason: []byte("base: rows")},
			Held: &configHeldRecord{N: 6, Chain: bytes.Repeat([]byte{0xcd}, 32), Features: 2, Word: true, Reason: []byte("a word"), Through: 9, ThroughChain: bytes.Repeat([]byte{0xde}, 32),
				Removals: []*configHeldRemoval{{MemberId: &leftOutMemberId, N: 7, TimeMs: 8}, {SidecarId: &leftOutMemberId, N: 9, Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, Parked: true}}},
			VerifiedHeads: []*configClientHeadRecord{
				{
					ConfigHeadSha256:            bytes.Repeat([]byte{0x34}, 32),
					ConfigVersion:               3,
					Settings:                    []byte("settings"),
					VersioningRules:             []byte("versions"),
					RecoveryKnown:               true,
					SettingsRecordSha256:        bytes.Repeat([]byte{0x56}, 32),
					VersioningRulesRecordSha256: bytes.Repeat([]byte{0x78}, 32),
					RecordsKnown:                true,
					BridgeBlockRecordSha256:     bytes.Repeat([]byte{0x9a}, 32),
					PolicySha256:                bytes.Repeat([]byte{0xab}, 32),
					BridgeAdminSha256:           bytes.Repeat([]byte{0xac}, 32),
					Recovery: []*configClientRecoveryRecord{
						{MemberId: NewId(), At: 2, Type: bridge.SignedType(7), Body: []byte("recovery binding")},
						{MemberId: NewId(), Body: []byte{}},
						nil,
					},
				},
				nil,
			},
		},
	} {
		var wrote bytes.Buffer
		if err := writeConfigClientDocument(&wrote, document); err != nil {
			t.Fatal(err)
		}
		legacy, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(wrote.Bytes(), legacy) {
			t.Fatalf("the authlog fields changed: %s, want %s", wrote.Bytes(), legacy)
		}
	}
}

func TestConfigClientStoreStreamsLargeByteValuesAndPropagatesWriteFailure(t *testing.T) {
	const size = 3 * 1024 * 1024
	rows := bytes.Repeat([]byte{0x23}, size)
	document := &configClientDocument{
		Version: configClientDocumentVersion,
		Entries: [][]byte{rows},
		Rows:    [][]byte{rows, rows},
		VerifiedHeads: []*configClientHeadRecord{
			{Recovery: []*configClientRecoveryRecord{{Body: rows}}},
		},
	}
	writer := &configClientDocumentTestWriter{}
	if err := writeConfigClientDocument(writer, document); err != nil || writer.written < 4*size {
		t.Fatalf("the large document was incomplete: %d bytes, %v", writer.written, err)
	}
	refused := &configClientDocumentTestWriter{endAt: size}
	if err := writeConfigClientDocument(refused, document); !errors.Is(err, errConfigClientDocumentTestWrite) {
		t.Fatalf("the writer lost its failure after a partial document: %v", err)
	}
}

var errConfigClientDocumentTestWrite = errors.New("authlog write refused")

type configClientDocumentTestWriter struct {
	written, endAt int
}

func (self *configClientDocumentTestWriter) Write(p []byte) (int, error) {
	if len(p) > 8*1024 {
		return 0, errors.New("authlog writes must stream")
	}
	if 0 < self.endAt && self.endAt-self.written < len(p) {
		return 0, errConfigClientDocumentTestWrite
	}
	self.written += len(p)
	return len(p), nil
}

// Both a literal and the encoded body of a byte field must reach the store
// intact before the caller commits the new file.
func TestConfigClientStoreShortWrite(t *testing.T) {
	for _, bodyOnly := range []bool{false, true} {
		writer := &configClientShortWriter{bodyOnly: bodyOnly}
		document := &configClientDocument{SignedGenesis: make([]byte, blobChunkByteCount)}
		if err := writeConfigClientDocument(writer, document); !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("lost short write (body only %t): %v", bodyOnly, err)
		}
	}
}

type configClientShortWriter struct {
	bodyOnly bool
}

func (self *configClientShortWriter) Write(data []byte) (int, error) {
	if len(data) > 0 && (!self.bodyOnly || len(data) > 100) {
		return len(data) - 1, nil
	}
	return len(data), nil
}

// The production save writes the live retention slice and recovery map
// directly. Check that their JSON is identical to the old typed document.
func TestConfigClientStoreBorrowsRetainedValues(t *testing.T) {
	member := NewId()
	body := &configRecoveryBody{at: 17, kind: bridge.SignedType(12), body: []byte("signed binding")}
	record := &configClientHeadRecord{RecoveryKnown: true, recoveryBodies: map[Id]*configRecoveryBody{member: body}}
	doc := &configClientDocument{Version: 1, kept: []*configKeptEntry{{entryBytes: []byte("entry")}}, VerifiedHeads: []*configClientHeadRecord{record}}
	var got bytes.Buffer
	if err := writeConfigClientDocument(&got, doc); err != nil {
		t.Fatal(err)
	}
	doc.Entries = [][]byte{doc.kept[0].entryBytes}
	record.Recovery = []*configClientRecoveryRecord{{MemberId: member, At: body.at, Type: body.kind, Body: body.body}}
	want, err := json.Marshal(doc)
	if err != nil || !bytes.Equal(got.Bytes(), want) {
		t.Fatalf("save changed the retained values: %s, want %s (%v)", got.Bytes(), want, err)
	}
}
