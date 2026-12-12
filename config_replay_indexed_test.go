package sidecar

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestIndexedProjectionPreservesRowsAndTheLastAcl(t *testing.T) {
	acl := &protocol.AclRows{HasDocument: true}
	aclBytes, err := proto.Marshal(acl)
	if err != nil {
		t.Fatal(err)
	}
	memberId := NewId()
	rows := &bridge.ProjectionRows{
		Members:  []*bridge.MemberRow{{MemberId: memberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_OWNER}},
		Settings: &bridge.ProjectionSettings{},
		Acl:      aclBytes,
	}
	body, err := proto.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	// The repeated ACL bytes field's last value wins. An unrelated
	// extension is part of the signed digest without becoming policy.
	wire := protowire.AppendBytes(protowire.AppendTag(nil, 5, protowire.BytesType), []byte{0xff})
	wire = protowire.AppendBytes(protowire.AppendTag(wire, 100, protowire.BytesType), make([]byte, 3*1024*1024))
	wire = append(wire, body...)
	source := &configIndexedTestBlob{Reader: bytes.NewReader(wire)}
	sum := sha256.Sum256(wire)
	got, err := decodeIndexedProjection(source, sum, int64(len(wire)))
	if err != nil {
		t.Fatal(err)
	}
	rows.Acl = nil
	if !proto.Equal(got.rows, rows) || !proto.Equal(got.acl, acl) {
		t.Fatalf("indexed rows or ACL differ from the decoded policy: %v, %v", got.rows, got.acl)
	}
	if blobChunkByteCount < source.maxRead {
		t.Fatalf("reading indexed rows requested %d bytes at once", source.maxRead)
	}
	sum[0] ^= 1
	if _, err := decodeIndexedProjection(source, sum, int64(len(wire))); err == nil {
		t.Fatal("the indexed verifier accepted a different signed digest")
	}
}

type configIndexedTestBlob struct {
	*bytes.Reader
	maxRead int
}

func (self *configIndexedTestBlob) ReadAt(p []byte, at int64) (int, error) {
	self.maxRead = max(self.maxRead, len(p))
	return self.Reader.ReadAt(p, at)
}
