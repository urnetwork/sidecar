package sidecartest

// A log as its store holds it, changed there past api: what a malicious server can do, or one that kept what a careless
// one took. And the log as it stands once its old entries are deleted (DESIGN §7.9's retention row).

import (
	"bytes"
	"crypto/sha256"
	"io"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Puts another base at position n of the network's log in cluster, signed by signer, after edit changed the header and
// the rows of the one there; its pin. For the newest entry alone, since a later one would name the old base's digest.
// No reader of the world is told: one that starts afterwards meets it.
func (self *AdmissionNet) ReplaceStoredBase(cluster sidecar.BlobCluster, n uint64, signer *AdmissionDevice,
	edit func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows)) *bridge.AuthPin {
	self.t.Helper()
	header, entry := self.storedBase(cluster, n)
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(self.stored(cluster, sidecar.ConfigRowsKey(self.networkId, header.GetRowsSha256())), rows); err != nil {
		self.t.Fatal(err)
	}
	edit(header, rows)
	rowsBytes := self.marshal(rows)
	rowsSha256 := sha256.Sum256(rowsBytes)
	if !bytes.Equal(rowsSha256[:], header.GetRowsSha256()) {
		if _, err := cluster.PutIfNoneMatch(self.ctx, sidecar.ConfigRowsKey(self.networkId, rowsSha256[:]), rowsBytes, nil); err != nil {
			self.t.Fatal(err)
		}
	}
	header.RowsSha256, header.RowsByteCount = rowsSha256[:], uint32(len(rowsBytes))
	entry.Body = self.Sign(signer, bridge.SignedType_SIGNED_PROJECTION_HEADER, header)
	key := sidecar.ConfigEntryKey(self.networkId, n)
	if err := cluster.Delete(self.ctx, key); err != nil {
		self.t.Fatal(err)
	}
	if _, err := cluster.PutIfNoneMatch(self.ctx, key, self.marshal(entry), nil); err != nil {
		self.t.Fatal(err)
	}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil {
		self.t.Fatal(err)
	}
	return &bridge.AuthPin{Version: entry.GetN(), Chain: chain[:]}
}

// Deletes the network's entries before position n from cluster, the genesis kept: a log that starts at the base there.
func (self *AdmissionNet) DeleteStoredBefore(cluster sidecar.BlobCluster, n uint64) {
	self.t.Helper()
	for at := uint64(1); at < n; at += 1 {
		if err := cluster.Delete(self.ctx, sidecar.ConfigEntryKey(self.networkId, at)); err != nil {
			self.t.Fatal(err)
		}
	}
}

// The header of the base at position n, and its entry.
func (self *AdmissionNet) storedBase(cluster sidecar.BlobCluster, n uint64) (*bridge.ProjectionHeader, *bridge.AuthEntry) {
	self.t.Helper()
	entry, signed, header := &bridge.AuthEntry{}, &bridge.Signed{}, &bridge.ProjectionHeader{}
	for _, part := range []struct {
		data    func() []byte
		message proto.Message
	}{
		{func() []byte { return self.stored(cluster, sidecar.ConfigEntryKey(self.networkId, n)) }, entry},
		{func() []byte { return entry.GetBody() }, signed},
		{func() []byte { return signed.GetBody() }, header},
	} {
		if err := proto.Unmarshal(part.data(), part.message); err != nil {
			self.t.Fatal(err)
		}
	}
	return header, entry
}

func (self *AdmissionNet) stored(cluster sidecar.BlobCluster, key string) []byte {
	self.t.Helper()
	object, err := cluster.Get(self.ctx, key)
	if err != nil {
		self.t.Fatal(err)
	}
	defer object.Body.Close()
	data, err := io.ReadAll(object.Body)
	if err != nil {
		self.t.Fatal(err)
	}
	return data
}
