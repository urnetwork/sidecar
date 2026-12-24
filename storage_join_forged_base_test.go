//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A holder's log whose newest base is a config writer's device's own work, as a holder of an older release took it: the
// joining device believes none of it. The same log with an honest base there verifies, from entry 1 on one page and on
// many, and where the first page starts at the base before, whether or not the fold moved. The Genesis owner signs in
// that last case, whose key is the one a joining device has before it read an admission.
func TestStorageJoinBelievesNoBaseThatSaysSomethingElseThanTheLog(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	net := world.net
	member, writer := net.consentedMember("it admin")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: net.header(),
		Owners: [][]byte{net.ownerMemberId.Bytes()}, ItAdmins: [][]byte{member.Bytes()}})
	if verdict := net.fold(net.owner, net.n, 2); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	before := net.log.State().Base()
	start := net.n
	net.admitMember(net.owner, testConfigId("later"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	joiner := net.device("joining laptop", net.ownerMemberId)
	keptRows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(net.source.rows[[32]byte(before.GetRowsSha256())], keptRows); err != nil {
		t.Fatal(err)
	}

	device := newStorageJoinTestDevice(t, net.networkId, joiner)
	device.holders.serve(world.holder.sidecarId, world.store)
	listed := storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(net))
	settings := DefaultSidecarStorageSettings()

	for _, base := range []struct {
		label  string
		forged bool
		forge  func(rows *bridge.ProjectionRows)
	}{
		{label: "honest", forge: func(rows *bridge.ProjectionRows) {}},
		{label: "another role", forged: true, forge: func(rows *bridge.ProjectionRows) {
			for _, row := range rows.Members {
				if bytes.Equal(row.GetMemberId(), member.Bytes()) {
					row.Role = bridge.MemberRole_MEMBER_ROLE_OWNER
				}
			}
		}},
		{label: "a second row for a member", forged: true, forge: func(rows *bridge.ProjectionRows) {
			rows.Members = append(rows.Members, &bridge.MemberRow{MemberId: member.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_OWNER})
		}},
		{label: "the joining device admitted", forged: true, forge: func(rows *bridge.ProjectionRows) {
			keySha256 := bridge.SigningKeyHash(joiner.publicKey())
			rows.Sidecars = append(rows.Sidecars, &bridge.SidecarRow{SidecarId: joiner.sidecarId.Bytes(), MemberId: net.ownerMemberId.Bytes(),
				AdmissionSigners: [][]byte{net.owner.sidecarId.Bytes()}, IdentityKeySha256: keySha256[:], IdentityAlg: configIdentityAlgDouble,
				AdmissionSha256: make([]byte, 32), AdmittedAt: before.GetFoldedThrough()})
			slices.SortFunc(rows.Sidecars, func(a *bridge.SidecarRow, b *bridge.SidecarRow) int { return bytes.Compare(a.SidecarId, b.SidecarId) })
		}},
	} {
		for _, fold := range []struct {
			label   string
			through uint64
			rows    *bridge.ProjectionRows
		}{
			{label: "a moved fold", through: net.n, rows: net.log.State().Rows()},
			{label: "the fold before", through: before.GetFoldedThrough(), rows: keptRows},
		} {
			rows := proto.Clone(fold.rows).(*bridge.ProjectionRows)
			base.forge(rows)
			for _, read := range []struct {
				label    string
				signer   testConfigDevice
				from     uint64
				pageSize int
			}{
				{label: "from entry 1", signer: writer, from: 1, pageSize: 1000},
				{label: "an entry a page", signer: writer, from: 1, pageSize: 1},
				{label: "after a page with the base before", signer: net.owner, from: start, pageSize: 1},
			} {
				entry := net.makeBase(read.signer, rows, fold.through, before.GetConfigVersion()+1, before.GetThreshold())
				world.store.publishWith(t, net, entry, read.from, read.pageSize)
				verified, err := device.sidecar.storageJoinRead(t.Context(), net.networkId, listed, settings, settings.Device)
				if (verified == nil) != base.forged || (err == nil) == base.forged {
					t.Errorf("%s, %s, %s: %v", base.label, fold.label, read.label, err)
				}
			}
		}
	}

	// what the last of them, a base that admits the joining device, comes to at that device
	device.listing.set(listed)
	candidate := device.pass().Candidate(world.holder.sidecarId)
	if candidate == nil || candidate.Verified || candidate.Admitted || candidate.Refused == "" {
		t.Errorf("the candidate at the joining device: %+v", candidate)
	}
}

// Serves net's log from position from on and, after it, a base net's own reader never saw.
func (self *storageJoinTestStore) publishWith(t *testing.T, net *testConfigNet, base []byte, from uint64, pageSize int) {
	t.Helper()
	self.publish(net)
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(base, entry); err != nil {
		t.Fatal(err)
	}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil {
		t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.entries, self.missing, self.pageSize, self.log = append(self.entries, base)[from-1:], from-1, pageSize, nil
	self.tip = &sidecarConfigPinReply{N: entry.GetN(), Chain: chain[:]}
}
