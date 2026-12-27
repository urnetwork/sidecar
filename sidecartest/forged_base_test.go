package sidecartest

// A base that holds another part of the log than the log does (DESIGN §7.9's base row; sidecar's config_base_log_part.go)
// is refused by api, and where a malicious api lands it, by every reader. On T2's admission suite.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A base keeping the newest one's fold, by device, over that base's rows as forge changes them.
func (self *AdmissionNet) testForgedBase(device *AdmissionDevice, forge func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows)) ([]byte, []byte) {
	self.t.Helper()
	_, rowsBytes := self.BaseKeepingTheFold(device, nil)
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(rowsBytes, rows); err != nil {
		self.t.Fatal(err)
	}
	signedHeader, _ := self.BaseKeepingTheFold(device, func(header *bridge.ProjectionHeader) {
		forge(header, rows)
		rowsBytes = self.marshal(rows)
		rowsSha256 := sha256.Sum256(rowsBytes)
		header.RowsSha256, header.RowsByteCount = rowsSha256[:], uint32(len(rowsBytes))
	})
	return signedHeader, rowsBytes
}

// The head and the policy give none of these, so no base may change them: api refuses each forged base and names the
// device that signed it, and where a malicious api lands it, the readers that open its head and those that open none
// stop at it for the same reason, with that device's id.
func TestNoReaderTakesAnotherLogPart(t *testing.T) {
	id := sidecar.Id{0x5e}
	for _, c := range []struct {
		reason string
		forge  func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows)
	}{
		{reason: "members are not the log's", forge: func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
			for _, member := range rows.Members {
				if member.Role == bridge.MemberRole_MEMBER_ROLE_ADMIN {
					member.Role = bridge.MemberRole_MEMBER_ROLE_OWNER
				}
			}
		}},
		{reason: "sidecars are not the log's", forge: func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
			rows.Sidecars = slices.Delete(rows.Sidecars, 0, 1)
		}},
		{reason: "delegations are not the log's", forge: func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
			rows.Delegations = append(rows.Delegations, &bridge.DelegationRow{DelegationId: bytes.Repeat([]byte{0xff}, 32)})
		}},
		{reason: "registered_keys are not the log's", forge: func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
			rows.RegisteredKeys = append(rows.RegisteredKeys, &bridge.KeyRow{KeyId: bytes.Repeat([]byte{0xff}, 32)})
		}},
		{reason: "proposals are not the log's", forge: func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
			rows.Proposals = append(rows.Proposals, &bridge.ProposalRow{ProposalId: bytes.Repeat([]byte{0xff}, 32)})
		}},
		{reason: "indexers are not the log's", forge: func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
			rows.Indexers = append(rows.Indexers, &bridge.IndexerRow{SidecarId: id.Bytes(), At: 1})
		}},
		{reason: "ring are not the log's", forge: func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
			rows.Ring = rows.Ring[1:]
		}},
		{reason: "tag_claims are not the log's", forge: func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
			rows.TagClaims = append(rows.TagClaims, &bridge.TagClaimRow{TagId: id.Bytes(), SidecarId: id.Bytes(), At: 1})
		}},
		{reason: "1 signatures would do where the log needs 2", forge: func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
			header.Threshold = 1
		}},
		{reason: "3 signatures would do where the log needs 2", forge: func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
			header.Threshold = 3
		}},
	} {
		net := NewAdmissionNet(t, admissionT2Tier(t))
		t.Cleanup(net.Close)
		adminB, _ := admissionTeam(t, net)
		net.Fold(true)
		signedHeader, rows := net.testForgedBase(adminB, c.forge)
		before := net.Tip()
		if _, err := net.AppendBase(signedHeader, rows); err == nil || !strings.Contains(err.Error(), c.reason) ||
			!strings.Contains(err.Error(), adminB.SidecarId.String()) || !proto.Equal(net.Tip(), before) {
			t.Errorf("%s: api answers %v", c.reason, err)
			continue
		}
		net.AllowForks()
		signedHeader, rows = net.testForgedBase(adminB, c.forge)
		net.rows[sha256.Sum256(rows)] = rows
		net.SequenceAnyway(bridge.AuthEntryKindBase, signedHeader)
		rowsOnly := 0
		for _, reader := range net.everyReader() {
			fork := &sidecar.ConfigForkError{}
			if !errors.As(reader.fork, &fork) || !strings.Contains(fork.Reason, c.reason) || fork.BaseSignerId == nil || *fork.BaseSignerId != adminB.SidecarId {
				t.Errorf("%s: %s: %v", c.reason, reader.name, reader.fork)
			}
			if reader.log.RowsOnly() {
				rowsOnly += 1
			}
		}
		if rowsOnly == 0 || rowsOnly == net.ReaderCount() {
			t.Errorf("%s: %d of %d readers open no head", c.reason, rowsOnly, net.ReaderCount())
		}
	}
}

// 0 and 2 ask for the same number of signatures among three Owners and Admins, so a base may name either.
func TestABaseMayNameTheDefaultNumberOfSignatures(t *testing.T) {
	net := NewAdmissionNet(t, admissionT2Tier(t))
	defer net.Close()
	adminB, _ := admissionTeam(t, net)
	net.Fold(true)
	signedHeader, rows := net.testForgedBase(adminB, func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) { header.Threshold = 2 })
	if _, err := net.AppendBase(signedHeader, rows); err != nil {
		t.Fatal(err)
	}
	if k, n := net.State().Threshold(); k != 2 || n != 3 {
		t.Errorf("%d of %d must sign", k, n)
	}
}
