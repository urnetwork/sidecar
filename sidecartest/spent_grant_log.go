package sidecartest

// A network's log in which somebody used an approval, and then a base that leaves it unfolded: the next settings its
// Owner signed. The base names what the approval came to, so a reader that judges approvals by other rules than the
// readers of the log takes this honest base for a forged one. What replays a stored log is held to it: api, a holder of a
// log at home, and the commands of a restore.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The log, on the cluster it was made on.
type SpentGrantLog struct {
	// The network: its owner's first device signed every base. A guest is a Member with no device.
	Admission *AdmissionNet
	// The approval's position, and the newest base's.
	GrantAt uint64
	BaseAt  uint64
	// The newest base's pin, as the store holds it now.
	Tip *bridge.AuthPin

	t       AdmissionT
	cluster sidecar.BlobCluster
}

// Makes the log on cluster through a fake api. The caller closes it.
func NewSpentGrantLog(ctx context.Context, t AdmissionT, clock *FakeClock, cluster sidecar.BlobCluster) *SpentGrantLog {
	t.Helper()
	admission := NewAdmissionNet(t, &AdmissionTier{
		Cluster: cluster, Clock: clock, Context: ctx, AclCompile: AclAdmissionCompile, AclSpendCheck: sidecar.NewSpendCheck(nil),
		NewApi: func(clock sidecar.Clock, cluster sidecar.BlobCluster) AdmissionApi {
			return FakeApiAdmission(NewFakeApi(ctx, clock, nil, nil, cluster, nil))
		},
	})
	self := &SpentGrantLog{Admission: admission, t: t, cluster: cluster}
	owner := admission.Owner()
	admission.AdmitMember(owner, "guest", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	approver, host := admission.Device("approver", owner.MemberId), admission.Device("host", owner.MemberId)
	admission.AdmitDevice(owner, approver, 0)
	admission.AdmitDevice(owner, host, 0)
	admission.Fold(true)
	self.GrantAt = self.spend(owner, approver, host)
	self.Tip = admission.SetServiceSettings(&protocol.ServiceSettings{StaleLeafDays: 60})
	self.BaseAt = self.Tip.GetVersion()
	header, _ := self.newestBase()
	if self.GrantAt <= header.GetFoldedThrough() || self.BaseAt <= self.GrantAt {
		t.Fatalf("the base at %d folds through %d, past the approval at %d", self.BaseAt, header.GetFoldedThrough(), self.GrantAt)
	}
	return self
}

// Stops the network's writer.
func (self *SpentGrantLog) Close() {
	self.Admission.Close()
}

func (self *SpentGrantLog) NetworkId() sidecar.Id {
	return self.Admission.NetworkId()
}

// The owner's first device asks to dial host for another network, under the implicit shares rule, approver's decision
// approves it, and the first device spends that; the entry's position.
func (self *SpentGrantLog) spend(owner *AdmissionDevice, approver *AdmissionDevice, host *AdmissionDevice) uint64 {
	self.t.Helper()
	admission := self.Admission
	must := func(err error) {
		self.t.Helper()
		if err != nil {
			self.t.Fatal(err)
		}
	}
	marshal := func(message proto.Message) []byte {
		self.t.Helper()
		data, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		must(err)
		return data
	}
	configKey, _, err := sidecar.NewGkmFirstGeneration(admission.ConfigRepoId(), admission.Id("config group"), &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest, Auth: admission.Tip(), Time: admission.Clock().Now(), HoldersSha256: make([]byte, sha256.Size),
	})
	must(err)
	action, err := sidecar.NewSealedCanonicalAction(&protocol.CanonicalAction{
		Kind:           uint32(protocol.SidecarActionKind_SIDECAR_ACTION_KIND_FORWARD),
		GrantDst:       []string{fmt.Sprintf("sidecar:%x", host.SidecarId.Bytes())},
		GrantAllow:     []string{"dial"},
		RuleId:         bridgeShareNetImplicitSharesRule(),
		Subject:        owner.SidecarId.Bytes(),
		ShareNetworkId: admission.Id("another network").Bytes(),
		Version:        4,
	}, &protocol.CanonicalActionDetail{
		GrantDst: []string{"ip:" + netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, 7}), 32).String()},
	}, configKey, admission.NetworkId(), nil)
	must(err)
	now, approvalId, payloadSha256 := admission.Clock().Now(), admission.Id("approval"), action.PayloadSha256()
	requestSha256 := sidecar.ApprovalRequestSha256(marshal(&protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), CanonicalAction: action.Bytes, PayloadSha256: payloadSha256[:],
		RequesterSidecarId: owner.SidecarId.Bytes(), NotAfterMillis: now.Add(24 * time.Hour).UnixMilli(), Version: 1,
	}))
	decision := marshal(&protocol.ApprovalDecision{
		ApprovalId: approvalId.Bytes(), RequestSha256: requestSha256[:], PayloadSha256: payloadSha256[:],
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1, NotAfterMillis: now.Add(time.Hour).UnixMilli(),
		ApproverMemberId: owner.MemberId.Bytes(), Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE),
		RequesterSidecarId: owner.SidecarId.Bytes(), AuthPin: admission.Tip(), Version: 1,
	})
	grantId := sidecar.AclGrantId(approvalId, payloadSha256)
	return admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_GRANT_ACTIVATE, &protocol.GrantActivate{
		Header: admission.Header(), GrantId: grantId[:], CanonicalAction: action.Bytes,
		Decisions: []*bridge.Signed{{
			Body: decision, SignerId: approver.SidecarId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION),
			Signature: SigningKeyOf(approver.Key).Sign(sidecar.ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, decision),
		}},
	})).Pin.GetVersion()
}

// An object of the log.
func (self *SpentGrantLog) read(key string) []byte {
	self.t.Helper()
	object, err := self.cluster.Get(self.Admission.Context(), key)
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

// What the store holds of the log: the genesis, every entry in order and each base's rows.
func (self *SpentGrantLog) Stored() (signedGenesis []byte, entries [][]byte, rows [][]byte) {
	self.t.Helper()
	signedGenesis = self.read(sidecar.ConfigEntryKey(self.NetworkId(), 0))
	for n := uint64(1); n <= self.BaseAt; n += 1 {
		entryBytes := self.read(sidecar.ConfigEntryKey(self.NetworkId(), n))
		entries = append(entries, entryBytes)
		entry, signed, header := &bridge.AuthEntry{}, &bridge.Signed{}, &bridge.ProjectionHeader{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			self.t.Fatal(err)
		}
		if entry.GetKind() != bridge.AuthEntryKindBase {
			continue
		}
		if err := errors.Join(proto.Unmarshal(entry.GetBody(), signed), proto.Unmarshal(signed.GetBody(), header)); err != nil {
			self.t.Fatal(err)
		}
		rows = append(rows, self.read(sidecar.ConfigRowsKey(self.NetworkId(), header.GetRowsSha256())))
	}
	return signedGenesis, entries, rows
}

// The newest base's header, and its entry.
func (self *SpentGrantLog) newestBase() (*bridge.ProjectionHeader, *bridge.AuthEntry) {
	self.t.Helper()
	entry, signed, header := &bridge.AuthEntry{}, &bridge.Signed{}, &bridge.ProjectionHeader{}
	for _, part := range []struct {
		data    func() []byte
		message proto.Message
	}{
		{func() []byte { return self.read(sidecar.ConfigEntryKey(self.NetworkId(), self.BaseAt)) }, entry},
		{func() []byte { return entry.GetBody() }, signed},
		{func() []byte { return signed.GetBody() }, header},
	} {
		if err := proto.Unmarshal(part.data(), part.message); err != nil {
			self.t.Fatal(err)
		}
	}
	return header, entry
}

// Puts another newest base in the store past api, signed by the owner's first device as the honest one was, after edit
// changed its header and rows: with an edit that changes nothing, the same base.
func (self *SpentGrantLog) ReplaceBase(edit func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows)) {
	self.t.Helper()
	ctx := self.Admission.Context()
	header, entry := self.newestBase()
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(self.read(sidecar.ConfigRowsKey(self.NetworkId(), header.GetRowsSha256())), rows); err != nil {
		self.t.Fatal(err)
	}
	edit(header, rows)
	rowsBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(rows)
	if err != nil {
		self.t.Fatal(err)
	}
	rowsSha256 := sha256.Sum256(rowsBytes)
	if !bytes.Equal(rowsSha256[:], header.GetRowsSha256()) {
		if _, err := self.cluster.PutIfNoneMatch(ctx, sidecar.ConfigRowsKey(self.NetworkId(), rowsSha256[:]), rowsBytes, nil); err != nil {
			self.t.Fatal(err)
		}
	}
	header.RowsSha256, header.RowsByteCount = rowsSha256[:], uint32(len(rowsBytes))
	entry.Body = self.Admission.Sign(self.Admission.Owner(), bridge.SignedType_SIGNED_PROJECTION_HEADER, header)
	entryBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(entry)
	if err != nil {
		self.t.Fatal(err)
	}
	key := sidecar.ConfigEntryKey(self.NetworkId(), self.BaseAt)
	if err := self.cluster.Delete(ctx, key); err != nil {
		self.t.Fatal(err)
	}
	if _, err := self.cluster.PutIfNoneMatch(ctx, key, entryBytes, nil); err != nil {
		self.t.Fatal(err)
	}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil {
		self.t.Fatal(err)
	}
	self.Tip = &bridge.AuthPin{Version: entry.GetN(), Chain: chain[:]}
}

// What a forged newest base claims, by name, each an edit for ReplaceBase: that every member is an Owner, and that the
// approval did not take effect.
func (self *SpentGrantLog) ForgedBases() map[string]func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
	return map[string]func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows){
		"everybody is an Owner": func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
			for _, member := range rows.GetMembers() {
				member.Role = bridge.MemberRole_MEMBER_ROLE_OWNER
			}
		},
		"the approval was refused": func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {
			// 2 bits an entry from folded_through + 1 on (DESIGN-DETAILS 5.2.2)
			at := self.GrantAt - header.GetFoldedThrough() - 1
			header.TailVerdicts = bytes.Clone(header.GetTailVerdicts())
			header.TailVerdicts[at/4] &^= 3 << (2 * (at % 4))
		},
	}
}
