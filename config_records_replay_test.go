// A start at a base believes nothing the head's records don't show (config_records_replay.go): what the log gives stands
// against the base's rows, its number of signatures and its signer, for that base and each one inside the records.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Rows in the order a base holds them.
func testConfigSortRows(rows *bridge.ProjectionRows) {
	slices.SortFunc(rows.Members, func(a *bridge.MemberRow, b *bridge.MemberRow) int {
		return bytes.Compare(a.GetMemberId(), b.GetMemberId())
	})
	slices.SortFunc(rows.Sidecars, func(a *bridge.SidecarRow, b *bridge.SidecarRow) int {
		return bytes.Compare(a.GetSidecarId(), b.GetSidecarId())
	})
}

// The refusal of a start at a base, nil where err is none.
func testConfigRefusedStart(err error) *ConfigForkError {
	fork := (*ConfigForkError)(nil)
	if errors.As(err, &fork) && fork.RefusedBase {
		return fork
	}
	return nil
}

// Wherever an honest log is cut, a new device takes the base it starts at, notes nothing, and stands where a device that
// followed the log does.
func TestAStartAtEveryBaseOfAnHonestLogStandsWhereAFollowerDoes(t *testing.T) {
	for seed := uint64(1); seed <= 6; seed += 1 {
		net := newTestConfigNet(t)
		net.generate(seed, 160)
		starts := 0
		for i, entryBytes := range net.entries {
			entry := &bridge.AuthEntry{}
			if err := proto.Unmarshal(entryBytes, entry); err != nil {
				t.Fatal(err)
			}
			if entry.GetKind() != bridge.AuthEntryKindBase {
				continue
			}
			source := net.recordsSource()
			log, err := net.startsAt(source, net.entries[:i+1])
			if err != nil {
				t.Fatalf("seed %d at %d: %v", seed, entry.GetN(), err)
			}
			if len(source.decided) != 0 {
				t.Errorf("seed %d at %d: decided %+v", seed, entry.GetN(), source.decided[0])
			}
			testConfigStatesEqual(t, net.statesAt[entry.GetN()], log.State())
			starts += 1
		}
		if starts < 4 {
			t.Errorf("seed %d: %d bases", seed, starts)
		}
	}
}

// A replay indexes the devices of a statement's signers alone, and reads of them what the index of every device says.
func TestAReplayReadsItsSignersAsTheWholeNetworkSays(t *testing.T) {
	for seed := uint64(1); seed <= 4; seed += 1 {
		net := newTestConfigNet(t)
		if seed%2 == 0 {
			net.generateCascades(seed, 120)
		} else {
			net.generate(seed, 160)
		}
		net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1)
		source := net.recordsSource()
		asked := 0
		source.step = func(n uint64) {
			state := source.records.state
			whole, err := NewAclState(&protocol.AclRows{Suspensions: state.aclRows.GetSuspensions()}, state)
			if err != nil {
				t.Fatal(err)
			}
			for sidecarId, row := range state.sidecars {
				some, err := state.aclOf([]ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: sidecarId}})
				if err != nil {
					t.Fatal(err)
				}
				memberId := configIdOrZero(row.GetMemberId())
				if some.ConsentedFor(sidecarId, memberId) != whole.ConsentedFor(sidecarId, memberId) || some.ConfigSigner(sidecarId, memberId) != whole.ConfigSigner(sidecarId, memberId) ||
					some.Suspended(sidecarId) != whole.Suspended(sidecarId) {
					t.Fatalf("seed %d before %d: device %s of %s reads otherwise", seed, n, sidecarId, memberId)
				}
				if whole.ConsentedFor(sidecarId, memberId) {
					asked += 1
				}
			}
		}
		if _, err := net.startsAt(source, net.entries); err != nil {
			t.Errorf("seed %d: %v", seed, err)
		}
		if asked == 0 {
			t.Errorf("seed %d: no device is consented", seed)
		}
	}
}

// Rows that say anything else than the log about who may do what are refused at a new device, and the refusal names the
// device that signed them.
func TestANewDeviceBelievesNoRowsTheLogDoesNotGive(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("a")
	memberId, device := net.consentedMember("m")
	lost := net.device("m lost device", memberId)
	net.admitDevice(net.owner, lost, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(lost, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	sidecarRow := func(rows *bridge.ProjectionRows, sidecarId Id) *bridge.SidecarRow {
		for _, row := range rows.GetSidecars() {
			if bytes.Equal(row.GetSidecarId(), sidecarId.Bytes()) {
				return row
			}
		}
		t.Fatalf("no row of %s", sidecarId)
		return nil
	}
	role := func(rows *bridge.ProjectionRows, memberId Id, role bridge.MemberRole) {
		for _, row := range rows.GetMembers() {
			if bytes.Equal(row.GetMemberId(), memberId.Bytes()) {
				row.Role = role
			}
		}
	}
	honest := net.log.State()
	threshold := honest.threshold
	for _, forgery := range []struct {
		name      string
		threshold uint32
		change    func(rows *bridge.ProjectionRows)
	}{
		{name: "an admin made the owner", threshold: threshold, change: func(rows *bridge.ProjectionRows) {
			role(rows, admin.memberId, bridge.MemberRole_MEMBER_ROLE_OWNER)
			role(rows, net.ownerMemberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
		}},
		{name: "a person nobody admitted", threshold: threshold, change: func(rows *bridge.ProjectionRows) {
			rows.Members = append(rows.Members, &bridge.MemberRow{MemberId: testConfigId("nobody").Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER})
		}},
		{name: "a removed device that stands", threshold: threshold, change: func(rows *bridge.ProjectionRows) {
			row := sidecarRow(rows, lost.sidecarId)
			row.RevokedAt, row.RevokeReason = 0, 0
		}},
		{name: "another key for a person's device", threshold: threshold, change: func(rows *bridge.ProjectionRows) {
			sidecarRow(rows, device.sidecarId).IdentityKeySha256 = testSigningKeyHash(admin.publicKey())
		}},
		{name: "a device of another person", threshold: threshold, change: func(rows *bridge.ProjectionRows) {
			sidecarRow(rows, device.sidecarId).MemberId = net.ownerMemberId.Bytes()
		}},
		{name: "a device left out", threshold: threshold, change: func(rows *bridge.ProjectionRows) {
			rows.Sidecars = append([]*bridge.SidecarRow(nil), rows.GetSidecars()...)
			for i, row := range rows.Sidecars {
				if bytes.Equal(row.GetSidecarId(), device.sidecarId.Bytes()) {
					rows.Sidecars = append(rows.Sidecars[:i], rows.Sidecars[i+1:]...)
					return
				}
			}
		}},
	} {
		twin := *net
		twin.entries = append([][]byte(nil), net.entries...)
		rows := honest.Rows()
		forgery.change(rows)
		testConfigSortRows(rows)
		log, _, err := twin.startsAtForged(admin, rows, forgery.threshold)
		refused := testConfigRefusedStart(err)
		if refused == nil || log != nil || !errors.Is(err, ErrConfigFork) {
			t.Errorf("%s: %v", forgery.name, err)
			continue
		}
		if refused.N != twin.n || refused.BaseSignerId == nil || *refused.BaseSignerId != admin.sidecarId {
			t.Errorf("%s: the refusal names base %d by %v", forgery.name, refused.N, refused.BaseSignerId)
		}
	}
	// the same base over the rows of the log
	if _, decided, err := net.startsAtForged(admin, honest.Rows(), threshold); err != nil || len(decided) != 0 {
		t.Errorf("the honest base: %v, %v", err, decided)
	}
}

// An admin's device that says one signature is enough where the log needs two is refused.
func TestANewDeviceBelievesNoOtherNumberOfSignatures(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("a")
	other := testConfigId("second admin")
	net.admitMember(net.owner, other, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{admin.memberId.Bytes(), other.Bytes()},
	})
	state := net.log.State()
	if k, _ := state.Threshold(); k != 2 {
		t.Fatalf("%d must sign", k)
	}
	if _, _, err := net.startsAtForged(admin, state.Rows(), 1); testConfigRefusedStart(err) == nil {
		t.Errorf("a base that takes one signature: %v", err)
	}
}

// Rows can give another device the key that signed them. The refusal then names no device, since the log knows that key
// as another's.
func TestARefusedStartBlamesNoDeviceForAKeyThatIsNotItsOwn(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("a")
	rows := net.log.State().Rows()
	for _, row := range rows.GetSidecars() {
		if bytes.Equal(row.GetSidecarId(), net.owner.sidecarId.Bytes()) {
			row.IdentityKeySha256 = testSigningKeyHash(admin.publicKey())
		}
	}
	impostor := testConfigDevice{sidecarId: net.owner.sidecarId, memberId: net.ownerMemberId, key: admin.key}
	_, _, err := net.startsAtForged(impostor, rows, net.log.State().threshold)
	if refused := testConfigRefusedStart(err); refused == nil || refused.BaseSignerId != nil {
		t.Errorf("the refusal: %v, %+v", err, refused)
	}
}

// Somebody who is no admin any more signs a base inside the records, and an honest-looking one over it. The first is what
// refuses the start.
func TestABaseInsideTheRecordsIsHeldToTheLogToo(t *testing.T) {
	net := newTestConfigNet(t)
	former := net.admitAdmin("a")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}})
	state := net.log.State()
	if state.IsConfigWriter(former.sidecarId) {
		t.Fatal("the former admin still writes config heads")
	}
	rows := state.Rows()
	for _, row := range rows.GetMembers() {
		if bytes.Equal(row.GetMemberId(), former.memberId.Bytes()) {
			row.Role = bridge.MemberRole_MEMBER_ROLE_ADMIN
		}
	}
	testConfigSortRows(rows)
	first := net.n + 1
	net.sequenceUnchecked(net.makeBase(former, rows, net.n, state.Base().GetConfigVersion(), state.threshold))
	_, _, err := net.startsAtForged(former, rows, state.threshold)
	refused := testConfigRefusedStart(err)
	if refused == nil || refused.N != first+1 || !strings.Contains(refused.Reason, "before it") {
		t.Fatalf("the start: %v", err)
	}
	if refused.BaseSignerId == nil || *refused.BaseSignerId != former.sidecarId {
		t.Errorf("the refusal names %v", refused.BaseSignerId)
	}
}

// A person the directory's device removed still stands where a base leaves the removal out. The device takes that from the
// base, since the records hold no settings that name the directory's device, and says so with the person and the base's
// signer.
func TestAStartNotesARemovalByTheDirectoryThatTheBaseLeavesOut(t *testing.T) {
	net := newTestConfigNet(t)
	leaver, leaverDevice := net.consentedMember("leaver")
	_, indexer := net.consentedMember("directory member")
	admin := net.admitAdmin("a")
	net.designateScimSigner(indexer.sidecarId, 2)
	standing := net.log.State()
	revoked := net.mustPost(indexer, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: leaver.Bytes()})
	honest := net.log.State()

	twin := *net
	twin.entries = append([][]byte(nil), net.entries...)
	if _, decided, err := twin.startsAtForged(admin, honest.Rows(), honest.threshold); err != nil || len(decided) != 0 {
		t.Errorf("the honest base: %v, %+v", err, decided)
	}
	log, decided, err := net.startsAtForged(admin, standing.Rows(), honest.threshold)
	if err != nil {
		t.Fatal(err)
	}
	if log.State().Member(leaver) == nil || log.State().SidecarRow(leaverDevice.sidecarId).GetRevokedAt() != 0 {
		t.Fatal("the base did not decide")
	}
	if len(decided) != 1 {
		t.Fatalf("noted %d statements", len(decided))
	}
	one := decided[0]
	if one.Took || one.SignedType != uint32(bridge.SignedType_SIGNED_MEMBER_REVOKE) || one.N != revoked.Pin.GetVersion() || one.MemberId == nil || *one.MemberId != leaver ||
		one.SidecarId != nil || one.SignerId == nil || *one.SignerId != indexer.sidecarId || one.BaseN != net.n || one.BaseSignerId != admin.sidecarId {
		t.Errorf("the note: %+v", one)
	}
}

// A device that a person added while the network lets nobody do that counts where a base says so, and the note names the
// device and the person, so that an Owner can remove it. One they added before the setting changed is noted too: the
// records don't say when it did.
func TestAStartNotesADeviceThatOnlyTheBaseLetsIn(t *testing.T) {
	net := newTestConfigNet(t)
	member, first := net.consentedMember("m")
	second, third := net.device("m second", member), net.device("m third", member)
	net.admitDevice(first, second, 0)
	admin := net.admitAdmin("a")
	net.foldSelfAdmit(2, false)
	statement := net.sign(first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(third, nil, false, 0, 0))
	verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, statement))
	if verdict.Accepted() {
		t.Fatal("the network lets people add devices")
	}
	state := net.log.State()
	rows := state.Rows()
	for _, row := range rows.GetSidecars() {
		if !bytes.Equal(row.GetSidecarId(), second.sidecarId.Bytes()) {
			continue
		}
		added := proto.Clone(row).(*bridge.SidecarRow)
		added.SidecarId, added.IdentityKeySha256 = third.sidecarId.Bytes(), testSigningKeyHash(third.publicKey())
		added.AdmissionSha256 = bytes.Clone(verdict.StatementId[:])
		added.AdmittedAt, added.LiveSince, added.AdmittedTimeMs = net.n, net.n, net.timeMs
		rows.Sidecars = append(rows.Sidecars, added)
		break
	}
	retained := RetainedStatementId(verdict.StatementId)
	rows.Ring = append(rows.Ring, &bridge.RingRow{N: net.n, StatementId: retained[:]})
	testConfigSortRows(rows)
	log, decided, err := net.startsAtForged(admin, rows, state.threshold)
	if err != nil {
		t.Fatal(err)
	}
	if log.State().SidecarRow(third.sidecarId) == nil {
		t.Fatal("the base did not decide")
	}
	if len(decided) != 2 {
		t.Fatalf("noted %d", len(decided))
	}
	for i, device := range []testConfigDevice{second, third} {
		if noted := decided[i]; !noted.Took || noted.SidecarId == nil || *noted.SidecarId != device.sidecarId || noted.MemberId == nil ||
			*noted.MemberId != member || noted.BaseSignerId != admin.sidecarId || noted.SignerMemberId == nil || *noted.SignerMemberId != member ||
			noted.BaseSignerMemberId == nil || *noted.BaseSignerMemberId != admin.memberId {
			t.Errorf("noted %+v", noted)
		}
	}
}

// A phone that leaves the app in the middle of the replay holds nothing against the base, and its next start runs whole.
func TestAStoppedReplayIsNoRefusal(t *testing.T) {
	net := newTestConfigNet(t)
	net.generate(3, 200)
	net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	source := net.recordsSource()
	source.ctx = ctx
	source.step = func(n uint64) {
		if n == 100 {
			cancel()
		}
	}
	if _, err := net.startsAt(source, net.entries); !errors.Is(err, ErrConfigHeadUnavailable) || errors.Is(err, ErrConfigFork) || testConfigRefusedStart(err) != nil {
		t.Fatalf("a stopped replay: %v", err)
	}
	last, total := uint64(0), uint64(0)
	source = net.recordsSource()
	source.progress = func(done uint64, all uint64) {
		if done <= last {
			t.Errorf("progress went from %d to %d", last, done)
		}
		last, total = done, all
	}
	log, err := net.startsAt(source, net.entries)
	if err != nil {
		t.Fatalf("the next start: %v", err)
	}
	testConfigStatesEqual(t, net.log.State(), log.State())
	if last+configRecordsReplayStep < total || total != net.n {
		t.Errorf("progress ends at %d of %d", last, total)
	}
}
